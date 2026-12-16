//! The bound probes (docs/CAPROBE.md). They probe the keys whose complete template the provider
//! chooses (`bound_keys`), and an unbound pass probes the curves and sizes that no such key
//! covers.

use super::{
    Attribute, BTreeMap, Capability, Curve, Draft, GenerateRow, KeyKind, Made, Mechanism, On, Refusal, ckr,
    keygen_mechanism, montgomery, operate, secrets, token,
};

/// Probes a module that binds every key to one purpose when it creates the key ([`BoundKey`],
/// Google Cloud KMS). The function generates one key for each binding from the provider's exact
/// template (with no public template), and it probes that key only with the mechanisms that its
/// binding serves. The curves and sizes that no binding covers are tried without a binding
/// ([`probe_unbound`]). A refusal of that template names no curve or size, so it answers for
/// none of them.
///
/// [`BoundKey`]: super::BoundKey
pub(super) fn probe_bound(made: &mut Made, profile: &mut Draft) {
    let session = made.session;
    profile.note(
        "purpose-bound".into(),
        format!(
            "each key is bound to one purpose at creation ({} keys): one key per binding, each \
             probed with its own mechanisms",
            made.tok.provider.name()
        ),
    );
    let mut rows = BTreeMap::from([
        (KeyKind::Ec, GenerateRow::default()),
        (KeyKind::Rsa, profile.generate.remove(&KeyKind::Rsa).unwrap_or_default()),
    ]);
    for key in std::mem::take(&mut made.bound_keys) {
        let Some((mech, pair)) = keygen_mechanism(key.keygen) else {
            profile.note(key.name.clone(), format!("no generation probe: {} takes parameters", key.keygen));
            continue;
        };
        let generated = if pair {
            session.generate_key_pair(&mech, &[], &key.template).map(|(p, s)| (Some(p), s))
        } else {
            session.generate_key(&mech, &key.template).map(|s| (None, s))
        };
        let (public, private) = match generated {
            Ok(keys) => keys,
            Err(e) => {
                let why = format!("generation refused: {}", ckr(&e));
                profile.note(key.name.clone(), why.clone());
                // The binding's own template names its curve or size, so its refusal answers for
                // that curve or size.
                if matches!(
                    (&key.kind, &key.on),
                    (KeyKind::Ec, On::Item(_)) | (KeyKind::Rsa, On::Bits(_)) | (KeyKind::Aes, On::Bytes(_))
                ) {
                    let row = rows.entry(key.kind.clone()).or_default();
                    let at = (&key.kind, key.on.clone());
                    profile.generation_refused(&mut made.undetermined, row, at, token::rv_of(&e), why);
                }
                continue;
            }
        };
        made.scratch.handles.extend(public);
        made.scratch.track(&[private], &key.label, None);
        record_generated(&key.kind, &key.on, rows.entry(key.kind.clone()).or_default());
        // A bound secret key: the probe tests its modes with the mechanisms that its binding
        // serves.
        if let (None, KeyKind::Aes, On::Bytes(n)) = (&public, &key.kind, &key.on) {
            secrets::probe_bound_aes(made, profile, &key.mechanisms, *n, private);
            continue;
        }
        let Some(public) = public else { continue };
        made.bound = Some(key.mechanisms.iter().map(ToString::to_string).collect());
        // The host's ECDSA check needs the curve. An RSA key is named by its binding, so that
        // the notes of several keys of one size stay separate.
        let on = operate_on(&key.kind, &key.on, &key.name);
        operate(made, profile, &key.kind, &on, public, private);
        made.bound = None;
    }
    // A size or curve that generated under one binding but not under another counts as `can`, and
    // the refusal stays a note.
    for row in rows.values_mut() {
        row.cannot.retain(|c| !row.can.contains(c));
        row.cannot_bits.retain(|b| !row.can_bits.contains(b));
        row.cannot_bytes.retain(|n| !row.can_bytes.contains(n));
    }
    probe_unbound(made, profile, &rows[&KeyKind::Ec], &rows[&KeyKind::Rsa]);
    for (kt, row) in rows {
        if matches!(kt, KeyKind::Ec | KeyKind::Rsa) || !row.can_bytes.is_empty() || !row.cannot_bytes.is_empty() {
            profile.generate.insert(kt, row);
        }
    }
}

/// Tries the curves and sizes that no binding covers, with a template that holds only a label.
/// libkmsp11 answers before it makes any Cloud KMS call (`CKR_TEMPLATE_INCOMPLETE`), so nothing
/// is created, and anything that does generate is destroyed with the other probe objects. A
/// module that generates here is not purely purpose-bound, and the bare template names no curve
/// or size, so the probe cannot know which one the module made. The probe then writes no row for
/// that key type, and the run says so in its undetermined list. A refusal of that template writes
/// no row either, because it names no curve or size and so answers for none of them. Each of those
/// curves and sizes gets an `[untested]` entry with the reason `cakeys`, because cakeys' table of
/// bindings limits what was tried.
fn probe_unbound(made: &mut Made, profile: &mut Draft, ec: &GenerateRow, rsa: &GenerateRow) {
    let session = made.session;
    let bare = [Attribute::Label(b"cakeys-probe-unbound".to_vec())];
    // The refusal, or None when the module generated.
    let unbound = |made: &mut Made, mech: &Mechanism, kt: &KeyKind| match session.generate_key_pair(mech, &[], &bare) {
        Ok((public, private)) => {
            // The keys are also tracked by label, so that the delete rows and the leftover check
            // count them.
            made.scratch.track(&[private, public], "cakeys-probe-unbound", None);
            made.undetermined.push(format!(
                "no {kt} row for what no binding covers: generated without a binding, so not purely \
                 purpose-bound, and which curve or size it made is unknown"
            ));
            None
        }
        Err(e) => Some(ckr(&e)),
    };
    let unbound_why = |refusal: &str| format!("no binding for it; a template naming none is refused: {refusal}");
    let undecided = |profile: &mut Draft, kt: &KeyKind, on: On, refusal: &str| {
        let c = Capability::Generate { key_type: kt.clone(), on };
        profile.undecide(c, Refusal::Cakeys, unbound_why(refusal));
    };
    if let Some(ec_refusal) = unbound(made, &Mechanism::EccKeyPairGen, &KeyKind::Ec) {
        for name in Curve::ALL.iter().filter(|c| !c.edwards()).map(|c| c.name()) {
            let name = name.to_owned();
            if !ec.can.contains(&name) && !ec.cannot.contains(&name) {
                undecided(profile, &KeyKind::Ec, On::Item(name), &ec_refusal);
            }
        }
    }
    let edwards: Vec<String> = Curve::ALL.iter().filter(|c| c.edwards()).map(|c| c.name().to_owned()).collect();
    let montgomery: Vec<String> = montgomery().into_iter().map(|m| m.0.to_owned()).collect();
    for (kt, mech, names) in [
        (KeyKind::EcEdwards, Mechanism::EccEdwardsKeyPairGen, edwards),
        (KeyKind::EcMontgomery, Mechanism::EccMontgomeryKeyPairGen, montgomery),
    ] {
        let Some(refusal) = unbound(made, &mech, &kt) else { continue };
        for name in names {
            undecided(profile, &kt, On::Item(name), &refusal);
        }
    }
    let Some(rsa_refusal) = unbound(made, &Mechanism::RsaPkcsKeyPairGen, &KeyKind::Rsa) else { return };
    for bits in made.rsa_sizes.clone() {
        if !rsa.can_bits.contains(&bits) && !rsa.cannot_bits.contains(&bits) {
            undecided(profile, &KeyKind::Rsa, On::Bits(bits), &rsa_refusal);
        }
    }
}

/// Records one generated bound key in its key-type generation row.
fn record_generated(kind: &KeyKind, on: &On, row: &mut GenerateRow) {
    match (kind, on) {
        (KeyKind::Ec, On::Item(curve)) => row.can.insert(curve.clone()),
        (KeyKind::Rsa, On::Bits(b)) => row.can_bits.insert(*b),
        (KeyKind::Aes, On::Bytes(n)) => row.can_bytes.insert(*n),
        _ => false,
    };
}

/// Names the key passed to `operate`: EC keys use their curve name for host verification, while
/// other key types keep the binding name so notes for multiple bindings of one size stay distinct.
fn operate_on(kind: &KeyKind, on: &On, binding_name: &str) -> String {
    match (kind, on) {
        (KeyKind::Ec, On::Item(curve)) => curve.clone(),
        _ => binding_name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `record_generated` inserts each bound key into its family's row, and `operate_on` names
    /// EC keys by curve and all other keys by binding name.
    #[test]
    fn bound_key_rows_and_operate_names_match_key_kind() {
        let (mut ec, mut rsa, mut aes, mut ed) =
            (GenerateRow::default(), GenerateRow::default(), GenerateRow::default(), GenerateRow::default());
        record_generated(&KeyKind::Ec, &On::Item("secp256r1".into()), &mut ec);
        record_generated(&KeyKind::Rsa, &On::Bits(2048), &mut rsa);
        record_generated(&KeyKind::Aes, &On::Bytes(32), &mut aes);
        record_generated(&KeyKind::EcEdwards, &On::Item("edwards25519".into()), &mut ed);
        assert!(ec.can.contains("secp256r1"));
        assert!(rsa.can_bits.contains(&2048));
        assert!(aes.can_bytes.contains(&32));
        assert!(ed.can.is_empty());
        assert_eq!(operate_on(&KeyKind::Ec, &On::Item("secp384r1".into()), "ec-sign"), "secp384r1");
        assert_eq!(operate_on(&KeyKind::Rsa, &On::Bits(2048), "rsa-2048-oaep"), "rsa-2048-oaep");
    }
}
