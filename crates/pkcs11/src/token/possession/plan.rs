//! Proof-of-possession planning, mechanism selection, OAEP/RSA parameter tables, and `C_DeriveKey`
//! template-fallback helpers.

use super::super::{
    Attribute, Binding, CkError, KeyType, KmError, Mechanism, MechanismType, Object, ObjectHandle, PkcsMgfType,
    PkcsOaepParams, PkcsOaepSource, Result, RvError, Session, key_type_of,
};
use cakeys_core::pop;
use cakeys_core::sig::digest;
use cryptoki::context::Function;
use cryptoki::mechanism::rsa::PkcsPssParams;

/// What a token offers a proof of possession, either from a live token (`crate::Token::proof_side`)
/// or from the profile of a target in camigrate's plan. It is the only input about the token that
/// [`proof_refusal`] takes.
pub struct ProofSide<'a> {
    /// The token's name in keys.toml.
    pub token: &'a str,
    /// The name of the module profile, which a refusal names.
    pub profile: Option<&'a str>,
    /// Whether the token offers a mechanism.
    pub has: Box<dyn Fn(MechanismType) -> bool + 'a>,
    /// Whether the module unwraps at all.
    pub unwraps: bool,
}

/// Returns the reason why a proof of possession by `binding` of a private key of `object` cannot
/// run on `side`, or `None` when it can. The proof itself ([`crate::Token::prove_binding`]), `cakeys`
/// before it creates a key, and camigrate's plan for the target of a move all use this one check.
/// So none of them accepts a proof that another one then refuses.
///
/// # Errors
///
/// `Unsupported` for a key type or a curve for which no proof is defined.
pub fn proof_refusal(object: Object<'_>, binding: Binding, side: &ProofSide<'_>) -> Result<Option<String>> {
    if binding == Binding::PopUnwrap && !side.unwraps {
        return Ok(Some(format!(
            "token '{}' never unwraps (C_UnwrapKey{}), so binding = \"pop-unwrap\" cannot prove \
             possession there: use pop-decrypt or pop-sign, or opt in with binding = \"token-asserted\"",
            side.token,
            side.profile.map_or(String::new(), |p| format!("; profile {p}"))
        )));
    }
    Ok(proof_mechanisms(object, binding)?.into_iter().find(|g| !g.iter().any(|m| (side.has)(*m))).map(|group| {
        format!(
            "token '{}' lacks {} to prove possession of the private key; opt in with binding = \"token-asserted\"",
            side.token,
            group.iter().map(ToString::to_string).collect::<Vec<_>>().join(" or ")
        )
    }))
}

/// The RSA signatures that a `pop-sign` proof can request, in order of preference. First comes
/// PKCS #1 v1.5 over SHA-256, either hashed by the token or hashed by the host into the
/// `DigestInfo` that raw `CKM_RSA_PKCS` signs; both give the same signature. Next come the other
/// v1.5 hashes, and then PSS, either hashed by the token or over the host's digest. The hash
/// listed for a raw mechanism is only its default, which [`rsa_signature`] may replace.
pub(super) const RSA_SIGN: [(MechanismType, pop::RsaSignature); 8] = {
    use pop::HashAlg::{Sha256, Sha384, Sha512};
    use pop::RsaSignature::{Pkcs1v15, Pss};
    [
        (MechanismType::SHA256_RSA_PKCS, Pkcs1v15(Sha256)),
        (MechanismType::RSA_PKCS, Pkcs1v15(Sha256)),
        (MechanismType::SHA384_RSA_PKCS, Pkcs1v15(Sha384)),
        (MechanismType::SHA512_RSA_PKCS, Pkcs1v15(Sha512)),
        (MechanismType::SHA256_RSA_PKCS_PSS, Pss(Sha256)),
        (MechanismType::SHA384_RSA_PKCS_PSS, Pss(Sha384)),
        (MechanismType::SHA512_RSA_PKCS_PSS, Pss(Sha512)),
        (MechanismType::RSA_PKCS_PSS, Pss(Sha256)),
    ]
};

/// Returns the RSA signature that a `pop-sign` proof requests, given the key's `allowed`
/// mechanisms (`None` means any mechanism) and the token's mechanisms (`has`). The result is the
/// first entry of [`RSA_SIGN`] that both the key and the token allow. Otherwise, it is the first
/// entry that the key allows, which is tried although the token does not list it. Otherwise, the
/// result is `None`. A raw mechanism signs over the hash of a hashed mechanism with the same
/// padding that the key allows, if there is one, and otherwise over SHA-256. This matters because
/// a key bound to SHA-512 checks the `DigestInfo` that it signs (Cloud KMS returns
/// `CKR_DATA_INVALID` \[run\]). With no allowed list, the result is what the proof always did:
/// v1.5 over SHA-256, hashed or raw.
pub(super) fn rsa_signature(
    allowed: Option<&[MechanismType]>,
    has: impl Fn(MechanismType) -> bool,
) -> Option<(MechanismType, pop::RsaSignature)> {
    let permits = |m: MechanismType| allowed.is_none_or(|a| a.contains(&m));
    let &(m, scheme) =
        RSA_SIGN.iter().find(|(m, _)| has(*m) && permits(*m)).or_else(|| RSA_SIGN.iter().find(|(m, _)| permits(*m)))?;
    let raw = |m: MechanismType| m == MechanismType::RSA_PKCS || m == MechanismType::RSA_PKCS_PSS;
    let scheme = match allowed {
        Some(a) if raw(m) => RSA_SIGN
            .iter()
            .find(|(h, s)| !raw(*h) && a.contains(h) && std::mem::discriminant(s) == std::mem::discriminant(&scheme))
            .map_or(scheme, |&(_, s)| s),
        _ => scheme,
    };
    Some((m, scheme))
}

/// Returns the mechanism and the data with which a `pop-sign` proof signs `msg` by `m` with
/// `scheme`. The data is the message itself for a hashed mechanism, and the host's digest (inside
/// its `DigestInfo` for v1.5) for a raw mechanism. PSS requests a salt as long as the hash,
/// because the host's verifier expects that length.
pub(super) fn rsa_sign(m: MechanismType, scheme: pop::RsaSignature, msg: &[u8]) -> (Mechanism<'static>, Vec<u8>) {
    use pop::HashAlg::{Sha256, Sha384, Sha512};
    match scheme {
        pop::RsaSignature::Pkcs1v15(h) if m == MechanismType::RSA_PKCS => {
            (Mechanism::RsaPkcs, [digest_info(h), digest(h, msg).as_slice()].concat())
        }
        pop::RsaSignature::Pkcs1v15(h) => (
            match h {
                Sha256 => Mechanism::Sha256RsaPkcs,
                Sha384 => Mechanism::Sha384RsaPkcs,
                Sha512 => Mechanism::Sha512RsaPkcs,
            },
            msg.to_vec(),
        ),
        pop::RsaSignature::Pss(h) => {
            let (hash_alg, mgf, len) = match h {
                Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256, 32_u64),
                Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384, 48),
                Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512, 64),
            };
            let params = PkcsPssParams { hash_alg, mgf, s_len: len.into() };
            match (m == MechanismType::RSA_PKCS_PSS, h) {
                (true, _) => (Mechanism::RsaPkcsPss(params), digest(h, msg)),
                (false, Sha256) => (Mechanism::Sha256RsaPkcsPss(params), msg.to_vec()),
                (false, Sha384) => (Mechanism::Sha384RsaPkcsPss(params), msg.to_vec()),
                (false, Sha512) => (Mechanism::Sha512RsaPkcsPss(params), msg.to_vec()),
            }
        }
    }
}

/// Returns the DER `DigestInfo` prefix of a digest by `h` (RFC 8017 §9.2, note 1).
/// `CKM_SHA*_RSA_PKCS` puts this prefix before the hash that it computes. So raw `CKM_RSA_PKCS`
/// over this prefix followed by the host's hash produces the same PKCS #1 v1.5 signature.
#[must_use]
pub fn digest_info(h: pop::HashAlg) -> &'static [u8] {
    const SHA256: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
        0x20,
    ];
    const SHA384: [u8; 19] = [
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04,
        0x30,
    ];
    const SHA512: [u8; 19] = [
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04,
        0x40,
    ];
    match h {
        pop::HashAlg::Sha256 => &SHA256,
        pop::HashAlg::Sha384 => &SHA384,
        pop::HashAlg::Sha512 => &SHA512,
    }
}

/// The OAEP hashes that a decryption proof or an unwrap proof tries, in order. SHA-1 comes first,
/// because it is the PKCS#11 baseline and the only hash that `SoftHSM` implements. SHA-256,
/// SHA-384 and SHA-512 follow, for a key that is bound to one of them (Cloud KMS \[run\]). Each
/// entry sets both the host's padding and the token's parameters. `CKA_ALLOWED_MECHANISMS` cannot
/// say which hash a key needs, because it names `CKM_RSA_PKCS_OAEP` and never its hash.
pub const OAEP: [pop::RsaPadding; 4] = [
    pop::RsaPadding::Oaep(cakeys_core::migrate::OaepHash::Sha1),
    pop::RsaPadding::Oaep(cakeys_core::migrate::OaepHash::Sha256),
    pop::RsaPadding::Oaep(cakeys_core::migrate::OaepHash::Sha384),
    pop::RsaPadding::Oaep(cakeys_core::migrate::OaepHash::Sha512),
];

/// Returns the RSA-OAEP parameters with which a token runs the host's `padding`: the hash, MGF1
/// with the same hash, and an empty label. It also returns the hash's name as a capability row
/// writes it (`SHA-256`). Returns `None` for PKCS #1 v1.5, which has no OAEP parameters. The
/// proofs, the probe and camigrate's wraps all read this one table.
#[must_use]
pub fn oaep_params(padding: pop::RsaPadding) -> Option<(PkcsOaepParams<'static>, &'static str)> {
    match padding {
        pop::RsaPadding::Pkcs1v15 => None,
        pop::RsaPadding::Oaep(hash) => Some(oaep_of(hash)),
    }
}

/// Returns the [`oaep_params`] of a transport wrap's hash (`OaepHash`), which always has OAEP
/// parameters.
#[must_use]
pub fn oaep_of(hash: cakeys_core::migrate::OaepHash) -> (PkcsOaepParams<'static>, &'static str) {
    let (h, mgf, name) = match hash {
        cakeys_core::migrate::OaepHash::Sha1 => (MechanismType::SHA1, PkcsMgfType::MGF1_SHA1, "SHA-1"),
        cakeys_core::migrate::OaepHash::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256, "SHA-256"),
        cakeys_core::migrate::OaepHash::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384, "SHA-384"),
        cakeys_core::migrate::OaepHash::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512, "SHA-512"),
    };
    (PkcsOaepParams::new(h, mgf, PkcsOaepSource::empty()), name)
}

/// Returns whether `e` refuses an OAEP hash before the operation began (`init` is the call that
/// starts the operation), so that the next hash in [`OAEP`] may be tried. A failure after the
/// operation began never counts, because a module may leave that operation active (tpm2-pkcs11
/// \[run\]), and the session would then refuse the next operation.
pub(super) fn oaep_hash_refused(e: &CkError, init: Function) -> bool {
    match e {
        CkError::Pkcs11(RvError::MechanismParamInvalid | RvError::ArgumentsBad, f) => {
            std::mem::discriminant(f) == std::mem::discriminant(&init)
        }
        _ => false,
    }
}

/// Returns the hash with which ECDSA signs a proof on the curve of `object`.
pub(super) fn ecdsa_hash(object: Object<'_>) -> Result<pop::HashAlg> {
    let curve = object.curve();
    curve.and_then(pop::HashAlg::for_curve).ok_or_else(|| {
        KmError::Unsupported(
            format!("ECDSA on {}", curve.map_or_else(|| object.class().to_string(), |c| c.name().into())).into(),
        )
    })
}

/// Returns the mechanisms that a proof of possession by `binding` uses on a private key of the
/// type of `object`. The token must offer at least one mechanism of each group. Both the proof
/// itself ([`crate::Token::prove_binding`]) and camigrate's planner check this one list, so a plan never
/// accepts a proof that the target then refuses. An ECDSA proof prefers the curve's hashed
/// mechanism and falls back to raw `CKM_ECDSA` over a digest computed on the host. An RSA proof
/// signs with any entry of [`RSA_SIGN`], as [`rsa_signature`] chooses. A decryption proof prefers
/// OAEP and falls back to PKCS #1 v1.5.
///
/// # Errors
///
/// `Unsupported` for a key type or a curve for which no proof is defined.
pub(crate) fn proof_mechanisms(object: Object<'_>, binding: Binding) -> Result<Vec<Vec<MechanismType>>> {
    Ok(match binding {
        Binding::TokenAsserted | Binding::HostPlaintext => vec![],
        Binding::PopSign | Binding::PopSignPin => match key_type_of(object)? {
            KeyType::EC => {
                let hashed = match ecdsa_hash(object)? {
                    pop::HashAlg::Sha256 => MechanismType::ECDSA_SHA256,
                    pop::HashAlg::Sha384 => MechanismType::ECDSA_SHA384,
                    pop::HashAlg::Sha512 => MechanismType::ECDSA_SHA512,
                };
                vec![vec![hashed, MechanismType::ECDSA]]
            }
            KeyType::EC_EDWARDS => vec![vec![MechanismType::EDDSA]],
            KeyType::RSA => vec![RSA_SIGN.map(|(m, _)| m).to_vec()],
            kt => return Err(KmError::Unsupported(format!("proof of possession for {kt}").into())),
        },
        Binding::PopEcdh => vec![vec![MechanismType::ECDH1_DERIVE]],
        Binding::PopDecrypt => vec![vec![MechanismType::RSA_PKCS_OAEP, MechanismType::RSA_PKCS]],
        Binding::PopUnwrap => vec![vec![MechanismType::RSA_PKCS_OAEP], vec![MechanismType::SHA256_HMAC]],
    })
}

/// Returns whether `e` is a refusal of the template and not of the operation. Such a refusal may
/// go away when one of the template's policy defaults is dropped ([`is_policy_default`]).
#[must_use]
pub fn template_refusal(e: &CkError) -> bool {
    matches!(
        e,
        CkError::Pkcs11(
            RvError::AttributeValueInvalid
                | RvError::AttributeTypeInvalid
                | RvError::TemplateInconsistent
                | RvError::TemplateIncomplete,
            _
        )
    )
}

/// Returns whether `a` is an attribute that a template carries as a policy default. A module may
/// refuse such an attribute and still make the object. A policy default is never an attribute
/// that defines the object (class, key type, curve, size) or what the object is then used for
/// (`CKA_SIGN`, `CKA_DERIVE`, and so on).
#[must_use]
pub fn is_policy_default(a: &Attribute) -> bool {
    matches!(a, Attribute::Private(_) | Attribute::Sensitive(_) | Attribute::Extractable(_))
}

/// Formats an attribute for a note, for example as `CKA_PRIVATE = false`. An attribute that is
/// not a policy default is shown by its type only.
#[must_use]
pub fn show(a: &Attribute) -> String {
    match a {
        Attribute::Private(b) | Attribute::Sensitive(b) | Attribute::Extractable(b) => {
            format!("{} = {b}", a.attribute_type())
        }
        other => other.attribute_type().to_string(),
    }
}

/// What [`derive_any`] derived.
#[derive(Debug)]
pub struct Derived {
    /// The derived secret.
    pub handle: ObjectHandle,
    /// The template that the module accepted.
    pub template: Vec<Attribute>,
    /// What was changed, when the accepted template is not the requested one.
    pub fallback: Option<Fallback>,
}

/// How [`derive_any`] changed a template that the module refused as requested.
#[derive(Debug)]
pub struct Fallback {
    /// What was changed, for example `CKA_EXTRACTABLE = false dropped`.
    pub change: String,
    /// The module's refusal of the requested template.
    pub refusal: CkError,
}

/// Calls `C_DeriveKey` with `template` as requested. Only when the module refuses the template
/// does the function try again: with `CKA_VALUE_LEN` set to the secret's `len`, and without one
/// policy default at a time (AWS `CloudHSM` refuses `CKA_EXTRACTABLE = false` on a derived secret
/// \[run\]). Returns the derived handle and the template that the module accepted. When that
/// template is not the requested one, it also returns what was changed and the refusal of the
/// requested template. When the module accepts no template, that first refusal is the error.
/// `caprobe` records the change, and a proof of possession needs only a secret.
///
/// # Errors
///
/// The module's refusal of the template as requested. When a changed template passes the
/// template checks and the module refuses it for another reason (for example, a read-only
/// session), that other refusal.
pub fn derive_any(
    s: &Session,
    mech: &Mechanism,
    key: ObjectHandle,
    template: &[Attribute],
    len: usize,
) -> std::result::Result<Derived, CkError> {
    let first = match s.derive_key(mech, key, template) {
        Ok(handle) => return Ok(Derived { handle, template: template.to_vec(), fallback: None }),
        Err(e) if template_refusal(&e) => e,
        Err(e) => return Err(e),
    };
    let has_len = template.iter().any(|a| matches!(a, Attribute::ValueLen(_)));
    let with_len = (!has_len).then(|| [template, &[Attribute::ValueLen((len as u64).into())]].concat());
    let mut tries = Vec::new();
    if let Some(wl) = &with_len {
        tries.push((wl.clone(), format!("CKA_VALUE_LEN = {len} added")));
    }
    for base in std::iter::once(template).chain(with_len.as_deref()) {
        for default in template.iter().filter(|a| is_policy_default(a)) {
            let without: Vec<_> = base.iter().filter(|a| *a != default).cloned().collect();
            let added =
                if base.len() > template.len() { format!("CKA_VALUE_LEN = {len} added, ") } else { String::new() };
            tries.push((without, format!("{added}{} dropped", show(default))));
        }
    }
    for (t, change) in tries {
        match s.derive_key(mech, key, &t) {
            Ok(handle) => {
                return Ok(Derived { handle, template: t, fallback: Some(Fallback { change, refusal: first }) });
            }
            // The template passed, and the module refused for another reason, which the caller
            // handles. AWS CloudHSM checks the template before the session and then refuses a
            // read-only session [run], and `derive_for_proof` then derives again in a read-write
            // session.
            Err(e) if !template_refusal(&e) => return Err(e),
            Err(_) => {}
        }
    }
    Err(first)
}

/// Returns whether a key whose `CKA_ALLOWED_MECHANISMS` is `allowed` allows a proof to use `m`.
/// `None` means that the attribute is absent or cannot be read, and then every mechanism is
/// allowed.
pub(super) fn permitted(allowed: Option<&[MechanismType]>, m: MechanismType) -> bool {
    allowed.is_none_or(|a| a.contains(&m))
}

/// Adds `why`, the reason why the sealed `pop-ecdh` proof failed, to the failure `e` of the
/// extractable proof that ran after it. An `Unavailable` or `Unsupported` error then names both
/// failures and keeps the return value of the module call that failed. Every
/// other error is returned unchanged.
pub(super) fn after_sealed(e: KmError, why: &str) -> KmError {
    match e {
        KmError::Unavailable(m) => {
            let text = format!("{m} (sealed: {why})");
            KmError::Unavailable(m.with_text(text))
        }
        KmError::Unsupported(m) => {
            let text = format!("{m} (sealed: {why})");
            KmError::Unsupported(m.with_text(text))
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{Check, Class, Kt, Msg, ObjectCfg, Reason};
    use super::*;
    use pop::HashAlg::{Sha256, Sha512};
    use pop::RsaSignature::{Pkcs1v15, Pss};

    /// The mechanisms that a proof runs on the private key are the ones that core's load check
    /// names. So every allowed list that the load accepts fits at least one proof mechanism.
    #[test]
    fn the_proofs_mechanisms_are_the_ones_load_checks() {
        let ec =
            |curve: &str| ObjectCfg { curve: Some(curve.into()), ..ObjectCfg::new(Class::PrivateKey, Some(Kt::Ec)) };
        let objects = [
            ec("secp256r1"),
            ec("secp384r1"),
            ec("secp521r1"),
            ObjectCfg { curve: Some("edwards25519".into()), ..ObjectCfg::new(Class::PrivateKey, Some(Kt::EcEdwards)) },
            ObjectCfg::new(Class::PrivateKey, Some(Kt::Rsa)),
        ];
        let bindings = [
            Binding::PopSign,
            Binding::PopSignPin,
            Binding::PopEcdh,
            Binding::PopDecrypt,
            Binding::PopUnwrap,
            Binding::TokenAsserted,
        ];
        for object in &objects {
            let kind = object.kind().unwrap();
            for binding in bindings {
                let groups = proof_mechanisms(Object::parse(object).unwrap(), binding).unwrap();
                let ours: Vec<String> =
                    groups.first().map(|g| g.iter().map(ToString::to_string).collect()).unwrap_or_default();
                assert_eq!(ours, cakeys_core::plan::proof_mechanisms(binding, kind), "{object:?} {binding}");
            }
        }
    }

    /// The refusal of the extractable ECDH proof after the sealed proof names both failures and
    /// keeps the module's return value. A failed proof (a conflict) is returned unchanged.
    #[test]
    fn the_extractable_proofs_refusal_keeps_its_return_value() {
        let rv = Some(0x8000_0001);
        let said = |e: KmError| (e.exit_code(), e.rv(), e.to_string());
        let unavailable = after_sealed(KmError::Unavailable(Msg::from("C_DeriveKey").with_rv(rv)), "refused");
        assert_eq!(said(unavailable), (16, rv, "unavailable: C_DeriveKey (sealed: refused)".into()));
        let unsupported = after_sealed(KmError::Unsupported(Msg::from("C_DeriveKey").with_rv(rv)), "refused");
        assert_eq!(said(unsupported), (15, rv, "unsupported: C_DeriveKey (sealed: refused)".into()));
        let conflict =
            after_sealed(KmError::Conflict(Reason::check(Check::PopEcdh, "did not derive")).with_rv(rv), "refused");
        assert_eq!(said(conflict), (13, rv, "conflict: did not derive".into()));
    }

    /// A key's allowed list narrows a proof's mechanism only when the list was read.
    #[test]
    fn only_a_read_allowed_list_narrows_the_proof() {
        assert!(permitted(None, MechanismType::ECDSA));
        assert!(permitted(Some(&[MechanismType::ECDSA]), MechanismType::ECDSA));
        assert!(!permitted(Some(&[MechanismType::ECDSA_SHA256]), MechanismType::ECDSA));
    }

    /// The RSA signature that a proof requests. With no allowed list, it is what the proof always
    /// did: v1.5 over SHA-256, hashed where the token offers that, and raw otherwise. With a key's
    /// allowed list, it is the first entry of `RSA_SIGN` that the list names, and a raw mechanism
    /// signs over the hash of the hashed mechanism that the list also names (Cloud KMS's SHA-512
    /// and PSS keys \[run\]). It is `None` when the list names no RSA signature.
    #[test]
    fn an_rsa_proof_signs_as_the_key_is_bound() {
        let all = |_| true;
        let (sha256, raw, sha512) =
            (MechanismType::SHA256_RSA_PKCS, MechanismType::RSA_PKCS, MechanismType::SHA512_RSA_PKCS);
        let (pss256, raw_pss) = (MechanismType::SHA256_RSA_PKCS_PSS, MechanismType::RSA_PKCS_PSS);
        assert_eq!(rsa_signature(None, all), Some((sha256, Pkcs1v15(Sha256))));
        assert_eq!(rsa_signature(None, |m| m == raw), Some((raw, Pkcs1v15(Sha256))));
        assert_eq!(rsa_signature(None, |_| false), Some((sha256, Pkcs1v15(Sha256))), "tried though unlisted");
        assert_eq!(rsa_signature(Some(&[raw, sha512]), all), Some((raw, Pkcs1v15(Sha512))));
        assert_eq!(rsa_signature(Some(&[raw, sha512]), |m| m == sha512), Some((sha512, Pkcs1v15(Sha512))));
        // A hashed mechanism signs with its own hash, whichever other hash the list names.
        assert_eq!(rsa_signature(Some(&[sha256, sha512]), |m| m == sha512), Some((sha512, Pkcs1v15(Sha512))));
        assert_eq!(rsa_signature(Some(&[raw_pss, pss256]), all), Some((pss256, Pss(Sha256))));
        assert_eq!(rsa_signature(Some(&[raw_pss, pss256]), |m| m == raw_pss), Some((raw_pss, Pss(Sha256))));
        assert_eq!(rsa_signature(Some(&[raw_pss]), all), Some((raw_pss, Pss(Sha256))));
        assert_eq!(rsa_signature(Some(&[MechanismType::ECDSA]), all), None);
        // The data that each mechanism signs: the message for a hashed mechanism, and the digest
        // (inside its `DigestInfo` for v1.5) for a raw mechanism.
        let (_, data) = rsa_sign(raw, Pkcs1v15(Sha512), b"m");
        assert_eq!(data, [digest_info(Sha512), digest(Sha512, b"m").as_slice()].concat());
        assert_eq!(rsa_sign(raw_pss, Pss(Sha256), b"m").1, digest(Sha256, b"m"));
        assert_eq!(rsa_sign(pss256, Pss(Sha256), b"m").1, b"m");
    }

    /// The next OAEP hash is tried only after a refusal of the parameters before the operation
    /// began. It is never tried after `C_Decrypt` itself failed, or after any other refusal.
    #[test]
    fn only_a_refused_oaep_hash_is_tried_again() {
        let e = |rv, f| CkError::Pkcs11(rv, f);
        assert!(oaep_hash_refused(&e(RvError::MechanismParamInvalid, Function::DecryptInit), Function::DecryptInit));
        assert!(oaep_hash_refused(&e(RvError::ArgumentsBad, Function::DecryptInit), Function::DecryptInit));
        assert!(!oaep_hash_refused(&e(RvError::MechanismParamInvalid, Function::Decrypt), Function::DecryptInit));
        assert!(!oaep_hash_refused(&e(RvError::GeneralError, Function::DecryptInit), Function::DecryptInit));
        assert!(oaep_hash_refused(&e(RvError::MechanismParamInvalid, Function::UnwrapKey), Function::UnwrapKey));
    }
}
