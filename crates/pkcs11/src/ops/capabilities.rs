//! The checks of what a pair needs from its token, made before anything is written: the
//! mechanisms that its identity and its attestation use, the templates that the token accepts,
//! and the checks before an import.

use super::{
    Commit, KeyType, KmError, MechanismType, Mode, Provider, Result, Rule, Seat, Target, Token, Topic, Verb, hal,
    plan_mode, static_rules, wanted_commits,
};

/// What a target needs from its token, independent of which token it is. Both the live check
/// before anything is created (`check_capabilities`) and the static gate against the capability
/// profiles ([`crate::gate::check`], docs/CAPROBE.md) take their list of needs from this struct,
/// so the two checks cannot disagree.
pub(crate) struct Needs {
    /// The mechanism groups, in the order in which they are checked. The token must implement at
    /// least one mechanism of each group.
    pub groups: Vec<Vec<MechanismType>>,
    /// The mechanism that generates the object, which `create` also needs. The token must also be
    /// able to generate the object's key type, curve and size. `None` when the verb does not
    /// create the object.
    pub generation: Option<MechanismType>,
}

/// Returns whether the object of `t`, when it is created, is generated from the module's own
/// template ([`Provider::generation`]). When the provider could not make the key as it is
/// declared, the provider's refusal is returned as the error, before anything is created.
///
/// # Errors
///
/// The provider's refusal.
pub(crate) fn own_generation(t: &Target, provider: &dyn Provider) -> Result<bool> {
    let binding = cakeys_core::plan::expected_binding(t);
    Ok(provider.generation(t.object, t.spec, &t.on_token.locator, binding)?.is_some())
}

/// Returns whether a `pop-ecdh` proof first derives the shared secret into a sealed secret key
/// (`Token::prove_ecdh`). That is the case when the token has HMAC to compute a MAC with, and the
/// module profile does not say that the module derives only extractable keys
/// (`derive.ecdh.sealed`, passed as `derive_sealed`). Returns `None` when that is not known, for
/// example in a plan from profiles that do not decide HMAC.
#[must_use]
pub fn ecdh_seals(derive_sealed: Option<bool>, has_hmac: Option<bool>) -> Option<bool> {
    if derive_sealed == Some(false) { Some(false) } else { has_hmac }
}

/// Returns the session keys that a verb makes for the object of `t` in `mode`, each with cakeys'
/// template (`templates::session`) before the provider adjusts it. The session keys are the
/// secret that the proof of possession unwraps or derives (`pop-unwrap`, `pop-ecdh`) and the keys
/// of the commitments (the `kw` input, and the KEK and the copy of `Mode::WrapRebind`).
///
/// The inputs come from an open token or from what is known without one: `has` says whether the
/// token implements a mechanism, and `ecdh_seals` says how a `pop-ecdh` proof derives
/// ([`ecdh_seals`]). When an input is `None` (not known), the function leaves out the templates
/// that depend on it, so that a plan asks only about what the run will make.
///
/// # Errors
///
/// `Unsupported` for a key type that cakeys does not manage.
pub fn session_templates(
    t: &Target,
    mode: Mode,
    has: &dyn Fn(MechanismType) -> Option<bool>,
    ecdh_seals: Option<bool>,
) -> Result<Vec<crate::templates::SessionTemplate>> {
    use crate::SessionKey;
    use crate::templates::{rebind_copy, session};
    let mut out = Vec::new();
    let proof = match cakeys_core::plan::expected_binding(t) {
        Some(b @ cakeys_core::config::Binding::PopUnwrap) => Some((b, true)),
        Some(b @ cakeys_core::config::Binding::PopEcdh) => ecdh_seals.map(|sealed| (b, sealed)),
        _ => None,
    };
    if let Some((binding, sealed)) = proof {
        let key = SessionKey::ProofSecret { binding, sealed };
        out.push(session(key));
    }
    // The commitments that the token implements, chosen as `commits` chooses them. When `has`
    // does not know one of the mechanisms, `usable` is `None`, and no commitment template is
    // returned.
    let usable: Option<Vec<Commit>> = wanted_commits(t, mode)
        .into_iter()
        .map(|c| {
            hal::commit_mechanisms(c)
                .iter()
                .try_fold(true, |acc, &m| has(m).map(|yes| acc && yes))
                .map(|yes| yes.then_some(c))
        })
        .collect::<Option<Vec<_>>>()
        .map(|cs| cs.into_iter().flatten().collect());
    let Some(commits) = usable.filter(|cs| !cs.is_empty()) else { return Ok(out) };
    if mode == Mode::WrapRebind {
        out.push(session(SessionKey::RebindKek));
        out.push(rebind_copy(t.object, &commits)?);
    }
    if commits.contains(&Commit::KdfHkdf) {
        out.push(session(SessionKey::KdfOutput));
    }
    if commits.contains(&Commit::Kw) {
        out.push(session(SessionKey::KwInput));
    }
    Ok(out)
}

/// Asks the provider about every template that a verb sends for `t` on `tok` in `mode`, before
/// anything is made. The check must come first, because the proof and the commitments run only
/// after the object exists, and a key on a module that cannot delete keys would stay there after
/// a later refusal. The templates are the generation's templates, when `generating` from cakeys'
/// own templates, and the templates of [`session_templates`]. Only a refusal matters here,
/// because the run asks the provider again with the templates that it actually sends.
///
/// # Errors
///
/// The provider's refusal, and the error when a template cannot be built (a missing size, or a
/// mechanism that the token does not offer).
fn check_templates(t: &Target, tok: &Token, mode: Mode, generating: bool) -> Result<()> {
    if generating {
        let on = crate::Declared::from(t);
        tok.generation_key(on)?;
        tok.generation_public(on, None)?;
    }
    for template in session_templates(t, mode, &|m| Some(tok.has(m)), Some(tok.ecdh_seals()))? {
        tok.provider.adjusted_session(template)?;
    }
    Ok(())
}

/// Asks `provider` about the same templates as `check_templates`, but without a token, for a plan
/// (`gate::check`, and camigrate's plan). The mechanism names in the policy are mapped through the
/// profiles' dictionary (`templates::known_policy`). Returns `Ok(Some(why))` when the plan cannot
/// build what the run will send (for example, because the policy names a vendor's mechanism), so
/// that only the run asks the provider.
///
/// # Errors
///
/// The provider's refusal, and the error when a template cannot be built.
pub(crate) fn plan_templates(
    t: &Target,
    mode: Mode,
    generating: bool,
    provider: &dyn Provider,
    has: &dyn Fn(MechanismType) -> Option<bool>,
    ecdh_seals: Option<bool>,
) -> Result<Option<String>> {
    use crate::templates::{generation_key, generation_public, known_policy};
    use crate::{Declared, Half, Template};
    if generating {
        let on = Declared::from(t);
        let (Some(policy), Some(public_policy)) =
            (known_policy(&t.spec.attributes)?, known_policy(&t.spec.public_attributes)?)
        else {
            return Ok(Some(format!(
                "{t}: a mechanism its spec allows is none the profiles name, so provider '{}' is asked about its \
                 generation only when it runs",
                provider.name()
            )));
        };
        provider.adjusted(&Template::Generate(on, Half::Key), generation_key(on, policy)?)?;
        if let Some(public) = generation_public(on, public_policy, None)? {
            provider.adjusted(&Template::Generate(on, Half::Public), public)?;
        }
    }
    for template in session_templates(t, mode, has, ecdh_seals)? {
        provider.adjusted_session(template)?;
    }
    Ok(None)
}

/// Checks what an import into `tok` must pass before anything is created there. These are the
/// capabilities that `lock` checks right after the import ([`super::lock_import`]), including the
/// templates of the proof and of the commitments. camigrate's imports call this function first,
/// so that a refusal leaves nothing behind on the token.
///
/// # Errors
///
/// Every refusal of the capability check of `lock`, including the provider's refusal of a
/// template. `Validation` (exit 17) for a key that the module cannot place under its locator
/// (`Provider::placement`).
pub fn check_import(t: &Target, tok: &Token) -> Result<()> {
    // `check_capabilities` checks the static rules (`static_rules`) first. The placement rule
    // checks, before the write, where the module can place the key (on ykcs11, a PIV slot chosen
    // by `CKA_ID`, and never slot f9, which holds the attestation key), because a key imported
    // into a PIV slot cannot be erased. The imported-attestation rule
    // refuses an attestation of an imported key.
    check_capabilities(t, tok, plan_mode(t)?, Verb::Import)
}

/// Refuses an attestation that is requested for a key about to be imported, when the provider
/// attests only keys that the device generated (PIV). The refusal happens here, before the key is
/// written, because a device such as a `YubiKey` cannot delete a key that it imported. Every
/// import path calls [`check_import`] before its write, and camigrate's plan goes through
/// `ops::static_rules`.
///
/// # Errors
///
/// The text of the refusal.
pub(crate) fn check_imported_attestation(
    t: &Target,
    provider: &dyn crate::provider::Provider,
) -> std::result::Result<(), String> {
    match provider.attestation() {
        Some(cap) if t.on_token.attestation && !cap.imported => Err(format!(
            "{t} asks for an attestation, and provider '{}' attests only keys the device generated, never an imported one",
            provider.name()
        )),
        _ => Ok(()),
    }
}

/// Returns the [`Needs`] of `t` in `mode`. `creating` is `Some` when `create` makes the object,
/// and it then holds the result of [`own_generation`]: whether the module generates the object
/// from its own template, which may make what a standard template cannot. `creating` is `None`
/// for every other verb, because those verbs find an object that is already there.
///
/// # Errors
///
/// `Unsupported` for a key type that cakeys does not manage.
pub(crate) fn needs(t: &Target, mode: Mode, creating: Option<bool>) -> Result<Needs> {
    let mut groups = Vec::new();
    // The commitments come first, because a token that implements none of them gives the most
    // useful refusal.
    let commits = wanted_commits(t, mode);
    if !commits.is_empty() {
        groups.push(commits.iter().map(|c| hal::commit_mechanism(*c)).collect());
        if commits.iter().all(|c| *c == Commit::KdfHkdf) {
            groups.push(vec![MechanismType::SHA256_HMAC]);
        }
    }
    if mode == Mode::WrapRebind {
        groups.push(vec![MechanismType::AES_KEY_GEN]);
        groups.push(hal::REBIND_WRAPS.to_vec());
    }
    let generation = match creating {
        None => None,
        Some(own_generation) => {
            // An HMAC key type that is bound to a hash is generated with its own
            // `CKM_SHA*_KEY_GEN` mechanism, unless the module generates it in its own way
            // (libkmsp11).
            let hmac = t.object.key_type().and_then(hal::hmac_key_gen).filter(|_| !own_generation);
            Some(match (hmac, hal::key_type_of(t.object)?) {
                (Some(m), _) => m.mechanism_type(),
                (None, KeyType::EC) => MechanismType::ECC_KEY_PAIR_GEN,
                (None, KeyType::EC_EDWARDS) => MechanismType::ECC_EDWARDS_KEY_PAIR_GEN,
                (None, KeyType::RSA) => MechanismType::RSA_PKCS_KEY_PAIR_GEN,
                (None, KeyType::AES) => MechanismType::AES_KEY_GEN,
                (None, KeyType::DES3) => MechanismType::DES3_KEY_GEN,
                (None, _) => MechanismType::GENERIC_SECRET_KEY_GEN,
            })
        }
    };
    Ok(Needs { groups, generation })
}

/// Returns the refusal message for a mechanism group that the token lacks.
fn lacking(token: &str, group: &[MechanismType], mode: Mode, t: &Target) -> String {
    if let [m] = group {
        return format!("token '{token}' lacks {m} needed for mode '{mode}' of {t}");
    }
    let names: Vec<String> = group.iter().map(ToString::to_string).collect();
    format!("token '{token}' implements none of {} needed for mode '{mode}' of {t}", names.join(", "))
}

/// Refuses an attestation that the provider cannot compute, before anything is written (the
/// caller turns the text into exit 15), in the same way as a scheme that the token lacks. The
/// attestation is refused early because it is part of the identity that the realisation must
/// provide from then on.
pub(crate) fn check_attestation(
    t: &Target,
    provider: &dyn crate::provider::Provider,
) -> std::result::Result<(), String> {
    if !t.on_token.attestation {
        return Ok(());
    }
    match provider.attestation() {
        None => {
            Err(format!("{t} opts into attestation, but provider '{}' attests nothing on this module", provider.name()))
        }
        Some(cap) if !cap.classes.contains(&t.object.class()) => Err(format!(
            "{t} opts into attestation, but provider '{}' attests only {:?}",
            provider.name(),
            cap.classes.iter().map(|c| c.name()).collect::<Vec<_>>()
        )),
        Some(_) => Ok(()),
    }
}

/// Checks what `t` in `mode` needs from the open token `tok` for the write `verb`, before anything
/// is created. It first checks the static rules with the token's provider ([`static_rules`]:
/// placement, the attestation, and the module's own generation). It then checks what the token
/// itself can do: the mechanisms, the generation, the proof, and the templates that the write
/// sends.
///
/// # Errors
///
/// The first refusal, which names its rule ([`KmError::rule`]).
pub(super) fn check_capabilities(t: &Target, tok: &Token, mode: Mode, verb: Verb) -> Result<()> {
    let own = static_rules(t, mode, Seat::Resolved(tok.provider.as_ref()), verb, None)?.first()?.own;
    let capability = |e: KmError| e.with_rule(Rule::Capability);
    let needs = needs(t, mode, own).map_err(|e| capability(tok.provider.hinted(Topic::Generate, e)))?;
    if let Some(g) = needs.groups.iter().find(|g| !g.iter().any(|m| tok.has(*m))) {
        return Err(capability(tok.unsupported_for(Topic::Mechanism, lacking(&tok.name, g, mode, t))));
    }
    if let Some(m) = needs.generation.filter(|m| !tok.has(*m)) {
        return Err(capability(tok.unsupported_for(Topic::Generate, lacking(&tok.name, &[m], mode, t))));
    }
    // Check the proof of possession that the realisation will make, as the spec declares it.
    // camigrate's plan checks the same proof.
    if let Some(b) = cakeys_core::plan::expected_binding(t) {
        tok.check_proof(t.object, b).map_err(capability)?;
    }
    check_templates(t, tok, mode, own == Some(false)).map_err(|e| e.with_rule(Rule::Templates))
}

#[cfg(test)]
mod tests {
    use super::super::{Class, Scheme};
    use super::*;
    use crate::SessionKey;
    use crate::provider::{AttestCtx, AttestationCap, Attested, Generation};
    use cakeys_core::config::{Binding, Config, Locator, ModuleInfo, Object, SpecCfg};

    /// Returns keys.toml with the object `object` and the spec's `attributes`, on a token entry
    /// that ends in `entry`.
    fn config(object: &str, attributes: &str, entry: &str) -> Config {
        cakeys_core::testing::config(&format!(
            "[tokens.t]\ntokenLabel = \"t\"\n\n[objects.k]\n{object}\n\n\
             [specs.s]\nobject = \"k\"\nattributes = {{ {attributes} }}\n\
             tokens.t = {{ locator = {{ CKA_LABEL = \"k\" }}, origin = \"create\"{entry} }}\n"
        ))
    }

    /// A provider that generates every key from its own template, and that attests secret keys,
    /// imported ones too when `imported`.
    struct Own {
        imported: bool,
    }

    impl Provider for Own {
        fn name(&self) -> &'static str {
            "own"
        }
        fn matches(&self, _: &ModuleInfo) -> bool {
            false
        }
        fn generation(
            &self,
            _: Object<'_>,
            _: &SpecCfg,
            _: &Locator,
            _: Option<Binding>,
        ) -> Result<Option<Generation>> {
            Ok(Some(Generation { keygen: MechanismType::AES_KEY_GEN, template: vec![] }))
        }
        fn attestation(&self) -> Option<AttestationCap> {
            fn attest(_: &AttestCtx<'_>) -> Result<Attested> {
                Err(KmError::Unavailable("never asked".into()))
            }
            Some(AttestationCap {
                scheme: Scheme::PivAttestation,
                classes: &[Class::SecretKey],
                imported: self.imported,
                attest,
            })
        }
    }

    /// The session keys that a verb makes are the proof's secret and the keys of the commitments
    /// that the token implements: the `kw` input when it computes `kw`, and wrap-rebind's KEK and
    /// copy only in `wrap-rebind`. A token that implements none of the commitments, or whose
    /// mechanisms are not known, gets no commitment template.
    #[test]
    fn the_session_templates_are_the_keys_the_verb_makes() {
        let keys = |cfg: &Config, mode: Mode, has: Option<bool>| -> Vec<SessionKey> {
            let t = Target::new(cfg, "s", "t").unwrap();
            session_templates(&t, mode, &|_| has, None)
                .unwrap()
                .iter()
                .map(crate::templates::SessionTemplate::key)
                .collect()
        };
        let rsa = config(
            "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048",
            "CKA_UNWRAP = true",
            ", binding = \"pop-unwrap\"",
        );
        let unwrap = SessionKey::ProofSecret { binding: Binding::PopUnwrap, sealed: true };
        assert_eq!(keys(&rsa, Mode::Direct, Some(true)), [unwrap]);
        let aes = config(
            "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32",
            "CKA_SIGN = true, CKA_WRAP = true",
            "",
        );
        assert_eq!(keys(&aes, Mode::Commitment, Some(true)), [SessionKey::KwInput]);
        assert_eq!(
            keys(&aes, Mode::WrapRebind, Some(true)),
            [SessionKey::RebindKek, SessionKey::RebindCopy, SessionKey::KwInput]
        );
        for mode in [Mode::Commitment, Mode::WrapRebind] {
            assert_eq!(keys(&aes, mode, Some(false)), [], "{mode}: no commitment implemented");
            assert_eq!(keys(&aes, mode, None), [], "{mode}: not known");
        }
    }

    /// A provider that generates from its own template decides `own`, and the default does not.
    /// An attestation of an imported key is refused only when the spec asks for one and the
    /// provider attests only keys that the device generated.
    #[test]
    fn the_provider_decides_its_own_generation_and_an_imported_attestation() {
        let object = "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32";
        let plain = config(object, "CKA_SIGN = true", "");
        let t = Target::new(&plain, "s", "t").unwrap();
        assert!(own_generation(&t, &Own { imported: true }).unwrap());
        assert!(!own_generation(&t, &crate::provider::Generic).unwrap());
        let attested = config(object, "CKA_SIGN = true", ", attestation = true");
        let a = Target::new(&attested, "s", "t").unwrap();
        for (t, imported, refused) in [(&a, false, true), (&a, true, false), (&t, false, false), (&t, true, false)] {
            let got = check_imported_attestation(t, &Own { imported });
            assert_eq!(got.is_err(), refused, "attestation {}, imported {imported}: {got:?}", t.on_token.attestation);
        }
    }
}
