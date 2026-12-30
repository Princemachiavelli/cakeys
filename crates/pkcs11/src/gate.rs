//! The static gate (docs/CAPROBE.md). It checks what each spec needs of its token against the
//! token's capability profiles, without a token attached. It is the second half of `validate`,
//! and it is what `create` checks before it opens any token. The needs come from `ops::needs`,
//! which the live check also uses to refuse before anything is created, and the provider's static
//! rules come from the same module ([`ops::static_rules`]). Here, a profile's *no* refuses (exit
//! 15, with the name of the profile that decided it), and its *unknown* is deferred to the open
//! token, so it is never a failure. The generation is checked only for a pair that `create` makes
//! (`origin = "create"`, not yet pinned).
//!
//! A token's profiles are resolved statically from what is known without opening the token: the
//! module and the token that its realisations recorded in the lock (the match keys of
//! docs/CAPROBE.md D9 and D10), and the `provider` and `profiles` that keys.toml names. A token
//! with neither is skipped, with a note.

use crate::ops::{self, Target};
use crate::registry::Registry;
use crate::resolution::{self, Resolved};
use cakeys_core::config::{Lock, Mode, TokenCfg, TokenObservation};
use cakeys_core::{KmError, Result};
use cakeys_profile::Set;

/// A token's profile stack, as far as it is known without opening the token.
pub struct Stack {
    /// The module and token profiles to which the stack resolved.
    pub resolved: Resolved,
    /// The provider, as keys.toml names it, or otherwise as the lock records it.
    pub provider: String,
    /// The source of the module and the token, for messages.
    pub source: &'static str,
}

/// What [`stack`] found for a token.
#[expect(
    clippy::large_enum_variant,
    reason = "one per token of a run, and most tokens resolve, so boxing the stack saves nothing"
)]
pub enum Lookup {
    /// The stack resolved without the token.
    Resolved(Stack),
    /// The profiles are known only when the token opens, for the reason given.
    Deferred(String),
}

impl Lookup {
    /// Returns the stack, when it resolved.
    #[must_use]
    pub fn resolved(&self) -> Option<&Stack> {
        match self {
            Lookup::Resolved(stack) => Some(stack),
            Lookup::Deferred(_) => None,
        }
    }
}

/// Resolves the profiles of the token `name` from keys.toml and the lock. Returns
/// [`Lookup::Deferred`] when the profiles cannot be known before the token opens, with the
/// reason: for example, when
/// nothing says which module the token uses (no `provider` and no recorded realisation), or when
/// the lock records several observations of the token.
///
/// # Errors
///
/// `Validation` (exit 17) when no profile set is active, and for a profile that keys.toml names in
/// `tokens.<t>.profiles` but that no loaded profile set has. The second case is a configuration
/// error, as it is at token open.
pub fn stack(name: &str, cfg: &TokenCfg, lock: &Lock) -> Result<Lookup> {
    let set = Set::active().map_err(|e| KmError::Validation(e.into()))?;
    for p in &cfg.profiles {
        resolution::layer(set, p, None).map_err(|e| KmError::Validation(format!("token '{name}': {e}").into()))?;
    }
    let observed = match lock.token_observation(name) {
        TokenObservation::One(o) => Some(o),
        TokenObservation::None => None,
        TokenObservation::Several(groups) => {
            return Ok(Lookup::Deferred(format!(
                "{}, so its profile is known only when it opens",
                TokenObservation::several(name, &groups)
            )));
        }
    };
    let recorded = observed.and_then(|o| Some((o.module.as_ref()?, o.token.as_ref()?)));
    let Some(provider) = cfg.named_provider().map(str::to_owned).or_else(|| observed.and_then(|o| o.provider.clone()))
    else {
        return Ok(Lookup::Deferred(format!(
            "token '{name}': no provider named and nothing recorded in the lock, so its profile is known \
             only when it opens"
        )));
    };
    let (module, token, source) = match recorded {
        Some((m, t)) => (m.clone(), Some(t.clone()), "the lock's recorded module and token"),
        None => (crate::resolution::moduleless_info(), None, "keys.toml's provider"),
    };
    // An error from resolution (for example, a profile set that does not parse) is not a
    // configuration error here, because the open decides it.
    // The mechanisms of a recorded token tell the release of a forwarder, as the open does.
    let listed = observed.filter(|_| recorded.is_some()).map(|o| o.mechanisms.as_slice());
    Ok(match resolution::resolve(cfg, &module, token.as_ref(), &provider, listed) {
        Ok(mut resolved) => {
            if recorded.is_none() {
                // Resolution's version notes compare against a module that nobody has seen yet,
                // so they are replaced with one note that says so. A tie among the family's
                // profiles is kept: it says which rows answer unknown, and how to pin one.
                let ties: Vec<String> =
                    resolved.notes.drain(..).filter(|n| n.starts_with("module profiles ")).collect();
                resolved.notes = std::iter::once(format!(
                    "module profile {} chosen by provider alone: no module recorded yet, so neither \
                     its version nor its hardware is checked",
                    resolved.module_name().unwrap_or("(none)")
                ))
                .chain(ties)
                .collect();
            }
            // This runs after the notes above are set, so that the note that the recorded
            // answers add is kept.
            if let Some(o) = observed {
                resolved.with_answers(name, o);
            }
            Lookup::Resolved(Stack { resolved, provider, source })
        }
        Err(e) => Lookup::Deferred(format!("token '{name}': {e}")),
    })
}

/// Checks `t` in `mode`, for the write `verb` ([`ops::Verb::of`]), against `stack` (the result
/// of [`stack`] for its token). The check applies the static rules ([`ops::static_rules`]) with
/// the provider that `stack` names and with its profiles. The rules cover placement, an
/// attestation that the provider must produce, every mechanism group that `ops::needs` lists,
/// and, when `create` generates the key, its generation: the mechanism, and the type, curve and
/// size. When the stack does not resolve, or when this build lacks the provider, every rule that
/// only the open token could decide is deferred by name.
///
/// # Errors
///
/// `Validation` (exit 17) when no profile set is active ([`Registry::named`]).
pub fn check(t: &Target, mode: Mode, stack: &Lookup, registry: &Registry, verb: ops::Verb) -> Result<ops::Verdicts> {
    let stack = match stack {
        Lookup::Resolved(stack) => stack,
        Lookup::Deferred(why) => return ops::static_rules(t, mode, ops::Seat::Unresolved(why.clone()), verb, None),
    };
    let provider = registry.named(&stack.provider)?;
    // A provider that this build lacks and that no profile names (a downstream provider, as in
    // the custom-provider example). What it places, attests and adjusts is known only when the
    // token opens with it.
    let seat = match &provider {
        Some(p) => ops::Seat::Resolved(p.as_ref()),
        None => ops::Seat::Unresolved(format!(
            "provider '{}' is not in this build: what it decides is checked only when the token opens",
            stack.provider
        )),
    };
    ops::static_rules(t, mode, seat, verb, Some(&stack.resolved))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{Attributes, Provider, Template};
    use cakeys_core::config::{Binding, Config, ModuleInfo};
    use cakeys_profile::{KeyKind, Proof};
    use std::sync::{Arc, Mutex};

    /// The profile crate has its own names for key types and proofs. Every key
    /// type that keys.toml accepts, and every proof that a binding gives, must be one of its known
    /// names, and never a name that it keeps as read, so that a row that the gate asks about is
    /// the row that a probe wrote. (Both sides take curve names from the names table; see the
    /// test `the_curves_are_the_names_tables` in `cakeys_core::id`.)
    #[test]
    fn the_profiles_know_every_key_type_and_proof_cakeys_has() {
        for kt in cakeys_core::types::KeyType::ALL {
            assert!(!matches!(KeyKind::from(kt.name()), KeyKind::Other(_)), "{kt}");
        }
        // Use the name by which a capability row is keyed (`proof_capability`), and not the
        // binding's own name.
        let proofs = [Binding::PopSign, Binding::PopSignPin, Binding::PopEcdh, Binding::PopDecrypt, Binding::PopUnwrap];
        for b in proofs {
            let name = b.proof_name().unwrap();
            assert!(!matches!(Proof::from(name), Proof::Other(_)), "{name}");
        }
    }

    fn create_config() -> Config {
        cakeys_core::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true, CKA_ALLOWED_MECHANISMS = [\"CKM_ECDSA\"] }\n\
             tokens.t = { locator = { CKA_LABEL = \"k\" }, origin = \"create\" }\n",
        )
    }

    /// For a provider that this build does not have, and with no profile family, the rules that
    /// only the provider could decide are deferred, each by name. They are never passed without
    /// a message.
    #[test]
    fn a_provider_this_build_lacks_is_said() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let cfg = create_config();
        let t = Target::new(&cfg, "s", "t").unwrap();
        let stack = |provider: &str| {
            Lookup::Resolved(Stack { resolved: Resolved::default(), provider: provider.into(), source: "test" })
        };
        let v = check(&t, ops::plan_mode(&t).unwrap(), &stack("custom"), &Registry::new(), ops::Verb::Create).unwrap();
        let deferred: Vec<ops::Rule> = v.deferred.iter().map(|d| d.rule).collect();
        for rule in [ops::Rule::Placement, ops::Rule::OwnGeneration, ops::Rule::Templates] {
            assert!(deferred.contains(&rule), "{rule}: {:?}", v.deferred);
        }
        assert!(
            v.deferred
                .iter()
                .all(|d| d.why.contains("provider 'custom' is not in this build") && d.why.contains("token opens")
                    || d.rule == ops::Rule::Capability),
            "{:?}",
            v.deferred
        );
        let v = check(&t, ops::plan_mode(&t).unwrap(), &stack("softhsm"), &Registry::new(), ops::Verb::Create).unwrap();
        assert!(!v.deferred.iter().any(|d| d.why.contains("is not in this build")), "{:?}", v.deferred);

        // For a token whose stack does not resolve, every rule that a resolved stack would check
        // is deferred, with the reason.
        let unresolved = Lookup::Deferred("token 't': no provider named".to_owned());
        let v = check(&t, ops::plan_mode(&t).unwrap(), &unresolved, &Registry::new(), ops::Verb::Create).unwrap();
        let rules: Vec<ops::Rule> = v.deferred.iter().map(|d| d.rule).collect();
        let all = [ops::Rule::Placement, ops::Rule::OwnGeneration, ops::Rule::Templates, ops::Rule::Capability];
        assert_eq!((rules.as_slice(), v.refusals.len()), (all.as_slice(), 0));
        assert!(v.deferred.iter().all(|d| d.why.ends_with("token 't': no provider named")), "{:?}", v.deferred);
    }

    /// A lock observation that recorded answers but no module or token (an older lock) makes the
    /// stack resolve by the provider alone. Both notes are kept, including the note of the
    /// recorded answers.
    #[test]
    fn the_recorded_answers_note_survives_the_provider_alone() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let cfg = cakeys_core::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\nprovider = \"softhsm\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
             tokens.t = { locator = { CKA_LABEL = \"k\" }, origin = \"adopt\" }\n",
        );
        let lock: Lock = toml::from_str(
            "version = 1\n\
             [realisations.s.t]\nobject = \"k\"\nlocator = { CKA_LABEL = \"k\" }\nspecDigest = \"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\"\n\
             mode = \"direct\"\nschemes = []\npolicy = {}\nobservation = \"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\"\n\
             [observations.\"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\".capabilities]\n\"prove.pop-sign.CKK_EC.secp256r1\" = { answer = \"yes\" }\n",
        )
        .unwrap();
        let Lookup::Resolved(stack) = stack("t", &cfg.tokens()["t"], &lock).unwrap() else {
            panic!("the stack resolves")
        };
        let notes = &stack.resolved.notes;
        assert!(notes.iter().any(|n| n.contains("answer(s) recorded")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("chosen by provider alone")), "{notes:?}");
    }

    /// A provider that records the generation templates that it is asked about, and refuses
    /// them when its second field is true.
    struct Asked(Arc<Mutex<Vec<String>>>, bool);

    impl Provider for Asked {
        fn name(&self) -> &'static str {
            "asked"
        }
        fn matches(&self, _: &ModuleInfo) -> bool {
            false
        }
        fn template(&self, req: &Template<'_>, _: &mut Attributes) -> Result<()> {
            if let Template::Generate(_, half) = req {
                self.0.lock().unwrap().push(format!("{half:?}"));
                if self.1 {
                    return Err(KmError::Unsupported("asked refuses".into()));
                }
            }
            Ok(())
        }
    }

    /// The gate asks the provider about the generation that `create` will send, without a token.
    /// What the provider refuses is a refusal here. A verb that creates nothing asks nothing.
    #[test]
    fn the_gate_asks_the_provider_about_a_generation() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let cfg = create_config();
        let t = Target::new(&cfg, "s", "t").unwrap();
        let stack = Lookup::Resolved(Stack { resolved: Resolved::default(), provider: "asked".into(), source: "test" });
        let run = |refuses: bool, creates: bool| {
            let asked = Arc::new(Mutex::new(Vec::new()));
            let registry = Registry::new().with(Asked(Arc::clone(&asked), refuses));
            let verb = if creates { ops::Verb::Create } else { ops::Verb::Lock };
            let v = check(&t, ops::plan_mode(&t).unwrap(), &stack, &registry, verb).unwrap();
            let refusals: Vec<(ops::Rule, String)> = v.refusals.iter().map(|r| (r.rule, r.to_string())).collect();
            (refusals, asked.lock().unwrap().clone())
        };
        assert_eq!(run(false, true), (vec![], vec!["Key".to_owned(), "Public".to_owned()]));
        let (refusals, _) = run(true, true);
        assert!(
            refusals.iter().any(|(rule, r)| *rule == ops::Rule::Templates
                && r.contains("provider 'asked'")
                && r.contains("asked refuses")),
            "{refusals:?}"
        );
        assert_eq!(run(true, false), (vec![], vec![]));
    }
}
