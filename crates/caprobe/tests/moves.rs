//! The move probes (`probe/moves.rs`) on `SoftHSM`, run in-process with a provider that reads and
//! changes their templates, as `tests/template_hook.rs` runs the write probes. A provider reads what
//! each template declares, the object and its locator, to choose what the module makes (Cloud KMS
//! chooses an algorithm by the key's size), so a template must declare the key that it makes.
//! The provider also stands in for a module that refuses some of what the probes ask, so that the
//! rows show which outcome each refusal is.
//!
//! The tests need the reference suite's `CAKEYS_TEST_MODULE`, and they are skipped without it.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use cakeys_core::KmError;
use cakeys_core::config::{Locator, ModuleInfo};
use cakeys_core::types::KeyType;
use cakeys_pkcs11::{Attributes, Provider, Template, Via};
use cakeys_profile::{Answer, By, Capability, Profile};
use common::*;
use cryptoki::object::{Attribute, AttributeType};
use std::process::ExitCode;
use std::sync::Mutex;

/// What the provider saw: one line for each RSA template, with the size that it declares, and one
/// line for each unwrap template, with whether its label is the locator that it declares.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A provider that records what the move templates declare ([`SEEN`]). It refuses the unwrap
/// template of the 24-byte AES key, and it imports the 32-byte AES key as not extractable,
/// whatever the probe asks. With `transport` false, it also refuses the public half of the
/// probe's RSA transport key (the one public half whose spec allows `CKA_WRAP`).
struct Declares {
    transport: bool,
}

/// Returns whether the template `d` declares an AES key of `n` bytes.
fn aes(d: &cakeys_pkcs11::Declared<'_>, n: u64) -> bool {
    d.object.cfg().key_type == Some(KeyType::Aes) && d.object.cfg().value_len == Some(n)
}

impl Provider for Declares {
    fn name(&self) -> &'static str {
        if self.transport { "declares" } else { "declares-no-transport" }
    }

    fn matches(&self, _: &ModuleInfo) -> bool {
        false
    }

    fn template(&self, req: &Template<'_>, attrs: &mut Attributes) -> cakeys_core::Result<()> {
        let (Template::Import(d, _) | Template::PublicHalf(d)) = req else { return Ok(()) };
        let mut seen = SEEN.lock().unwrap();
        if d.object.cfg().key_type == Some(KeyType::Rsa) {
            seen.push(format!("RSA {:?}", d.object.cfg().modulus_bits));
        }
        if let Template::Import(d, Via::Unwrap) = req {
            let label = match attrs.get(AttributeType::Label) {
                Some(Attribute::Label(l)) => String::from_utf8(l.clone()).ok(),
                _ => None,
            };
            let id = match attrs.get(AttributeType::Id) {
                Some(Attribute::Id(i)) => Some(i.as_slice()),
                _ => None,
            };
            let declared = match d.locator {
                Locator::Both { label: l, id: decl_id } => Some((l.as_str(), decl_id.as_bytes())),
                _ => None,
            };
            let ok = matches!(
                (label.as_deref(), id, declared),
                (Some(l), Some(i), Some((dl, di))) if l == dl && i == di && !i.is_empty()
            );
            seen.push(format!("unwrap under its own label: {ok}"));
        }
        match req {
            Template::Import(d, Via::Unwrap) if aes(d, 24) => {
                Err(KmError::Unsupported("the test provider refuses this unwrap".into()))
            }
            Template::Import(d, Via::CreateObject) if aes(d, 32) => {
                attrs.set(Attribute::Extractable(false));
                Ok(())
            }
            Template::PublicHalf(d) if !self.transport && d.spec.public_attributes.contains_key("CKA_WRAP") => {
                Err(KmError::Unsupported("the test provider refuses the transport key".into()))
            }
            _ => Ok(()),
        }
    }
}

/// Runs the write probes on `SoftHSM` with `provider`, and returns the profile, or `None` when the
/// suite is skipped.
fn probed(test: &str, provider: Declares) -> Option<Profile> {
    let module = suite_var(SOFTHSM.module_var, SOFTHSM.require_var, test)?;
    let w = Workdir::new(test);
    let mut tokens: toml::Table = toml::from_str(&reference_tokens(&module, &w.dir)).unwrap();
    tokens["tokens"]["ref"].as_table_mut().unwrap().insert("provider".into(), provider.name().into());
    w.write_config(&toml::to_string(&tokens).unwrap());
    let (config, out) = (w.dir.join("keys.toml"), w.dir.join("profile.toml"));
    let registry = caprobe::default_registry().with(provider);
    let args = ["caprobe", "--config", config.to_str().unwrap(), "probe", "--token", "ref", "--write-probes"];
    let more = ["--rsa-max-bits", "2048", "--out", out.to_str().unwrap()];
    let exit = caprobe::main_from(&registry, args.iter().chain(&more));
    assert!(exit == ExitCode::SUCCESS, "{exit:?}");
    let written = std::fs::read_to_string(&out).unwrap();
    Some(Profile::from_toml(&written).unwrap_or_else(|e| panic!("{e}\n{written}")))
}

/// Returns `profile`'s answer and provenance for the capability `cap`.
fn answer(profile: &Profile, cap: &str) -> Option<(Answer, Option<By>)> {
    profile.capabilities.get(&Capability::parse(cap).unwrap()).map(|r| (r.answer, r.by))
}

/// Every RSA key that the move probes make declares its size, the transport key's included, and
/// every unwrapped copy declares the label under which it is made. An unwrap whose template the
/// provider refuses was never asked of the module, so the key has no sealed export row and no
/// unwrap row, while its export to the host is still the module's yes.
#[test]
fn the_move_templates_declare_what_they_make() {
    let Some(profile) = probed("moves-declare", Declares { transport: true }) else { return };
    let mut seen = SEEN.lock().unwrap().clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen, ["RSA Some(1024)", "RSA Some(1536)", "RSA Some(2048)", "unwrap under its own label: true"]);
    assert_eq!(answer(&profile, "export.host.CKK_AES.24"), Some((Answer::Yes, Some(By::Host))));
    assert_eq!(answer(&profile, "export.sealed.CKK_AES.24"), None);
    assert_eq!(answer(&profile, "unwrap.CKK_AES.24"), None);
}

/// Without the probe's RSA transport key, the sealed exports wrap toward the wrap probes' RSA key,
/// whose blobs the host cannot decode. A key that comes back from that round trip is the module's
/// unverified yes. A key that leaves in no way (the 32-byte AES key, which the provider made not
/// extractable) is the module's no.
#[test]
fn without_the_transport_key_a_sealed_export_is_the_modules_word() {
    let Some(profile) = probed("moves-no-transport", Declares { transport: false }) else { return };
    let unverified = Some((Answer::Yes, Some(By::Unverified)));
    assert_eq!(answer(&profile, "export.sealed.CKK_AES.16"), unverified);
    assert_eq!(answer(&profile, "unwrap.CKK_AES.16"), unverified);
    assert_eq!(answer(&profile, "export.sealed.CKK_AES.32"), Some((Answer::No, Some(By::Module))));
}

/// Every write-probe run assigns a fresh 16-byte nonce `CKA_ID` to its `cakeys-probe-*` keys and
/// certificates (leaving `CKO_DATA` without `CKA_ID`, which PKCS#11 does not define for data
/// objects), so concurrent probe runs do not collide and modules that dislike empty `CKA_ID`s are
/// satisfied.
#[test]
fn each_probe_run_uses_a_fresh_nonce_cka_id() {
    use cakeys_core::types::ObjectClass;
    use std::collections::BTreeSet;

    type SeenIds = std::sync::Arc<Mutex<Vec<(ObjectClass, Option<Vec<u8>>)>>>;
    struct RecordIds {
        ids: SeenIds,
    }
    impl Provider for RecordIds {
        fn name(&self) -> &'static str {
            "record-ids"
        }
        fn matches(&self, _: &ModuleInfo) -> bool {
            false
        }
        fn template(&self, req: &Template<'_>, attrs: &mut Attributes) -> cakeys_core::Result<()> {
            let class = match req {
                Template::Generate(d, _) | Template::Import(d, _) | Template::PublicHalf(d) | Template::Object(d) => {
                    d.object.class()
                }
                Template::TrustedCopy | Template::Session(_) => return Ok(()),
            };
            let id = match attrs.get(AttributeType::Id) {
                Some(Attribute::Id(v)) => Some(v.clone()),
                _ => None,
            };
            self.ids.lock().unwrap().push((class, id));
            Ok(())
        }
    }

    let Some(module) = suite_var(SOFTHSM.module_var, SOFTHSM.require_var, "probe-nonce-id") else { return };
    let run = |tag: &str| {
        let w = Workdir::new(tag);
        let mut tokens: toml::Table = toml::from_str(&reference_tokens(&module, &w.dir)).unwrap();
        tokens["tokens"]["ref"].as_table_mut().unwrap().insert("provider".into(), "record-ids".into());
        w.write_config(&toml::to_string(&tokens).unwrap());
        let (config, out) = (w.dir.join("keys.toml"), w.dir.join("profile.toml"));
        let ids = std::sync::Arc::new(Mutex::new(Vec::new()));
        let registry = caprobe::default_registry().with(RecordIds { ids: ids.clone() });
        let args = [
            "caprobe",
            "--config",
            config.to_str().unwrap(),
            "probe",
            "--token",
            "ref",
            "--write-probes",
            "--rsa-max-bits",
            "2048",
            "--out",
            out.to_str().unwrap(),
        ];
        assert_eq!(caprobe::main_from(&registry, args), ExitCode::SUCCESS);
        ids.lock().unwrap().clone()
    };

    let first = run("probe-nonce-id-1");
    let second = run("probe-nonce-id-2");
    let collect = |records: &[(ObjectClass, Option<Vec<u8>>)]| {
        let mut ids = BTreeSet::new();
        let mut saw_data = false;
        for (class, id) in records {
            if *class == ObjectClass::Data {
                assert_eq!(id, &None, "CKO_DATA must not carry CKA_ID");
                saw_data = true;
            } else {
                let bytes = id.as_ref().expect("every probe key and certificate must carry a non-empty CKA_ID");
                assert_eq!(bytes.len(), 16, "expected 16-byte nonce CKA_ID, got {bytes:?}");
                ids.insert(bytes.clone());
            }
        }
        assert!(saw_data, "expected CKO_DATA create probe to run");
        ids
    };
    let first_ids = collect(&first);
    let second_ids = collect(&second);
    assert!(first_ids.len() > 10, "expected many distinct object CKA_IDs, got {}", first_ids.len());
    assert!(first_ids.is_disjoint(&second_ids), "two probe runs must not reuse any CKA_ID");
}
