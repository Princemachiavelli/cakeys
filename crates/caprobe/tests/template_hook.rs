//! The write probes make their scratch secret keys through `Provider::template`, as the verbs
//! make theirs (ISSUES.md, "The probe calls the verbs' operations"), so the probe measures what a
//! provider changes or refuses there. The test runs in-process on `SoftHSM` with a provider that
//! refuses every secret-key generation template. The probe then has no AES key, and so no wrap
//! rows. `SoftHSM`'s own provider leaves the template unchanged, and the module wraps
//! (`wrap.rsa-oaep.SHA-1` in profiles/modules/softhsm/2.7.toml, which tests/reference.rs compares
//! with a new probe). The same probe with the default providers, run beside it, is the control. The
//! templates of the move probes (`Import`, `PublicHalf`, `Object`) also go through the provider.
//!
//! The test needs the reference suite's `CAKEYS_TEST_MODULE`, and it is skipped without it.
//!
//! The control is a run of the binary, not a second in-process `caprobe::main_from` call. The
//! profile set is built once per process, and a later call reuses it only for the same profile
//! directories (caprobe's lib.rs), so the control has its own process and stays independent of
//! the run under test.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use cakeys_core::KmError;
use cakeys_core::config::ModuleInfo;
use cakeys_core::types::ObjectClass;
use cakeys_pkcs11::{Attributes, Half, Provider, Template, Via};
use cakeys_profile::profile::Why;
use cakeys_profile::{Answer, By, Capability, Profile, Row};
use common::*;
use std::process::ExitCode;
use std::sync::Mutex;

/// The kind of each template that the provider was asked for.
static ASKED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A provider that refuses the template of every secret key that cakeys generates, of a
/// secp256k1 key pair, of a secp384r1 import with `C_CreateObject`, of a secp521r1 public half,
/// and of a data object, and accepts every other template. It records the kind of each template
/// in [`ASKED`].
struct RefusesSecrets;

impl Provider for RefusesSecrets {
    fn name(&self) -> &'static str {
        "refuses-secrets"
    }

    fn matches(&self, _: &ModuleInfo) -> bool {
        false
    }

    fn template(&self, req: &Template<'_>, _: &mut Attributes) -> cakeys_core::Result<()> {
        let kind = match req {
            Template::Generate(..) => "generate",
            Template::Import(_, Via::CreateObject) => "import create-object",
            Template::Import(_, Via::Unwrap) => "import unwrap",
            Template::PublicHalf(_) => "public half",
            Template::Object(_) => "object",
            Template::TrustedCopy => "trusted copy",
            Template::Session(_) => "session",
        };
        ASKED.lock().unwrap().push(kind.to_owned());
        match req {
            Template::Generate(d, Half::Key) if d.object.class() == ObjectClass::SecretKey => {
                Err(KmError::Unsupported("the test provider refuses secret-key generation".into()))
            }
            Template::Generate(d, Half::Key) if d.object.cfg().curve.as_deref() == Some("secp256k1") => {
                Err(KmError::Unsupported("the test provider refuses secp256k1".into()))
            }
            // Each kind of move template is refused for one input.
            Template::Import(d, Via::CreateObject) if d.object.cfg().curve.as_deref() == Some("secp384r1") => {
                Err(KmError::Unsupported("the test provider refuses the secp384r1 import".into()))
            }
            Template::PublicHalf(d) if d.object.cfg().curve.as_deref() == Some("secp521r1") => {
                Err(KmError::Unsupported("the test provider refuses the secp521r1 public half".into()))
            }
            Template::Object(d) if d.object.class() == ObjectClass::Data => {
                Err(KmError::Unsupported("the test provider refuses data objects".into()))
            }
            _ => Ok(()),
        }
    }
}

#[test]
fn the_write_probes_make_their_secret_keys_through_the_provider() {
    let test = "probe-template-hook";
    let Some(module) = suite_var(SOFTHSM.module_var, SOFTHSM.require_var, test) else { return };
    let w = Workdir::new(test);
    let tokens = reference_tokens(&module, &w.dir);
    let mut refusing: toml::Table = toml::from_str(&tokens).unwrap();
    refusing["tokens"]["ref"].as_table_mut().unwrap().insert("provider".into(), "refuses-secrets".into());
    w.write_config(&toml::to_string(&refusing).unwrap());
    let (config, out) = (w.dir.join("keys.toml"), w.dir.join("profile.toml"));
    let registry = caprobe::default_registry().with(RefusesSecrets);
    let args = ["caprobe", "--config", config.to_str().unwrap(), "probe", "--token", "ref", "--write-probes"];
    // RSA keys go up to 2048 bits, which is the size of the RSA transport key that the wrap
    // probes use.
    let more = ["--rsa-max-bits", "2048", "--out", out.to_str().unwrap()];
    let exit = caprobe::main_from(&registry, args.iter().chain(&more));
    assert!(exit == ExitCode::SUCCESS, "{exit:?}");
    let profile = read_profile(&out);
    // The probe ran its write probes, because the RSA keys proved possession.
    assert_eq!(row(&profile, "prove.pop-unwrap.CKK_RSA.1024"), Some(&yes_by_host()));
    // But the probe made no AES key to wrap.
    let wraps: Vec<String> =
        profile.capabilities.keys().map(Capability::to_string).filter(|c| c.starts_with("wrap.rsa-oaep.")).collect();
    assert_eq!(wraps, Vec::<String>::new());
    // A key pair that the provider refused was never requested from the module, so it has no
    // row: neither a yes nor the module's no.
    assert_eq!(row(&profile, "generate.CKK_EC.secp256k1"), None);
    assert_eq!(row(&profile, "generate.CKK_EC.secp256r1"), Some(&yes_by_host()));
    // A move that the provider refused also has no row. Each one is an `[untested]` entry with
    // the reason `cakeys`, never a no row, and the control below shows that the module accepts
    // each one.
    for cap in REFUSED_MOVES {
        assert_eq!(row(&profile, cap), None, "{cap}");
        let c = Capability::parse(cap).unwrap();
        assert_eq!(profile.untested.capabilities.get(&c).map(|u| u.why), Some(Why::Cakeys), "{cap}");
    }
    // No other row is the provider's refusal written as the module's no.
    let provider_said = |r: &&Row| r.evidence.as_deref().is_some_and(|e| e.starts_with("the test provider"));
    let module_nos: Vec<&Row> =
        profile.capabilities.values().filter(|r| r.by == Some(By::Module)).filter(provider_said).collect();
    assert_eq!(module_nos, Vec::<&Row>::new());
    assert_eq!(profile.untested_problems(), Vec::<String>::new());
    // The move probes also asked the provider.
    let asked = ASKED.lock().unwrap().clone();
    for kind in ["generate", "import create-object", "import unwrap", "public half", "object"] {
        assert!(asked.iter().any(|a| a == kind), "no {kind} template asked: {asked:?}");
    }

    // The control: the same probe with the default providers wraps, so the missing rows come
    // from the provider's refusal and not from these arguments: a check of the absence alone
    // would pass whatever else stopped the wrap probes.
    w.write_config(&tokens);
    // The control writes onto a copy of the committed softhsm/2.7 profile, from which this probe
    // (RSA up to 2048 bits) differs. The result goes beside the file as `.new` until it is
    // accepted, so the file that it is compared with stays as it was.
    let committed =
        cakeys_profile::embedded::PROFILE_FILES.iter().find(|(p, _)| p.ends_with("softhsm/2.7.toml")).unwrap().1;
    let target = w.dir.join("control.toml");
    std::fs::write(&target, committed).unwrap();
    let control = w.dir.join("control.toml.new");
    let control_args = [&args[3..], &more[..2], &["--out", target.to_str().unwrap()]].concat();
    let o = Run::new(BIN, &config).output(&control_args);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        committed,
        "a probe without --accept replaced its --out file"
    );
    let profile = read_profile(&control);
    assert_eq!(row(&profile, "wrap.rsa-oaep.SHA-1"), Some(&yes_by_host()));
    assert_eq!(row(&profile, "generate.CKK_EC.secp256k1"), Some(&yes_by_host()));
    for cap in REFUSED_MOVES {
        assert_eq!(row(&profile, cap).map(|r| r.answer), Some(Answer::Yes), "{cap}");
    }
    // When the result is accepted, it replaces the file, and no `.new` file is left beside it.
    let o = Run::new(BIN, &config).output(&[&control_args[..], &["--accept"]].concat());
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(!control.exists(), "a stale .new stayed beside the accepted profile");
    assert_eq!(row(&read_profile(&target), "wrap.rsa-oaep.SHA-1"), Some(&yes_by_host()));
}

/// The moves that [`RefusesSecrets`] refuses, by their capability.
const REFUSED_MOVES: [&str; 3] =
    ["import.CKK_EC.secp384r1", "create.CKO_PUBLIC_KEY.CKK_EC.secp521r1", "create.CKO_DATA"];

/// Reads the profile that a probe wrote at `path`.
fn read_profile(path: &std::path::Path) -> Profile {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Profile::from_toml(&text).unwrap_or_else(|e| panic!("{}: {e}\n{text}", path.display()))
}

/// Returns `profile`'s row for the capability `cap`.
fn row<'a>(profile: &'a Profile, cap: &str) -> Option<&'a Row> {
    profile.capabilities.get(&Capability::parse(cap).unwrap())
}

/// A yes that the host checked, with neither evidence nor a way.
fn yes_by_host() -> Row {
    Row { by: Some(By::Host), ..Row::new(Answer::Yes) }
}
