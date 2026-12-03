//! The bound probes (docs/CAPROBE.md) on `SoftHSM`, run in-process with a provider whose
//! `bound_keys` stand in for Cloud KMS's bindings. `SoftHSM` generates a secret key from the
//! binding's template, and it refuses a key pair whose public template is empty, as the bound
//! probe passes it, and a template with a wrong value. Each refusal names its binding's curve or
//! size, so it is a `no` row for that one, and what no binding covers is `[untested]`.
//!
//! The tests need the reference suite's `CAKEYS_TEST_MODULE`, and they are skipped without it.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use cakeys_core::config::ModuleInfo;
use cakeys_pkcs11::{BoundKey, Provider};
use cakeys_profile::profile::Why;
use cakeys_profile::{Answer, By, Capability, KeyKind, On, Profile, Row};
use common::*;
use cryptoki::mechanism::MechanismType;
use cryptoki::object::Attribute;
use std::process::ExitCode;

/// A provider that binds the keys that `keys` returns.
struct Binds(fn() -> Vec<BoundKey>);

impl Provider for Binds {
    fn name(&self) -> &'static str {
        "binds"
    }

    fn matches(&self, _: &ModuleInfo) -> bool {
        false
    }

    fn bound_keys(&self) -> Vec<BoundKey> {
        (self.0)()
    }
}

/// A binding named `name` that generates with `keygen` from `template` and its label.
fn binding(name: &str, kind: KeyKind, on: On, keygen: MechanismType, mut template: Vec<Attribute>) -> BoundKey {
    let label = format!("cakeys-bound-{}", name.to_lowercase().replace('_', "-"));
    template.extend([Attribute::Token(true), Attribute::Label(label.clone().into_bytes())]);
    BoundKey { name: name.into(), label, kind, on, keygen, template, mechanisms: vec![MechanismType::AES_ECB] }
}

/// An AES key of `bytes` bytes whose template asks for `len` bytes.
fn aes(name: &str, bytes: u32, len: u64) -> BoundKey {
    let t = vec![Attribute::ValueLen(len.into()), Attribute::Encrypt(true), Attribute::Decrypt(true)];
    binding(name, KeyKind::Aes, On::Bytes(bytes), MechanismType::AES_KEY_GEN, t)
}

/// An RSA key pair of `bits` bits.
fn rsa(name: &str, bits: u32) -> BoundKey {
    let t = vec![Attribute::ModulusBits(u64::from(bits).into()), Attribute::Sign(true)];
    binding(name, KeyKind::Rsa, On::Bits(bits), MechanismType::RSA_PKCS_KEY_PAIR_GEN, t)
}

/// An EC key pair on `curve`, whose parameters are `params`.
fn ec(name: &str, curve: &str, params: &[u8]) -> BoundKey {
    let t = vec![Attribute::EcParams(params.to_vec()), Attribute::Sign(true)];
    binding(name, KeyKind::Ec, On::Item(curve.into()), MechanismType::ECC_KEY_PAIR_GEN, t)
}

/// Runs the write probes on `SoftHSM` with the provider [`Binds`] of `keys`, and returns the
/// profile, or `None` when the suite is skipped.
fn probed(test: &str, keys: fn() -> Vec<BoundKey>) -> Option<Profile> {
    let module = suite_var(SOFTHSM.module_var, SOFTHSM.require_var, test)?;
    let w = Workdir::new(test);
    let mut tokens: toml::Table = toml::from_str(&reference_tokens(&module, &w.dir)).unwrap();
    tokens["tokens"]["ref"].as_table_mut().unwrap().insert("provider".into(), "binds".into());
    w.write_config(&toml::to_string(&tokens).unwrap());
    let (config, out) = (w.dir.join("keys.toml"), w.dir.join("profile.toml"));
    let registry = caprobe::default_registry().with(Binds(keys));
    let args = ["caprobe", "--config", config.to_str().unwrap(), "probe", "--token", "ref", "--write-probes"];
    let more = ["--rsa-max-bits", "2048", "--out", out.to_str().unwrap()];
    let exit = caprobe::main_from(&registry, args.iter().chain(&more));
    assert!(exit == ExitCode::SUCCESS, "{exit:?}");
    let written = std::fs::read_to_string(&out).unwrap();
    Some(Profile::from_toml(&written).unwrap_or_else(|e| panic!("{e}\n{written}")))
}

/// Returns `profile`'s answer and provenance for the capability `cap`.
fn answer(profile: &Profile, cap: &str) -> Option<(Answer, Option<By>)> {
    profile.capabilities.get(&Capability::parse(cap).unwrap()).map(|r: &Row| (r.answer, r.by))
}

/// Returns the capabilities that are `[untested]` with the reason `cakeys` and start with
/// `prefix`.
fn untested(profile: &Profile, prefix: &str) -> Vec<String> {
    let cakeys = profile.untested.capabilities.iter().filter(|(_, u)| u.why == Why::Cakeys);
    cakeys.map(|(c, _)| c.to_string()).filter(|c| c.starts_with(prefix)).collect()
}

/// The generation rows of the bindings, and the `[untested]` entries of what no binding covers.
/// RSA 1024 is refused under one binding and generated under none, so it is a `no` row. A
/// binding of an RSA size or a curve that `SoftHSM` refuses for its empty public template is a
/// `no` row too.
#[test]
fn each_binding_answers_for_its_own_curve_or_size() {
    let keys = || {
        vec![
            aes("AES_256", 32, 32),
            rsa("RSA_1024", 1024),
            rsa("RSA_2048", 2048),
            ec("EC_P256", "secp256r1", P256),
            // The template names a curve that the module does not know.
            ec("EC_P384", "secp384r1", &[0x06, 0x03, 0x2a, 0x03, 0x04]),
        ]
    };
    let Some(profile) = probed("bound-each-binding", keys) else { return };
    let no = Some((Answer::No, Some(By::Module)));
    assert_eq!(answer(&profile, "generate.CKK_AES.32"), Some((Answer::Yes, Some(By::Host))));
    assert_eq!(answer(&profile, "generate.CKK_RSA.1024"), no);
    assert_eq!(answer(&profile, "generate.CKK_RSA.2048"), no);
    assert_eq!(answer(&profile, "generate.CKK_EC.secp256r1"), no);
    assert_eq!(answer(&profile, "generate.CKK_EC.secp384r1"), no);
    // What no binding covers: the other Weierstrass curves (never an Edwards curve as `CKK_EC`),
    // the Edwards and Montgomery curves, and the RSA sizes up to 2048 bits that no binding names.
    assert_eq!(
        untested(&profile, "generate.CKK_EC."),
        ["brainpoolP256r1", "brainpoolP384r1", "secp256k1", "secp521r1"].map(|c| format!("generate.CKK_EC.{c}"))
    );
    assert_eq!(
        untested(&profile, "generate.CKK_EC_EDWARDS."),
        ["generate.CKK_EC_EDWARDS.edwards25519", "generate.CKK_EC_EDWARDS.edwards448"]
    );
    assert_ne!(untested(&profile, "generate.CKK_EC_MONTGOMERY."), Vec::<String>::new());
    assert_eq!(untested(&profile, "generate.CKK_RSA."), ["generate.CKK_RSA.512", "generate.CKK_RSA.1536"]);
}

/// An AES binding that the module refuses is a `no` row for its size.
#[test]
fn a_refused_secret_binding_is_a_no() {
    let Some(profile) = probed("bound-refused-aes", || vec![aes("AES_128", 16, 15)]) else { return };
    assert_eq!(answer(&profile, "generate.CKK_AES.16"), Some((Answer::No, Some(By::Module))));
}
