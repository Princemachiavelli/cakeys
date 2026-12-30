//! Tests of caprobe against the software tokens that the Nix check phase sets up
//! (nix/package-common.nix). For `SoftHSM` and kryoptic, the committed module profiles must be
//! what a new probe observes. For `SoftHSM` behind p11-kit forwarding, the layer profile must be
//! what the forwarder hides. Each test skips when its suite's variables are unset (the
//! `*_REQUIRE` variables turn the skip into a failure), as the suites of `cakeys` do. The headers
//! of those suites describe the environment.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use common::*;
use std::fmt::Write as _;

/// The committed module profile is probe output (docs/CAPROBE.md). A new probe of the reference
/// token conforms to it, regenerating it changes no byte, and the write probes are refused on a
/// token that keys.toml does not mark as scratch.
fn committed_profile_is_what_the_probe_observes(r: &Reference, test: &str) {
    let Some(module) = suite_var(r.module_var, r.require_var, test) else { return };
    // Through an unpatched cryptoki, the advertisement is shorter than the committed one, so the
    // test skips instead of comparing (or fails when the suite is required).
    if !hmac_types_fixed(r.require_var) {
        return;
    }
    let w = Workdir::new(test);
    w.write_config(&reference_tokens(&module, &w.dir));
    let (name, path) = r.profile;
    let scratch = w.dir.join("profile.toml");
    assert_profile_conforms(|args| w.run(args), "ref", name, path, &scratch);
    // `regenerate` takes a full profile name. A family name is refused before any token is
    // touched, with or without --accept, and nothing is written (caprobe's
    // `regenerating_is_the_one_probe_every_regeneration_runs` explains why).
    let family = name.split('/').next().unwrap();
    let before = std::fs::read(&scratch).unwrap();
    let o = w.run(&["regenerate", family, "--token", "ref", "--out", scratch.to_str().unwrap(), "--accept"]);
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert_eq!(std::fs::read(&scratch).unwrap(), before);
    assert!(!w.dir.join("profile.toml.new").exists());
    // Compared with the other reference token's profile, the drift is printed row by row and
    // the run exits with 15.
    let other = if r.provider == "softhsm" { KRYOPTIC.profile.0 } else { SOFTHSM.profile.0 };
    let drift = w.run(&["probe", "--token", "ref", "--diff", other]);
    assert_eq!(code(&drift), 15, "{}", stderr(&drift));
    let anon = w.run(&["probe", "--token", "ref-anon", "--write-probes", "--rsa-max-bits", "4096"]);
    assert_eq!(code(&anon), 17, "{}", stderr(&anon));
    assert_said!(
        test,
        format!("probe --diff {other}:\n{}\nprobe --token ref-anon:\n{}", stderr(&drift), stderr(&anon))
    );
}

#[test]
fn softhsm_committed_profile_is_what_the_probe_observes() {
    committed_profile_is_what_the_probe_observes(&SOFTHSM, "softhsm-profile");
}

#[test]
fn kryoptic_committed_profile_is_what_the_probe_observes() {
    committed_profile_is_what_the_probe_observes(&KRYOPTIC, "kryoptic-profile");
}

/// Returns a work directory with the p11-kit suite's tokens, when the suite's variables are
/// set. `client` is the variable that names p11-kit's client module.
fn p11kit(test: &str, client: &str) -> Option<Workdir> {
    let client = suite_var(client, "CAKEYS_P11KIT_REQUIRE", test)?;
    let direct = std::env::var("CAKEYS_TEST_MODULE").expect("CAKEYS_TEST_MODULE (SoftHSM) for the direct path");
    let w = Workdir::new(&format!("p11kit-{test}"));
    w.write_config(&p11kit_tokens(&client, &direct, &w.dir));
    Some(w)
}

fn caps(w: &Workdir, token: &str) -> serde_json::Value {
    serde_json::from_str(&stdout(&w.run(&["caps", "--token", token]))).unwrap()
}

const FORWARDING_DROPS: [&str; 4] =
    ["CKM_AES_KEY_WRAP", "CKM_AES_KEY_WRAP_PAD", "CKM_EC_EDWARDS_KEY_PAIR_GEN", "CKM_EDDSA"];

/// Through p11-kit, `caps` shows the forwarder's provider and a filtered mechanism list.
#[test]
fn p11kit_forwards_a_filtered_view() {
    let Some(w) = p11kit("view", "CAKEYS_P11KIT_CLIENT") else { return };
    let fwd = caps(&w, "fwd");
    assert_eq!(fwd["provider"], "p11-kit", "detected from the proxy's C_GetInfo");
    let has = |c: &serde_json::Value, m: &str| c["mechanisms"].as_array().unwrap().iter().any(|x| x == m);
    let direct = caps(&w, "direct");
    assert_eq!(direct["provider"], "softhsm");
    for m in ["CKM_EC_KEY_PAIR_GEN", "CKM_RSA_PKCS_KEY_PAIR_GEN", "CKM_AES_CMAC", "CKM_AES_ECB", "CKM_SHA256_HMAC"] {
        assert!(has(&fwd, m) && has(&direct, m), "{m} is forwarded");
    }
    // The RPC drops the mechanisms that it cannot marshal. If a p11-kit update forwards one of
    // them, update the docs.
    for m in FORWARDING_DROPS {
        assert!(has(&direct, m) && !has(&fwd, m), "{m}: SoftHSM has it, p11-kit hides it");
    }
    // When the configuration names the provider behind the proxy, that provider's behavior
    // applies.
    assert_eq!(caps(&w, "fwd-softhsm")["provider"], "softhsm");
    // The server exports only the token in its URI, so the other token of the same SoftHSM is
    // not visible.
    let other = w.run(&["caps", "--token", "fwd-other"]);
    assert_eq!(code(&other), 16, "{}", stderr(&other));
}

/// Checks the p11-kit layer profile against the forwarder itself (docs/CAPROBE.md). When it is
/// probed through p11-kit, `SoftHSM` advertises exactly what its committed profile advertises,
/// minus what profiles/layers/p11-kit.toml subtracts, because the client filters
/// `C_GetMechanismList`. The probe sees p11-kit's identity, not the module's, and cakeys selects
/// the layer of the client's release.
#[test]
fn the_forwarder_subtracts_exactly_its_layer() {
    forwarder_subtracts_its_layer("CAKEYS_P11KIT_CLIENT", "p11-kit/0.26", "layers/p11-kit.toml");
}

/// The same for p11-kit 0.26.6, which reports the same `C_GetInfo` as the release before it.
#[test]
fn the_forwarder_0_26_6_subtracts_exactly_its_layer() {
    forwarder_subtracts_its_layer("CAKEYS_P11KIT_0_26_6_CLIENT", "p11-kit/0.26.6", "layers/p11-kit-0.26.6.toml");
}

fn forwarder_subtracts_its_layer(client: &str, name: &str, path: &str) {
    let Some(w) = p11kit(&format!("probe-{}", client.to_lowercase()), client) else { return };
    if !hmac_types_fixed("CAKEYS_P11KIT_REQUIRE") {
        return;
    }
    let read = |path: &str| -> toml::Value {
        toml::from_str(&std::fs::read_to_string(committed_profile(path)).unwrap()).unwrap()
    };
    let names = |v: &toml::Value| -> std::collections::BTreeSet<String> {
        v.as_array().unwrap().iter().map(|m| m.as_str().unwrap().to_owned()).collect()
    };
    let module = names(&read("modules/softhsm/2.7.toml")["advertise"]);
    let layer = names(&read(path)["subtract"]["mechanisms"]);
    assert!(layer.is_subset(&module), "the layer subtracts what SoftHSM never advertises");
    let layers = &caps(&w, "fwd")["profiles"]["layers"];
    assert!(layers.as_array().unwrap().iter().any(|l| l == name), "{name} is selected: {layers}");
    let out = w.run(&["probe", "--token", "fwd"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let probed: toml::Value = toml::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    let forwarded = names(&probed["advertise"]);
    let expected: std::collections::BTreeSet<String> = module.difference(&layer).cloned().collect();
    assert_eq!(forwarded, expected, "p11-kit forwards a different list than its layer profile says");
    assert_eq!(probed["match"]["manufacturer"].as_str(), Some("PKCS#11 Kit"));
    // `--name` names the generated profile. The default is `<provider>/<version>`, where the
    // version is the one that p11-kit reports about itself (1.1), not its release.
    let out = w.run(&["probe", "--token", "fwd", "--name", "mine/1.0"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let renamed: toml::Value = toml::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!((renamed["profile"].as_str(), probed["profile"].as_str()), (Some("mine/1.0"), Some("p11-kit/1.1")));
}

/// `--module TOKEN=PATH` replaces a token's module for the run. When the reference token's
/// module is replaced by a path that loads nothing, the run exits with 16 (unavailable) and names
/// that path. An override that does not have that form is invalid (17), as in every tool
/// (`module_overrides`).
#[test]
fn a_module_override_replaces_the_tokens_module() {
    let test = "module-override";
    let Some(module) = suite_var(SOFTHSM.module_var, SOFTHSM.require_var, test) else { return };
    let w = Workdir::new(test);
    w.write_config(&reference_tokens(&module, &w.dir));
    let gone = format!("ref={}", w.dir.join("libgone.so").display());
    let o = w.run(&["--module", &gone, "probe", "--token", "ref"]);
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: unavailable: loading [TESTS]/caprobe-reference-module-override/libgone.so: libloading error ([TESTS]/caprobe-reference-module-override/libgone.so: cannot open shared object file: No such file or directory)");
    let o = w.run(&["--module", "ref", "probe", "--token", "ref"]);
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"error: invalid: --module "ref": expects TOKEN=PATH"#);
}

/// Tests the scratch guard of the write probes (docs/CAPROBE.md) on the reference token,
/// configured with `provider = "ykcs11"`. A provider that creates objects only as Security
/// Officer probes one slot, which `scratchId` names, with the admin credential. Without either
/// of those, the probe is refused (17). A `scratchId` on a provider that creates objects as the
/// user is also refused, and so is a token with no PIN.
///
/// A slot is probed only when it is empty, or when it holds the probe's own certificate over the
/// key in the slot, which every slot run leaves there. The guard refuses a slot with a real
/// certificate, a slot with a key and no certificate, and a slot with ykcs11's placeholder
/// certificate, which every key that ykcs11 generates has, including a real key. It also refuses a
/// marked slot that holds another key, because the mark names the key, not only a certificate.
fn the_scratch_guard_names_one_slot(r: &Reference, test: &str) {
    use cryptoki::object::Attribute as A;
    let Some(module) = suite_var(r.module_var, r.require_var, test) else { return };
    let w = Workdir::new(test);
    std::fs::write(w.dir.join("so-pin"), "5678\n").unwrap();
    let (pin, so) = (w.dir.join("pin"), w.dir.join("so-pin"));
    let token = |name: &str, extra: &str| {
        format!("[tokens.{name}]\nmodule = \"{module}\"\ntokenLabel = \"kmtest\"\n{extra}\n\n")
    };
    let yk = |id: &str| {
        format!(
            "provider = \"ykcs11\"\npinFile = \"{}\"\nsoCredentialFile = \"{}\"\nprobe = {{ scratchId = \"{id}\" }}",
            pin.display(),
            so.display()
        )
    };
    w.write_config(
        &[
            token("no-slot", &format!("provider = \"ykcs11\"\npinFile = \"{}\"", pin.display())),
            token(
                "no-admin",
                &format!("provider = \"ykcs11\"\npinFile = \"{}\"\nprobe = {{ scratchId = \"05\" }}", pin.display()),
            ),
            token("user-slot", &format!("pinFile = \"{}\"\nprobe = {{ scratchId = \"05\" }}", pin.display())),
            token("no-pin", "probe = { scratch = true }"),
            token("empty", &yk("05")),
            token("taken", &yk("06")),
            token("key-only", &yk("16")),
            token("old-mark", &yk("17")),
            token("placeholder", &yk("18")),
        ]
        .concat(),
    );
    // What each probe said, in order: the snapshot of the test.
    let mut said = String::new();
    let mut refused = |name: &str| {
        let o = w.run(&["probe", "--token", name, "--write-probes", "--rsa-max-bits", "4096"]);
        assert_eq!(code(&o), 17, "{name}: {}", stderr(&o));
        let _ = write!(said, "{name}:\n{}", stderr(&o));
    };
    for name in ["no-slot", "no-admin", "user-slot", "no-pin"] {
        refused(name);
    }

    // The fixture puts a real certificate in slot 06, ykcs11's placeholder in slot 95 (CKA_ID
    // 18), a key with no certificate in slot 93 (CKA_ID 16), and in slot 94 (CKA_ID 17) the
    // fixed certificate that the probe once used as its mark. That certificate is not over any
    // key in the slot.
    let fixture = |name: &str| {
        let pem = std::fs::read_to_string(format!("{}/../ykcs11/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR")));
        x509_cert::der::pem::decode_vec(pem.unwrap().as_bytes()).unwrap().1
    };
    let slot = fixture("slot.pem");
    let probes = include_bytes!("../fixtures/import/certificate.der").to_vec();
    let s = open_session(&module, "kmtest", "1234");
    let key = [A::Token(true), A::ValueLen(32.into()), A::Id(vec![0x16])];
    s.generate_key(&cryptoki::mechanism::Mechanism::AesKeyGen, &key).unwrap();
    for (der, id) in [(slot.clone(), 0x06), (probes.clone(), 0x17), (fixture("placeholder95.pem"), 0x18)] {
        let cert = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(&der).unwrap();
        let subject = x509_cert::der::Encode::to_der(cert.tbs_certificate().subject()).unwrap();
        s.create_object(&[
            cryptoki::object::Attribute::Class(cryptoki::object::ObjectClass::CERTIFICATE),
            cryptoki::object::Attribute::CertificateType(cryptoki::object::CertificateType::X_509),
            cryptoki::object::Attribute::Token(true),
            cryptoki::object::Attribute::Id(vec![id]),
            cryptoki::object::Attribute::Subject(subject),
            cryptoki::object::Attribute::Value(der),
        ])
        .unwrap();
    }
    drop(s);
    for name in ["taken", "key-only", "old-mark", "placeholder"] {
        refused(name);
    }
    // The slot was never overwritten: it holds its one certificate, as before, so a probe that
    // cleared the slot and then refused fails here whatever its exit code.
    let s = open_session(&module, "kmtest", "1234");
    let held: Vec<Vec<u8>> = s
        .find_objects(&[cryptoki::object::Attribute::Id(vec![0x06])])
        .unwrap()
        .into_iter()
        .map(|h| match &s.get_attributes(h, &[cryptoki::object::AttributeType::Value]).unwrap()[..] {
            [cryptoki::object::Attribute::Value(v)] => v.clone(),
            other => panic!("slot 06: {other:?}"),
        })
        .collect();
    assert_eq!(held, [slot], "slot 06 was changed by a refused probe");
    drop(s);
    a_mark_vouches_for_its_key(&w, &module, &mut said);
    assert_said!(test, said);
}

/// Runs two write probes on the empty slot 05 of [`the_scratch_guard_names_one_slot`], and then
/// puts another key into the slot. What the probes said goes to `said`.
fn a_mark_vouches_for_its_key(w: &Workdir, module: &str, said: &mut String) {
    use cryptoki::object::Attribute as A;
    // Two write probes run on one slot. These modules destroy what the probe makes, so the
    // second probe finds only what the first one left there, its key and its mark, and the guard
    // accepts the slot. `assert_profile_conforms` runs only one probe, because tpm2-pkcs11 cannot
    // destroy everything that it makes.
    for _ in 0..2 {
        let o = w.run(&["probe", "--token", "empty", "--write-probes", "--rsa-max-bits", "4096"]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let _ = write!(said, "empty:\n{}", stderr(&o));
    }
    // Each run leaves its slot marked as the probe's slot: a certificate over the slot's own
    // key, or over the probe's own P-256 test key where the SO generates no key (SoftHSM,
    // kryoptic).
    let session = open_session(module, "kmtest", "1234");
    // This closure returns the CKA_VALUE of each object of `class` in slot 05, sorted. The values
    // are sorted because C_FindObjects returns objects in no fixed order: SoftHSM on Linux
    // returned the same three certificates in a different order before and after a refused run.
    let in_slot = |s: &TestSession, class| {
        let mut values = s
            .find_objects(&[A::Class(class), A::Id(vec![0x05])])
            .unwrap()
            .into_iter()
            .map(|h| match &s.get_attributes(h, &[cryptoki::object::AttributeType::Value]).unwrap()[..] {
                [A::Value(v)] => v.clone(),
                other => panic!("slot 05: {other:?}"),
            })
            .collect::<Vec<_>>();
        values.sort();
        values
    };
    let public = |s: &TestSession| {
        let keys = s.find_objects(&[A::Class(cryptoki::object::ObjectClass::PUBLIC_KEY), A::Id(vec![0x05])]).unwrap();
        keys.first().map(|h| match &s.get_attributes(*h, &[cryptoki::object::AttributeType::EcPoint]).unwrap()[..] {
            [A::EcPoint(p)] => cakeys_core::id::Curve::P256.spki_from_point(p).unwrap(),
            other => panic!("slot 05: {other:?}"),
        })
    };
    let certs = in_slot(&session, cryptoki::object::ObjectClass::CERTIFICATE);
    let own = include_bytes!("../fixtures/import/certificate.der");
    let spki = public(&session).unwrap_or_else(|| cakeys_core::id::cert_spki(own).unwrap());
    assert!(
        certs.iter().any(|c| cakeys_core::id::cert_spki(c).is_ok_and(|k| k == spki)),
        "slot 05 was left without a mark over its key: {} certificates",
        certs.len()
    );
    // The test puts another key into the marked slot without a certificate, as
    // `ykman piv keys generate` does. The mark is now over a key that is no longer in the slot,
    // so the guard refuses the slot and leaves it unchanged.
    for class in [cryptoki::object::ObjectClass::PUBLIC_KEY, cryptoki::object::ObjectClass::PRIVATE_KEY] {
        for h in session.find_objects(&[A::Class(class), A::Id(vec![0x05])]).unwrap() {
            session.destroy_object(h).unwrap();
        }
    }
    let p256 = vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    session
        .generate_key_pair(
            &cryptoki::mechanism::Mechanism::EccKeyPairGen,
            &[A::Token(true), A::Id(vec![0x05]), A::EcParams(p256), A::Verify(true)],
            &[A::Token(true), A::Id(vec![0x05]), A::Private(true), A::Sensitive(true), A::Sign(true)],
        )
        .unwrap();
    let foreign = public(&session).unwrap();
    drop(session);
    let o = w.run(&["probe", "--token", "empty", "--write-probes", "--rsa-max-bits", "4096"]);
    // The probe is refused (17) before any write, and the slot is as it was, so the refusal
    // came from the guard and not from a failed write.
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    let session = open_session(module, "kmtest", "1234");
    assert_eq!(
        (public(&session), in_slot(&session, cryptoki::object::ObjectClass::CERTIFICATE)),
        (Some(foreign), certs),
        "a refused probe changed slot 05"
    );
}

#[test]
fn softhsm_the_scratch_guard_names_one_slot() {
    the_scratch_guard_names_one_slot(&SOFTHSM, "softhsm-scratch-slot");
}

#[test]
fn kryoptic_the_scratch_guard_names_one_slot() {
    the_scratch_guard_names_one_slot(&KRYOPTIC, "kryoptic-scratch-slot");
}
