//! Tests of the static gate (docs/CAPROBE.md). `validate` checks each spec's needs against its
//! token's capability profiles, which are resolved from keys.toml and the lock. The gate needs no
//! token, no module and no environment, so these tests run everywhere.

mod common;

use common::*;
use std::path::Path;
use std::process::Output;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn validate(config: &str) -> Output {
    Run::new(BIN, Path::new(&format!("{FIXTURES}/{config}"))).output(&["validate"])
}

/// The two static-gate cases of docs/CAPROBE.md are each refused (15), and the message names the
/// profile that decided: kryoptic asked to generate secp256k1 (`origin = "create"`), and a `kw`
/// commitment through p11-kit. Two refusals end the run with 20, and each one is listed with its
/// own code (it was 15). A token about which nothing is known is skipped with a note. A spec that
/// the profiles allow passes without a message: P-256 on kryoptic.
#[test]
fn a_profile_no_refuses_and_names_its_profile() {
    let out = validate("gate.toml");
    assert_eq!(code(&out), 20, "{}", stderr(&out));
    assert_said!(stderr(&out), @"
    note: validate: 'p256' (spec 'p256-kry') on token 'unknown': token 'unknown': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: templates, capability)
    note: validate: token 'fwd' (keys.toml's provider): module profile softhsm/2.7 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    note: validate: token 'kry' (keys.toml's provider): module profile kryoptic/1.5.5 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    exit 15: unsupported: 'aes' (spec 'aes-kw') on token 'fwd': token 'fwd' cannot do what mode 'commitment' needs (CKM_AES_KEY_WRAP: no — p11-kit/0.26: the RPC does not marshal these mechanisms [run])
    exit 15: unsupported: 'aes' (spec 'aes-kw') on token 'fwd': token 'fwd' computes none of its commitments (kw: no — p11-kit/0.26: the RPC does not marshal these mechanisms [run])
    exit 15: unsupported: 'k1' (spec 'k1-kry') on token 'kry': token 'kry' cannot generate it: no — kryoptic/1.5.5: generation refused: CKR_CURVE_NOT_SUPPORTED
    error: objects failed: 3 refusals by the static gate, each listed above with its exit code
    ");
}

/// When keys.toml names no provider, the module and token that the lock recorded select the
/// profiles. The token's observation resolves softhsm/2.7, whose rows allow every spec. A
/// generation that the profile does not record causes a note, never a refusal, and the gate asks
/// about generation only for a pair whose origin is `create` and whose object the lock does not
/// pin. The fixture's three `SoftHSM` realisations name three observations, so it is not known
/// which one is current. The gate then gives a note that names `lock`, and it skips the token.
/// With one observation, the stack resolves.
#[test]
fn the_lock_resolves_a_token_keys_toml_does_not_name() {
    let out = validate("keys.toml");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_said!(stderr(&out), @"
    note: validate: 'shared' (spec 'shared-nosign') on token 'softhsm': the realisations on token 'softhsm' were recorded with 3 different observations of its module and token (shared-nosign; shared-sign; signing-soft); `lock` them to record the current one, so its profile is known only when it opens (deferred: templates, capability)
    note: validate: 'shared' (spec 'shared-sign') on token 'softhsm': the realisations on token 'softhsm' were recorded with 3 different observations of its module and token (shared-nosign; shared-sign; signing-soft); `lock` them to record the current one, so its profile is known only when it opens (deferred: templates, capability)
    note: validate: 'signing-cert' (spec 'signing-cert') on token 'softhsm': the realisations on token 'softhsm' were recorded with 3 different observations of its module and token (shared-nosign; shared-sign; signing-soft); `lock` them to record the current one, so its profile is known only when it opens (deferred: templates, capability)
    note: validate: 'signing' (spec 'signing-soft') on token 'softhsm': the realisations on token 'softhsm' were recorded with 3 different observations of its module and token (shared-nosign; shared-sign; signing-soft); `lock` them to record the current one, so its profile is known only when it opens (deferred: templates, capability)
    ");

    let w = Workdir::new("validate-one-observation");
    // Add one object that the lock does not pin yet, so `create` would make it there. Its length
    // is beyond the lengths that the profile's probe generated, so its generation is not decided.
    let fresh = "\n[objects.fresh]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_GENERIC_SECRET\"\nvalueLen = 4096\n\n\
                 [specs.fresh]\nobject = \"fresh\"\nattributes = { CKA_SIGN = true }\n\
                 tokens.softhsm = { locator = { CKA_LABEL = \"fresh\" }, origin = \"create\" }\n";
    w.write_config(&(std::fs::read_to_string(format!("{FIXTURES}/keys.toml")).unwrap() + fresh));
    let mut lock: toml::Value =
        toml::from_str(&std::fs::read_to_string(format!("{FIXTURES}/keys.lock")).unwrap()).unwrap();
    for spec in ["shared-sign", "shared-nosign"] {
        lock["realisations"][spec]["softhsm"].as_table_mut().unwrap().remove("observation");
    }
    std::fs::write(w.dir.join("keys.lock"), toml::to_string(&lock).unwrap()).unwrap();
    let out = w.run(&["validate"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // The lock pins every other object, so `create` would make none of them, and the gate asks
    // about no other generation.
    assert_said!(stderr(&out), @"
    note: validate: 'fresh' (spec 'fresh') on token 'softhsm': generation not decided: unknown — module profile softhsm/2.7 probed 1, 16, 32, 64, 128, 256, 512, 1024 bytes only (deferred: capability)
    note: validate: 'fresh' (spec 'fresh') on token 'softhsm': commitments not decided (hmac-sha256: unknown — module profile softhsm/2.7 probed hmac-sha256 at 16, 32, 64 bytes only) (deferred: capability)
    ");
}

/// The gate decides a secret key to create by the lengths that the module profile recorded, in
/// bytes. AES at 32 bytes, Triple DES at the 24 bytes that its type fixes, and a generic secret
/// between two tried lengths all generate without a note. A generic secret longer than any tried
/// length is left undecided with a note, and never guessed.
#[test]
fn a_secret_key_to_create_is_decided_by_its_recorded_lengths() {
    let w = Workdir::new("validate-secret-lengths");
    let object = |name: &str, key_type: &str, len: Option<u32>| {
        let len = len.map_or(String::new(), |n| format!("valueLen = {n}\n"));
        format!("[objects.{name}]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"{key_type}\"\n{len}\n")
    };
    let spec = |name: &str, usage: &str| {
        format!(
            "[specs.{name}]\nobject = \"{name}\"\nattributes = {{ {usage} = true }}\n\
             tokens.soft = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"create\" }}\n\n"
        )
    };
    let text = [
        "[tokens.soft]\ntokenLabel = \"soft\"\nprovider = \"softhsm\"\n\n".to_owned(),
        object("aes", "CKK_AES", Some(32)),
        object("des3", "CKK_DES3", None),
        object("mac", "CKK_GENERIC_SECRET", Some(48)),
        object("huge", "CKK_GENERIC_SECRET", Some(4096)),
        object("short", "CKK_GENERIC_SECRET", Some(8)),
        spec("aes", "CKA_SIGN"),
        spec("des3", "CKA_ENCRYPT"),
        spec("mac", "CKA_SIGN"),
        spec("huge", "CKA_SIGN"),
        spec("short", "CKA_SIGN"),
    ]
    .concat();
    w.write_config(&text);
    let out = w.run(&["validate"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // SoftHSM computes the HMAC commitment at 32 and 64 bytes and refuses 16 bytes. 48 bytes lies
    // between two lengths that worked. 8 bytes lies below a refused length, so it is unknown, and
    // never a yes.
    assert_said!(stderr(&out), @"
    note: validate: 'huge' (spec 'huge') on token 'soft': generation not decided: unknown — module profile softhsm/2.7 probed 1, 16, 32, 64, 128, 256, 512, 1024 bytes only (deferred: capability)
    note: validate: 'huge' (spec 'huge') on token 'soft': commitments not decided (hmac-sha256: unknown — module profile softhsm/2.7 probed hmac-sha256 at 16, 32, 64 bytes only) (deferred: capability)
    note: validate: 'short' (spec 'short') on token 'soft': commitments not decided (hmac-sha256: unknown — module profile softhsm/2.7 probed hmac-sha256 at 16, 32, 64 bytes only) (deferred: capability)
    note: validate: token 'soft' (keys.toml's provider): module profile softhsm/2.7 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    ");
}

/// This test checks what the gate refuses or leaves undecided from keys.toml alone. A hash-bound
/// HMAC key to create (PKCS#11 has no mechanism for it) and an attestation that the provider
/// cannot make are refused (15). A provider with no module profile (`generic`) leaves the
/// generation undecided, with a note. So does a family whose profiles need the module's version
/// to choose between them (`tpm2-pkcs11`, whose module no run has seen yet): one of its profiles
/// is used without its hardware rows, and there is no error. A layer that the stack already holds
/// (the binding layer) is not added twice. The gate never asks about generation for an adopted
/// key. A build whose cryptoki maps the SHA-2 HMAC key types wrongly refuses the HMAC key by its
/// type before any profile is asked.
#[test]
fn the_gate_refuses_what_it_can_decide_and_says_what_it_cannot() {
    let w = Workdir::new("validate-gate-cases");
    let token = |name: &str, extra: &str| format!("[tokens.{name}]\ntokenLabel = \"{name}\"\n{extra}\n\n");
    let spec = |name: &str, object: &str, token: &str, extra: &str| {
        let origin = if extra.contains("origin") { "" } else { ", origin = \"create\"" };
        format!(
            "[specs.{name}]\nobject = \"{object}\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.{token} = {{ locator = {{ CKA_LABEL = \"{name}\" }}{origin}{extra} }}\n\n"
        )
    };
    let ec = |name: &str| {
        format!("[objects.{name}]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n")
    };
    let text = [
        token("soft", "provider = \"softhsm\"\nprofiles = [\"cryptoki/0.12\"]"),
        token("gen", "provider = \"generic\""),
        token("yk", "provider = \"ykcs11\""),
        "[objects.aes]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n".to_owned(),
        "[objects.mac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA384_HMAC\"\nvalueLen = 48\n\n".to_owned(),
        ec("soft"),
        ec("gen"),
        ec("yk"),
        ec("yk-in"),
        spec("mac-soft", "mac", "soft", ""),
        spec("p-soft", "soft", "soft", ", attestation = true"),
        spec("p-gen", "gen", "gen", ""),
        spec("aes-yk", "aes", "yk", ", origin = \"adopt\", attestation = true"),
        // A key that ykcs11 would place under a label, whether created or imported. ykcs11 places
        // keys in PIV slots by CKA_ID alone (before, only `create` itself said so, with the token
        // open).
        spec("p-yk", "yk", "yk", ""),
        spec("in-yk", "yk-in", "yk", ", origin = \"import\""),
    ]
    .concat();
    // A build without the tpm2 feature (darwin) refuses a tpm2-pkcs11 token before the gate runs,
    // so the tpm2 case is in the config only where the provider is linked.
    let tpm = if cfg!(feature = "tpm2") {
        [token("tpm", "provider = \"tpm2-pkcs11\""), ec("tpm"), spec("p-tpm", "tpm", "tpm", "")].concat()
    } else {
        String::new()
    };
    w.write_config(&(text + &tpm));
    let out = w.run(&["validate"]);
    let err = stderr(&out);
    // Refusals with 15 and 17 give exit 20, and each refusal line starts with its own code.
    assert_eq!(code(&out), 20, "{err}");
    assert!(
        err.lines().any(|l| l.starts_with("exit 17: ")) && err.lines().any(|l| l.starts_with("exit 15: ")),
        "{err}"
    );
    // The build decides two of the lines: the tpm token is there only with the tpm2 feature, and a
    // cryptoki without the patches refuses the HMAC key by its type. Each has a snapshot of its own.
    let (build, rest): (Vec<&str>, Vec<&str>) =
        err.lines().partition(|l| l.contains("token 'tpm'") || l.contains("'mac' (spec 'mac-soft')"));
    assert_said!(rest.join("\n"), @r#"
    note: validate: 'gen' (spec 'p-gen') on token 'gen': the profiles do not decide (CKM_EC_KEY_PAIR_GEN: unknown — no module profile selected) (deferred: capability)
    note: validate: 'gen' (spec 'p-gen') on token 'gen': generation not decided: unknown — no module profile selected (deferred: capability)
    note: validate: token 'gen' (keys.toml's provider): module profile (none) chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    note: validate: token 'soft' (keys.toml's provider): module profile softhsm/2.7 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    note: validate: token 'yk' (keys.toml's provider): module profile ykcs11/2.7 chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
    exit 15: unsupported: 'aes' (spec 'aes-yk') on token 'yk' opts into attestation, but provider 'ykcs11' attests only ["CKO_PRIVATE_KEY", "CKO_PUBLIC_KEY"]
    exit 15: unsupported: 'aes' (spec 'aes-yk') on token 'yk': token 'yk' cannot do what mode 'commitment' needs (CKM_AES_CMAC: no — ykcs11/2.7: not advertised)
    exit 17: invalid: 'yk-in' (spec 'in-yk') on token 'yk': provider 'ykcs11': ykcs11 ignores CKA_LABEL when generating and fixes each slot's labels; locate a key to create by CKA_ID alone (01-04: slots 9a/9c/9d/9e, 05-18: retired slots 82-95)
    exit 15: unsupported: 'soft' (spec 'p-soft') on token 'soft' opts into attestation, but provider 'softhsm' attests nothing on this module
    exit 17: invalid: 'yk' (spec 'p-yk') on token 'yk': provider 'ykcs11': ykcs11 ignores CKA_LABEL when generating and fixes each slot's labels; locate a key to create by CKA_ID alone (01-04: slots 9a/9c/9d/9e, 05-18: retired slots 82-95)
    error: objects failed: 6 refusals by the static gate, each listed above with its exit code
    "#);
    let tpm = build.iter().filter(|l| l.contains("token 'tpm'")).copied().collect::<Vec<_>>().join("\n");
    let mac = build.iter().filter(|l| l.contains("'mac'")).copied().collect::<Vec<_>>().join("\n");
    if cfg!(feature = "tpm2") {
        assert_said!(tpm, @"
        note: validate: 'tpm' (spec 'p-tpm') on token 'tpm': generation not decided: unknown — module profile tpm2-pkcs11/1.10+amd-ftpm records no CKK_EC generation (deferred: capability)
        note: validate: token 'tpm' (keys.toml's provider): module profile tpm2-pkcs11/1.10+amd-ftpm chosen by provider alone: no module recorded yet, so neither its version nor its hardware is checked
        note: validate: token 'tpm' (keys.toml's provider): module profiles tpm2-pkcs11/1.10+amd-ftpm, tpm2-pkcs11/1.10+swtpm fit equally and the hardware is not known here: using tpm2-pkcs11/1.10+amd-ftpm's module rows, its measured rows are not used (unknown); name the hardware in tokens.<token>.profiles, or the pair in tokens.<token>.moduleProfile
        ");
    } else {
        assert_eq!(tpm, "");
    }
    if cakeys_pkcs11::binding::patched() {
        assert_said!(mac, @"
        note: validate: 'mac' (spec 'mac-soft') on token 'soft': generation not decided: unknown — module profile softhsm/2.7 records no CKK_SHA384_HMAC generation (deferred: capability)
        exit 15: unsupported: 'mac' (spec 'mac-soft') on token 'soft': token 'soft' cannot do what mode 'commitment' needs (CKM_SHA384_KEY_GEN: no — softhsm/2.7: not advertised)
        ");
    } else {
        assert!(mac.contains("CKK_SHA384_HMAC: this build's cryptoki maps it to CKK_SHA256_HMAC"), "{mac}");
    }
}

/// For a token whose provider is known only when the token opens (no `provider`, and nothing in the
/// lock, for example a ykcs11 module), the provider's rules are still asked. `validate` and
/// `create --dry-run` defer each rule by name (where a key may go, the module's own generation, the
/// templates, and what the token can do), and they never pass the rules without a message. The run
/// that opens the token decides the rules. For a pair that the run would refuse (ykcs11: a key
/// under a label, 17), the run differs from the dry run only by a rule that the dry run named.
/// `create --dry-run` also opens the token. A token that does not open is unavailable (16), as it
/// is for the run, and the dry run still prints its rows.
#[test]
fn a_provider_known_only_at_open_defers_its_rules_by_name() {
    let w = Workdir::new("validate-unresolved-provider");
    w.write_config(
        "[tokens.yk]\nmodule = \"/nonexistent/libykcs11.so\"\ntokenLabel = \"YubiKey PIV\"\n\n\
         [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
         tokens.yk = { locator = { CKA_LABEL = \"under-a-label\" }, origin = \"create\" }\n",
    );
    let out = w.run(&["validate"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_said!(stderr(&out), @"note: validate: 'k' (spec 's') on token 'yk': token 'yk': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)");

    let out = w.run(&["create", "--dry-run"]);
    assert_eq!(code(&out), 16, "{}", stderr(&out));
    assert_eq!(code(&w.run(&["create"])), 16, "the run, the same");
    let rows = state::rows(&out);
    let rules: Vec<&str> = rows[0].deferred.iter().map(|d| d.rule.as_str()).collect();
    assert_eq!(rules, ["placement", "own-generation", "templates", "capability"], "{rows:?}");
}
