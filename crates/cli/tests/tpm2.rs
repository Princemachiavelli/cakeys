//! End-to-end core PKCS#11 and object-matrix tests against tpm2-pkcs11 on a software TPM
//! (nix/tpm2-test-env.sh). Store-based attestation tests live in `tests/tpm2_attest.rs`, and
//! vendor-mechanism (`CKM_TPM2_CERTIFY`) attestation tests live in `tests/tpm2_vendor.rs`.
//!
//! The tests need `CAKEYS_TPM_MODULE` (`libtpm2_pkcs11.so`), the `TPM2_PKCS11_*` environment from
//! the harness, a token `kmtest` with user PIN `1234`, and `tpm2_ptool` on PATH. The tests are
//! skipped when `CAKEYS_TPM_MODULE` is unset, unless `CAKEYS_TPM_REQUIRE=1`.

mod common;
mod object_matrix;
mod tpm2_support;

use common::*;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectClass};
use hmac::{Hmac, KeyInit, Mac};
use std::fmt::Write as _;
use tpm2_support::{HMAC_VALUE, env, labelled, swtpm_or_skip};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Works like `unwrap_octets`, but also accepts tpm2-pkcs11's P-521 encoding `04 85 <133 bytes>`
/// (see cakeys-tpm2-pkcs11). The oracle stays independent of cakeys because it builds the SPKI
/// itself.
fn unwrap_tpm2(v: &[u8]) -> Vec<u8> {
    match v {
        [0x04, n, rest @ ..] if *n >= 0x80 && rest.len() == *n as usize => rest.to_vec(),
        _ => unwrap_octets(v),
    }
}

#[test]
fn tpm2_provider_refuses_what_the_module_cannot_do() {
    let Some(e) = env("refusals") else { return };
    ptool(&["addkey", "--algorithm=aes256", "--key-label=refusal-aes"]);
    e.config(
        r#"
[objects.aes-gen]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes-gen]
object = "aes-gen"
attributes = { CKA_ENCRYPT = true }
tokens.tpm = { locator = { CKA_LABEL = "refusal-aes-gen" }, origin = "create" }

[objects.hmac-gen]
class = "CKO_SECRET_KEY"
keyType = "CKK_SHA256_HMAC"
valueLen = 32

[specs.hmac-gen]
object = "hmac-gen"
attributes = { CKA_SIGN = true }
tokens.tpm = { locator = { CKA_LABEL = "refusal-hmac-gen" }, origin = "create" }

[objects.ed]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC_EDWARDS"
curve = "edwards25519"

[specs.ed]
object = "ed"
attributes = { CKA_SIGN = true }
tokens.tpm = { locator = { CKA_LABEL = "refusal-ed" }, origin = "create" }

[objects.aes]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes-mac]
object = "aes"
attributes = { CKA_SIGN = true }
tokens.tpm = { locator = { CKA_LABEL = "refusal-aes" }, origin = "adopt" }

[objects.des3]
class = "CKO_SECRET_KEY"
keyType = "CKK_DES3"

[specs.des3]
object = "des3"
attributes = { CKA_ENCRYPT = true }
tokens.tpm = { locator = { CKA_LABEL = "refusal-des3" }, origin = "create" }
"#,
    );
    // A TPM has no Triple DES (TPM2 symmetric keys are AES), so neither the check value nor the
    // generation is possible. cakeys refuses the spec, based on the mechanisms that the module
    // lists, before anything is created.
    let o = e.run(&["create", "--spec", "des3", "--token", "tpm", "--no-update-lock"]);
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    note: create: 'des3' (spec 'des3') on token 'tpm': token 'tpm': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: token 'tpm' lacks CKM_DES3_ECB needed for mode 'commitment' of 'des3' (spec 'des3') on token 'tpm'
    "#);
    assert_eq!(labelled(&e.session(), "refusal-des3"), 0);
    // Secret-key generation is refused before it starts, with the provider's advice, and it
    // creates nothing.
    let mut said = String::new();
    for (spec, label) in [("aes-gen", "refusal-aes-gen"), ("hmac-gen", "refusal-hmac-gen")] {
        let o = e.run(&["create", "--spec", spec, "--token", "tpm", "--no-update-lock"]);
        assert_eq!(code(&o), 15, "{spec}");
        let _ = write!(said, "{spec}: {}", stderr(&o));
        assert_eq!(labelled(&e.session(), label), 0, "{spec}");
    }
    assert_said!(said, @r#"
    aes-gen: note: create: 'aes-gen' (spec 'aes-gen') on token 'tpm': token 'tpm': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: token 'tpm' lacks CKM_AES_KEY_GEN needed for mode 'commitment' of 'aes-gen' (spec 'aes-gen') on token 'tpm' (hint for tpm2-pkcs11: secret keys cannot be generated through tpm2-pkcs11; create them with `tpm2_ptool addkey` or `tpm2_ptool import` and adopt them (`lock`, never `cakeys create`))
    hmac-gen: note: create: 'hmac-gen' (spec 'hmac-gen') on token 'tpm': token 'tpm': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: token 'tpm' lacks CKM_SHA256_KEY_GEN needed for mode 'commitment' of 'hmac-gen' (spec 'hmac-gen') on token 'tpm' (hint for tpm2-pkcs11: secret keys cannot be generated through tpm2-pkcs11; create them with `tpm2_ptool addkey` or `tpm2_ptool import` and adopt them (`lock`, never `cakeys create`))
    "#);
    assert_eq!(e.code(&["create", "--spec", "ed", "--token", "tpm", "--no-update-lock"]), 15);
    // The module has no CKM_AES_CMAC, so a sign-only AES spec has no commitment on this token.
    assert_eq!(e.code(&["lock", "--spec", "aes-mac", "--token", "tpm", "--dry-run"]), 15);
}

#[test]
#[expect(clippy::format_push_string, reason = "the fixture TOML bodies are appended as += format!(...)")]
fn tpm2_generated_keys_match_der_oracle() {
    let Some(e) = env("generated") else { return };
    let kinds = [
        ("tpm-p256", "keyType = \"CKK_EC\"\ncurve = \"secp256r1\""),
        ("tpm-p384", "keyType = \"CKK_EC\"\ncurve = \"secp384r1\""),
        ("tpm-p521", "keyType = \"CKK_EC\"\ncurve = \"secp521r1\""),
        ("tpm-rsa2048", "keyType = \"CKK_RSA\"\nmodulusBits = 2048"),
        ("tpm-rsa3072", "keyType = \"CKK_RSA\"\nmodulusBits = 3072"),
    ];
    let mut body = String::new();
    for (k, ty) in kinds {
        // tpm2-pkcs11 1.10.1 cannot sign with its P-521 keys: C_SignInit parses the malformed
        // CKA_EC_POINT that the module itself wrote, and fails with CKR_HOST_MEMORY.
        let binding = if k == "tpm-p521" { ", binding = \"token-asserted\"" } else { "" };
        body += &format!(
            "[objects.{k}]\nclass = \"CKO_PRIVATE_KEY\"\n{ty}\n\n\
             [specs.{k}-gen]\nobject = \"{k}\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"create\"{binding} }}\n\n\
             [specs.{k}-pub]\nobject = \"{k}\"\n\
             tokens.tpm-anon = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"adopt\", publicOnly = true }}\n\n"
        );
    }
    e.config(&body);
    for (k, _) in kinds {
        let spec = format!("{k}-gen");
        let first = e.run(&["create", "--spec", &spec, "--token", "tpm", "--no-update-lock"]);
        assert_eq!(code(&first), 18, "{k}");
        assert_eq!(
            got_hash(&e.run(&["lock", "--spec", &spec, "--token", "tpm", "--dry-run"])),
            got_hash(&first),
            "{k}: no duplicate"
        );
        assert_eq!(e.code(&["lock", "--spec", &spec, "--token", "tpm"]), 22, "{k}");
        // Open a new session now, because tpm2-pkcs11 sessions do not see objects that were
        // created after the session was opened.
        assert_eq!(e.locked_id(k, "rfc7093m4"), sri(&oracle_spki_with(&e.session(), k, unwrap_tpm2)), "{k}");
        let binding = if k == "tpm-p521" { "token-asserted" } else { "pop-sign" };
        assert_eq!(e.lock()["realisations"][&spec]["tpm"]["binding"].as_str(), Some(binding), "{k}");
        let pubs = format!("{k}-pub");
        assert_eq!(e.code(&["lock", "--spec", &pubs, "--token", "tpm-anon"]), 22, "{k}");
    }
}

#[test]
fn tpm2_identity_failure_after_create_leaves_nothing() {
    let Some(e) = env("orphan") else { return };
    // The key is generated, and then the fault shim truncates its point when cakeys reads it.
    // cakeys gets no identity, so it removes what it made. The shim causes the failure with any
    // version of tpm2-pkcs11 (the trigger was tpm2-pkcs11's own malformed P-521 point).
    e.write_config(
        &(tpm2_tokens(&fault_shim(), &e.dir)
            + "[objects.p]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
               [specs.p]\nobject = \"p\"\nattributes = { CKA_SIGN = true }\n\
               tokens.tpm = { locator = { CKA_LABEL = \"orphan-p256\" }, origin = \"create\" }\n"),
    );
    let plan = e.dir.join("plan.toml");
    let rule = "fn = \"C_GetAttributeValue\"\nof_label = \"orphan-p256\"\nattribute = \"CKA_EC_POINT\"\ntruncate = 10";
    std::fs::write(&plan, format!("[[rule]]\n{rule}\n")).unwrap();
    let o = e.run_env(
        &["create", "--spec", "p", "--token", "tpm", "--no-update-lock"],
        &[("P11_FAULT_MODULE", std::path::Path::new(&e.module)), ("P11_FAULT_PLAN", &plan)],
    );
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    note: create: 'p' (spec 'p') on token 'tpm': token 'tpm': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    created 'p' (spec 'p') on token 'tpm'
    removed 2 object(s) just created for 'p' (spec 'p') on token 'tpm': its identity could not be established
    error: conflict: CKA_EC_POINT is not a P-256 point: crypto error
    "#);
    assert_eq!(labelled(&e.session(), "orphan-p256"), 0, "what the failed create made is still there");
}

/// tpm2-pkcs11's `C_DestroyObject` leaves private keys behind (the swtpm profile measured this:
/// `delete.CKO_PRIVATE_KEY = no`). `delete` refuses before it calls `C_DestroyObject`
/// (`delete-refused`, 15) and names the profile row, and the key and the lock stay. A dry run gives
/// the same result.
#[test]
fn tpm2_delete_is_refused_where_the_module_keeps_keys() {
    let Some(e) = env("delete-refused") else { return };
    e.config(
        "[objects.p]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.p]\nobject = \"p\"\nattributes = { CKA_SIGN = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"kept-p256\" }, origin = \"create\" }\n",
    );
    assert_eq!(e.code(&["create", "--spec", "p", "--token", "tpm"]), 22);
    let before = std::fs::read(e.dir.join("keys.lock")).unwrap();
    let mut said = String::new();
    for dry in [true, false] {
        let args = if dry {
            vec!["delete", "--spec", "p", "--token", "tpm", "--dry-run"]
        } else {
            vec!["delete", "--spec", "p", "--token", "tpm"]
        };
        let o = e.run(&args);
        assert_eq!(code(&o), 15, "{}", stderr(&o));
        let _ = write!(said, "dry run {dry}: {}", stderr(&o));
    }
    assert_said!(said, @r#"
    dry run true: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: 'p' (spec 'p') on token 'tpm': token 'tpm' does not remove a CKO_PRIVATE_KEY when asked (tpm2-pkcs11/1.10+swtpm says delete.CKO_PRIVATE_KEY = no: C_DestroyObject leaves 4 of 6 behind); remove it with the module's own tools, then `cakeys delete` finds it absent
    dry run false: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: 'p' (spec 'p') on token 'tpm': token 'tpm' does not remove a CKO_PRIVATE_KEY when asked (tpm2-pkcs11/1.10+swtpm says delete.CKO_PRIVATE_KEY = no: C_DestroyObject leaves 4 of 6 behind); remove it with the module's own tools, then `cakeys delete` finds it absent
    "#);
    assert_eq!(std::fs::read(e.dir.join("keys.lock")).unwrap(), before, "the lock is kept");
    assert!(labelled(&e.session(), "kept-p256") > 0, "the key is there");
}

/// `pop-ecdh` on tpm2-pkcs11. The module derives, but cannot compute a MAC with a sealed derived
/// secret (its `C_SignInit` requires a `CKA_ALLOWED_MECHANISMS` that the derived object lacks), so
/// the committed profile says `derive.sealed = false`, and the proof compares an extractable
/// derived secret instead. Without that row, every ECDH proof on this token would fail.
#[test]
fn tpm2_proves_possession_by_deriving() {
    let Some(e) = env("ecdh") else { return };
    e.config(
        "[objects.p]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.p]\nobject = \"p\"\nattributes = { CKA_DERIVE = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"ecdh-p256\" }, origin = \"create\", binding = \"pop-ecdh\" }\n",
    );
    let o = e.run(&["create", "--spec", "p", "--token", "tpm"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!(e.lock()["realisations"]["p"]["tpm"]["binding"].as_str(), Some("pop-ecdh"));
    let o = e.run(&["check", "--spec", "p", "--token", "tpm"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

/// The rfc7093m4 IDs of the import fixtures (test-only keys), computed with openssl.
const IMPORT_P256: &str = "sha256-0ymh9vfz8P3lnbdlAXskvxwoDAfUJNEIbsv0KEupcSg=";
const IMPORT_RSA2048: &str = "sha256-kRE6YzH4EXmqqAKhbLhb0z6/57mcGvHKrm4F4omLIn4=";
const HMAC384_VALUE: &[u8; 48] = b"key-management hmac-sha384 test vector, 48 bytes";

#[test]
fn tpm2_imported_keys_match_openssl_and_host_hmac() {
    let Some(e) = env("imported") else { return };
    if !hmac_types_fixed("CAKEYS_TPM_REQUIRE") {
        return;
    }
    ptool(&["import", "--algorithm=ecc", &format!("--privkey={FIXTURES}/tpm-import-p256.pem"), "--key-label=imp-p256"]);
    ptool(&[
        "import",
        "--algorithm=rsa",
        &format!("--privkey={FIXTURES}/tpm-import-rsa2048.pem"),
        "--key-label=imp-rsa",
    ]);
    let hmac_file = e.dir.join("hmac.bin");
    std::fs::write(&hmac_file, HMAC_VALUE).unwrap();
    ptool(&[
        "import",
        "--algorithm=hmac:sha256",
        &format!("--privkey={}", hmac_file.display()),
        "--key-label=imp-hmac",
    ]);
    let hmac384_file = e.dir.join("hmac384.bin");
    std::fs::write(&hmac384_file, HMAC384_VALUE).unwrap();
    ptool(&[
        "import",
        "--algorithm=hmac:sha384",
        &format!("--privkey={}", hmac384_file.display()),
        "--key-label=imp-hmac384",
    ]);
    e.config(
        r#"
[objects.p256]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.p256]
object = "p256"
attributes = { CKA_SIGN = true }
tokens.tpm = { locator = { CKA_LABEL = "imp-p256" }, origin = "adopt" }

[objects.rsa]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_RSA"
modulusBits = 2048

[specs.rsa]
object = "rsa"
tokens.tpm-anon = { locator = { CKA_LABEL = "imp-rsa" }, origin = "adopt", publicOnly = true }

[objects.hmac]
class = "CKO_SECRET_KEY"
keyType = "CKK_SHA256_HMAC"
valueLen = 32

# tpm2_ptool marks imported keys CKA_EXTRACTABLE = true; commitment (CKA_SIGN) is preferred.
[specs.hmac]
object = "hmac"
attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }
tokens.tpm = { locator = { CKA_LABEL = "imp-hmac" }, origin = "adopt" }

[objects.hmac384]
class = "CKO_SECRET_KEY"
keyType = "CKK_SHA384_HMAC"
valueLen = 48

[specs.hmac384]
object = "hmac384"
attributes = { CKA_SIGN = true }
tokens.tpm = { locator = { CKA_LABEL = "imp-hmac384" }, origin = "adopt" }
"#,
    );
    for (spec, token) in [("p256", "tpm"), ("rsa", "tpm-anon"), ("hmac", "tpm"), ("hmac384", "tpm")] {
        assert_eq!(e.code(&["lock", "--spec", spec, "--token", token]), 22, "{spec}");
    }
    assert_eq!(e.locked_id("p256", "rfc7093m4"), IMPORT_P256);
    assert_eq!(e.locked_id("rsa", "rfc7093m4"), IMPORT_RSA2048);
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(HMAC_VALUE).unwrap();
    mac.update(b"key-management/v1/commitment/CKK_SHA256_HMAC/256");
    assert_eq!(e.locked_id("hmac", "commitment"), sri(&mac.finalize().into_bytes()));
    // An HMAC-SHA384 key's commitment uses HMAC-SHA384, because the TPM binds the key to its hash.
    let mut mac = <Hmac<sha2::Sha384> as KeyInit>::new_from_slice(HMAC384_VALUE).unwrap();
    mac.update(b"key-management/v1/commitment/CKK_SHA384_HMAC/384");
    assert_eq!(e.locked_id("hmac384", "commitment"), sri(&mac.finalize().into_bytes()));
}

#[test]
fn tpm2_aes_key_is_identified_by_its_kcv() {
    let Some(e) = env("aes") else { return };
    // tpm2-pkcs11 cannot import AES keys, so the oracle here is a consistency check: the test
    // encrypts the same block through a separate session. The independent AES oracle runs on
    // SoftHSM.
    ptool(&["addkey", "--algorithm=aes256", "--key-label=kcv-aes"]);
    e.config(
        "[objects.aes]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
         [specs.aes]\nobject = \"aes\"\nattributes = { CKA_ENCRYPT = true, CKA_SENSITIVE = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"kcv-aes\" }, origin = \"adopt\" }\n",
    );
    let r = ["lock", "--spec", "aes", "--token", "tpm", "--dry-run"];
    let first = e.run(&r);
    assert_eq!(code(&first), 18);
    assert_eq!(got_hash(&e.run(&r)), got_hash(&first));
    assert_eq!(e.code(&recording(&r)), 22);
    assert_eq!(e.code(&["check", "aes.id.kcv-ecb"]), 0);

    let s = e.session();
    let h =
        s.find_objects(&[Attribute::Class(ObjectClass::SECRET_KEY), Attribute::Label(b"kcv-aes".to_vec())]).unwrap()[0];
    let block = &<sha2::Sha256 as sha2::Digest>::digest(b"key-management/v1/kcv-ecb/CKK_AES/256")[..16];
    let kcv = s.encrypt(&Mechanism::AesEcb, h, block).unwrap();
    assert_eq!(e.locked_id("aes", "kcv-ecb"), sri(&kcv));
}

/// tpm2-pkcs11 holds a data object only as a private object (it seals `CKA_VALUE`, and
/// `CKA_PRIVATE = false` gives `CKR_ATTRIBUTE_VALUE_INVALID` \[src\]). So a data object on it can
/// be identified only through a spec that declares `CKA_PRIVATE = true`. The ID is `valuehash`, the
/// SHA-256 of the value, which cakeys reads after the login.
#[test]
fn tpm2_private_data_object_is_identified_by_its_value() {
    let Some(e) = env("private-data") else { return };
    let value = b"9d02c7e5a1f4b8367e0c2a95d1b4f863 a sealed application secret".to_vec();
    e.session()
        .create_object(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Label(b"tpm-data".to_vec()),
            Attribute::Value(value.clone()),
        ])
        .unwrap();
    e.config(
        "[objects.blob]\nclass = \"CKO_DATA\"\n\n\
         [specs.blob]\nobject = \"blob\"\nattributes = { CKA_PRIVATE = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"tpm-data\" }, origin = \"adopt\" }\n\n\
         [specs.blob-undeclared]\nobject = \"blob\"\n\
         tokens.tpm = { locator = { CKA_LABEL = \"tpm-data\" }, origin = \"adopt\" }\n",
    );
    // When the spec does not declare `CKA_PRIVATE = true`, the hash would let anyone test guesses
    // of the value offline, which nobody agreed to, so cakeys refuses the spec (15).
    let o = e.run(&["lock", "--spec", "blob-undeclared", "--token", "tpm"]);
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: data object is CKA_PRIVATE (Some(Private(true))): its value hash would let anyone with the lock guess the value offline; declare CKA_PRIVATE = true in the spec to identify it anyway, for a value nobody can guess (a random secret, never a password or PIN)
    "#);
    let o = e.run(&["lock", "--spec", "blob", "--token", "tpm"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!(e.locked_id("blob", "valuehash"), sri(&value));
    assert_eq!(e.code(&["check", "blob", "--spec", "blob"]), 0);
}

/// `pop-unwrap` (a transport key's proof, docs/CAMIGRATE.md D3). tpm2-pkcs11 never unwraps (its
/// profile says `unwraps = false`, and `C_UnwrapKey` returns `CKR_FUNCTION_NOT_SUPPORTED` on the
/// real TPM, tests/ftpm.rs), so an unwrap-only key is refused as unsupported (15) before it is
/// generated.
#[test]
fn unwrap_only_keys_are_refused_before_generation() {
    let Some(e) = env("unwrap") else { return };
    e.config(
        "[objects.u]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048\n\n\
         [specs.u]\nobject = \"u\"\nattributes = { CKA_UNWRAP = true, CKA_EXTRACTABLE = false }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"refusal-unwrap\" }, origin = \"create\", binding = \"pop-unwrap\" }\n",
    );
    let o = e.run(&["lock", "--spec", "u", "--token", "tpm", "--dry-run"]);
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: unsupported: token 'tpm' never unwraps (C_UnwrapKey; profile tpm2-pkcs11/1.10+swtpm), so binding = "pop-unwrap" cannot prove possession there: use pop-decrypt or pop-sign, or opt in with binding = "token-asserted"
    "#);
}

/// The object matrix (`tests/object_matrix/`) on tpm2-pkcs11, against the software TPM only. The
/// matrix makes hundreds of objects, and tpm2-pkcs11 cannot destroy some of them, so the matrix
/// must not run on a TPM that the platform depends on (docs/DEVELOPMENT.md, "Hardware rules"). The
/// store belongs to the test and is new, so the table is the same in every run.
#[test]
fn tpm2_object_matrix_is_the_committed_one() {
    let Some(e) = env("object-matrix") else { return };
    if !swtpm_or_skip("object-matrix", "the object matrix runs on the suite's swtpm only") {
        return;
    }
    object_matrix::check(&object_matrix::Target {
        name: "tpm2-pkcs11+swtpm",
        token: "tpm",
        tokens: &|dir| tpm2_tokens(&e.module, dir),
        session: &|| e.session(),
        batch: 8,
        dir: &e.dir,
        // tpm2-abrmd serialises access to the TPM, so more workers would not make the run faster.
        workers: 4,
    });
}
