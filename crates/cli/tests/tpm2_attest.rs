//! Store-based TPM2 attestation tests (`tpm-certify`) against tpm2-pkcs11 on a software TPM
//! (nix/tpm2-test-env.sh).

mod common;
mod tpm2_support;

use common::*;
use cryptoki::object::{Attribute, ObjectClass};
use hmac::{Hmac, KeyInit, Mac};
use std::fmt::Write as _;
use std::process::Command;
use tpm2_support::{HMAC_VALUE, env, persistent_handles, swtpm_or_skip, tpm2_tool};

/// The `tpm-certify` commitment (docs/DESIGN.md §3.7): a native `TPM2_Certify` over the object's
/// Name, which the host verifies against a provisioned AK and compares with the material that
/// `rfc7093m4` names. The test provisions persistent objects (the AK, and a key at another AK
/// handle), so it runs only on the suite's swtpm.
#[test]
fn tpm2_keys_attest_their_tpm_residence() {
    let Some(e) = env("attest") else { return };
    if !swtpm_or_skip("attest", "it makes persistent TPM objects, on the suite's swtpm only") {
        return;
    }
    // A generated EC key (in the style of the 9a slot) is attested on the TPM after the AK is
    // provisioned.
    e.config(
        "[objects.p256]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.p256]\nobject = \"p256\"\nattributes = { CKA_SIGN = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"attest-p256\" }, origin = \"create\", attestation = true }\n",
    );
    let r = ["lock", "--spec", "p256", "--token", "tpm", "--dry-run"];
    let first = e.run(&["create", "--spec", "p256", "--token", "tpm", "--no-update-lock"]);
    assert_eq!(code(&first), 18, "first use: got the ID, the lock is written by review");
    let got: serde_json::Value =
        serde_json::from_str(&stdout(&e.run(&["resolve", "--spec", "p256", "--token", "tpm"]))).unwrap();
    let ids = got["ids"].as_object().unwrap();
    assert_eq!(ids.len(), 1, "only the portable rfc7093m4 is an object ID: {ids:?}");
    assert!(got["attestation"]["id"].as_str().unwrap().starts_with("sha256-"));
    assert_eq!(e.code(&recording(&r)), 22);
    // In the lock, the attestation is stored on the realisation (per device), and the portable ID
    // is stored on the object. The realisation pins the AK (`root`) next to its attestation ID.
    assert!(e.lock()["objects"]["p256"]["ids"].get("tpm-certify").is_none());
    let real = &e.lock()["realisations"]["p256"]["tpm"];
    assert_eq!(real["schemes"].as_array().unwrap().len(), 1);
    let att = e.locked_attestation("p256", "tpm");
    assert_eq!(att["kind"].as_str(), Some("tpm-certify"));
    assert!(att["root"].as_str().unwrap().starts_with("sha256-"));
    assert_ne!(att["id"].as_str(), Some(e.locked_id("p256", "rfc7093m4").as_str()));
    // A verification runs a new certify, with a new nonce and the same stable Name.
    assert_eq!(e.code(&["check", "--spec", "p256", "--token", "tpm"]), 0);
    assert_eq!(e.code(&["check", "p256.id.tpm-certify", "--token", "tpm"]), 0);
    // The AK is persistent at the default handle, so a second run reuses it, and the root does not
    // change.
    let again = e.run(&["resolve", "--spec", "p256", "--token", "tpm"]);
    let got: serde_json::Value = serde_json::from_str(&stdout(&again)).unwrap();
    assert_eq!(got["attestation"]["root"].as_str(), att["root"].as_str());

    // After the attestation is locked, a run that cannot attest is a scheme downgrade (14). Here,
    // no AK is at the configured handle. Reads never provision an AK, so the second verification
    // fails in the same way.
    let base = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    let alt = |handle: &str| {
        base.replacen(
            "tokenLabel = \"kmtest\"\n",
            &format!("tokenLabel = \"kmtest\"\noptions = {{ akHandle = \"{handle}\" }}\n"),
            1,
        )
    };
    std::fs::write(e.dir.join("keys.toml"), alt("0x81000017")).unwrap();
    let mut said = String::new();
    for _ in 0..2 {
        let o = e.run(&["check", "--spec", "p256", "--token", "tpm"]);
        assert_eq!(code(&o), 14, "{}", stderr(&o));
        said += &stderr(&o);
    }
    // A `check` of the attestation ID is a read, like a verification (docs/DESIGN.md §3.7). It
    // fails in the same way and leaves the TPM's persistent handles as they were, so the AK is
    // still missing.
    let before = persistent_handles();
    for _ in 0..2 {
        let o = e.run(&["check", "p256.id.tpm-certify", "--token", "tpm"]);
        assert_eq!(code(&o), 14, "{}", stderr(&o));
        said += &stderr(&o);
    }
    assert_said!(said);
    assert_eq!(persistent_handles(), before);
    assert!(!before.contains("0x81000017"), "{before}");
    // A key at the AK handle that is not a restricted signing key is never trusted as the AK (13),
    // because an unrestricted key could sign a forged attestation.
    let ctx = e.dir.join("storage.ctx");
    let ctx = ctx.to_str().unwrap();
    tpm2_tool("createprimary", &["-C", "o", "-G", "ecc", "-c", ctx]);
    tpm2_tool("evictcontrol", &["-C", "o", "-c", ctx, "0x81000018"]);
    std::fs::write(e.dir.join("keys.toml"), alt("0x81000018")).unwrap();
    let o = e.run(&r);
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: conflict: the object at akHandle 0x81000018 is not a cakeys Attestation Key (a restricted P-256 ECDSA-SHA256 signing key, fixedTPM, empty policy): an unrestricted key could sign forged attestations; free the handle or set tokens.<t>.options.akHandle to another
    "#);
    std::fs::write(e.dir.join("keys.toml"), &base).unwrap();

    // HMAC keys are attested too (TPM2_Certify covers any loaded object), together with the
    // `commitment` ID.
    if hmac_types_fixed("CAKEYS_TPM_REQUIRE") {
        let hmac_file = e.dir.join("hmac.bin");
        std::fs::write(&hmac_file, HMAC_VALUE).unwrap();
        ptool(&[
            "import",
            "--algorithm=hmac:sha256",
            &format!("--privkey={}", hmac_file.display()),
            "--key-label=attest-hmac",
        ]);
        e.config(
            "[objects.hmac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA256_HMAC\"\nvalueLen = 32\n\n\
             [specs.hmac]\nobject = \"hmac\"\nattributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n\
             tokens.tpm = { locator = { CKA_LABEL = \"attest-hmac\" }, origin = \"adopt\", attestation = true }\n",
        );
        assert_eq!(e.code(&["lock", "--spec", "hmac", "--token", "tpm"]), 22);
        assert!(e.lock()["objects"]["hmac"]["ids"].get("commitment").is_some());
        assert!(e.locked_attestation("hmac", "tpm")["id"].as_str().is_some());
        // A certified secret key that the TPM holds gets a fresh proof (`assurance = proof`), and
        // not only a commitment, which is a fingerprint that can be replayed.
        let got: serde_json::Value =
            serde_json::from_str(&stdout(&e.run(&["resolve", "--spec", "hmac", "--token", "tpm"]))).unwrap();
        assert_eq!(got["assurance"].as_str(), Some("proof"), "{got}");
    }
}

/// EK→AK activation. With `ekCertificate`, every attestation proves that the AK is in the TPM that
/// the certificate names: the host makes a credential for the EK, bound to the AK's Name, which
/// only that TPM can activate. The lock then pins the CA that the certificate verifies to, here a
/// test CA that `ekRoots` names, instead of the AK. cakeys refuses a CA that nothing names (13), a
/// certificate for a key other than the TPM's EK (13), and a change of anchor in either direction
/// (14): a lock made on first use, until its attestation is removed, and a locked activation that
/// is later lost. The RSA EK and the P-256 EK both activate.
#[test]
fn tpm2_attestation_activates_a_credential_to_the_certified_ek() {
    let Some(e) = env("activate") else { return };
    if !swtpm_or_skip("activate", "it makes persistent TPM objects, on the suite's swtpm only") {
        return;
    }
    let path = |name: &str| e.dir.join(name).to_str().unwrap().to_owned();
    test_ek_certificates(&e.dir);

    ptool(&["addkey", "--algorithm=ecc256", "--key-label=activate-a"]);
    let pin = format!("pinFile = \"{}\"", e.dir.join("pin").display());
    let config = |options: &str| {
        e.write_config(&format!(
            "[tokens.tpm]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\n{pin}\n{options}\n\n\
             [objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.a]\nobject = \"a\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"activate-a\" }}, origin = \"adopt\", attestation = true, binding = \"token-asserted\" }}\n",
            e.module,
        ));
    };
    let ek = |cert: &str, roots: &str| {
        config(&format!("options = {{ ekCertificate = \"{}\", ekRoots = \"{}\" }}", path(cert), path(roots)));
    };
    let said = std::cell::RefCell::new(String::new());
    let refused = |o: &std::process::Output, want: i32, case: &str| {
        assert_eq!(code(o), want, "{case}: {}", stderr(o));
        let _ = write!(said.borrow_mut(), "{case}: {}", stderr(o));
    };
    let lock = ["lock", "--spec", "a", "--token", "tpm"];
    let verify = ["check", "--spec", "a", "--token", "tpm"];

    // On first use, as before the EK certificate, the AK's own key is the anchor.
    config("");
    assert_eq!(e.code(&lock), 22);
    let first_use = e.locked_attestation("a", "tpm")["root"].clone();
    ek("ek-ecc.pem", "other-ca.pem");
    refused(&e.run(&lock), 13, "signed by no pinned root");
    // Anchoring that attestation at the manufacturer changes its anchor, which even `lock`
    // refuses (14). When the locked attestation is removed, by a reviewed edit of keys.lock, `lock`
    // records the new one (docs/DESIGN.md §3.7).
    ek("ek-ecc.pem", "ca.pem");
    refused(&e.run(&lock), 14, "attestation anchor");
    let mut edited = e.lock();
    edited["realisations"]["a"]["tpm"].as_table_mut().unwrap().remove("attestation").unwrap();
    e.write_lock(&edited);
    assert_eq!(e.code(&lock), 22);
    // The lock pins the test CA's key, which is the anchor that the EK certificate verified to.
    let ca_spki =
        Command::new("openssl").args(["pkey", "-in", &path("ca.key"), "-pubout", "-outform", "DER"]).output().unwrap();
    let att = e.locked_attestation("a", "tpm");
    assert_eq!(att["root"].as_str(), Some(cakeys_core::id::sri(&ca_spki.stdout).as_str()), "{att}");
    assert_ne!(att["root"], first_use);
    let handles = persistent_handles();
    assert_eq!(e.code(&verify), 0);
    assert_eq!(e.code(&["check", "a.id.tpm-certify", "--token", "tpm"]), 0);
    // The RSA EK, which the same CA certified, also activates, with the same anchor.
    ek("ek-rsa.pem", "ca.pem");
    assert_eq!(e.code(&verify), 0);
    // A certificate that the CA issued for a key that is not this TPM's EK is refused (13).
    ek("ek-stranger.pem", "ca.pem");
    refused(&e.run(&verify), 13, "the EK certificate names another key than this TPM's endorsement key");
    // Without an EK certificate (the swtpm keeps none in NV), the anchor is the AK on first use,
    // which differs from the locked anchor (14).
    config("");
    refused(&e.run(&verify), 14, "anchor");
    assert_said!(said.take());
    // Activation leaves no persistent object behind, because the EK is created again and flushed
    // every time.
    assert_eq!(persistent_handles(), handles);
}

/// Checks the session salted to the EK on the wire. swtpm's log (level 20 via
/// `CAKEYS_SWTPM_LOG_LEVEL=20` in nix/test-tokens.sh and nix/tpm2-test-env.sh) holds every command
/// and response. With the EK certificate, neither the seal auth derived from
/// the PIN (an HMAC session never sends it) nor the unsealed wrapping key (64 ASCII hex characters,
/// encrypted in the response) crosses the transport. Without the certificate, cakeys uses password
/// sessions as before, and both values cross; this control run shows that the capture can see them.
/// The lockout counter stays 0, so no authorization of the salted session failed.
#[test]
fn tpm2_the_salted_session_keeps_the_token_secrets_off_the_wire() {
    let Some(e) = env("salted") else { return };
    if !swtpm_or_skip("salted", "it reads the suite's swtpm log, and makes the AK") {
        return;
    }
    test_ek_certificates(&e.dir);
    ptool(&["addkey", "--algorithm=ecc256", "--key-label=salted-a"]);
    let store = std::path::PathBuf::from(tpm2_store());
    let log = store.parent().unwrap().join("swtpm.log");
    let salt: Vec<u8> = rusqlite::Connection::open(store.join("tpm2_pkcs11.sqlite3"))
        .unwrap()
        .query_row("SELECT userauthsalt FROM sealobjects", [], |r| r.get(0))
        .unwrap();
    // tpm2-pkcs11's seal auth is the hex text of the first 16 bytes of SHA-256(PIN ‖ salt).
    let seal_auth = {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest([b"1234".as_slice(), &salt].concat());
        cakeys_core::hex::encode(&digest[..16]).into_bytes()
    };
    let path = |name: &str| e.dir.join(name).to_str().unwrap().to_owned();
    let config = |options: &str| {
        e.write_config(&format!(
            "[tokens.tpm]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\n{options}\n\n\
             [objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.a]\nobject = \"a\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"salted-a\" }}, origin = \"adopt\", attestation = true, binding = \"token-asserted\" }}\n",
            e.module,
            e.dir.join("pin").display(),
        ));
    };
    // Returns the bytes that crossed the transport during `run`, taken from every hex dump line
    // that swtpm logged.
    let wire = |run: &dyn Fn()| {
        let before = std::fs::metadata(&log).unwrap().len();
        run();
        let text = std::fs::read(&log).unwrap();
        let text = String::from_utf8_lossy(&text[usize::try_from(before).unwrap()..]).into_owned();
        let mut bytes = Vec::new();
        for line in text.lines() {
            let pairs: Vec<&str> = line.split_whitespace().collect();
            if !pairs.is_empty() && pairs.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
                bytes.extend(pairs.iter().map(|p| u8::from_str_radix(p, 16).unwrap()));
            }
        }
        assert!(!bytes.is_empty(), "swtpm logged no traffic: is its log level 20?");
        bytes
    };
    let resolve = || {
        let o = e.run(&["resolve", "--spec", "a", "--token", "tpm"]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
    };
    let has = |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    // Looks for a sequence of 64 ASCII hex digits, which is the form in which tpm2-pkcs11 seals
    // the wrapping key.
    let has_key_text = |bytes: &[u8]| bytes.windows(64).any(|w| w.iter().all(u8::is_ascii_hexdigit));

    config(&format!("options = {{ ekCertificate = \"{}\", ekRoots = \"{}\" }}", path("ek-ecc.pem"), path("ca.pem")));
    assert_eq!(e.code(&["lock", "--spec", "a", "--token", "tpm"]), 22);
    let salted = wire(&resolve);
    assert!(!has(&salted, &seal_auth), "the seal auth crossed the transport in the clear");
    assert!(!has_key_text(&salted), "the wrapping key crossed the transport in the clear");
    assert!(salted_session_started(&salted), "no TPM2_StartAuthSession salted to a loaded key");

    config("");
    let plain = wire(&resolve);
    assert!(has(&plain, &seal_auth), "the control: a password session sends the seal auth");
    assert!(has_key_text(&plain), "the control: an unencrypted unseal returns the wrapping key's text");

    let props = Command::new("tpm2_getcap").arg("properties-variable").output().unwrap();
    assert!(stdout(&props).contains("TPM2_PT_LOCKOUT_COUNTER: 0x0"), "{}", stdout(&props));
}

/// Returns whether `wire` holds a `TPM2_StartAuthSession` command salted to a loaded key: its
/// `tpmKey` is a transient object (0x80......, the EK) instead of `TPM_RH_NULL`, and its
/// `encryptedSalt` is not empty. An unsalted HMAC session would also keep the auth values off the
/// wire, but anyone who sees the nonces on the transport can compute its session key.
fn salted_session_started(wire: &[u8]) -> bool {
    let be16 = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    (0..wire.len().saturating_sub(22)).any(|i| {
        let w = &wire[i..];
        // TPM_ST_NO_SESSIONS, a size, TPM_CC_StartAuthSession, and a `tpmKey` that starts with
        // 0x80 (a transient object).
        if w[..2] != [0x80, 0x01] || w[6..10] != [0x00, 0x00, 0x01, 0x76] || w[10] != 0x80 {
            return false;
        }
        // tpmKey (4), bind (4), nonceCaller (TPM2B), then encryptedSalt (TPM2B).
        let nonce = be16(&w[18..]);
        w.get(20 + nonce..22 + nonce).is_some_and(|s| be16(s) > 0)
    })
}

/// Writes into `dir`, for [`tpm2_attestation_activates_a_credential_to_the_certified_ek`], two
/// test CAs (`ca.pem`, and `other-ca.pem`, which nothing trusts), and certificates from `ca` for
/// the swtpm's default P-256 and RSA EKs (`ek-ecc.pem`, `ek-rsa.pem`) and for a key that is not
/// an EK of this TPM (`ek-stranger.pem`).
fn test_ek_certificates(dir: &std::path::Path) {
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let openssl = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(out.status.success(), "openssl {args:?}: {}", stderr(&out));
    };
    std::fs::write(
        dir.join("ca.cnf"),
        "[req]\ndistinguished_name = dn\nx509_extensions = ca\nprompt = no\n[dn]\nCN = cakeys test\n\
         [ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign\n\
         subjectKeyIdentifier = hash\n\
         [ek]\nbasicConstraints = CA:FALSE\nkeyUsage = critical, keyEncipherment\n",
    )
    .unwrap();
    // The CA that `ekRoots` names, and a CA that nothing names.
    for ca in ["ca", "other-ca"] {
        openssl(&[
            "req",
            "-x509",
            "-config",
            &path("ca.cnf"),
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &path(&format!("{ca}.key")),
            "-out",
            &path(&format!("{ca}.pem")),
            "-subj",
            &format!("/CN=cakeys test {ca}"),
            "-days",
            "2",
        ]);
    }
    // Issues an EK certificate from `ca` for the public key in `public` (PEM).
    let issue = |public: &str, out: &str| {
        openssl(&[
            "x509",
            "-new",
            "-subj",
            "/CN=cakeys test EK",
            "-force_pubkey",
            &path(public),
            "-CA",
            &path("ca.pem"),
            "-CAkey",
            &path("ca.key"),
            "-days",
            "2",
            "-extfile",
            &path("ca.cnf"),
            "-extensions",
            "ek",
            "-out",
            &path(out),
        ]);
    };
    for alg in ["ecc", "rsa"] {
        tpm2_tool(
            "createek",
            &["-G", alg, "-c", &path(&format!("ek-{alg}.ctx")), "-u", &path(&format!("ek-{alg}.pub.pem")), "-f", "pem"],
        );
        issue(&format!("ek-{alg}.pub.pem"), &format!("ek-{alg}.pem"));
    }
    openssl(&["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", &path("stranger.key")]);
    openssl(&["pkey", "-in", &path("stranger.key"), "-pubout", "-out", &path("stranger.pub.pem")]);
    issue("stranger.pub.pem", "ek-stranger.pem");
}

/// The same material attested on two TPM tokens (docs/DESIGN.md §3.7). Each attestation belongs to
/// one device: the imported HMAC's Name differs for each import (because of a fresh seedValue), and
/// the qualified Name differs for each hierarchy. So each realisation pins its own attestation, and
/// the object links them through its one portable `commitment`. If the attestations were recorded
/// on the object, the second one would be a mismatch.
#[test]
fn tpm2_each_token_pins_its_own_attestation() {
    let Some(e) = env("attest-two") else { return };
    if !hmac_types_fixed("CAKEYS_TPM_REQUIRE") {
        return;
    }
    let store = tpm2_store();
    ptool_in(&store, &["addtoken", "--pid=1", "--label=kmtest2", "--sopin=5678", "--userpin=1234"]);
    let hmac_file = e.dir.join("hmac.bin");
    std::fs::write(&hmac_file, HMAC_VALUE).unwrap();
    for label in ["kmtest", "kmtest2"] {
        ptool_in(
            &store,
            &[
                "import",
                "--algorithm=hmac:sha256",
                &format!("--privkey={}", hmac_file.display()),
                "--key-label=two-hmac",
                &format!("--label={label}"),
                "--userpin=1234",
            ],
        );
    }
    let pin = e.dir.join("pin").display().to_string();
    e.config(&format!(
        "[tokens.tpm2]\nmodule = \"{}\"\ntokenLabel = \"kmtest2\"\npinFile = \"{pin}\"\n\n\
         [objects.hmac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA256_HMAC\"\nvalueLen = 32\n\n\
         [specs.hmac]\nobject = \"hmac\"\nattributes = {{ CKA_SIGN = true, CKA_EXTRACTABLE = true }}\n\
         tokens.tpm = {{ locator = {{ CKA_LABEL = \"two-hmac\" }}, origin = \"adopt\", attestation = true }}\n\
         tokens.tpm2 = {{ locator = {{ CKA_LABEL = \"two-hmac\" }}, origin = \"adopt\", attestation = true }}\n",
        e.module
    ));
    assert_eq!(e.code(&["lock", "--spec", "hmac", "--token", "tpm"]), 22);
    assert_eq!(e.code(&["lock", "--spec", "hmac", "--token", "tpm2"]), 22);
    let lock = e.lock();
    let ids = lock["objects"]["hmac"]["ids"].as_table().unwrap();
    assert_eq!(ids.keys().collect::<Vec<_>>(), ["commitment"], "{ids:?}");
    let (one, two) = (e.locked_attestation("hmac", "tpm"), e.locked_attestation("hmac", "tpm2"));
    assert_ne!(one["id"].as_str(), two["id"].as_str(), "two imports, two TPM objects, two attestations");
    assert_eq!(one["root"].as_str(), two["root"].as_str(), "one TPM, one AK");
    for t in ["tpm", "tpm2"] {
        assert_eq!(e.code(&["check", "--spec", "hmac", "--token", t]), 0);
    }
}

/// The user's portability requirement (docs/DESIGN.md §3.7): an attestation is provenance for one
/// device. A copy of the same material on a token that attests nothing (here `SoftHSM`) verifies
/// through the portable commitment alone, and the TPM realisation's attestation stays on that
/// realisation.
#[test]
fn tpm2_attested_material_travels_to_a_second_hsm() {
    let Some(e) = env("attest-travel") else { return };
    if !hmac_types_fixed("CAKEYS_TPM_REQUIRE") {
        return;
    }
    // The test needs SoftHSM next to the TPM, and SoftHSM is required when the TPM is required
    // (the harness's preCheck sets both).
    let Some(soft) = suite_var("CAKEYS_TEST_MODULE", "CAKEYS_TPM_REQUIRE", "attest-travel") else { return };
    let pin = e.dir.join("pin").display().to_string();
    // The same HMAC material is on the TPM (imported and attested) and on SoftHSM (planted, and
    // not attestable, because SoftHSM attests nothing).
    let hmac_file = e.dir.join("hmac.bin");
    std::fs::write(&hmac_file, HMAC_VALUE).unwrap();
    ptool(&[
        "import",
        "--algorithm=hmac:sha256",
        &format!("--privkey={}", hmac_file.display()),
        "--key-label=travel-hmac",
    ]);
    e.config(&format!(
        "[tokens.soft]\nmodule = \"{soft}\"\ntokenLabel = \"kmtest\"\npinFile = \"{pin}\"\n\n\
         [objects.hmac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA256_HMAC\"\nvalueLen = 32\n\n\
         [specs.hmac-tpm]\nobject = \"hmac\"\nattributes = {{ CKA_SIGN = true, CKA_EXTRACTABLE = true }}\n\
         tokens.tpm = {{ locator = {{ CKA_LABEL = \"travel-hmac\" }}, origin = \"adopt\", attestation = true }}\n\n\
         [specs.hmac-soft]\nobject = \"hmac\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.soft = {{ locator = {{ CKA_LABEL = \"travel-hmac\" }}, origin = \"adopt\" }}\n\n\
         [specs.hmac-attest-soft]\nobject = \"hmac\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.soft = {{ locator = {{ CKA_LABEL = \"travel-hmac\" }}, origin = \"adopt\", attestation = true }}\n",
    ));
    let soft_session = open_session(&soft, "kmtest", "1234");
    soft_session
        .create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::SHA256_HMAC),
            Attribute::Token(true),
            Attribute::Label(b"travel-hmac".to_vec()),
            Attribute::Value(HMAC_VALUE.to_vec()),
            Attribute::Sign(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
        ])
        .unwrap();
    // The portable identity is locked first, from the token without attestation. The TPM
    // realisation then joins the same object through the shared commitment scheme, and pins its
    // attestation.
    assert_eq!(e.code(&["lock", "--spec", "hmac-soft", "--token", "soft"]), 22);
    assert_eq!(e.code(&["lock", "--spec", "hmac-tpm", "--token", "tpm"]), 22);
    let lock = e.lock();
    let ids = lock["objects"]["hmac"]["ids"].as_table().unwrap();
    assert_eq!(ids.keys().collect::<Vec<_>>(), ["commitment"], "the portable ID only: {ids:?}");
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(HMAC_VALUE).unwrap();
    mac.update(b"key-management/v1/commitment/CKK_SHA256_HMAC/256");
    assert_eq!(e.locked_id("hmac", "commitment"), sri(&mac.finalize().into_bytes()));
    assert!(e.locked_attestation("hmac-tpm", "tpm")["id"].as_str().unwrap().starts_with("sha256-"));
    // The copy on the second HSM verifies through the commitment, and the TPM realisation verifies
    // through both the commitment and the attestation.
    assert_eq!(e.code(&["check", "--spec", "hmac-soft", "--token", "soft"]), 0);
    assert_eq!(e.code(&["check", "--spec", "hmac-tpm", "--token", "tpm"]), 0);
    // A request for attestation on a module that attests nothing is refused before any work (15).
    let o = e.run(&["lock", "--spec", "hmac-attest-soft", "--token", "soft", "--dry-run"]);
    assert_eq!(code(&o), 15);
    assert_said!(stderr(&o), @"error: unsupported: 'hmac' (spec 'hmac-attest-soft') on token 'soft' opts into attestation, but provider 'softhsm' attests nothing on this module");
}

/// Returns the value of attribute `ty` in the attrs of a tpm2-pkcs11 store row (YAML with explicit
/// tags, with one `? !!int "<type>"` / `: !!<tag> "<value>"` pair per attribute).
fn row_value(attrs: &str, ty: u64) -> String {
    let key = format!("? !!int \"{ty}\"\n");
    let at = attrs.find(&key).unwrap_or_else(|| panic!("no attribute {ty} in\n{attrs}")) + key.len();
    let value = &attrs[at..];
    let start = value.find('"').unwrap() + 1;
    value[start..start + value[start..].find('"').unwrap()].to_owned()
}

/// Rewrites the attrs of the private-key row whose `CKA_LABEL` is `label` in the test's store.
/// Another process (the module) reads the rewritten attrs.
fn edit_private_row(label: &str, edit: impl FnOnce(&str) -> String) {
    edit_private_row_in(&std::env::var("TPM2_PKCS11_STORE").unwrap(), label, edit);
}

/// Does what [`edit_private_row`] does, in the store in directory `store`.
fn edit_private_row_in(store: &str, label: &str, edit: impl FnOnce(&str) -> String) {
    let db = rusqlite::Connection::open(std::path::Path::new(store).join("tpm2_pkcs11.sqlite3")).unwrap();
    let hex = label.bytes().fold(String::new(), |hex, b| hex + &format!("{b:02x}"));
    let rows: Vec<(i64, String)> = db
        .prepare("SELECT id, CAST(attrs AS TEXT) FROM tobjects")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let (id, attrs) = rows
        .into_iter()
        .find(|(_, a)| a.contains("\"2399141891\"") && a.contains(&format!("? !!int \"3\"\n  : !!str \"{hex}\"")))
        .unwrap_or_else(|| panic!("no private-key row labelled {label}"));
    db.execute("UPDATE tobjects SET attrs = ?1 WHERE id = ?2", rusqlite::params![edit(&attrs), id]).unwrap();
}

/// The native attestation compares the module's view of a key with what the TPM certifies. A
/// store row that claims `CKA_EXTRACTABLE` where the TPM certified a key that never leaves it, or
/// a store row that carries another key's TPM blobs under its own public key, is a conflict (13).
/// A token whose primary is transient (`tpm2_ptool init --transient-parent`) has no persistent
/// parent to load the key under, so its attestation is unavailable (16).
#[test]
fn tpm2_attestation_refuses_a_store_that_disagrees() {
    let Some(e) = env("attest-store") else { return };
    for label in ["store-a", "store-b"] {
        ptool(&["addkey", "--algorithm=ecc256", &format!("--key-label={label}")]);
    }
    // The proof of possession would detect the swap first, so the spec uses `token-asserted`, and
    // the test checks only the attestation.
    e.config(
        "[objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.a]\nobject = \"a\"\nattributes = { CKA_SIGN = true }\n\
         tokens.tpm = { locator = { CKA_LABEL = \"store-a\" }, origin = \"adopt\", attestation = true, binding = \"token-asserted\" }\n",
    );
    let r = ["lock", "--spec", "a", "--token", "tpm", "--dry-run"];
    let o = e.run(&r);
    assert_eq!(code(&o), 18, "{}", stderr(&o));
    let said = std::cell::RefCell::new(String::new());
    let refused = |case: &str| {
        let o = e.run(&r);
        assert_eq!(code(&o), 13, "{}", stderr(&o));
        let _ = write!(said.borrow_mut(), "{case}: {}", stderr(&o));
    };

    // CKA_EXTRACTABLE (0x162) is true in the store, and the key in the TPM is fixedTPM.
    let mut original = String::new();
    edit_private_row("store-a", |attrs| {
        original = attrs.to_owned();
        attrs.replace("? !!int \"354\"\n  : !!bool \"false\"", "? !!int \"354\"\n  : !!bool \"true\"")
    });
    refused("the module does not report what the TPM holds");
    edit_private_row("store-a", |_| original.clone());
    assert_eq!(code(&e.run(&r)), 18);

    // store-b's blobs and auth (CKA_TPM2_OBJAUTH_ENC, _PUB_BLOB, _PRIV_BLOB) under store-a's
    // attributes: the module shows store-a's point, and the TPM loads and certifies store-b.
    let tpm_attrs = [0x8F00_0001_u64, 0x8F00_0002, 0x8F00_0003];
    let mut b_values = Vec::new();
    edit_private_row("store-b", |attrs| {
        b_values = tpm_attrs.iter().map(|t| row_value(attrs, *t)).collect();
        attrs.to_owned()
    });
    edit_private_row("store-a", |attrs| {
        tpm_attrs.iter().zip(&b_values).fold(attrs.to_owned(), |a, (t, b)| a.replace(&row_value(&a, *t), b))
    });
    refused("the TPM attests the public key");

    // An HMAC key's blobs under the EC key's attributes, so the TPM certifies a symmetric object.
    let hmac_file = e.dir.join("hmac.bin");
    std::fs::write(&hmac_file, HMAC_VALUE).unwrap();
    ptool(&[
        "import",
        "--algorithm=hmac:sha256",
        &format!("--privkey={}", hmac_file.display()),
        "--key-label=store-mac",
    ]);
    let mut mac_values = Vec::new();
    edit_private_row("store-mac", |attrs| {
        mac_values = tpm_attrs.iter().map(|t| row_value(attrs, *t)).collect();
        attrs.to_owned()
    });
    edit_private_row("store-a", |attrs| {
        tpm_attrs.iter().zip(&mac_values).fold(attrs.to_owned(), |a, (t, b)| a.replace(&row_value(&a, *t), b))
    });
    refused("the TPM object is a symmetric object, but the PKCS#11 object is an asymmetric key");
    assert_said!(said.take());

    // A second, transient primary, with a token of its own.
    let store = tpm2_store();
    for args in [
        &["init", "--transient-parent=tpm2-tools-default"][..],
        &["addtoken", "--pid=2", "--label=kmtrans", "--sopin=5678", "--userpin=1234"],
        &["addkey", "--algorithm=ecc256", "--label=kmtrans", "--userpin=1234", "--key-label=trans"],
    ] {
        ptool_in(&store, args);
    }
    e.write_config(&format!(
        "[tokens.trans]\nmodule = \"{}\"\ntokenLabel = \"kmtrans\"\npinFile = \"{}\"\n\n\
         [objects.t]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.t]\nobject = \"t\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.trans = {{ locator = {{ CKA_LABEL = \"trans\" }}, origin = \"adopt\", attestation = true }}\n",
        e.module,
        e.dir.join("pin").display()
    ));
    let o = e.run(&["lock", "--spec", "t", "--token", "trans", "--dry-run"]);
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: unavailable: tpm2-pkcs11 store: primary object: the token's primary is transient; attestation needs a persistent one (tpm2_ptool init default)
    "#);
}

/// A secret key's `tpm-certify` is bound to its material. The TPM computes the key's HMAC
/// commitment again with the same object that it certified, and the result must equal the
/// commitment that the module computed. A copy of the store (`tpm2Store`) whose row for the key
/// carries another HMAC key's TPM blobs makes cakeys certify that other key while the module
/// computes the commitment with the real key. cakeys refuses this (13), and never pins the other
/// key's attestation. An AES key has no HMAC commitment for the TPM to compute again, so
/// it is refused (15).
#[test]
fn tpm2_a_secret_keys_attestation_is_bound_to_its_material() {
    let Some(e) = env("attest-bound") else { return };
    if !hmac_types_fixed("CAKEYS_TPM_REQUIRE")
        || !swtpm_or_skip("attest-bound", "it makes persistent TPM objects, on the suite's swtpm only")
    {
        return;
    }
    for (label, value) in [("bound-a", &HMAC_VALUE[..]), ("bound-b", &b"another key-management hmac key!"[..])] {
        let file = e.dir.join(format!("{label}.bin"));
        std::fs::write(&file, value).unwrap();
        ptool(&[
            "import",
            "--algorithm=hmac:sha256",
            &format!("--privkey={}", file.display()),
            &format!("--key-label={label}"),
        ]);
    }
    ptool(&["addkey", "--algorithm=aes256", "--key-label=bound-aes"]);
    // In the copy, bound-a's row carries bound-b's TPM blobs and auth (CKA_TPM2_OBJAUTH_ENC,
    // _PUB_BLOB, _PRIV_BLOB). The module reads the original store.
    let copy = e.dir.join("copied-store");
    std::fs::create_dir_all(&copy).unwrap();
    let store = std::env::var("TPM2_PKCS11_STORE").unwrap();
    std::fs::copy(std::path::Path::new(&store).join("tpm2_pkcs11.sqlite3"), copy.join("tpm2_pkcs11.sqlite3")).unwrap();
    let copy = copy.to_str().unwrap();
    let tpm_attrs = [0x8F00_0001_u64, 0x8F00_0002, 0x8F00_0003];
    let mut b_values = Vec::new();
    edit_private_row_in(copy, "bound-b", |attrs| {
        b_values = tpm_attrs.iter().map(|t| row_value(attrs, *t)).collect();
        attrs.to_owned()
    });
    edit_private_row_in(copy, "bound-a", |attrs| {
        tpm_attrs.iter().zip(&b_values).fold(attrs.to_owned(), |a, (t, b)| a.replace(&row_value(&a, *t), b))
    });
    let config = |options: &str| {
        e.write_config(&format!(
            "[tokens.tpm]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\n{options}\n\n\
             [objects.mac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA256_HMAC\"\nvalueLen = 32\n\n\
             [specs.mac]\nobject = \"mac\"\nattributes = {{ CKA_SIGN = true, CKA_EXTRACTABLE = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"bound-a\" }}, origin = \"adopt\", attestation = true }}\n\n\
             [objects.aes]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
             [specs.aes]\nobject = \"aes\"\nattributes = {{ CKA_ENCRYPT = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"bound-aes\" }}, origin = \"adopt\", attestation = true }}\n",
            e.module,
            e.dir.join("pin").display()
        ));
    };
    let lock = |spec: &str| e.run(&["lock", "--spec", spec, "--token", "tpm", "--dry-run"]);
    // With the module's own store, the certified object computes the key's commitment again.
    config("");
    let o = lock("mac");
    assert_eq!(code(&o), 18, "{}", stderr(&o));
    // With the copy, cakeys certifies bound-b, while the module computes the commitment with
    // bound-a.
    config(&format!("options = {{ tpm2Store = \"{copy}\" }}"));
    let o = lock("mac");
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: conflict: the TPM object certified is another key: its HMAC commitment is not the one the key computes through PKCS#11
    "#);
    // An AES key has no HMAC commitment to bind its certify to.
    config("");
    let o = lock("aes");
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: unsupported: tpm-certify binds a secret key to the TPM object it certifies through the key's HMAC commitment (the commitment scheme: an HMAC or generic secret key with CKA_SIGN), which the TPM computes again with that object; this key computes none, so its attestation could name an object that is not it
    "#);
}

/// Every key type that tpm2-pkcs11 generates is attested with its own public area: P-384, P-521
/// and RSA are attested as P-256 is (`tpm2_keys_attest_their_tpm_residence`), and the attested key
/// is compared with the object's material.
#[test]
fn tpm2_attests_each_key_type() {
    let Some(e) = env("attest-types") else { return };
    let key = |name: &str, ty: &str, binding: &str| {
        format!(
            "[objects.{name}]\nclass = \"CKO_PRIVATE_KEY\"\n{ty}\n\n[specs.{name}]\nobject = \"{name}\"\n\
             attributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"types-{name}\" }}, origin = \"create\", attestation = true{binding} }}\n\n"
        )
    };
    e.config(
        &[
            key("p384", "keyType = \"CKK_EC\"\ncurve = \"secp384r1\"", ""),
            // tpm2-pkcs11 1.10.1 cannot sign with a P-521 key, so this key
            // has no signing proof.
            key("p521", "keyType = \"CKK_EC\"\ncurve = \"secp521r1\"", ", binding = \"token-asserted\""),
            key("rsa", "keyType = \"CKK_RSA\"\nmodulusBits = 2048", ""),
        ]
        .concat(),
    );
    for spec in ["p384", "p521", "rsa"] {
        let o = e.run(&["create", "--spec", spec, "--token", "tpm"]);
        assert_eq!(code(&o), 22, "{spec}: {}", stderr(&o));
        assert_eq!(e.locked_attestation(spec, "tpm")["kind"].as_str(), Some("tpm-certify"), "{spec}");
        assert_eq!(e.code(&["check", "--spec", spec, "--token", "tpm"]), 0, "{spec}");
    }
}

/// Where the attestation finds the store and the TPM: a TCTI named in the token's options, and,
/// when `TPM2_PKCS11_STORE` is unset, the module's own search path (`~/.tpm2_pkcs11`). When the
/// store named in the options holds another token, the token is not found (11).
#[test]
fn tpm2_attestation_finds_its_store_and_tpm_as_configured() {
    let Some(e) = env("attest-find") else { return };
    ptool(&["addkey", "--algorithm=ecc256", "--key-label=find-a"]);
    let store = tpm2_store();
    let tcti = std::env::var("TPM2_PKCS11_TCTI").unwrap();
    let config = |options: &str| {
        e.write_config(&format!(
            "[tokens.tpm]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\n{options}\n\n\
             [objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.a]\nobject = \"a\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"find-a\" }}, origin = \"adopt\", attestation = true }}\n",
            e.module,
            e.dir.join("pin").display()
        ));
    };
    let r = ["lock", "--spec", "a", "--token", "tpm", "--dry-run"];
    config(&format!("options = {{ tcti = \"{tcti}\" }}"));
    assert_eq!(e.code(&r), 18, "the TCTI from the options");

    // Without TPM2_PKCS11_STORE, the attestation uses the store under $HOME, where the module also
    // looks.
    config("");
    let home = e.dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&store, home.join(".tpm2_pkcs11")).unwrap();
    let o = e.command().env_remove("TPM2_PKCS11_STORE").env("HOME", &home).output(&r);
    assert_eq!(code(&o), 18, "the store under $HOME: {}", stderr(&o));

    // The options name a store of another token.
    let other = e.dir.join("other-store");
    std::fs::create_dir_all(&other).unwrap();
    let other_store = other.to_str().unwrap();
    ptool_in(other_store, &["init"]);
    ptool_in(other_store, &["addtoken", "--pid=1", "--label=other", "--sopin=5678", "--userpin=1234"]);
    config(&format!("options = {{ tpm2Store = \"{}\" }}", other.display()));
    let o = e.run(&r);
    assert_eq!(code(&o), 11, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: not found: token 'kmtest' in the tpm2-pkcs11 store [TESTS]/cakeys-tpm2_attest-tpm2-attest-find/other-store/tpm2_pkcs11.sqlite3
    "#);
}

/// When the attestation does not find what it needs, cakeys reports the missing item, and nothing
/// is attested. The cases are a store directory that does not exist (16; `~` is kept as written
/// when `$HOME` is unset), a module (the fault shim in front of tpm2-pkcs11) that withholds the
/// `CKA_ID` by which the store row is found (15), a key at the AK handle that is not a cakeys
/// Attestation Key (13, because it could sign forged attestations), and an owner hierarchy with an
/// auth value, in which no Attestation Key can be made (16).
#[test]
fn tpm2_attestation_says_what_it_lacks() {
    let Some(e) = env("attest-lacks") else { return };
    ptool(&["addkey", "--algorithm=ecc256", "--key-label=lacks-a"]);
    let config = |token: &str| {
        e.write_config(&format!(
            "[tokens.tpm]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\n{token}\n\n\
             [objects.a]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.a]\nobject = \"a\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.tpm = {{ locator = {{ CKA_LABEL = \"lacks-a\" }}, origin = \"adopt\", attestation = true, binding = \"token-asserted\" }}\n",
            e.module,
        ));
    };
    let pin = format!("pinFile = \"{}\"", e.dir.join("pin").display());
    let r = ["lock", "--spec", "a", "--token", "tpm", "--dry-run"];
    let said = std::cell::RefCell::new(String::new());
    let refused = |o: &std::process::Output, want: i32, case: &str| {
        assert_eq!(code(o), want, "{case}: {}", stderr(o));
        let _ = write!(said.borrow_mut(), "{case}: {}", stderr(o));
    };

    config(&format!("{pin}\noptions = {{ tpm2Store = \"~/no-store\" }}"));
    let o = e.command().env_remove("HOME").output(&r);
    refused(&o, 16, "opening tpm2-pkcs11 store ~/no-store");

    config(&pin);
    // Behind a module that withholds the object's CKA_ID, cakeys cannot find the store row (15).
    // Behind a module that withholds the object's label, cakeys finds the row by the CKA_ID alone.
    e.write_config(&std::fs::read_to_string(e.dir.join("keys.toml")).unwrap().replace(&e.module, &fault_shim()));
    let plan = e.dir.join("plan.toml");
    let withheld = |attribute: &str| {
        let rule =
            format!("fn = \"C_GetAttributeValue\"\nof_label = \"lacks-a\"\nattribute = \"{attribute}\"\ndrop = true");
        std::fs::write(&plan, format!("[[rule]]\n{rule}\n")).unwrap();
        e.run_env(&r, &[("P11_FAULT_MODULE", std::path::Path::new(&e.module)), ("P11_FAULT_PLAN", &plan)])
    };
    refused(&withheld("CKA_ID"), 15, "the key object exposes no CKA_ID to find its store row by");
    let o = withheld("CKA_LABEL");
    assert_eq!(code(&o), 18, "{}", stderr(&o));
    assert_said!(said.take(), @r#"
    opening tpm2-pkcs11 store ~/no-store: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: unavailable: opening tpm2-pkcs11 store ~/no-store/tpm2_pkcs11.sqlite3: unable to open database file: ~/no-store/tpm2_pkcs11.sqlite3
    the key object exposes no CKA_ID to find its store row by: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: unsupported: the key object exposes no CKA_ID to find its store row by
    "#);

    if !swtpm_or_skip("attest-lacks", "the Attestation Key cases change the TPM, and this is not the suite's swtpm") {
        return;
    }
    // An RSA storage key is at the handle where cakeys looks for the Attestation Key.
    let primary = e.dir.join("primary.ctx");
    let primary = primary.to_str().unwrap();
    tpm2_tool("createprimary", &["-C", "o", "-G", "rsa2048", "-c", primary]);
    tpm2_tool("evictcontrol", &["-C", "o", "-c", primary, "0x81000017"]);
    config(&format!("{pin}\noptions = {{ akHandle = \"0x81000017\" }}"));
    refused(&e.run(&r), 13, "the object at akHandle 0x81000017 is not a cakeys Attestation Key");

    // A free handle, and an owner hierarchy for which cakeys has no auth value.
    tpm2_tool("changeauth", &["-c", "owner", "an owner password"]);
    config(&format!("{pin}\noptions = {{ akHandle = \"0x81000018\" }}"));
    refused(&e.run(&r), 16, "creating the Attestation Key in the owner hierarchy (is owner auth empty?)");
    assert_said!(said.take(), @r#"
    the object at akHandle 0x81000017 is not a cakeys Attestation Key: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: conflict: the object at akHandle 0x81000017 is not a cakeys Attestation Key (a restricted P-256 ECDSA-SHA256 signing key, fixedTPM, empty policy): an unrestricted key could sign forged attestations; free the handle or set tokens.<t>.options.akHandle to another
    creating the Attestation Key in the owner hierarchy (is owner auth empty?): WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    error: unavailable: creating the Attestation Key in the owner hierarchy (is owner auth empty?): authorization failure without DA implications (associated with session number 1)
    "#);
}
