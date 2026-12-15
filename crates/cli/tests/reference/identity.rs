//! Tests of identity: each scheme's ID against an independent host oracle, the schemes that a
//! lock pins, and data and public key objects.

use super::*;

#[test]
fn secret_commitments_match_host_hmac() {
    let Some(e) = env("secret_commitments") else { return };
    // The key is not sensitive, so that the test can read CKA_VALUE and compute the oracle on the
    // host.
    e.config(
        r#"
[objects.mac]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.mac-sign]
object = "mac"
attributes = { CKA_SIGN = true, CKA_SENSITIVE = false, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "oracle-commitment" }, origin = "create" }

[objects.mac2]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.mac2-nosign]
object = "mac2"
attributes = { CKA_SIGN = false, CKA_SENSITIVE = false, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "oracle-wrap-rebind" }, origin = "create" }
"#,
    );
    for (spec, object, label, key_type, mode) in [
        ("mac-sign", "mac", "oracle-commitment", "CKK_GENERIC_SECRET", "commitment"),
        ("mac2-nosign", "mac2", "oracle-wrap-rebind", "CKK_GENERIC_SECRET", "wrap-rebind"),
    ] {
        assert_eq!(e.code(&["create", "--spec", spec, "--token", "ref"]), 22);
        assert_eq!(e.lock()["realisations"][spec]["ref"]["mode"].as_str(), Some(mode));
        let s = e.session();
        let h = s.labelled(label)[0];
        let value = match &s.get_attributes(h, &[AttributeType::Value]).unwrap()[0] {
            Attribute::Value(v) => v.clone(),
            a => panic!("{a:?}"),
        };
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&value).unwrap();
        mac.update(format!("key-management/v1/commitment/{key_type}/256").as_bytes());
        assert_eq!(e.locked_id(object, "commitment"), sri(&mac.finalize().into_bytes()), "{mode}");
    }
}

/// wrap-rebind makes its copy with the first of its wraps that the token does (`REBIND_WRAPS`):
/// AES key wrap with padding, then without, then AES-GCM, then AES-CBC with padding. With each
/// wrap before the last one hidden from the module, the copy still gives the locked identity; with
/// every one hidden, the key has no identity there that can be verified again (15).
#[test]
fn wrap_rebind_falls_back_through_its_wraps() {
    let Some(e) = env("rebind_wraps") else { return };
    e.config(
        r#"
[objects.k]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.k]
object = "k"
attributes = { CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "rebind-wraps" }, origin = "create" }
"#,
    );
    assert_eq!(e.code(&["create", "--spec", "k", "--token", "ref"]), 22);
    assert_eq!(e.lock()["realisations"]["k"]["ref"]["mode"].as_str(), Some("wrap-rebind"));
    let wraps = ["CKM_AES_KEY_WRAP_PAD", "CKM_AES_KEY_WRAP", "CKM_AES_GCM", "CKM_AES_CBC_PAD"];
    let mut said = String::new();
    for n in 1..=wraps.len() {
        let (var, conf) = e.hiding_all(&wraps[..n]);
        let o = e.run_env(&["check", "k", "--spec", "k"], &[(var, conf.as_path())]);
        writeln!(said, "without {}: exit {}", wraps[..n].join(", "), code(&o)).unwrap();
        let want = if n < wraps.len() { 0 } else { 15 };
        assert_eq!(code(&o), want, "without {:?}: {}", &wraps[..n], stderr(&o));
    }
    assert_shared_said!(said);
}

#[test]
fn two_specs_same_material() {
    let Some(e) = env("two_specs") else { return };
    // One object with two specs of different policy: one that can sign (commitment) and one that
    // cannot sign (wrap-rebind). The same material must give the same CA-ID.
    e.config(
        r#"
[objects.shared]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.shared-sign]
object = "shared"
attributes = { CKA_SIGN = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "shared-a" }, origin = "create" }

[specs.shared-nosign]
object = "shared"
attributes = { CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "shared-b" }, origin = "adopt" }
"#,
    );
    assert_eq!(e.code(&["create", "--spec", "shared-sign", "--token", "ref"]), 22);
    // An absent key is not found (11), and it is never created without notice.
    assert_eq!(e.code(&["lock", "--spec", "shared-nosign", "--token", "ref", "--dry-run"]), 11);
    let s = e.session();
    let a = s.labelled("shared-a")[0];
    s.copy_object(a, &[Attribute::Label(b"shared-b".to_vec()), Attribute::Sign(false)]).unwrap();
    // The replica verifies against the identity locked through the first spec.
    assert_eq!(e.code(&["lock", "--spec", "shared-nosign", "--token", "ref"]), 22);
    let lock = e.lock();
    assert_eq!(lock["realisations"]["shared-sign"]["ref"]["mode"].as_str(), Some("commitment"));
    assert_eq!(lock["realisations"]["shared-nosign"]["ref"]["mode"].as_str(), Some("wrap-rebind"));
    assert_ne!(
        lock["realisations"]["shared-sign"]["ref"]["specDigest"],
        lock["realisations"]["shared-nosign"]["ref"]["specDigest"]
    );
    assert_eq!(e.code(&["check", "shared", "--spec", "shared-nosign"]), 0);
}

#[test]
fn a_secret_key_without_a_reverifiable_identity_is_refused() {
    let Some(e) = env("no_identity") else { return };
    let spec = |sign: bool, extra: &str| {
        format!(
            r#"
[objects.locked]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.locked-down]
object = "locked"
attributes = {{ CKA_SIGN = {sign}, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false, CKA_DERIVE = true }}
tokens.ref = {{ locator = {{ CKA_LABEL = "locked" }}, origin = "create"{extra} }}
"#
        )
    };
    e.config(&spec(false, ""));
    let v = e.run(&["validate"]);
    assert_eq!(code(&v), 17);
    assert_shared_said!(stderr(&v));
    assert_eq!(e.code(&["lock", "--spec", "locked-down", "--token", "ref", "--dry-run"]), 17);
    assert_eq!(e.session().labelled("locked"), []);
    // keys.toml has no per-token opt-in to weaker modes (docs/DESIGN.md §3.4). On a spec that is
    // otherwise valid, such a key is refused as unknown.
    e.config(&spec(true, ""));
    assert_eq!(e.code(&["validate"]), 0);
    e.config(&spec(true, r#", identity.allow = ["host-at-import"]"#));
    let v = e.run(&["validate"]);
    assert_eq!(code(&v), 17);
    assert_shared_said!(stderr(&v));
}

/// A generic secret that may only derive, and that is neither extractable nor able to sign, is
/// identified by `kdf-hkdf` (docs/DESIGN.md §3.1). The oracle is HKDF-SHA-256 written out from
/// HMAC-SHA-256 (extract with the label as the salt, one expand block with the label as the info),
/// and then the HMAC of the label under the 32 bytes. A module whose committed profile does not
/// say *yes* to the commitment (`SoftHSM`: no `CKM_HKDF_DERIVE`) refuses the key (15), so the test
/// also holds the profile row to what the module does. The lock never records the token's output
/// itself, and `check` computes it again.
#[test]
fn derive_only_secrets_commit_through_hkdf() {
    let Some(e) = env("kdf_hkdf") else { return };
    let value = *b"key-management hkdf test vector!";
    e.session()
        .create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::GENERIC_SECRET),
            Attribute::Token(true),
            Attribute::Label(b"seed".to_vec()),
            Attribute::Value(value.to_vec()),
            Attribute::Derive(true),
            Attribute::Sign(false),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
        ])
        .unwrap();
    e.config(
        r#"
[objects.seed]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.seed]
object = "seed"
attributes = { CKA_DERIVE = true, CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "seed" }, origin = "adopt" }

[objects.made]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.made]
object = "made"
attributes = { CKA_DERIVE = true, CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "made" }, origin = "create" }
"#,
    );
    let o = e.run(&["lock", "--spec", "seed", "--token", "ref"]);
    let profile = std::fs::read_to_string(committed_profile(REF.profile.1)).unwrap();
    if !profile.contains(r#""commit.kdf-hkdf.CKK_GENERIC_SECRET.32" = { answer = "yes"#) {
        assert_eq!(code(&o), 15, "{}", stderr(&o));
        return;
    }
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let r = lock_result(&o);
    assert_eq!(scheme_names(&r), ["kdf-hkdf"]);
    assert_eq!(r.more.mode.name(), "commitment");
    let label = b"key-management/v1/kdf-hkdf/CKK_GENERIC_SECRET/256";
    let hmac = |key: &[u8], parts: &[&[u8]]| {
        let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes()
    };
    let prk = hmac(label, &[&value]);
    let derived = hmac(&prk, &[label, &[1]]);
    let out = hmac(&derived, &[label]);
    assert_eq!(e.locked_id("seed", "kdf-hkdf"), sri(&out));
    let lock_text = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    let raw = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(out)
    };
    assert!(!lock_text.contains(&raw), "the lock holds only the output's hash");
    assert_eq!(e.code(&["check", "seed"]), 0);
    // A key that cakeys generates commits the same way.
    let o = e.run(&["create", "--spec", "made", "--token", "ref"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!(e.lock()["realisations"]["made"]["ref"]["schemes"].as_array().map(Vec::len), Some(1));
    assert!(e.lock()["objects"]["made"]["ids"].get("kdf-hkdf").is_some());
    assert_eq!(e.code(&["check", "made"]), 0);
}

/// A known AES-256 value, planted several times with different usage bits. The host knows the
/// material, and the token holds it as sensitive and (in most cases) non-extractable.
const AES_VALUE: [u8; 32] = *b"key-management aes test vector!!";

fn aes_oracle(scheme: &str) -> String {
    aes_commitment(&AES_VALUE, scheme)
}

#[test]
#[expect(clippy::format_push_string, reason = "the fixture TOML bodies are appended as += format!(...)")]
fn aes_commitments_match_host_oracles() {
    let Some(e) = env("aes_commitments") else { return };
    // (spec, label, SIGN, ENCRYPT, WRAP, EXTRACTABLE, mode, schemes computed)
    // aes-all goes first, because it links the schemes that the single-purpose specs then check
    // one by one.
    let cases: [(&str, &str, bool, bool, bool, bool, &str, &[&str]); 5] = [
        ("aes-all", "aes-all", true, true, true, false, "commitment", &["cmac", "kcv-ecb", "kw"]),
        ("aes-kek", "aes-kek", false, false, true, false, "commitment", &["kw"]),
        ("aes-mac", "aes-mac", true, false, false, false, "commitment", &["cmac"]),
        ("aes-enc", "aes-enc", false, true, false, false, "commitment", &["kcv-ecb"]),
        // No usable usage bit, but extractable: a copy in a session computes every AES
        // commitment.
        ("aes-x", "aes-x", false, false, false, true, "wrap-rebind", &["cmac", "kcv-ecb", "kcv-ecb-dec", "kw"]),
    ];
    let s = e.session();
    let mut body = String::from(
        "[objects.aes]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
         [objects.kek-gen]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
         [specs.kek-gen]\nobject = \"kek-gen\"\n\
         attributes = { CKA_WRAP = true, CKA_UNWRAP = true, CKA_SIGN = false, CKA_ENCRYPT = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }\n\
         tokens.ref = { locator = { CKA_LABEL = \"kek-gen\" }, origin = \"create\" }\n",
    );
    for (spec, label, sign, enc, wrap, x, _, _) in cases {
        s.create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::AES),
            Attribute::Token(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Value(AES_VALUE.to_vec()),
            Attribute::Sign(sign),
            Attribute::Encrypt(enc),
            Attribute::Decrypt(true),
            Attribute::Wrap(wrap),
            Attribute::Sensitive(true),
            Attribute::Extractable(x),
        ])
        .unwrap();
        body += &format!(
            "\n[specs.{spec}]\nobject = \"aes\"\n\
             attributes = {{ CKA_SIGN = {sign}, CKA_ENCRYPT = {enc}, CKA_WRAP = {wrap}, CKA_SENSITIVE = true, CKA_EXTRACTABLE = {x} }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"adopt\" }}\n"
        );
    }
    e.config(&body);

    // Each spec computes what its usage bits allow, and later specs must agree with earlier ones.
    for (spec, _, _, _, _, _, mode, schemes) in cases {
        let o = e.run(&["lock", "--spec", spec, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{spec}");
        let r = lock_result(&o);
        assert_eq!(scheme_names(&r), schemes, "{spec}");
        assert_eq!(r.more.mode.name(), mode, "{spec}");
        // A commitment is a fingerprint: anything that saw it once can replay it, because it is
        // not a fresh proof.
        assert_eq!(r.more.assurance.name(), "fingerprint", "{spec}");
    }
    // Adding kcv-ecb-dec does not change cmac, kcv-ecb or kw, because it only adds an ID.
    for scheme in ["cmac", "kcv-ecb", "kcv-ecb-dec", "kw"] {
        assert_eq!(e.locked_id("aes", scheme), aes_oracle(scheme), "{scheme}");
    }
    // The lock never holds the token output itself, only its hash.
    let lock_text = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock_text.contains(&{
        use base64::Engine;
        let mut m = <cmac::Cmac<aes::Aes256> as KeyInit>::new_from_slice(&AES_VALUE).unwrap();
        m.update(b"key-management/v1/cmac/CKK_AES/256");
        base64::engine::general_purpose::STANDARD.encode(m.finalize().into_bytes())
    }));

    assert_eq!(e.code(&["check", "aes.id.kw", "--spec", "aes-kek"]), 0);
    // aes-kek may only wrap, so no CMAC is computed for it (15).
    assert_eq!(e.code(&["check", "aes.id.cmac", "--spec", "aes-kek"]), 15);
    assert_eq!(e.code(&["check", "aes.id.commitment", "--spec", "aes-kek"]), 15);

    // A scheme the spec can never compute is refused before anything is created.
    assert_eq!(e.code(&["check", "kek-gen.id.cmac"]), 15);
    assert_eq!(s.labelled("kek-gen"), []);

    // A generated, non-extractable KEK has a stable identity across runs, and it can be deleted
    // by that identity.
    let r = ["lock", "--spec", "kek-gen", "--token", "ref", "--dry-run"];
    let first = e.run(&["create", "--spec", "kek-gen", "--token", "ref", "--no-update-lock"]);
    assert_eq!(code(&first), 18);
    assert_eq!(got_hash(&e.run(&r)), got_hash(&first));
    assert_eq!(e.code(&recording(&r)), 22);
    assert_eq!(e.locked_id("kek-gen", "kw"), got_hash(&first));
    assert_eq!(e.code(&["delete", "--spec", "kek-gen", "--token", "ref"]), 22);
    assert_eq!(e.code(&["check", "--spec", "kek-gen", "--token", "ref"]), 11);
}

#[test]
fn disjoint_schemes_never_link_material() {
    let Some(e) = env("disjoint") else { return };
    // Two *different* AES keys: one may only sign (cmac), the other only wrap (kw).
    let s = e.session();
    for (label, value, sign, wrap) in [("only-mac", [1u8; 32], true, false), ("only-kek", [2u8; 32], false, true)] {
        s.create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::AES),
            Attribute::Token(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Value(value.to_vec()),
            Attribute::Sign(sign),
            Attribute::Wrap(wrap),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
        ])
        .unwrap();
    }
    e.config(
        r#"
[objects.k]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.k-mac]
object = "k"
attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "only-mac" }, origin = "adopt" }

[specs.k-kek]
object = "k"
attributes = { CKA_WRAP = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "only-kek" }, origin = "adopt" }
"#,
    );
    assert_eq!(e.code(&["lock", "--spec", "k-mac", "--token", "ref"]), 22);
    // The two specs share no scheme, so the lock must not start to claim that the KEK is the same
    // material (14).
    assert_eq!(e.code(&["lock", "--spec", "k-kek", "--token", "ref"]), 14);
    assert!(e.lock()["objects"]["k"]["ids"].get("kw").is_none());
    assert!(e.lock()["realisations"].get("k-kek").is_none());
}

/// A generic secret that signs is identified by `commitment` and one that may only derive by
/// `kdf-hkdf`, which share no ID. So, as for AES (`disjoint_schemes_never_link_material`), the
/// second spec of one object is refused (14) in either order, even on the same material, and the
/// lock records nothing for it. On a module without HKDF, the derive-only spec is refused (15).
#[test]
fn a_derive_only_secret_never_links_to_a_signing_one() {
    let Some(e) = env("disjoint_hkdf") else { return };
    let hkdf = std::fs::read_to_string(committed_profile(REF.profile.1))
        .unwrap()
        .contains(r#""commit.kdf-hkdf.CKK_GENERIC_SECRET.32" = { answer = "yes"#);
    let s = e.session();
    for (label, sign) in [("mac", true), ("seed", false)] {
        s.create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::GENERIC_SECRET),
            Attribute::Token(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Value([3u8; 32].to_vec()),
            Attribute::Sign(sign),
            Attribute::Derive(!sign),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
        ])
        .unwrap();
    }
    let config = r#"
[objects.k]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.k-mac]
object = "k"
attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "mac" }, origin = "adopt" }

[specs.k-derive]
object = "k"
attributes = { CKA_DERIVE = true, CKA_SIGN = false, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "seed" }, origin = "adopt" }
"#;
    let lock = e.dir.join("keys.lock");
    let fresh = std::fs::read(&lock).unwrap();
    for (first, second) in [("k-mac", "k-derive"), ("k-derive", "k-mac")] {
        e.config(config);
        std::fs::write(&lock, &fresh).unwrap();
        if !hkdf && "k-derive" == first {
            assert_eq!(e.code(&["lock", "--spec", first, "--token", "ref"]), 15);
            continue;
        }
        assert_eq!(e.code(&["lock", "--spec", first, "--token", "ref"]), 22, "{first}");
        let want = if !hkdf && second == "k-derive" { 15 } else { 14 };
        assert_eq!(e.code(&["lock", "--spec", second, "--token", "ref"]), want, "{first} then {second}");
        assert_eq!(e.lock()["objects"]["k"]["ids"].as_table().unwrap().len(), 1, "{first} then {second}");
        assert!(e.lock()["realisations"].get(second).is_none(), "{first} then {second}");
    }
}
#[test]
#[expect(clippy::format_push_string, reason = "the fixture TOML bodies are appended as += format!(...)")]
fn curves_and_rsa_sizes_match_an_independent_der_oracle() {
    let Some(e) = env("curves") else { return };
    let kinds = [
        ("p256", "keyType = \"CKK_EC\"\ncurve = \"secp256r1\""),
        ("p384", "keyType = \"CKK_EC\"\ncurve = \"secp384r1\""),
        ("p521", "keyType = \"CKK_EC\"\ncurve = \"P-521\""),
        ("ed25519", "keyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\""),
        ("ed448", "keyType = \"CKK_EC_EDWARDS\"\ncurve = \"Ed448\""),
        ("secp256k1", "keyType = \"CKK_EC\"\ncurve = \"secp256k1\""),
        ("bp256", "keyType = \"CKK_EC\"\ncurve = \"brainpoolP256r1\""),
        ("bp384", "keyType = \"CKK_EC\"\ncurve = \"brainpoolP384r1\""),
        ("rsa3072", "keyType = \"CKK_RSA\"\nmodulusBits = 3072"),
        ("rsa4096", "keyType = \"CKK_RSA\"\nmodulusBits = 4096"),
    ];
    let mut body = String::new();
    for (k, ty) in kinds {
        // The host has no Ed448 verifier, so possession cannot be proven, and the spec must opt
        // in to `token-asserted` explicitly.
        let binding = if k == "ed448" { ", binding = \"token-asserted\"" } else { "" };
        body += &format!(
            "[objects.{k}]\nclass = \"CKO_PRIVATE_KEY\"\n{ty}\n\n\
             [specs.{k}-gen]\nobject = \"{k}\"\n\
             attributes = {{ CKA_SIGN = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"create\"{binding} }}\n\n\
             [specs.{k}-pub]\nobject = \"{k}\"\n\
             tokens.ref-anon = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"adopt\", publicOnly = true }}\n\n"
        );
    }
    e.config(&body);
    assert_eq!(e.code(&["validate"]), 0);
    let s = e.session();
    for (k, ty) in kinds {
        let spec = format!("{k}-gen");
        // A curve that the reference lacks is refused as unsupported, and nothing is left behind.
        if REF.missing_curves.iter().any(|c| ty.ends_with(&format!("curve = \"{c}\""))) {
            let o = e.run(&["create", "--spec", &spec, "--token", "ref"]);
            assert_eq!(code(&o), 15, "{k}: {}", stderr(&o));
            assert_eq!(s.labelled(k), [], "{k}");
            continue;
        }
        assert_eq!(e.code(&["create", "--spec", &spec, "--token", "ref", "--no-update-lock"]), 18, "{k}");
        let o = e.run(&["lock", "--spec", &spec, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{k}");
        assert_eq!(e.locked_id(k, "rfc7093m4"), sri(&oracle_spki(&s, k)), "{k}");
        let binding = if k == "ed448" { "token-asserted" } else { "pop-sign" };
        assert_eq!(e.lock()["realisations"][&spec]["ref"]["binding"].as_str(), Some(binding), "{k}");
        // The assurance of a proven key is `proof`, and the assurance of a key that only the
        // token asserts is `public`.
        let r = lock_result(&o);
        let assurance = if k == "ed448" { "public" } else { "proof" };
        assert_eq!(r.more.assurance.name(), assurance, "{k}");
        // Each run uses a new challenge, so the test repeats the check to catch encoding quirks
        // (high S, short r or s).
        for _ in 0..8 {
            assert_eq!(e.code(&["check", "--spec", &spec, "--token", "ref"]), 0, "{k}");
        }
        // The public key object, read without login, gives the same identity.
        let pubs = format!("{k}-pub");
        assert_eq!(e.code(&["lock", "--spec", &pubs, "--token", "ref-anon"]), 22, "{k}");
        assert_eq!(e.lock()["realisations"][&pubs]["ref-anon"]["binding"].as_str(), Some("token-asserted"), "{k}");
    }
    // Without the opt-in, an Ed448 key is refused before anything else (17).
    e.config(&body.replace(", binding = \"token-asserted\"", ""));
    assert_eq!(e.code(&["validate"]), 17);
    e.config(&body);
    // The curve is part of the object type: a P-384 key does not satisfy a P-256 spec.
    let text = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    std::fs::write(
        e.dir.join("keys.toml"),
        text.replace(
            "[objects.p384]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp384r1\"",
            "[objects.p384]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"",
        ),
    )
    .unwrap();
    assert_eq!(e.code(&["resolve", "--spec", "p384-gen", "--token", "ref"]), 13);
}

#[test]
#[expect(clippy::format_push_string, reason = "the fixture TOML bodies are appended as += format!(...)")]
fn hmac_key_types_commit_with_their_own_hash() {
    use cryptoki::object::KeyType as K;
    let Some(e) = env("hmac_types") else { return };
    if !hmac_types_fixed(REF.require_var) {
        return;
    }
    // SoftHSM requires HMAC keys that are at least as long as the hash output.
    let material = *b"hmac key types test vector, long enough for every hash in the set";
    let types = [
        ("CKK_SHA_1_HMAC", K::SHA_1_HMAC, 20),
        ("CKK_SHA224_HMAC", K::SHA224_HMAC, 28),
        ("CKK_SHA256_HMAC", K::SHA256_HMAC, 32),
        ("CKK_SHA384_HMAC", K::SHA384_HMAC, 48),
        ("CKK_SHA512_HMAC", K::SHA512_HMAC, 64),
    ];
    let s = e.session();
    let mut body = String::new();
    for (name, kt, len) in types {
        let label = format!("hmac-{name}");
        plant_secret(&s, &label, kt, &material[..len], &[Attribute::Sign(true)]);
        body += &format!(
            "[objects.{name}]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"{name}\"\nvalueLen = {len}\n\n\
             [specs.{name}]\nobject = \"{name}\"\nattributes = {{ CKA_SIGN = true, CKA_EXTRACTABLE = false }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"adopt\" }}\n\n"
        );
    }
    body += "[objects.gen384]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_SHA384_HMAC\"\nvalueLen = 48\n\n\
             [specs.gen384]\nobject = \"gen384\"\nattributes = { CKA_SIGN = true, CKA_EXTRACTABLE = false }\n\
             tokens.ref = { locator = { CKA_LABEL = \"hmac-gen384\" }, origin = \"create\" }\n";
    e.config(&body);
    for (name, _, len) in types {
        assert_eq!(e.code(&["lock", "--spec", name, "--token", "ref"]), 22, "{name}");
        let label = format!("key-management/v1/commitment/{name}/{}", len * 8);
        let value = &material[..len];
        // The host's HMAC of the label with the type's own hash, in one line per type.
        macro_rules! mac {
            ($hash:ty) => {{
                let mut m = <Hmac<$hash> as KeyInit>::new_from_slice(value).unwrap();
                m.update(label.as_bytes());
                sri(&m.finalize().into_bytes())
            }};
        }
        let want = match name {
            "CKK_SHA_1_HMAC" => mac!(sha1::Sha1),
            "CKK_SHA224_HMAC" => mac!(sha2::Sha224),
            "CKK_SHA256_HMAC" => mac!(sha2::Sha256),
            "CKK_SHA384_HMAC" => mac!(sha2::Sha384),
            _ => mac!(sha2::Sha512),
        };
        assert_eq!(e.locked_id(name, "commitment"), want, "{name}");
    }
    // A hash-bound HMAC type generates with its own CKM_SHA384_KEY_GEN (PKCS#11 3.0). On a token
    // without that mechanism, the create is refused (15) before it starts, and nothing is
    // created.
    if REF.hmac_key_gen {
        let o = e.run(&["create", "--spec", "gen384", "--token", "ref"]);
        assert_eq!(code(&o), 22, "{}", stderr(&o));
        assert_eq!(s.labelled("hmac-gen384").len(), 1);
        assert_eq!(e.lock()["realisations"]["gen384"]["ref"]["mode"].as_str(), Some("commitment"));
    } else {
        let o = e.run(&["create", "--spec", "gen384", "--token", "ref", "--no-update-lock"]);
        assert_eq!(code(&o), 15, "{}", stderr(&o));
        assert_said!(stderr(&o));
        assert_eq!(s.labelled("hmac-gen384"), []);
    }
}

#[test]
fn aes_128_192_and_decrypt_only_match_host_oracles() {
    let Some(e) = env("aes_sizes") else { return };
    let s = e.session();
    let all = [Attribute::Sign(true), Attribute::Encrypt(true), Attribute::Decrypt(true), Attribute::Wrap(true)];
    let k128 = *b"aes-128 vector!!";
    let k192 = *b"aes-192 test vector 24B!";
    let k256 = *b"aes-256 decrypt-only vector 32B!";
    plant_secret(&s, "aes-128", cryptoki::object::KeyType::AES, &k128, &all);
    plant_secret(&s, "aes-192", cryptoki::object::KeyType::AES, &k192, &all);
    plant_secret(
        &s,
        "aes-dec",
        cryptoki::object::KeyType::AES,
        &k256,
        &[Attribute::Decrypt(true), Attribute::Encrypt(false), Attribute::Sign(false), Attribute::Wrap(false)],
    );
    let spec = |name: &str, len: usize, attrs: &str, label: &str| {
        format!(
            "[objects.{name}]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = {len}\n\n\
             [specs.{name}]\nobject = \"{name}\"\nattributes = {{ {attrs}, CKA_EXTRACTABLE = false }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"adopt\" }}\n\n"
        )
    };
    let every = "CKA_SIGN = true, CKA_ENCRYPT = true, CKA_DECRYPT = true, CKA_WRAP = true";
    e.config(
        &(spec("a128", 16, every, "aes-128")
            + &spec("a192", 24, every, "aes-192")
            + &spec("adec", 32, "CKA_DECRYPT = true", "aes-dec")),
    );
    for (name, key, schemes) in [
        ("a128", &k128[..], &["cmac", "kcv-ecb", "kcv-ecb-dec", "kw"][..]),
        ("a192", &k192[..], &["cmac", "kcv-ecb", "kcv-ecb-dec", "kw"][..]),
        ("adec", &k256[..], &["kcv-ecb-dec"][..]),
    ] {
        let o = e.run(&["lock", "--spec", name, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{name}");
        let r = lock_result(&o);
        assert_eq!(scheme_names(&r), schemes, "{name}");
        for scheme in schemes {
            assert_eq!(e.locked_id(name, scheme), aes_commitment(key, scheme), "{name} {scheme}");
        }
    }
    // The decrypt-only key is identified (by kcv-ecb-dec), with no opt-in mode.
    assert_eq!(e.code(&["check", "adec"]), 0);
}

/// 24 bytes with DES's odd parity in each byte's low bit, as a token stores a Triple DES key.
fn des3_key(text: &[u8; 24]) -> [u8; 24] {
    text.map(|b| (b & 0xfe) | u8::from((b & 0xfe).count_ones() % 2 == 0))
}

/// The host oracle of a DES3 check value (`kcv-ecb`, `kcv-ecb-dec`). It applies `RustCrypto`'s
/// `des` (three-key EDE) to the first 8 bytes of the SHA-256 of the commitment label.
fn des3_commitment(key: &[u8; 24], scheme: &str) -> String {
    use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
    let label = format!("key-management/v1/{scheme}/CKK_DES3/192");
    let digest = <sha2::Sha256 as sha2::Digest>::digest(label.as_bytes());
    let mut block = des::cipher::Block::<des::TdesEde3>::default();
    block.copy_from_slice(&digest[..8]);
    let cipher = des::TdesEde3::new_from_slice(key).unwrap();
    match scheme {
        "kcv-ecb" => cipher.encrypt_block(&mut block),
        "kcv-ecb-dec" => cipher.decrypt_block(&mut block),
        s => panic!("{s}"),
    }
    sri(&block)
}

/// Triple DES keys (`CKK_DES3`), as payment HSMs hold them. They are identified by the DES3 check
/// values (`kcv-ecb`, `kcv-ecb-dec`), and each check value matches the host's `des` oracle. The
/// test also covers a generated key without `valueLen` (the key type fixes 24 bytes, and the token
/// keeps no `CKA_VALUE_LEN`), and a module without Triple DES (kryoptic), which refuses before
/// anything is created (15).
#[test]
fn des3_check_values_match_host_oracles() {
    let Some(e) = env("des3") else { return };
    let key = des3_key(b"des3 check value vector!");
    // des3-gen is generated, and the other keys are planted.
    let spec = |name: &str, object: &str, attrs: &str, label: &str| {
        let origin = if name == "des3-gen" { "create" } else { "adopt" };
        format!(
            "[specs.{name}]\nobject = \"{object}\"\nattributes = {{ {attrs} }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"{origin}\" }}\n\n"
        )
    };
    let fixed = "CKA_SENSITIVE = true, CKA_EXTRACTABLE = false";
    let mut body = String::from(
        "[objects.des3]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_DES3\"\nvalueLen = 24\n\n\
         [objects.des3-gen]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_DES3\"\n\n",
    );
    body += &spec("des3-gen", "des3-gen", &format!("CKA_ENCRYPT = true, {fixed}"), "des3-gen");
    // A DES3 key that may only sign. No DES3 commitment uses CKA_SIGN (CMAC is not named,
    // OPEN.md).
    body += &spec("des3-mac", "des3", &format!("CKA_SIGN = true, {fixed}"), "des3-mac");
    e.config(&body);
    let o = e.run(&["validate"]);
    assert_eq!(code(&o), 17);
    assert_shared_said!(stderr(&o));
    body = body.replace(&spec("des3-mac", "des3", &format!("CKA_SIGN = true, {fixed}"), "des3-mac"), "");

    if !REF.des3 {
        // The module has no Triple DES, so the key is refused because of the mechanisms that the
        // token lists, and nothing is created.
        e.config(&body);
        let o = e.run(&["create", "--spec", "des3-gen", "--token", "ref", "--no-update-lock"]);
        assert_eq!(code(&o), 15, "{}", stderr(&o));
        assert_said!(stderr(&o));
        assert_eq!(e.session().labelled("des3-gen"), []);
        return;
    }

    // One value is planted three times with different usage bits, and an AES key is planted once
    // in its place.
    let s = e.session();
    let des3 = cryptoki::object::KeyType::DES3;
    let enc_dec = [Attribute::Encrypt(true), Attribute::Decrypt(true), Attribute::Sign(false)];
    plant_secret(&s, "des3-both", des3, &key, &enc_dec);
    plant_secret(&s, "des3-dec", des3, &key, &[Attribute::Encrypt(false), Attribute::Decrypt(true)]);
    s.create_object(&[
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(des3),
        Attribute::Token(true),
        Attribute::Label(b"des3-x".to_vec()),
        Attribute::Value(key.to_vec()),
        Attribute::Encrypt(false),
        Attribute::Decrypt(false),
        Attribute::Sensitive(true),
        Attribute::Extractable(true),
    ])
    .unwrap();
    plant_secret(&s, "aes-in-place", cryptoki::object::KeyType::AES, &AES_VALUE, &[Attribute::Encrypt(true)]);
    body += &spec("des3-both", "des3", &format!("CKA_ENCRYPT = true, CKA_DECRYPT = true, {fixed}"), "des3-both");
    body += &spec("des3-dec", "des3", &format!("CKA_ENCRYPT = false, CKA_DECRYPT = true, {fixed}"), "des3-dec");
    // The key has no usage bit that a commitment uses, but it is extractable, so a copy in a
    // session computes both check values.
    body += &spec("des3-x", "des3", "CKA_ENCRYPT = false, CKA_DECRYPT = false, CKA_EXTRACTABLE = true", "des3-x");
    body += &spec("des3-aes", "des3", "CKA_ENCRYPT = true", "aes-in-place");
    e.config(&body);
    for (name, mode, schemes) in [
        ("des3-both", "commitment", &["kcv-ecb", "kcv-ecb-dec"][..]),
        ("des3-dec", "commitment", &["kcv-ecb-dec"][..]),
        ("des3-x", "wrap-rebind", &["kcv-ecb", "kcv-ecb-dec"][..]),
    ] {
        let o = e.run(&["lock", "--spec", name, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{name}: {}", stderr(&o));
        let r = lock_result(&o);
        assert_eq!(scheme_names(&r), schemes, "{name}");
        assert_eq!(r.more.mode.name(), mode, "{name}");
        assert_eq!(r.more.assurance.name(), "fingerprint", "{name}");
    }
    for scheme in ["kcv-ecb", "kcv-ecb-dec"] {
        assert_eq!(e.locked_id("des3", scheme), des3_commitment(&key, scheme), "{scheme}");
    }
    assert_eq!(e.lock()["objects"]["des3"]["type"]["valueLen"].as_integer(), Some(24));
    assert_eq!(e.code(&["check", "des3.id.kcv-ecb-dec", "--spec", "des3-dec"]), 0);
    // Another key type under the locator is another object (13), whatever its length is.
    assert_eq!(e.code(&["lock", "--spec", "des3-aes", "--token", "ref"]), 13);

    // The key is generated with CKM_DES3_KEY_GEN, without valueLen in keys.toml or in the
    // template. It has a stable identity across runs, and it can be deleted by that identity.
    let r = ["lock", "--spec", "des3-gen", "--token", "ref", "--dry-run"];
    let first = e.run(&["create", "--spec", "des3-gen", "--token", "ref", "--no-update-lock"]);
    assert_eq!(code(&first), 18, "{}", stderr(&first));
    assert_eq!(got_hash(&e.run(&r)), got_hash(&first));
    assert_eq!(e.code(&recording(&r)), 22);
    assert_eq!(e.locked_id("des3-gen", "kcv-ecb"), got_hash(&first));
    assert_eq!(e.lock()["objects"]["des3-gen"]["type"]["valueLen"].as_integer(), Some(24));
    assert_eq!(e.code(&["check", "des3-gen"]), 0);
    assert_eq!(e.code(&["delete", "--spec", "des3-gen", "--token", "ref"]), 22);
    assert_eq!(e.code(&["check", "--spec", "des3-gen", "--token", "ref"]), 11);
}

#[test]
fn a_new_scheme_missing_from_the_lock_is_a_note_unless_requested() {
    let Some(e) = env("upgrade") else { return };
    let key = *b"upgrade rule aes test vector 32B";
    plant_secret(
        &e.session(),
        "upgrade-aes",
        cryptoki::object::KeyType::AES,
        &key,
        &[Attribute::Sign(true), Attribute::Encrypt(true)],
    );
    e.config(
        "[objects.u]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
         [specs.u]\nobject = \"u\"\nattributes = { CKA_SIGN = true, CKA_ENCRYPT = true }\n\
         tokens.ref = { locator = { CKA_LABEL = \"upgrade-aes\" }, origin = \"adopt\" }\n",
    );
    // First use: there is nothing to compare, so the check exits 18.
    assert_eq!(e.code(&["check", "--spec", "u", "--token", "ref"]), 18);
    assert_eq!(e.code(&["lock", "--spec", "u", "--token", "ref"]), 22);
    // A lock written by a version that knew only cmac.
    e.write_lock_keeping_realisations(&format!(
        "version = 1\n[objects.u]\ncommitmentLabel = \"key-management/v1\"\n\
         [objects.u.type]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n[objects.u.ids]\ncmac = \"{}\"\n",
        aes_commitment(&key, "cmac")
    ));
    let mut old = e.lock();
    old["realisations"]["u"]["ref"]["schemes"] = toml::Value::Array(vec!["cmac".into()]);
    std::fs::write(e.dir.join("keys.lock"), toml::to_string(&old).unwrap()).unwrap();
    let v = e.run(&["check", "--spec", "u", "--token", "ref"]);
    assert_eq!(code(&v), 0);
    assert_shared_said!(stderr(&v));
    assert_eq!(e.code(&["check", "u"]), 0);
    assert_eq!(e.code(&["check", "u.id.cmac"]), 0);
    // A request for the scheme by name requires that the lock records the scheme.
    assert_eq!(e.code(&["check", "u.id.kcv-ecb"]), 18);
    assert_eq!(e.code(&["lock", "--spec", "u", "--token", "ref"]), 22);
    assert_eq!(e.code(&["check", "u.id.kcv-ecb"]), 0);
    // A wrong locked value still fails (10), whatever else matches.
    let text = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    let wrong = text.replace(&aes_commitment(&key, "kcv-ecb"), "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    std::fs::write(e.dir.join("keys.lock"), wrong).unwrap();
    assert_eq!(e.code(&["check", "--spec", "u", "--token", "ref"]), 10);
}

#[test]
fn standalone_public_key_objects() {
    let Some(e) = env("public_keys") else { return };
    let der: &[u8] = include_bytes!("../fixtures/adopt-cert-p384.der");
    let cert = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(der).unwrap();
    let point = cert.tbs_certificate().subject_public_key_info().subject_public_key.raw_bytes().to_vec();
    e.session()
        .create_object(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(cryptoki::object::KeyType::EC),
            Attribute::Token(true),
            Attribute::Label(b"standalone-pub".to_vec()),
            Attribute::Verify(true),
            Attribute::EcParams(P384.to_vec()),
            Attribute::EcPoint(tlv(0x04, &point)),
        ])
        .unwrap();
    e.config(
        "[objects.anchor]\nclass = \"CKO_PUBLIC_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp384r1\"\n\n\
         [specs.anchor]\nobject = \"anchor\"\nattributes = { CKA_VERIFY = true }\n\
         tokens.ref-anon = { locator = { CKA_LABEL = \"standalone-pub\" }, origin = \"adopt\" }\n\
         tokens.ref = { locator = { CKA_LABEL = \"standalone-pub\" }, origin = \"adopt\" }\n",
    );
    let o = e.run(&["lock", "--spec", "anchor", "--token", "ref-anon"]);
    assert_eq!(code(&o), 22);
    assert_eq!(e.locked_id("anchor", "rfc7093m4"), P384_PUBKEYHASH, "matches openssl over the certificate's key");
    assert!(
        stdout(&e.run(&["check", "--spec", "anchor", "--token", "ref-anon"]))
            .ends_with("object=standalone-pub;type=public")
    );
    assert_eq!(e.code(&["check", "anchor.id.rfc7093m4", "--token", "ref-anon"]), 0);
    // The key can be deleted by its identity, and it is absent afterward.
    assert_eq!(e.code(&["delete", "--spec", "anchor", "--token", "ref"]), 0);
    assert_eq!(e.code(&["check", "--spec", "anchor", "--token", "ref-anon"]), 11);
    // Public keys are adopted, not created.
    let o = e.run(&["create", "--spec", "anchor", "--token", "ref", "--no-update-lock"]);
    assert_eq!(code(&o), 17);
    assert_shared_said!(stderr(&o));
}

#[test]
fn data_objects_are_identified_by_their_public_value() {
    let Some(e) = env("data") else { return };
    let value = b"key-management data object payload\n".to_vec();
    let s = e.session();
    let data = |label: &str, private: bool| {
        vec![
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(private),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Application(b"key-management test".to_vec()),
            Attribute::Value(value.clone()),
        ]
    };
    s.create_object(&data("data-public", false)).unwrap();
    s.create_object(&data("data-private", true)).unwrap();
    e.config(
        "[objects.blob]\nclass = \"CKO_DATA\"\n\n\
         [specs.blob]\nobject = \"blob\"\nattributes = { CKA_PRIVATE = false }\n\
         tokens.ref-anon = { locator = { CKA_LABEL = \"data-public\" }, origin = \"adopt\" }\n\n\
         [objects.secret-blob]\nclass = \"CKO_DATA\"\n\n\
         [specs.secret-blob]\nobject = \"secret-blob\"\n\
         tokens.ref = { locator = { CKA_LABEL = \"data-private\" }, origin = \"adopt\" }\n",
    );
    assert_eq!(e.code(&["lock", "--spec", "blob", "--token", "ref-anon"]), 22);
    // valuehash is the SHA-256 of the content, which is the same SRI hash as a flat Nix
    // fixed-output hash.
    assert_eq!(e.locked_id("blob", "valuehash"), sri(&value));
    assert!(
        stdout(&e.run(&["check", "--spec", "blob", "--token", "ref-anon"])).ends_with("object=data-public;type=data")
    );
    assert_eq!(e.code(&["check", "blob.id.valuehash"]), 0);
    // `--format value-hex` prints the verified value as lowercase hex on one line, and nothing
    // else on stdout.
    let o = e.run(&["check", "blob", "--format", "value-hex"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(o.stdout, format!("{}\n", cakeys_core::hex::encode(&value)).into_bytes());
    // A value is not a URI, so the URI's options are refused (17).
    assert_eq!(e.code(&["check", "blob", "--format", "value-hex", "--uri-module"]), 17);
    assert_eq!(e.code(&["check", "blob", "--format", "value-hex", "--uri-pin", "source"]), 17);
    // The value is printed only after the check passes: a value that the lock does not pin is
    // not printed (10).
    for h in s.find_objects(&[Attribute::Label(b"data-public".to_vec())]).unwrap() {
        s.destroy_object(h).unwrap();
    }
    let mut swapped = data("data-public", false);
    swapped.pop();
    swapped.push(Attribute::Value(b"another value".to_vec()));
    s.create_object(&swapped).unwrap();
    let o = e.run(&["check", "blob", "--format", "value-hex"]);
    assert_eq!(code(&o), 10, "{}", stderr(&o));
    assert_eq!(stdout(&o), "");
    // The hash of a private value would let anyone test guesses of the value offline, so the
    // lock is refused (15), and nothing is recorded.
    let o = e.run(&["lock", "--spec", "secret-blob", "--token", "ref"]);
    assert_eq!(code(&o), 15);
    assert_shared_said!(stderr(&o));
    let lock = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock.contains("secret-blob"), "{lock}");
    // Data objects are adopted, not created.
    assert_eq!(e.code(&["create", "--spec", "blob", "--token", "ref-anon", "--no-update-lock"]), 17);
}

/// A private data object (`CKA_PRIVATE = true`: an API token, a wrapped blob, an application
/// secret) is identified like a public one by `valuehash` once its spec declares
/// `CKA_PRIVATE = true`. That declaration is the author's statement that the value cannot be
/// guessed (docs/DESIGN.md §3.1). The object is read under the user login. A session without a
/// login cannot see it, so neither `check` nor `delete` reports it as absent (16), and `delete`
/// keeps the lock. A data object whose spec does not declare `CKA_PRIVATE` counts as private,
/// unless the lock recorded it as public. The undeclared case stays refused
/// (`data_objects_are_identified_by_their_public_value`).
#[test]
fn private_data_objects_are_identified_when_declared() {
    let Some(e) = env("private_data") else { return };
    let value = b"0f4c1e9a7b3d52c86e1f0a9b4d7c3e25 an unguessable application secret".to_vec();
    let s = e.session();
    // Each object has its own value, because one material under two objects is a separate
    // conflict.
    let open = b"a public value".to_vec();
    for (label, private, value) in [("data-secret", true, &value), ("data-open", false, &open)] {
        s.create_object(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(private),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Application(b"key-management test".to_vec()),
            Attribute::Value(value.clone()),
        ])
        .unwrap();
    }
    e.config(
        "[objects.secret]\nclass = \"CKO_DATA\"\n\n\
         [specs.secret]\nobject = \"secret\"\nattributes = { CKA_PRIVATE = true }\n\
         tokens.ref = { locator = { CKA_LABEL = \"data-secret\" }, origin = \"adopt\" }\n\
         tokens.ref-anon = { locator = { CKA_LABEL = \"data-secret\" }, origin = \"adopt\" }\n\n\
         [objects.open]\nclass = \"CKO_DATA\"\n\n\
         [specs.open-as-private]\nobject = \"open\"\nattributes = { CKA_PRIVATE = true }\n\
         tokens.ref = { locator = { CKA_LABEL = \"data-open\" }, origin = \"adopt\" }\n\n\
         [objects.unsaid]\nclass = \"CKO_DATA\"\n\n\
         [specs.unsaid]\nobject = \"unsaid\"\n\
         tokens.ref-anon = { locator = { CKA_LABEL = \"data-secret\" }, origin = \"adopt\" }\n\n\
         [objects.public]\nclass = \"CKO_DATA\"\n\n\
         [specs.public]\nobject = \"public\"\n\
         tokens.ref-anon = { locator = { CKA_LABEL = \"data-open\" }, origin = \"adopt\" }\n",
    );
    let o = e.run(&["lock", "--spec", "secret", "--token", "ref"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let r = lock_result(&o);
    assert_eq!(r.more.assurance.name(), "public", "whoever holds the value passes");
    assert_eq!(e.locked_id("secret", "valuehash"), sri(&value));
    assert_eq!(e.lock()["realisations"]["secret"]["ref"]["policy"]["CKA_PRIVATE"].as_bool(), Some(true));
    assert!(stdout(&e.run(&["check", "--spec", "secret", "--token", "ref"])).ends_with("object=data-secret;type=data"));
    assert_eq!(e.code(&["check", "secret.id.valuehash", "--token", "ref"]), 0);
    let o = e.run(&["check", "secret", "--token", "ref", "--format", "value-hex"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(o.stdout, format!("{}\n", cakeys_core::hex::encode(&value)).into_bytes());
    // A declaration of private does not make a public object private: the declared policy is
    // checked (13).
    let o = e.run(&["lock", "--spec", "open-as-private", "--token", "ref", "--dry-run"]);
    assert_eq!(code(&o), 13);
    assert_shared_said!(stderr(&o));
    // Without a login the token shows no private object, so it is never reported absent (16).
    assert_eq!(e.code(&["check", "--spec", "secret", "--token", "ref-anon"]), 16);
    // It is not deleted as absent either, and the realisation stays in the lock.
    let mut lock = e.lock();
    let realisation = lock["realisations"]["secret"]["ref"].clone();
    lock["realisations"]["secret"].as_table_mut().unwrap().insert("ref-anon".into(), realisation);
    e.write_lock(&lock);
    e.refused(&["delete", "--spec", "secret", "--token", "ref-anon"], 16, "needs-login");
    e.refused(&["delete", "--spec", "secret", "--token", "ref-anon", "--dry-run"], 16, "needs-login");
    // A data object whose spec does not declare CKA_PRIVATE counts as private.
    assert_eq!(e.code(&["check", "--spec", "unsaid", "--token", "ref-anon"]), 16);
    // The way out: lock the object once where it is visible. The lock then records CKA_PRIVATE =
    // false, which says that a session without login would see the object, so after the object
    // is gone, it is absent (11).
    assert_eq!(e.code(&["lock", "--spec", "public", "--token", "ref-anon"]), 22);
    assert_eq!(e.lock()["realisations"]["public"]["ref-anon"]["policy"]["CKA_PRIVATE"].as_bool(), Some(false));
    for h in s.find_objects(&[Attribute::Label(b"data-open".to_vec())]).unwrap() {
        s.destroy_object(h).unwrap();
    }
    assert_eq!(e.code(&["check", "--spec", "public", "--token", "ref-anon"]), 11);
}
