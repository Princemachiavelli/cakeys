//! `camigrate` integration tests that move into `SoftHSM` behind `p11-kit server`.
//! Kept in their own binary so `nix/test-tokens.sh` starts `p11-kit server` only for tests that
//! touch it.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use common::xref::{Env, env};
use common::*;
use cryptoki::object::{Attribute, KeyType, ObjectClass};

const CREATE: &str = ", origin = \"create\"";
const IMPORT: &str = ", origin = \"import\"";

/// Checks the host path's guards (docs/CAMIGRATE.md D6) into `SoftHSM` behind p11-kit, where the
/// plan sends an EC key through the host. A key is never imported over another key under the
/// target locator (13). A public half of the key that is already there is reused. When that public
/// half does not match the target spec's `publicAttributes`, the plan refuses it, in a dry run and
/// in a real run, before anything is created (13), not by creating the private key and removing
/// it again. A target session without a login cannot tell whether the locator is free
/// (16).
#[test]
fn host_moves_refuse_what_they_cannot_check() {
    let Some(e) = env("host-guards") else { return };
    let Some([soft, fwd]) = e.needs("host-guards", ["softhsm", "p11kit"]) else { return };
    let attributes = "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n";
    let body = "[objects.hg]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n".to_owned()
        + &Env::spec("hg-src", "hg", attributes, &[soft], "hg-src", CREATE)
        + &Env::spec(
            "hg-dst",
            "hg",
            &format!("{attributes}publicAttributes = {{ CKA_VERIFY = true }}\n"),
            &[fwd],
            "hg-dst",
            IMPORT,
        )
        + &format!(
            "[tokens.p11kit-anon]\nmodule = \"{}\"\ntokenLabel = \"kmp11\"\nprovider = \"softhsm\"\n\n",
            fwd.module
        )
        + "[specs.hg-anon]\nobject = \"hg\"\nattributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n\
           tokens.p11kit-anon = { locator = { CKA_LABEL = \"hg-anon\" }, origin = \"import\" }\n\n";
    e.config_with(&body, &|r| if r.name == "p11kit" { "provider = \"softhsm\"\n".into() } else { String::new() });
    let o = e.cakeys(soft, &["create", "--spec", "hg-src", "--token", "softhsm"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let migrate = |spec: &str, to: &str| {
        e.run(soft, &["migrate", "hg", "--from", "softhsm", "--to", to, "--spec", spec, "--allow-host-plaintext"])
    };
    // A bundle carries only sealed keys and public objects, so the host path belongs to migrate,
    // and the plan of an export says so, as the export refuses.
    let export = ["export", "hg", "--from", "softhsm", "--to", "p11kit", "--allow-host-plaintext"];
    let plan = e.run(soft, &[&export[..], &["--dry-run"]].concat());
    assert_eq!(code(&plan), 15, "{}", stdout(&plan));
    assert_said!(stdout(&plan), @"
    softhsm -> p11kit (capabilities: softhsm from the token, p11kit from the token)
      hg                       host-pkcs8                 host      blocked
          - a bundle carries sealed keys and public objects, not host-pkcs8: move it with `camigrate migrate`
          note: not sealed: softhsm and p11kit share no RFC 5649 key wrap (CKM_AES_KEY_WRAP_KWP or _PAD, or CKM_RSA_AES_KEY_WRAP) to carry a CKO_PRIVATE_KEY CKK_EC secp256r1
          note: imported, so CKA_LOCAL is false on the target
    ");
    let out = e.dir.join("hg.bundle.toml");
    assert_eq!(code(&e.run(soft, &[&export[..], &["--out", out.to_str().unwrap()]].concat())), 15);
    assert!(!out.exists());
    // Open the target token directly (the p11-kit forwarder serves this SoftHSM token).
    let direct = std::env::var("CAKEYS_TEST_MODULE").unwrap();
    let target = || open_session(&direct, "kmp11", "1234");
    let p256 = P256.to_vec();

    // Put another key under the target locator.
    let t = target();
    t.generate_key_pair(
        &cryptoki::mechanism::Mechanism::EccKeyPairGen,
        &[Attribute::Token(true), Attribute::Label(b"hg-dst".to_vec()), Attribute::EcParams(p256.clone())],
        &[Attribute::Token(true), Attribute::Label(b"hg-dst".to_vec()), Attribute::Sign(true)],
    )
    .unwrap();
    drop(t);
    let o = migrate("hg-dst", "p11kit");
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    // The message says how to record a key that an earlier run moved there but could not record.
    assert_said!(stderr(&o), @"
    softhsm -> p11kit (capabilities: softhsm from the token, p11kit from the token)
      hg                       host-pkcs8                 host      blocked
          - 2 object(s) a CKO_PRIVATE_KEY would collide with already sit under the locator of 'hg' (spec 'hg-dst') on token 'p11kit', and the lock records no realisation there; refusing to import over them. If a run moved the key there but could not record it, `cakeys lock --spec hg-dst --token p11kit` records it (without how it was moved)
          note: not sealed: softhsm and p11kit share no RFC 5649 key wrap (CKM_AES_KEY_WRAP_KWP or _PAD, or CKM_RSA_AES_KEY_WRAP) to carry a CKO_PRIVATE_KEY CKK_EC secp256r1
          note: imported, so CKA_LOCAL is false on the target
    error: conflict: 1 of 1 objects cannot move as invoked (hg: 2 object(s) a CKO_PRIVATE_KEY would collide with already sit under the locator of 'hg' (spec 'hg-dst') on token 'p11kit', and the lock records no realisation there; refusing to import over them. If a run moved the key there but could not record it, `cakeys lock --spec hg-dst --token p11kit` records it (without how it was moved))
    ");

    // The key's own public half, but without CKA_VERIFY, is refused before the import.
    let source = open_session(&soft.module, soft.token_label, "1234");
    let public = source
        .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::Label(b"hg-src".to_vec())])
        .unwrap()[0];
    let [Attribute::EcPoint(point)] =
        &source.get_attributes(public, &[cryptoki::object::AttributeType::EcPoint]).unwrap()[..]
    else {
        panic!("no CKA_EC_POINT")
    };
    drop(source);
    let t = target();
    t.clear(&["hg-dst"]);
    t.create_object(&[
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::EC),
        Attribute::EcParams(p256),
        Attribute::EcPoint(point.clone()),
        Attribute::Token(true),
        Attribute::Verify(false),
        Attribute::Label(b"hg-dst".to_vec()),
    ])
    .unwrap();
    drop(t);
    let o = migrate("hg-dst", "p11kit");
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    let left =
        target().find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Label(b"hg-dst".to_vec())]);
    assert_eq!(left.unwrap().len(), 0, "the imported private key was left on the target");
    let lock = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock.contains("[realisations.hg-dst"), "{lock}");

    // Without a login on the target, the run cannot know whether the locator is free.
    let o = migrate("hg-anon", "p11kit-anon");
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: unavailable: token 'p11kit-anon' has no user PIN, and a session without login cannot tell a target locator is free; configure pinFile or pinEnv");
}
