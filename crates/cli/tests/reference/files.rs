//! Tests of file tokens (docs/FILE.md "File tokens"): a token whose objects are files in a
//! directory, which `check`, `lock` and `resolve` read, and which no verb writes.

use super::*;

/// The reference tokens, a file token `files` in the test's directory `files/`, and objects
/// realised on both. `extra` follows the objects. `hostPlaintext` allows the private key's file.
fn file_config(e: &Suite, extra: &str) -> std::path::PathBuf {
    let dir = e.dir.join("files");
    std::fs::create_dir_all(&dir).unwrap();
    e.config(&format!(
        r#"
[tokens.files]
directory = "{}"
hostPlaintext = true

[objects.cert]
class = "CKO_CERTIFICATE"
certificateType = "CKC_X_509"

[specs.cert]
object = "cert"
tokens.ref = {{ locator = {{ CKA_LABEL = "own" }} }}
tokens.files = {{ locator = {{ fromFile = "own-cert.pem" }} }}

[objects.k]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.k]
object = "k"
attributes = {{ CKA_SIGN = true }}
tokens.ref = {{ locator = {{ CKA_LABEL = "own" }}, origin = "adopt" }}
tokens.files = {{ locator = {{ fromFile = "own.key" }}, origin = "adopt" }}
{extra}"#,
        dir.display()
    ));
    dir
}

/// Plants the P-256 fixture key and its certificate on the reference token under the label
/// `own`, and writes both to `dir`: the key as its PKCS#8 PEM, the certificate as PEM.
fn plant_own(e: &Suite, dir: &std::path::Path) {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let pem = format!("{fixtures}/tpm-import-p256.pem");
    let (params, scalar, _) = ec_fixture(&pem_der(&pem));
    let s = e.session();
    s.create_object(&[
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(cryptoki::object::KeyType::EC),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(b"own".to_vec()),
        Attribute::Sign(true),
        Attribute::EcParams(params),
        Attribute::Value(scalar),
    ])
    .unwrap();
    s.create_object(&cert_object(OWN_CERT, b"own", None)).unwrap();
    std::fs::copy(&pem, dir.join("own.key")).unwrap();
    std::fs::write(dir.join("own-cert.pem"), cert_pem(OWN_CERT)).unwrap();
}

const OWN_CERT: &[u8] = include_bytes!("../fixtures/tpm-import-p256-cert.der");

/// A certificate's DER as PEM, as OpenSSL writes it.
fn cert_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

/// A file token pins what a PKCS#11 token pins: the same key and certificate, locked on the
/// reference token and from their files, have one identity in the lock, and `check` passes on
/// both. On the file token, `check` prints the file, `--format certificate-pem` prints the
/// certificate it verified, and `check --token` prints the directory.
#[test]
fn a_file_token_pins_what_a_pkcs11_token_pins() {
    let Some(e) = env("file-token-pins") else { return };
    let dir = file_config(&e, "");
    plant_own(&e, &dir);
    lock_on(&e, "ref");
    let (key, cert) = (e.locked_id("k", "rfc7093m4"), e.locked_id("cert", "certhash"));
    assert_eq!(cert, sri(OWN_CERT));
    // The files show the identities that the token's objects pinned, so the lock records their
    // realisations and no other ID.
    lock_on(&e, "files");
    assert_eq!((e.locked_id("k", "rfc7093m4"), e.locked_id("cert", "certhash")), (key.clone(), cert));
    // The certificate's public key is the key's: the file's key hashes as the token's does.
    assert_eq!(e.locked_id("cert", "rfc7093m4"), key);

    for (object, file) in [("k", "own.key"), ("cert", "own-cert.pem")] {
        let out = e.run(&["check", object, "--token", "files"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert_eq!(stdout(&out).trim_end(), dir.join(file).display().to_string());
        assert_eq!(e.code(&["check", object, "--token", "ref"]), 0);
    }
    let out = e.run(&["check", "cert.id.certhash", "--token", "files", "--format", "certificate-pem"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), cert_pem(OWN_CERT));
    let out = e.run(&["check", "--token", "files"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out).trim_end(), dir.display().to_string());
    let out = e.run(&["resolve", "cert", "--token", "files"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains(&sri(OWN_CERT)), "{}", stdout(&out));

    // The lock records the file as the locator names it, never the directory, which differs
    // between hosts: the same files under another directory change nothing.
    let observed = &e.lock()["realisations"]["cert"]["files"]["observed"]["uri"];
    assert_eq!(observed.as_str(), Some("own-cert.pem"));
    let moved = e.dir.join("elsewhere");
    std::fs::rename(&dir, &moved).unwrap();
    let text = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    e.write_config(&text.replacen(&dir.display().to_string(), &moved.display().to_string(), 1));
    for object in ["k", "cert"] {
        let out = e.run(&["lock", object, "--token", "files"]);
        assert_eq!(code(&out), 0, "lock {object} under another directory: {}", stderr(&out));
    }
    assert_eq!(
        stdout(&e.run(&["check", "cert", "--token", "files"])),
        moved.join("own-cert.pem").display().to_string()
    );
    std::fs::rename(&moved, &dir).unwrap();
    e.write_config(&text);

    // What only a PKCS#11 token gives is refused on a file token: a key file for
    // pkcs11-provider (15), and a URI's query (17).
    assert_eq!(e.code(&["check", "k", "--token", "files", "--format", "pkcs11-provider-pem"]), 15);
    assert_eq!(e.code(&["check", "cert", "--token", "files", "--uri-module"]), 17);
    // cakeys writes no file: `delete` is refused where it would open the token (15), and
    // `create` passes over the adopted pairs.
    assert_eq!(e.code(&["delete", "cert", "--token", "files"]), 15);
    assert!(dir.join("own-cert.pem").exists());
    assert_eq!(e.code(&["create"]), 0);
    // `validate` gives the file token's pairs their modes and no gate.
    let out = e.run(&["validate"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("cert on files: mode direct"), "{}", stdout(&out));
}

/// A file that changed is other material (10), a file that is gone is not found (11), and a
/// file of the wrong kind or format is refused with its own code.
#[test]
fn a_changed_file_is_another_object() {
    let Some(e) = env("file-token-changed") else { return };
    let dir = file_config(&e, "");
    plant_own(&e, &dir);
    lock_on(&e, "ref");
    lock_on(&e, "files");
    let cert = dir.join("own-cert.pem");

    std::fs::write(&cert, ADOPT_CERT).unwrap();
    let out = e.run(&["check", "cert", "--token", "files"]);
    assert_eq!(code(&out), 10, "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    // `lock` never records other material over the locked identity.
    assert_eq!(e.code(&["lock", "cert", "--token", "files"]), 10);

    std::fs::remove_file(&cert).unwrap();
    let out = e.run(&["check", "cert", "--token", "files"]);
    assert_eq!(code(&out), 11, "{}", stderr(&out));
    assert!(stderr(&out).contains("nothing cakeys runs writes it"), "{}", stderr(&out));

    // A public object's file holds no private key (13), and a certificate file holds one
    // certificate.
    let key = std::fs::read_to_string(dir.join("own.key")).unwrap();
    std::fs::write(&cert, cert_pem(OWN_CERT) + &key).unwrap();
    let out = e.run(&["check", "cert", "--token", "files"]);
    assert_eq!(code(&out), 13, "{}", stderr(&out));
    assert!(stderr(&out).contains("holds a private key beside the CKO_CERTIFICATE"), "{}", stderr(&out));
    std::fs::write(&cert, cert_pem(OWN_CERT) + &cert_pem(ADOPT_CERT)).unwrap();
    assert_eq!(e.code(&["check", "cert", "--token", "files"]), 13);

    // A key that is not PKCS#8 is refused with the command that converts it (15).
    std::fs::write(dir.join("own.key"), "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")
        .unwrap();
    let out = e.run(&["check", "k", "--token", "files"]);
    assert_eq!(code(&out), 15, "{}", stderr(&out));
    assert!(stderr(&out).contains("openssl pkcs8 -topk8 -nocrypt"), "{}", stderr(&out));
}

/// A file token's private material is read only behind `hostPlaintext`: without it, the pair is
/// invalid when keys.toml loads (17), before any file is read.
#[test]
fn a_private_file_needs_host_plaintext() {
    let Some(e) = env("file-token-plaintext") else { return };
    let dir = file_config(&e, "");
    plant_own(&e, &dir);
    let text = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    e.write_config(&text.replacen("hostPlaintext = true\n", "", 1));
    let out = e.run(&["check", "cert", "--token", "files"]);
    assert_eq!(code(&out), 17, "{}", stderr(&out));
    assert!(stderr(&out).contains("set hostPlaintext = true on token 'files'"), "{}", stderr(&out));
}

/// Locks the key and the certificate on `token`, each a first record (22).
fn lock_on(e: &Suite, token: &str) {
    for object in ["k", "cert"] {
        let out = e.run(&["lock", object, "--token", token]);
        assert_eq!(code(&out), 22, "lock {object} --token {token}: {}", stderr(&out));
    }
}
