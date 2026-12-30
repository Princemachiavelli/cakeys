//! End-to-end tests through p11-kit forwarding: `p11-kit server` in front of a `SoftHSM` token
//! (`kmp11`), reached with `p11-kit-client.so`, compared with the same token opened directly.
//!
//! The tests need `CAKEYS_P11KIT_CLIENT` (p11-kit-client.so), `P11_KIT_SERVER_ADDRESS`,
//! `CAKEYS_TEST_MODULE` (libsofthsm2.so, for the direct path) and `SOFTHSM2_CONF`. The server must
//! export only `pkcs11:token=kmp11` (user PIN 1234), while the same `SoftHSM` also holds `kmtest`.
//! The tests are skipped when `CAKEYS_P11KIT_CLIENT` or `CAKEYS_TEST_MODULE` is unset, unless
//! `CAKEYS_P11KIT_REQUIRE=1` is set.

mod common;

use common::*;
use cryptoki::object::{Attribute, KeyType, ObjectClass};
use hmac::{Hmac, KeyInit, Mac};
use std::fmt::Write as _;
use std::process::Output;

/// Returns the suite for test `name` ([`p11kit_tokens`], whose module is the p11-kit client) and
/// the `SoftHSM` module of the direct path, or `None` when the test is skipped. Both variables go
/// through the same skip check, `suite_var`.
fn env(name: &str) -> Option<(Suite, String)> {
    env_with(name, "CAKEYS_P11KIT_CLIENT")
}

/// [`env`] with the p11-kit client that the variable `client` names.
fn env_with(name: &str, client: &str) -> Option<(Suite, String)> {
    let client = suite_var(client, "CAKEYS_P11KIT_REQUIRE", name)?;
    let direct = suite_var("CAKEYS_TEST_MODULE", "CAKEYS_P11KIT_REQUIRE", name)?;
    let suite = Suite::new(&format!("p11kit-{name}"), client, |client, dir| p11kit_tokens(client, &direct, dir));
    Some((suite, direct))
}

/// Opens a logged-in session on the exported token `kmp11` through `module` (the p11-kit client,
/// or the direct module).
fn session(module: &str) -> TestSession {
    open_session(module, "kmp11", "1234")
}

/// Returns the IDs that a `lock` run printed. The run prints one result per object, and this test
/// locks one object, so its result is the first.
fn ids(o: &Output) -> serde_json::Value {
    let results: Vec<serde_json::Value> = serde_json::from_str(&stdout(o)).unwrap();
    results[0]["ids"].clone()
}

/// A test-only AES-256 value that the test plants on the token, so that the host knows it.
const AES_VALUE: [u8; 32] = *b"p11-kit forwarding aes vector!!!";
const HMAC_VALUE: [u8; 32] = *b"p11-kit forwarding hmac vector!!";

#[test]
#[expect(clippy::format_push_string, reason = "the fixture TOML bodies are appended as += format!(...)")]
fn p11kit_and_direct_paths_agree() {
    let Some((e, direct)) = env("agree") else { return };
    let s = session(&direct);
    s.create_object(&[
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::Token(true),
        Attribute::Label(b"fwd-aes".to_vec()),
        Attribute::Value(AES_VALUE.to_vec()),
        Attribute::Sign(true),
        Attribute::Encrypt(true),
        Attribute::Wrap(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ])
    .unwrap();
    s.create_object(&[
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Token(true),
        Attribute::Label(b"fwd-hmac".to_vec()),
        Attribute::Value(HMAC_VALUE.to_vec()),
        Attribute::Sign(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ])
    .unwrap();
    drop(s);

    let kinds = [
        ("fwd-p256", "keyType = \"CKK_EC\"\ncurve = \"secp256r1\""),
        ("fwd-p521", "keyType = \"CKK_EC\"\ncurve = \"secp521r1\""),
        ("fwd-rsa3072", "keyType = \"CKK_RSA\"\nmodulusBits = 3072"),
    ];
    let mut body = String::new();
    for (k, ty) in kinds {
        body += &format!(
            "[objects.{k}]\nclass = \"CKO_PRIVATE_KEY\"\n{ty}\n\n\
             [specs.{k}]\nobject = \"{k}\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.fwd = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"create\" }}\n\
             tokens.direct = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"adopt\" }}\n\n\
             [specs.{k}-pub]\nobject = \"{k}\"\n\
             tokens.fwd-anon = {{ locator = {{ CKA_LABEL = \"{k}\" }}, origin = \"adopt\", publicOnly = true }}\n\n"
        );
    }
    body += r#"
[objects.aes]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes]
object = "aes"
attributes = { CKA_SIGN = true, CKA_ENCRYPT = true, CKA_WRAP = true, CKA_EXTRACTABLE = false }
tokens.fwd = { locator = { CKA_LABEL = "fwd-aes" }, origin = "adopt" }
tokens.direct = { locator = { CKA_LABEL = "fwd-aes" }, origin = "adopt" }

[objects.hmac]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.hmac]
object = "hmac"
attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = false }
tokens.fwd = { locator = { CKA_LABEL = "fwd-hmac" }, origin = "adopt" }
"#;
    e.config(&body);

    // Each key is generated through the forwarded token, and then the same object is opened
    // directly. Both paths must give the same identity.
    for (k, _) in kinds {
        assert_eq!(e.code(&["create", "--spec", k, "--token", "fwd"]), 22, "{k}");
        assert_eq!(e.code(&["lock", "--spec", k, "--token", "direct"]), 22, "{k}: direct agrees");
        let pubs = format!("{k}-pub");
        assert_eq!(e.code(&["lock", "--spec", &pubs, "--token", "fwd-anon"]), 22, "{k}");
        assert_eq!(e.locked_id(k, "rfc7093m4"), sri(&oracle_spki(&session(&direct), k)), "{k}");
    }

    // AES: p11-kit forwards CMAC and ECB but not key wrap, so the forwarded path computes two of
    // the three commitments. Those two still match the direct path, which computes all three.
    let o = e.run(&["lock", "--spec", "aes", "--token", "fwd"]);
    assert_eq!(code(&o), 22);
    assert_eq!(ids(&o).as_object().unwrap().keys().collect::<Vec<_>>(), ["cmac", "kcv-ecb"]);
    assert_eq!(e.code(&["lock", "--spec", "aes", "--token", "direct"]), 22);
    for scheme in ["cmac", "kcv-ecb", "kw"] {
        assert_eq!(e.locked_id("aes", scheme), aes_commitment(&AES_VALUE[..], scheme), "{scheme}");
    }

    assert_eq!(e.code(&["lock", "--spec", "hmac", "--token", "fwd"]), 22);
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&HMAC_VALUE).unwrap();
    mac.update(b"key-management/v1/commitment/CKK_GENERIC_SECRET/256");
    assert_eq!(e.locked_id("hmac", "commitment"), sri(&mac.finalize().into_bytes()));
}

#[test]
fn p11kit_refuses_what_it_cannot_forward_before_creating() {
    let Some((e, direct)) = env("refusals") else { return };
    e.config(
        r#"
[objects.ed]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC_EDWARDS"
curve = "edwards25519"

[specs.ed]
object = "ed"
attributes = { CKA_SIGN = true }
tokens.fwd = { locator = { CKA_LABEL = "fwd-refused-ed" }, origin = "create" }

[objects.aes-x]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes-x]
object = "aes-x"
attributes = { CKA_SIGN = false, CKA_ENCRYPT = false, CKA_WRAP = false, CKA_EXTRACTABLE = true }
tokens.fwd = { locator = { CKA_LABEL = "fwd-refused-aes-x" }, origin = "create" }

[objects.aes-kek]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes-kek]
object = "aes-kek"
attributes = { CKA_WRAP = true, CKA_EXTRACTABLE = false }
tokens.fwd = { locator = { CKA_LABEL = "fwd-refused-kek" }, origin = "create" }
"#,
    );
    let mut said = String::new();
    for (spec, label) in [("ed", "fwd-refused-ed"), ("aes-kek", "fwd-refused-kek")] {
        let o = e.run(&["create", "--spec", spec, "--token", "fwd", "--no-update-lock"]);
        assert_eq!(code(&o), 15, "{spec}");
        let _ = write!(said, "{spec}: {}", stderr(&o));
        let left = session(&direct).find_objects(&[Attribute::Label(label.as_bytes().to_vec())]).unwrap();
        assert!(left.is_empty(), "{spec}: nothing created");
    }
    assert_said!(said, @"
    ed: note: create: 'ed' (spec 'ed') on token 'fwd': token 'fwd': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    error: unsupported: token 'fwd' lacks CKM_EC_EDWARDS_KEY_PAIR_GEN needed for mode 'direct' of 'ed' (spec 'ed') on token 'fwd' (hint for p11-kit: the token is forwarded by p11-kit, whose RPC drops some mechanisms (before release 0.26.6, also AES key wrap and EdDSA/Edwards); the module behind it is hidden, so set `provider` to its provider for module-specific fix-ups)
    aes-kek: note: create: 'aes-kek' (spec 'aes-kek') on token 'fwd': token 'fwd': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    error: unsupported: token 'fwd' lacks CKM_AES_KEY_WRAP needed for mode 'commitment' of 'aes-kek' (spec 'aes-kek') on token 'fwd' (hint for p11-kit: the token is forwarded by p11-kit, whose RPC drops some mechanisms (before release 0.26.6, also AES key wrap and EdDSA/Edwards); the module behind it is hidden, so set `provider` to its provider for module-specific fix-ups)
    ");
    // AES key wrap does not cross p11-kit, but wrap-rebind falls back to AES-GCM and AES-CBC with
    // padding (`REBIND_WRAPS`), which do: the key is made, and its first use is reported (18).
    let o = e.run(&["create", "--spec", "aes-x", "--token", "fwd", "--no-update-lock"]);
    assert_eq!(code(&o), 18, "{}", stderr(&o));
}

/// Through p11-kit 0.26.6, whose RPC carries AES key wrap and `EdDSA`, cakeys makes the keys that it
/// refuses through the release before it ([`p11kit_refuses_what_it_cannot_forward_before_creating`]).
/// Afterwards, `validate` knows the release from the mechanisms that the lock recorded.
#[test]
fn p11kit_0_26_6_forwards_key_wrap_and_eddsa() {
    let Some((e, _)) = env_with("newer", "CAKEYS_P11KIT_0_26_6_CLIENT") else { return };
    e.config(
        r#"
[objects.ed]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC_EDWARDS"
curve = "edwards25519"

[specs.ed]
object = "ed"
attributes = { CKA_SIGN = true }
tokens.fwd-softhsm = { locator = { CKA_LABEL = "fwd-new-ed" }, origin = "create" }

[objects.aes-kek]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.aes-kek]
object = "aes-kek"
attributes = { CKA_WRAP = true, CKA_EXTRACTABLE = false }
tokens.fwd-softhsm = { locator = { CKA_LABEL = "fwd-new-kek" }, origin = "create" }
"#,
    );
    for (spec, scheme) in [("ed", "rfc7093m4"), ("aes-kek", "kw")] {
        let o = e.run(&["create", "--spec", spec, "--token", "fwd-softhsm"]);
        assert_eq!(code(&o), 22, "{spec}: {}", stderr(&o));
        assert!(e.locked_id(spec, scheme).starts_with("sha"), "{spec}");
    }
    let o = e.run(&["validate"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn p11kit_login_is_per_client() {
    let Some((e, _)) = env("login") else { return };
    e.config(
        "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.k]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\ntokens.fwd = { locator = { CKA_LABEL = \"fwd-login\" }, origin = \"create\" }\n\
         tokens.fwd-anon = { locator = { CKA_LABEL = \"fwd-login\" }, origin = \"adopt\" }\n\n\
         [specs.k-pub]\nobject = \"k\"\ntokens.fwd-anon = { locator = { CKA_LABEL = \"fwd-login\" }, origin = \"adopt\", publicOnly = true }\n",
    );
    assert_eq!(e.code(&["create", "--spec", "k", "--token", "fwd"]), 22);
    // Meanwhile, another client of the same server holds a logged-in session...
    let held = session(&e.module);
    // ...but a client without the PIN still cannot see the private key, and cakeys says so (16,
    // `needs-login`) instead of reporting the key as not found (11). The public half works.
    let o = e.run(&["lock", "--spec", "k", "--token", "fwd-anon", "--dry-run"]);
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: unavailable: 'k' (spec 'k') on token 'fwd-anon': a session without login cannot see private objects, so it cannot tell it is not there; configure pinFile or pinEnv for token 'fwd-anon'");
    assert_eq!(e.code(&["lock", "--spec", "k-pub", "--token", "fwd-anon"]), 22);
    drop(held);
}

/// A `p11-kit server` of this test's own, which stops when it is dropped.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Each token has its own socket (`moduleEnvironment.P11_KIT_SERVER_ADDRESS`). Two servers forward
/// two `SoftHSM` directories that hold copies of one token, so the label and the serial are the
/// same, and only the socket tells the tokens apart. One run makes a key on each, without the
/// process's own `P11_KIT_SERVER_ADDRESS`, and one process holds both tokens open.
#[test]
fn p11kit_each_token_has_its_own_socket() {
    let Some((e, direct)) = env("sockets") else { return };
    let first = std::env::var("P11_KIT_SERVER_ADDRESS").unwrap();
    // Beside the first socket, whose path is short enough for sun_path.
    let dir = std::path::PathBuf::from(first.strip_prefix("unix:path=").unwrap()).with_file_name("second");
    let conf = std::fs::read_to_string(std::env::var_os("SOFTHSM2_CONF").unwrap()).unwrap();
    let tokens = conf.lines().find_map(|l| l.strip_prefix("directories.tokendir = ")).unwrap();
    let (copy, second_conf, socket) = (dir.join("tokens"), dir.join("softhsm2.conf"), dir.join("p11.sock"));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(
        std::process::Command::new("cp").arg("-r").args([tokens.as_ref(), copy.as_path()]).status().unwrap().success()
    );
    std::fs::write(&second_conf, conf.replace(tokens, copy.to_str().unwrap())).unwrap();
    let mut server = Server(
        std::process::Command::new("p11-kit")
            .args(["server", "-f", "-n"])
            .arg(&socket)
            .args(["--provider", &direct, "pkcs11:token=kmp11"])
            .env("SOFTHSM2_CONF", &second_conf)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(socket.exists() && server.0.try_wait().unwrap().is_none(), "the second p11-kit server did not come up");
    let second = format!("unix:path={}", socket.display());

    let token = |name: &str, address: &str| {
        format!(
            "[tokens.{name}]\nmodule = \"{}\"\ntokenLabel = \"kmp11\"\npinFile = \"{}\"\n\
             moduleEnvironment = {{ P11_KIT_SERVER_ADDRESS = \"{address}\" }}\n\n",
            e.module,
            e.dir.join("pin").display()
        )
    };
    let key = |name: &str, token: &str| {
        format!(
            "[objects.{name}]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.{name}]\nobject = \"{name}\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.{token} = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"create\" }}\n\n"
        )
    };
    e.config(&(token("a", &first) + &token("b", &second) + &key("sock-a", "a") + &key("sock-b", "b")));
    let run = |args: &[&str]| code(&e.command().env_remove("P11_KIT_SERVER_ADDRESS").output(args));
    assert_eq!(run(&["create"]), 22);
    for key in ["sock-a", "sock-b"] {
        assert_eq!(run(&["check", key]), 0, "{key}");
    }

    // Each key is behind its own socket only. Both tokens are open in this process.
    let cfg = cakeys_core::config::load_config(&e.dir.join("keys.toml")).unwrap();
    cakeys_profile::Set::activate_embedded().unwrap();
    let registry = cakeys_pkcs11::Registry::new();
    let open = |name: &str| {
        let access = cakeys_pkcs11::token::Access::Read;
        cakeys_pkcs11::Token::open(
            name,
            &cfg.tokens()[name],
            None,
            &registry,
            access,
            cakeys_pkcs11::ChainTime::Unchecked,
        )
        .unwrap()
    };
    let (a, b) = (open("a"), open("b"));
    let holds = |tok: &cakeys_pkcs11::Token, label: &str| {
        !tok.raw().find_objects(&[Attribute::Label(label.into())]).unwrap().is_empty()
    };
    for _ in 0..2 {
        assert_eq!((holds(&a, "sock-a"), holds(&a, "sock-b")), (true, false));
        assert_eq!((holds(&b, "sock-a"), holds(&b, "sock-b")), (false, true));
    }
}
