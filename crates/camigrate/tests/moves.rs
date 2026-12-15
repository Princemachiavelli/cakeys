//! Cross-token move-matrix tests across every available reference token (`SoftHSM`, kryoptic,
//! p11-kit, swtpm/tpm2-pkcs11; docs/CAMIGRATE.md D9). Kept in its own test binary so
//! `nix/test-tokens.sh` starts per-test p11-kit and swtpm environments for `moves/*` by binary
//! name while leaving `dry_run/*` on `SoftHSM` and kryoptic alone.

#[path = "../../cli/tests/common/mod.rs"]
mod common;
mod support;

use common::xref::{Env, Plant, Ref, env};
use common::*;
use cryptoki::object::{Attribute, CertificateType, KeyType, ObjectClass};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use std::fmt::Write as _;
use support::{CERT_P384, CERT_RSA, CREATE, IMPORT, cert_spki, names_transport, point_key, public_half, transport_key};
use x509_cert::der::{Decode as _, Encode as _};

const CERT_ED25519: &[u8] = include_bytes!("../../cli/tests/fixtures/adopt-cert-ed25519.der");

/// One public class of the matrix: its object (and keys.toml type), the attributes that its specs
/// declare (the target's creation template: docs/CAMIGRATE.md D6), the planting template of its
/// material, and whether tpm2-pkcs11 creates it from a value (its profile's public accept rows).
struct Public {
    name: &'static str,
    ty: &'static str,
    attributes: &'static str,
    material: fn() -> Vec<Attribute>,
    tpm2: bool,
}

/// Returns whether two references are on one token through one module (kryoptic and
/// kryoptic-der). Such references cannot both be opened in one process with their own settings,
/// so no move runs between them.
fn same_token(a: &Ref, b: &Ref) -> bool {
    a.module == b.module && a.token_label == b.token_label
}

/// Returns every (item, source, target) of a move matrix: each item on each source that `holds` it,
/// to each target on another token.
fn matrix<'a, T>(items: &'a [T], refs: &'a [Ref], holds: impl Fn(&Ref, &T) -> bool) -> Vec<(&'a T, &'a Ref, &'a Ref)> {
    items
        .iter()
        .flat_map(|i| refs.iter().map(move |s| (i, s)))
        .filter(|(i, s)| holds(s, i))
        .flat_map(|(i, s)| refs.iter().filter(move |d| !same_token(s, d)).map(move |d| (i, s, d)))
        .collect()
}

/// Returns whether the source `r` makes an extractable key `k`. tpm2-pkcs11 does not, because its
/// keys never leave the TPM. p11-kit does not make Edwards keys, because its RPC drops their
/// generation. kryoptic-der does not, because it reads kryoptic's token.
fn generates(r: &Ref, k: &Key) -> bool {
    matches!(r.plant, Plant::Create) && !(k.name == "k-ed25519" && r.name == "p11kit")
}

const PUBLIC: [Public; 5] = [
    Public {
        name: "pub-cert",
        ty: "class = \"CKO_CERTIFICATE\"\ncertificateType = \"CKC_X_509\"",
        attributes: "",
        material: || {
            let cert = x509_cert::Certificate::from_der(CERT_RSA).unwrap();
            vec![
                Attribute::Class(ObjectClass::CERTIFICATE),
                Attribute::CertificateType(CertificateType::X_509),
                Attribute::Subject(cert.tbs_certificate().subject().to_der().unwrap()),
                Attribute::Value(CERT_RSA.to_vec()),
            ]
        },
        tpm2: true,
    },
    Public {
        name: "pub-data",
        ty: "class = \"CKO_DATA\"",
        attributes: "attributes = { CKA_PRIVATE = false }\n",
        material: || {
            let value = b"camigrate public data".to_vec();
            vec![Attribute::Class(ObjectClass::DATA), Attribute::Private(false), Attribute::Value(value)]
        },
        tpm2: false,
    },
    Public {
        name: "pub-rsa",
        ty: "class = \"CKO_PUBLIC_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048",
        attributes: "",
        material: || {
            let key = rsa::PublicKey::from_public_key_der(&cert_spki(CERT_RSA)).unwrap();
            vec![
                Attribute::Class(ObjectClass::PUBLIC_KEY),
                Attribute::KeyType(KeyType::RSA),
                Attribute::Modulus(key.n().to_be_bytes_trimmed_vartime().to_vec()),
                Attribute::PublicExponent(key.e().to_be_bytes_trimmed_vartime().to_vec()),
            ]
        },
        tpm2: true,
    },
    Public {
        name: "pub-p384",
        ty: "class = \"CKO_PUBLIC_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp384r1\"",
        attributes: "",
        material: || point_key(CERT_P384, KeyType::EC, P384),
        tpm2: false,
    },
    Public {
        name: "pub-ed25519",
        ty: "class = \"CKO_PUBLIC_KEY\"\nkeyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\"",
        attributes: "",
        material: || point_key(CERT_ED25519, KeyType::EC_EDWARDS, ED25519),
        tpm2: false,
    },
];

/// One key class of the sealed matrix: its keys.toml type and the attributes that its specs
/// declare. The key is extractable, because otherwise it could never move (docs/CAMIGRATE.md D1).
struct Key {
    name: &'static str,
    ty: &'static str,
    attributes: &'static str,
}

const KEYS: [Key; 5] = [
    Key {
        name: "k-p256",
        ty: "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"",
        attributes: "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n",
    },
    Key {
        name: "k-ed25519",
        ty: "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\"",
        attributes: "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n",
    },
    Key {
        name: "k-rsa",
        ty: "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048",
        attributes: "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n",
    },
    Key {
        name: "k-aes",
        ty: "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32",
        attributes: "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n",
    },
    Key {
        name: "k-hmac",
        ty: "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_GENERIC_SECRET\"\nvalueLen = 32",
        attributes: "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n",
    },
];

/// Checks that the plan of `export --dry-run` (docs/CAMIGRATE.md phase 1) follows each side's
/// capabilities. Between the software references, the plan uses the composed sealed method with
/// the strongest OAEP hash that both sides implement. To tpm2-pkcs11, and through p11-kit (whose
/// RPC drops AES key wrap), a key moves only through the host, and only with the flag. To a file,
/// a key moves only with the flag. A key that was made non-extractable never moves. A sealed plan
/// needs a transport key realised on the target (docs/CAMIGRATE.md D3), and without --dry-run,
/// the export writes the bundle.
#[test]
fn export_plans_follow_each_sides_capabilities() {
    let Some(e) = env("export-plan") else { return };
    let named = |n: &str| e.refs.iter().find(|r| r.name == n);
    let Some([soft, kry]) = e.needs("export-plan", ["softhsm", "kryoptic"]) else { return };
    let p256 = |o: &str| {
        format!("[objects.{o}]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n")
    };
    let attrs = |x: bool| format!("attributes = {{ CKA_SIGN = true, CKA_EXTRACTABLE = {x} }}\n");
    let body = p256("movable")
        + &p256("fixed")
        + &p256("movable-k")
        + &Env::spec("movable", "movable", &attrs(true), &[soft], "xref-mv", CREATE)
        + &Env::spec("fixed", "fixed", &attrs(false), &[soft], "xref-fx", CREATE)
        + &Env::spec("movable-k", "movable-k", &attrs(true), &[kry], "xref-mvk", CREATE)
        + &e.refs.iter().filter(|r| r.name.starts_with("kryoptic")).map(transport_key).collect::<String>();
    names_transport(&e, &body, |r| r.name.starts_with("kryoptic"));
    for (spec, r) in [("movable", soft), ("fixed", soft), ("movable-k", kry)] {
        assert_eq!(code(&e.cakeys(r, &["create", "--spec", spec, "--token", r.name])), 22, "{spec}");
    }
    let plan = |r: &Ref, args: &[&str]| -> (i32, serde_json::Value) {
        let mut a = vec!["export"];
        a.extend_from_slice(args);
        a.extend(["--from", r.name, "--dry-run", "--json"]);
        let o = e.run(r, &a);
        (code(&o), serde_json::from_str(&stdout(&o)).unwrap_or_default())
    };
    let first = |v: &serde_json::Value| {
        let p = &v["plans"][0];
        (p["method"].as_str().map(str::to_owned), p["exposure"].as_str().map(str::to_owned), p["ready"].as_bool())
    };
    let some = |s: &str| Some(s.to_owned());

    let (c, v) = plan(soft, &["movable", "--to", "kryoptic"]);
    assert_eq!((c, first(&v)), (15, (some("rsa-oaep-sha1+aes-kwp"), some("sealed"), Some(false))), "{v}");
    assert_said!(v["plans"][0]["reasons"][0].as_str().unwrap(), @"transport key 'tk-kryoptic' is not realised on 'kryoptic' in the lock: lock it there first");
    for r in e.refs.iter().filter(|r| r.name.starts_with("kryoptic")) {
        let o = e.cakeys(r, &["create", "--spec", &format!("tk-{}", r.name), "--token", r.name]);
        assert_eq!(code(&o), 22, "{}", stderr(&o));
    }
    let (c, v) = plan(soft, &["movable", "--to", "kryoptic"]);
    assert_eq!(c, 23, "{v}");
    assert_eq!(first(&v), (some("rsa-oaep-sha1+aes-kwp"), some("sealed"), Some(true)), "{v}");
    assert_eq!(v["capabilities"]["to"], "token");
    if named("kryoptic-der").is_some() {
        let (c, v) = plan(kry, &["movable-k", "--to", "kryoptic-der"]);
        assert_eq!((c, first(&v).0), (23, some("rsa-oaep-sha256+aes-kwp")), "{v}");
    }
    let (c, v) = plan(soft, &["fixed", "--to", "kryoptic"]);
    assert_eq!((c, first(&v).0), (15, None), "{v}");
    assert_said!(v["plans"][0]["reasons"][0].as_str().unwrap(), @"not extractable: exportability is fixed when a key is created (CKA_EXTRACTABLE = false; docs/CAMIGRATE.md D1)");
    if named("tpm2").is_some() {
        let (c, v) = plan(soft, &["movable", "--to", "tpm2"]);
        assert_eq!((c, first(&v)), (15, (some("tpm2-ptool"), some("host"), Some(false))), "{v}");
        assert_said!(v["plans"][0]["reasons"][0].as_str().unwrap(), @"the host path needs --allow-host-plaintext (docs/CAMIGRATE.md D2)");
        // Even with the flag, an export cannot use the host path, because a bundle carries only
        // sealed keys.
        let (c, v) = plan(soft, &["movable", "--to", "tpm2", "--allow-host-plaintext"]);
        assert_eq!((c, first(&v).2), (15, Some(false)), "{v}");
        assert_said!(v["plans"][0]["reasons"][0].as_str().unwrap(), @"a bundle carries sealed keys and public objects, not tpm2-ptool: move it with `camigrate migrate`");
        // The plan's notes say why no sealed method carries the key (this note comes first), and
        // then what the target changes about the key.
        let notes: Vec<&str> =
            v["plans"][0]["notes"].as_array().unwrap().iter().filter_map(serde_json::Value::as_str).collect();
        assert_said!(notes.join("\n"), @"
        not sealed: tpm2 (tpm2-pkcs11) unwraps nothing
        tpm2 can attest the key's residence, not its generation (CKA_LOCAL = false)
        the key enters tpm2_ptool's own process, which cakeys cannot zeroize, through an in-memory file, never a file on disk
        tpm2_ptool takes tpm2's user PIN only on its command line, where other local users can read it while it runs
        ");
    }
    if named("p11kit").is_some() {
        let (c, v) = plan(soft, &["movable", "--to", "p11kit"]);
        assert_eq!((c, first(&v)), (15, (some("host-pkcs8"), some("host"), Some(false))), "{v}");
    }
    let (c, v) = plan(soft, &["movable", "--to-key-file", "pkcs8", "--allow-host-plaintext"]);
    assert_eq!((c, first(&v)), (23, (some("pkcs8-pbes2"), some("file"), Some(true))), "{v}");
    // PKCS#12 carries the key with its certificate, and the lock pairs no certificate with this
    // key. The plan says so, because the export itself would refuse it.
    let (c, v) = plan(soft, &["movable", "--to-key-file", "pkcs12", "--allow-host-plaintext"]);
    assert_eq!((c, first(&v)), (15, (some("pkcs12"), some("file"), Some(false))), "{v}");
    assert_said!(v["plans"][0]["reasons"][0].as_str().unwrap(), @"pkcs12 carries the key with its certificate, and the lock pairs no certificate with 'movable' on 'softhsm': lock it there, or export --to-key-file pkcs8");
    // Every object on the source gets one plan. Without names, the export takes what can move, so
    // its plan passes (23) and shows the blocked object, as the export itself does.
    let (c, v) = plan(soft, &["--to", "kryoptic"]);
    assert_eq!((c, v["plans"].as_array().map(Vec::len)), (23, Some(2)), "{v}");
    assert_eq!(v["plans"].as_array().unwrap().iter().filter(|p| p["ready"] == false).count(), 1, "{v}");
    let o = e.run(soft, &["export", "movable", "--from", "softhsm", "--to", "kryoptic"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let bundle: toml::Table = toml::from_str(&stdout(&o)).unwrap();
    assert_eq!(bundle["keys"][0]["method"].as_str(), Some("rsa-oaep-sha1+aes-kwp"));
    assert_eq!(bundle["transport"]["object"].as_str(), Some("tk-kryoptic"));
}

/// Checks the dry-run property for the `public` rows (docs/CAMIGRATE.md D9, phase 2). For every
/// public class, source reference and target reference, the verdict of `migrate --dry-run` is the
/// outcome. A ready plan moves the object and records it with its `origin`, and `cakeys check`
/// then accepts it on the target, which shows that the lock that camigrate wrote loads and that
/// the identity survived the move. A blocked plan exits 15, with the lock unchanged and the target
/// locator empty.
#[test]
fn public_moves_do_what_the_plan_says() {
    let Some(e) = env("public-moves") else { return };
    // A source holds the class when the class was planted there. kryoptic-der reads kryoptic's
    // token.
    let holds = |r: &Ref, c: &Public| c.tpm2 || r.plant != Plant::Ptool;
    let pairs = matrix(&PUBLIC, &e.refs, holds);
    let target_label = |c: &Public, s: &Ref, d: &Ref| format!("cm-{}-{}-{}", c.name, s.name, d.name);
    let target_spec = |c: &Public, s: &Ref, d: &Ref| format!("{}-{}-{}", c.name, s.name, d.name);
    for r in e.refs(|r| r.plant != Plant::Shared) {
        let s = open_session(&r.module, r.token_label, "1234");
        for c in PUBLIC.iter().filter(|c| holds(r, c)) {
            let mut t = (c.material)();
            t.extend([Attribute::Token(true), Attribute::Label(format!("cm-{}", c.name).into_bytes())]);
            s.create_object(&t).unwrap_or_else(|err| panic!("planting {} on {}: {err}", c.name, r.name));
        }
    }
    let mut body = String::new();
    for c in &PUBLIC {
        write!(body, "[objects.{}]\n{}\n\n", c.name, c.ty).unwrap();
        for r in e.refs.iter().filter(|r| holds(r, c)) {
            body += &Env::spec(
                &format!("{}-src-{}", c.name, r.name),
                c.name,
                c.attributes,
                &[r],
                &format!("cm-{}", c.name),
                "",
            );
        }
    }
    for (c, s, d) in &pairs {
        body += &Env::spec(&target_spec(c, s, d), c.name, c.attributes, &[d], &target_label(c, s, d), IMPORT);
    }
    e.config(&body);
    for c in &PUBLIC {
        for r in e.refs.iter().filter(|r| holds(r, c)) {
            let spec = format!("{}-src-{}", c.name, r.name);
            let o = e.cakeys(r, &["lock", "--spec", &spec, "--token", r.name]);
            assert_eq!(code(&o), 22, "{spec}: {}", stderr(&o));
        }
    }
    let lock_path = e.dir.join("keys.lock");
    let mut rows = Vec::new();
    for (c, s, d) in &pairs {
        let spec = target_spec(c, s, d);
        let args = ["migrate", c.name, "--from", s.name, "--to", d.name, "--spec", &spec];
        let o = e.run(s, &[&args[..], &["--dry-run", "--json"]].concat());
        let plan: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
        let ready = plan["plans"][0]["ready"].as_bool().unwrap();
        assert_eq!(code(&o) == 23, ready, "{spec}: the dry run's exit and its plan disagree");
        let before = std::fs::read(&lock_path).unwrap();
        if ready {
            // `export` gets the same verdict. A public object needs no transport key (neither
            // token names one here), so its bundle names none, and a dry-run import accepts it.
            let out = e.dir.join(format!("{spec}.bundle.toml"));
            let out = out.to_str().unwrap();
            let exported = e.run(s, &["export", c.name, "--from", s.name, "--to", d.name, "--out", out]);
            assert_eq!(code(&exported), 0, "{spec}: export: {}", stderr(&exported));
            let bundle: toml::Value = toml::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
            assert!(bundle.get("transport").is_none() && bundle.get("kek").is_none(), "{spec}: {bundle}");
            let checked = e.run(d, &["import", "--to", d.name, "--in", out, "--spec", &spec, "--dry-run"]);
            assert_eq!(code(&checked), 23, "{spec}: import --dry-run: {}", stderr(&checked));
            assert_eq!(std::fs::read(&lock_path).unwrap(), before, "{spec}: an export or a dry run changed the lock");
        }
        let o = e.run(s, &args);
        let row = format!("{spec}: plan {}, move exit {}", if ready { "ready" } else { "blocked" }, code(&o));
        if ready {
            assert_eq!(code(&o), 22, "{row}: {}", stderr(&o));
            let lock: toml::Value = toml::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
            let origin = &lock["realisations"][spec.as_str()][d.name]["provenance"]["origin"];
            assert_eq!(origin["from"].as_str(), Some(s.name), "{row}");
            assert_eq!((origin["method"].as_str(), origin["exposure"].as_str()), (Some("public"), Some("public")));
            let v = e.cakeys(d, &["check", "--spec", &spec, "--token", d.name]);
            assert_eq!(code(&v), 0, "{row}: cakeys check: {}", stderr(&v));
            // A re-run moves nothing and changes nothing.
            let again = std::fs::read(&lock_path).unwrap();
            assert_eq!(code(&e.run(s, &args)), 0, "{row}: the re-run");
            assert_eq!(std::fs::read(&lock_path).unwrap(), again, "{row}: the re-run changed the lock");
        } else {
            assert_eq!(code(&o), 15, "{row}: {}", stderr(&o));
            assert_eq!(std::fs::read(&lock_path).unwrap(), before, "{row}: a refused move changed the lock");
            let left = open_session(&d.module, d.token_label, "1234").labelled(&target_label(c, s, d));
            assert!(left.is_empty(), "{row}: a refused move left objects on the target");
        }
        rows.push(row);
    }
    eprintln!("public moves:\n  {}", rows.join("\n  "));
    assert!(rows.iter().any(|r| r.contains("ready")), "no public move was planned ready");
}

/// Checks the dry-run property for the sealed rows (docs/CAMIGRATE.md D9, phase 3). For every key
/// class, source reference and target reference, the verdict of `migrate --dry-run` is the
/// outcome. Each key is generated on its source (`origin = "create"`, and `import` on its
/// targets), and each target holds a transport key. A ready move exits 0 and records its `origin`,
/// and `cakeys check` then accepts the key on the target. That check proves possession, so the
/// unwrapped key is the locked one. A blocked move exits 15, with the lock unchanged and nothing on
/// the target.
#[test]
fn sealed_moves_do_what_the_plan_says() {
    let Some(e) = env("sealed-moves") else { return };
    let pairs = matrix(&KEYS, &e.refs, generates);
    let object = |k: &Key, s: &Ref| format!("{}-{}", k.name, s.name);
    let target_label = |k: &Key, s: &Ref, d: &Ref| format!("cm-{}-{}-{}", k.name, s.name, d.name);
    let target_spec = |k: &Key, s: &Ref, d: &Ref| format!("{}-{}-{}", k.name, s.name, d.name);
    let unwraps = |d: &Ref| d.plant != Plant::Ptool;
    let mut body = e.refs.iter().filter(|d| unwraps(d)).map(transport_key).collect::<String>();
    for k in &KEYS {
        for s in e.refs.iter().filter(|s| generates(s, k)) {
            let o = object(k, s);
            write!(body, "[objects.{o}]\n{}\n\n", k.ty).unwrap();
            body += &Env::spec(&format!("{o}-src"), &o, k.attributes, &[s], &format!("cm-{o}"), CREATE);
        }
    }
    for (k, s, d) in &pairs {
        body += &Env::spec(&target_spec(k, s, d), &object(k, s), k.attributes, &[d], &target_label(k, s, d), IMPORT);
    }
    names_transport(&e, &body, unwraps);
    // p11-kit hides the module behind it, so its capabilities are those of a spec-compliant
    // module until keys.toml names that module's provider (docs/ARCHITECTURE.md, "Providers").
    // This p11-kit forwards `SoftHSM`, whose unwrapped secret keys lose their length
    // (`move.secret-unwrap` is no).
    let config = e.dir.join("keys.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let provider = |p: &str| {
        let named = if p.is_empty() { String::new() } else { format!("provider = \"{p}\"\n") };
        std::fs::write(&config, text.replace("[tokens.p11kit]\n", &format!("[tokens.p11kit]\n{named}"))).unwrap();
    };
    provider("softhsm");
    for d in e.refs.iter().filter(|d| unwraps(d)) {
        let o = e.cakeys(d, &["create", "--spec", &format!("tk-{}", d.name), "--token", d.name]);
        assert_eq!(code(&o), 22, "transport key on {}: {}", d.name, stderr(&o));
    }
    for k in &KEYS {
        for s in e.refs.iter().filter(|s| generates(s, k)) {
            let spec = format!("{}-src", object(k, s));
            let o = e.cakeys(s, &["create", "--spec", &spec, "--token", s.name]);
            assert_eq!(code(&o), 22, "{spec}: {}", stderr(&o));
        }
    }
    // When the module behind p11-kit is not named, it is planned as spec-compliant, with a
    // warning. When it is named, its own claims decide: `SoftHSM`'s claims block a secret key, and
    // kryoptic's claims do not.
    let (kry, p11) = (e.refs.iter().find(|r| r.name == "kryoptic"), e.refs.iter().find(|r| r.name == "p11kit"));
    if let (Some(s), Some(d)) = (kry, p11) {
        let (spec, o) = (target_spec(&KEYS[3], s, d), object(&KEYS[3], s));
        let mut said = String::new();
        for (named, ready) in [("", true), ("softhsm", false), ("kryoptic", true)] {
            provider(named);
            let args = ["migrate", &o, "--from", s.name, "--to", d.name, "--spec", &spec, "--dry-run", "--json"];
            let out = e.run(s, &args);
            let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
            let row = format!("{spec} with provider '{named}'");
            assert_eq!(plan["plans"][0]["ready"].as_bool(), Some(ready), "{row}: {plan}");
            write!(said, "{row}: {}", stderr(&out)).unwrap();
        }
        assert_said!(said, @"
        k-aes-kryoptic-p11kit with provider '': warning: 'p11kit' is planned as a spec-compliant module: p11-kit/0.26: p11-kit is a passthrough with limits of its own (the mechanisms its RPC drops); the module behind it is hidden, so none of that module's quirks apply until keys.toml names its `provider`; set `provider` in [tokens.p11kit]
        k-aes-kryoptic-p11kit with provider 'softhsm': error: unsupported: 1 of 1 objects cannot move as invoked (k-aes-kryoptic: the host path needs --allow-host-plaintext (docs/CAMIGRATE.md D2))
        k-aes-kryoptic-p11kit with provider 'kryoptic':
        ");
        provider("softhsm");
    }
    let lock_path = e.dir.join("keys.lock");
    let mut rows = Vec::new();
    for (k, s, d) in &pairs {
        let (spec, o) = (target_spec(k, s, d), object(k, s));
        let args = ["migrate", o.as_str(), "--from", s.name, "--to", d.name, "--spec", &spec];
        let out = e.run(s, &[&args[..], &["--dry-run", "--json"]].concat());
        let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        let ready = plan["plans"][0]["ready"].as_bool().unwrap();
        assert_eq!(code(&out) == 23, ready, "{spec}: the dry run's exit and its plan disagree");
        let method = plan["plans"][0]["method"].as_str().unwrap_or("-").to_owned();
        let before = std::fs::read(&lock_path).unwrap();
        let out = e.run(s, &args);
        let row =
            format!("{spec}: {method}, plan {}, move exit {}", if ready { "ready" } else { "blocked" }, code(&out));
        if ready {
            assert_eq!(code(&out), 22, "{row}: {}", stderr(&out));
            let lock: toml::Value = toml::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
            let origin = &lock["realisations"][spec.as_str()][d.name]["provenance"]["origin"];
            assert_eq!(origin["from"].as_str(), Some(s.name), "{row}");
            assert_eq!(origin["method"].as_str(), Some(method.as_str()), "{row}");
            let v = e.cakeys(d, &["check", "--spec", &spec, "--token", d.name]);
            assert_eq!(code(&v), 0, "{row}: cakeys check: {}", stderr(&v));
            // An unwrapped private key's public half is made in the same way as a generated key's
            // public half: it verifies and is public, whatever the token's own default for an
            // object is.
            if k.ty.contains("CKO_PRIVATE_KEY") && matches!(d.name, "softhsm" | "kryoptic") {
                assert_eq!(public_half(d, &target_label(k, s, d)), (true, false), "{row}");
            }
        } else {
            assert_eq!(code(&out), 15, "{row}: {}", stderr(&out));
            assert_eq!(std::fs::read(&lock_path).unwrap(), before, "{row}: a refused move changed the lock");
            let left = open_session(&d.module, d.token_label, "1234").labelled(&target_label(k, s, d));
            assert!(left.is_empty(), "{row}: a refused move left objects on the target");
        }
        rows.push(row);
    }
    eprintln!("sealed moves:\n  {}", rows.join("\n  "));
    assert!(rows.iter().any(|r| r.contains("plan ready")), "no sealed move was planned ready");
}

/// Checks the dry-run property for the host paths (docs/CAMIGRATE.md D2, D9, phase 4). Every
/// target holds no transport key, so the moves that can go through the host with `--allow-host-plaintext`
/// use `host-pkcs8` or `host-raw` (for a target that cannot unwrap the key, like `SoftHSM` for
/// secret keys or p11-kit without AES key wrap), or `tpm2-ptool` into tpm2-pkcs11. Every other row
/// also runs: the dry run's exit code is its plan's exit code, and a blocked move exits 15 with the
/// lock and the target unchanged. Each host method that the references allow moves at least one
/// key.
#[test]
fn host_moves_do_what_the_plan_says() {
    let Some(e) = env("host-moves") else { return };
    let pairs = matrix(&KEYS, &e.refs, generates);
    let object = |k: &Key, s: &Ref| format!("h{}-{}", k.name, s.name);
    let target_label = |k: &Key, s: &Ref, d: &Ref| format!("hm-{}-{}-{}", k.name, s.name, d.name);
    let target_spec = |k: &Key, s: &Ref, d: &Ref| format!("h{}-{}-{}", k.name, s.name, d.name);
    let mut body = String::new();
    for k in &KEYS {
        for s in e.refs.iter().filter(|s| generates(s, k)) {
            let o = object(k, s);
            write!(body, "[objects.{o}]\n{}\n\n", k.ty).unwrap();
            body += &Env::spec(&format!("{o}-src"), &o, k.attributes, &[s], &format!("hm-{o}"), CREATE);
        }
    }
    for (k, s, d) in &pairs {
        body += &Env::spec(&target_spec(k, s, d), &object(k, s), k.attributes, &[d], &target_label(k, s, d), IMPORT);
    }
    e.config(&body);
    let config = e.dir.join("keys.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("[tokens.p11kit]\n", "[tokens.p11kit]\nprovider = \"softhsm\"\n")).unwrap();
    for k in &KEYS {
        for s in e.refs.iter().filter(|s| generates(s, k)) {
            let spec = format!("{}-src", object(k, s));
            let o = e.cakeys(s, &["create", "--spec", &spec, "--token", s.name]);
            assert_eq!(code(&o), 22, "{spec}: {}", stderr(&o));
        }
    }
    let lock_path = e.dir.join("keys.lock");
    let mut rows = Vec::new();
    for (k, s, d) in &pairs {
        let (spec, o) = (target_spec(k, s, d), object(k, s));
        let args = ["migrate", o.as_str(), "--from", s.name, "--to", d.name, "--spec", &spec, "--allow-host-plaintext"];
        let out = e.run(s, &[&args[..], &["--dry-run", "--json"]].concat());
        let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        let ready = plan["plans"][0]["ready"].as_bool().unwrap();
        assert_eq!(code(&out) == 23, ready, "{spec}: the dry run's exit and its plan disagree");
        let method = plan["plans"][0]["method"].as_str().unwrap_or("-").to_owned();
        let through_host = method.starts_with("host-") || method == "tpm2-ptool";
        let before = std::fs::read(&lock_path).unwrap();
        let out = e.run(s, &args);
        let row =
            format!("{spec}: {method}, plan {}, move exit {}", if ready { "ready" } else { "blocked" }, code(&out));
        rows.push(row.clone());
        // Every row runs, as the rows of the sealed matrix do. A row that the planner wrongly
        // blocks, or sends another way, fails here instead of being dropped.
        if !ready {
            assert_eq!(code(&out), 15, "{row}: {}", stderr(&out));
            assert_eq!(std::fs::read(&lock_path).unwrap(), before, "{row}: a refused move changed the lock");
            let left = open_session(&d.module, d.token_label, "1234").labelled(&target_label(k, s, d));
            assert!(left.is_empty(), "{row}: a refused move left objects on the target");
            continue;
        }
        assert_eq!(code(&out), 22, "{row}: {}", stderr(&out));
        let lock: toml::Value = toml::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
        let origin = &lock["realisations"][spec.as_str()][d.name]["provenance"]["origin"];
        assert_eq!(origin["method"].as_str(), Some(method.as_str()), "{row}");
        assert_eq!(origin["exposure"].as_str() == Some("host"), through_host, "{row}: {origin}");
        let v = e.cakeys(d, &["check", "--spec", &spec, "--token", d.name]);
        assert_eq!(code(&v), 0, "{row}: cakeys check: {}", stderr(&v));
        // A re-run finds the key there, verifies it, and changes nothing.
        let again = std::fs::read(&lock_path).unwrap();
        let out = e.run(s, &args);
        assert_eq!(code(&out), 0, "{row}: the re-run: {}", stderr(&out));
        assert_eq!(std::fs::read(&lock_path).unwrap(), again, "{row}: the re-run changed the lock");
    }
    eprintln!("host moves:\n  {}", rows.join("\n  "));
    if e.refs.iter().any(|r| r.name == "softhsm") && e.refs.iter().any(|r| r.name == "kryoptic") {
        assert!(
            rows.iter().any(|r| r.contains("host-raw, plan ready")),
            "no secret key moved through the host into SoftHSM"
        );
    }
    if e.refs.iter().any(|r| r.name == "p11kit") {
        assert!(
            rows.iter().any(|r| r.contains("host-pkcs8, plan ready")),
            "no private key moved through the host into p11-kit"
        );
    }
    if e.refs.iter().any(|r| r.name == "tpm2") {
        assert!(
            rows.iter().any(|r| r.contains("tpm2-ptool, plan ready")),
            "no key moved into tpm2-pkcs11 through tpm2_ptool"
        );
    }
}
