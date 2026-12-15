//! Tests of `check`: the key file that it prints, `check --token` over a whole token, and a
//! scheme that the token can never compute.

use super::*;

/// `check --format pkcs11-provider-pem` prints the key file that pkcs11-provider reads
/// (docs/CAKEYS.md, "The contract with programs"). OpenSSL loads the file through the provider,
/// the file's public key hashes to the locked `rfc7093m4`, and the key signs through the URI's
/// `pin-source` (the PIN file ends in a newline) and through its `pin-value`. Each signature
/// verifies under that public key with OpenSSL alone. A key without `CKA_ID` gets its key file
/// with a warning. A request that the output cannot carry is refused before any token is opened.
#[test]
fn check_pem_is_a_key_file_for_pkcs11_provider() {
    let name = "check_pem_is_a_key_file_for_pkcs11_provider";
    let Some(e) = env(name) else { return };
    // pkcs11-provider's directory (`ossl-modules`), from which OpenSSL loads `-provider pkcs11`.
    let Some(provider_dir) = suite_var("CAKEYS_PKCS11_PROVIDER_DIR", REF.require_var, name) else { return };
    // Both halves get a CKA_ID, because pkcs11-provider finds a private key's public half by
    // CKA_ID alone, and SoftHSM's private EC key holds no public point (no CKA_EC_POINT, and an
    // empty CKA_PUBLIC_KEY_INFO).
    e.config(
        &(EC.replace(r#"CKA_LABEL = "ec-lifecycle""#, r#"CKA_LABEL = "check-pem", CKA_ID = "c0""#) + PEM_REFUSALS),
    );
    assert_eq!(e.code(&["create", "--spec", "signing-soft", "--token", "ref"]), 22);
    let locked = e.locked_id("signing", "rfc7093m4");

    let openssl = |args: &[&str]| {
        let out = Command::new("openssl").env("PKCS11_PROVIDER_MODULE", &e.module).args(args).output().unwrap();
        eprintln!("$ openssl {}\n  exit={:?}\n  stderr={}", args.join(" "), out.status.code(), stderr(&out).trim());
        assert!(out.status.success(), "openssl {}", args.join(" "));
    };
    // List `default` first, as pkcs11-provider's own test configuration does. When the PKCS#11
    // provider is listed before `default`, it also serves the module's own OpenSSL calls, and
    // SoftHSM 2.7.0 then deadlocks (SoftHSMv2 #834).
    let via_provider = ["-provider-path", provider_dir.as_str(), "-provider", "default", "-provider", "pkcs11"];
    let data = e.dir.join("data");
    std::fs::write(&data, b"signed through a cakeys key file").unwrap();
    let (public, data) = (e.dir.join("public.der"), data.to_str().unwrap());

    let mut said = String::new();
    for (i, extra) in [&["--uri-pin", "source"][..], &["--uri-pin", "value", "--uri-module"]].into_iter().enumerate() {
        let out = e.run(&[&["check", "signing.id.rfc7093m4", "--format", "pkcs11-provider-pem"][..], extra].concat());
        assert_eq!(code(&out), 0);
        assert!(stdout(&out).starts_with("-----BEGIN PKCS#11 PROVIDER URI-----"), "{}", stdout(&out));
        writeln!(said, "{extra:?}:\n{}", stderr(&out)).unwrap();
        let (pem, sig) = (e.dir.join(format!("key-{i}.pem")), e.dir.join(format!("sig-{i}")));
        std::fs::write(&pem, &out.stdout).unwrap();
        let (pem, sig) = (pem.to_str().unwrap(), sig.to_str().unwrap());

        let public = public.to_str().unwrap();
        openssl(&[&["pkey"][..], &via_provider, &["-in", pem, "-pubout", "-outform", "DER", "-out", public]].concat());
        assert_eq!(sri(&std::fs::read(public).unwrap()), locked, "the key file names another key");
        openssl(&[&["dgst", "-sha256"][..], &via_provider, &["-sign", pem, "-out", sig, data]].concat());
        openssl(&["dgst", "-sha256", "-verify", public, "-keyform", "DER", "-signature", sig, data]);
    }
    // A key with a CKA_ID gets its key file without a warning.
    assert_shared_said!(said);
    // The URI holds what was asked for, and the plain check still prints the bare locator.
    let value = stdout(&e.run(&["check", "signing", "--uri-pin", "value", "--uri-module"]));
    assert!(value.ends_with(&format!("?module-path={}&pin-value=1234", e.module)), "{value}");
    let source = stdout(&e.run(&["check", "signing", "--uri-pin", "source", "--format", "uri"]));
    assert!(source.ends_with(&format!("?pin-source=file:{}", e.dir.join("pin").display())), "{source}");
    assert!(!stdout(&e.run(&["check", "signing"])).contains('?'));

    // A key without CKA_ID (which is common among existing keys) still gets its key file, but
    // with a warning, because OpenSSL may get no public key from the file.
    assert_eq!(e.code(&["create", "--spec", "signing-noid-soft", "--token", "ref"]), 22);
    let noid = e.run(&["check", "signing-noid", "--format", "pkcs11-provider-pem"]);
    assert_eq!(code(&noid), 0, "{}", stderr(&noid));
    assert!(stdout(&noid).starts_with("-----BEGIN PKCS#11 PROVIDER URI-----"), "{}", stdout(&noid));
    assert_shared_said!(stderr(&noid));

    // A key file names a private key, and a PIN needs a token that has a PIN. These requests are
    // refused before the token is opened, so the anonymous public key here is never realised.
    assert_eq!(e.code(&["check", "signing-pub", "--format", "pkcs11-provider-pem"]), 15);
    assert_eq!(e.code(&["check", "signing-pub", "--uri-pin", "source"]), 17);
    assert_eq!(e.code(&["check", "signing-pub", "--uri-pin", "value"]), 17);
}

/// `check --format certificate-pem` prints a certificate object's value as a PEM `CERTIFICATE`
/// (docs/CAKEYS.md, "The contract with programs"): OpenSSL reads it back to the planted DER,
/// whose SHA-256 is the certhash that the lock pins. The format is refused before the token is
/// opened for an object that is not a certificate (15), and with a flag that shapes a URI (17);
/// `value-hex` refuses the certificate (15).
#[test]
fn check_certificate_pem_is_the_locked_certificate() {
    let Some(e) = env("check-certificate-pem") else { return };
    e.session().create_object(&cert_object(ADOPT_CERT, b"check-cert-pem", None)).unwrap();
    e.config(
        r#"
[objects.cert]
class = "CKO_CERTIFICATE"
certificateType = "CKC_X_509"

[specs.cert]
object = "cert"
tokens.ref-anon = { locator = { CKA_LABEL = "check-cert-pem" }, origin = "adopt" }

[objects.key]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.key]
object = "key"
attributes = { CKA_SIGN = true }
tokens.ref-anon = { locator = { CKA_LABEL = "check-cert-pem-key" }, origin = "adopt" }
"#,
    );
    assert_eq!(e.code(&["lock", "--spec", "cert", "--token", "ref-anon"]), 22);
    let locked = e.locked_id("cert", "certhash");
    assert_eq!(locked, sri(ADOPT_CERT));

    let out = e.run(&["check", "cert.id.certhash", "--format", "certificate-pem"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).starts_with("-----BEGIN CERTIFICATE-----\n"), "{}", stdout(&out));
    let (pem, der) = (e.dir.join("cert.pem"), e.dir.join("cert.der"));
    std::fs::write(&pem, &out.stdout).unwrap();
    let args = ["x509", "-in", pem.to_str().unwrap(), "-outform", "DER", "-out", der.to_str().unwrap()];
    let openssl = Command::new("openssl").args(args).output().unwrap();
    assert!(openssl.status.success(), "openssl x509: {}", stderr(&openssl));
    assert_eq!(std::fs::read(&der).unwrap(), ADOPT_CERT);

    // Each value format prints one class's value: a key has none, and a certificate is not a data
    // object's value-hex.
    assert_eq!(e.code(&["check", "key", "--format", "certificate-pem"]), 15);
    assert_eq!(e.code(&["check", "cert", "--format", "value-hex"]), 15);
    // ref-anon has no PIN, so the refusal names the format rather than the PIN.
    for uri in [&["--uri-module"][..], &["--uri-pin", "source"]] {
        let o = e.run(&[&["check", "cert", "--format", "certificate-pem"][..], uri].concat());
        assert_eq!(code(&o), 17, "{uri:?}");
        assert!(stderr(&o).contains("--format certificate-pem prints a value"), "{}", stderr(&o));
    }
}

/// `--uri-pin source` names the variable of a `pinEnv` token as `pin-source=env:`, in the same way
/// as it names a `pinFile` as `file:` (docs/CAKEYS.md, "The contract with programs").
#[test]
fn a_pin_from_the_environment_is_a_pin_source_env() {
    let Some(e) = env("pin-env-uri") else { return };
    e.config(&EC.replace("ec-lifecycle", "pin-env-uri"));
    assert_eq!(e.code(&["create", "--spec", "signing-soft", "--token", "ref"]), 22);
    let pin_file = format!("pinFile = \"{}\"", e.dir.join("pin").display());
    let text = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    assert!(text.contains(&pin_file), "{text}");
    e.write_config(&text.replacen(&pin_file, "pinEnv = \"CAKEYS_TEST_URI_PIN\"", 1));
    let pin = [("CAKEYS_TEST_URI_PIN", std::path::Path::new("1234"))];
    let o = e.run_env(&["check", "signing", "--uri-pin", "source", "--format", "uri"], &pin);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).trim_end().ends_with("?pin-source=env:CAKEYS_TEST_URI_PIN"), "{}", stdout(&o));
}

/// The other objects of [`check_pem_is_a_key_file_for_pkcs11_provider`]: a key located by label
/// alone, so without `CKA_ID`, and, for the refusals, a public key on the token without a PIN.
const PEM_REFUSALS: &str = r#"
[objects.signing-noid]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.signing-noid-soft]
object = "signing-noid"
attributes = { CKA_SIGN = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "check-pem-noid" }, origin = "create" }

[objects.signing-pub]
class = "CKO_PUBLIC_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.signing-pub-anon]
object = "signing-pub"
tokens.ref-anon = { locator = { CKA_LABEL = "check-pem" }, origin = "adopt" }
"#;

/// `check --format value-hex` reads the value of a data object only: a key has none to print, and
/// the request is refused (15) before any token is opened.
#[test]
fn check_value_hex_refuses_an_object_that_is_not_data() {
    let Some(e) = env("value_hex_not_data") else { return };
    e.config(&EC.replace("ec-lifecycle", "value-hex-not-data"));
    assert_eq!(e.code(&["create", "--spec", "signing-soft", "--token", "ref"]), 22);
    let o = e.run(&["check", "signing", "--format", "value-hex"]);
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_eq!(stdout(&o), "");
}

#[test]
fn scheme_the_token_lacks_is_refused_before_create() {
    let Some(e) = env("token_lacks") else { return };
    // The same token through a module config that hides CKM_AES_CMAC.
    let (var, no_cmac) = e.hiding("CKM_AES_CMAC");
    let env = [(var, no_cmac.as_path())];
    e.config(
        r#"
[objects.k]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.k]
object = "k"
attributes = { CKA_SIGN = true, CKA_WRAP = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }
tokens.ref = { locator = { CKA_LABEL = "no-cmac" }, origin = "create" }
"#,
    );
    // The spec allows cmac, but this token cannot compute it, so the check is refused (15) and
    // nothing is created.
    assert_eq!(code(&e.run_env(&["check", "k.id.cmac"], &env)), 15);
    assert_eq!(e.session().labelled("no-cmac"), []);
    // kw is still available. `check` finds nothing (11), because it never creates. `create`
    // makes the key, and the first use exits 18 with the `got:` line, because the lock holds no
    // hash yet (trust on first use).
    assert_eq!(code(&e.run_env(&["check", "k.id.kw"], &env)), 11);
    assert_eq!(code(&e.run_env(&["create", "--spec", "k", "--token", "ref", "--no-update-lock"], &env)), 18);
    assert_eq!(code(&e.run_env(&["check", "k.id.kw"], &env)), 18);
    let o = e.run_env(&["lock", "--spec", "k", "--token", "ref"], &env);
    assert_eq!(code(&o), 22);
    assert_eq!(scheme_names(&lock_result(&o)), ["kw"]);
    // This run saw the configuration that hides CMAC (the lock's observation records the
    // mechanisms).
    let seen = e.observation("k", "ref")["mechanisms"].to_string();
    assert!(
        seen.contains("CKM_AES_KEY_WRAP\"") && !seen.contains("CKM_AES_CMAC\""),
        "config did not hide CMAC: {seen}"
    );
    // With CMAC available again, the same key also gives a cmac ID, which is linked to the key
    // through the locked kw ID.
    assert_eq!(e.code(&["lock", "--spec", "k", "--token", "ref"]), 22);
    assert!(e.lock()["objects"]["k"]["ids"].get("cmac").is_some());
    // A spec that allows only cmac, checked where the token hides CMAC, has nothing to compute
    // (15).
    let text = std::fs::read_to_string(e.dir.join("keys.toml")).unwrap();
    e.write_config(&format!(
        "{text}\n[specs.k-sign]\nobject = \"k\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.ref = {{ locator = {{ CKA_LABEL = \"no-cmac\" }}, origin = \"adopt\" }}\n"
    ));
    let o = e.run_env(&["check", "--spec", "k-sign", "--token", "ref"], &env);
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_shared_said!(stderr(&o));
}

/// The objects of [`check_token_checks_every_object_on_it`]: two keys on `ref`, and a third key
/// that the test adds later.
const ON_TOKEN: &str = r#"
[objects.tok-a]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.tok-a-ref]
object = "tok-a"
attributes = { CKA_SIGN = true }
tokens.ref = { locator = { CKA_LABEL = "tok-a" }, origin = "create" }

[objects.tok-b]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.tok-b-ref]
object = "tok-b"
attributes = { CKA_SIGN = true }
tokens.ref = { locator = { CKA_LABEL = "tok-b" }, origin = "create" }
"#;

const ADDED_ON_TOKEN: &str = r#"
[objects.tok-c]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[specs.tok-c-ref]
object = "tok-c"
attributes = { CKA_SIGN = true }
tokens.ref = { locator = { CKA_LABEL = "tok-c" }, origin = "create" }
"#;

/// `check --token` alone checks, in one session, every object that keys.toml places on the token.
/// When all objects pass, it prints the module file that the check loaded. When any object fails,
/// stdout is empty, each failure is on stderr and starts with its own exit code, and the run exits
/// 20. A token on which nothing is placed, and a flag that shapes a URI, are refused with 17.
#[test]
fn check_token_checks_every_object_on_it() {
    let Some(e) = env("check_token") else { return };
    e.config(ON_TOKEN);
    assert_eq!(e.code(&["create"]), 22);
    let all = e.run(&["check", "--token", "ref"]);
    assert_eq!(code(&all), 0, "{}", stderr(&all));
    let module = stdout(&all);
    let module = module.trim_end();
    assert!(!module.is_empty() && !module.contains('\n'), "{module}");
    // It is the same file that a URI's `module-path` names.
    let uri = stdout(&e.run(&["check", "tok-a", "--uri-module"]));
    assert!(uri.trim_end().ends_with(&format!("?module-path={module}")), "{uri} / {module}");

    // tok-b is gone from the token although the lock pins it (11). tok-c is on the token, but
    // nothing pins it (18). tok-a still passes and is not listed.
    e.config(&(ON_TOKEN.to_owned() + ADDED_ON_TOKEN));
    assert_eq!(e.code(&["create", "tok-c", "--no-update-lock"]), 18);
    // To remove tok-b from the token but keep the lock as it was, the test runs a delete, which
    // records the removal, and then restores the lock (no verb destroys an object without recording
    // it).
    let pinned = std::fs::read(e.dir.join("keys.lock")).unwrap();
    assert_eq!(e.code(&["delete", "tok-b"]), 22);
    std::fs::write(e.dir.join("keys.lock"), pinned).unwrap();
    let failed = e.run(&["check", "--token", "ref"]);
    assert_eq!(code(&failed), 20, "{}", stderr(&failed));
    assert!(stdout(&failed).is_empty(), "{}", stdout(&failed));
    assert_shared_said!(stderr(&failed));

    for args in [
        &["check", "--token", "ref", "--uri-module"][..],
        &["check", "--token", "ref", "--uri-pin", "source"],
        &["check", "--token", "ref", "--format", "pkcs11-provider-pem"],
        &["check", "--token", "ref-anon"],
        &["check", "--token", "nope"],
    ] {
        assert_eq!(e.code(args), 17, "{args:?}");
    }
}

/// `check --at` checks a key's attestation chain against its validity period at another time, and
/// `--ignore-validity` does not check the validity period at all. (`attest.rs`'s
/// `check_holds_the_chain_to_its_dates` tests the chain itself.) A key with no attestation is
/// checked as before. A time that is not RFC 3339 in UTC is invalid (17), and the two flags
/// together are refused.
#[test]
fn check_judges_attestation_dates_at_the_time_asked() {
    let Some(e) = env("check_validity") else { return };
    e.config(&EC.replace("ec-lifecycle", "check-validity"));
    assert_eq!(e.code(&["create", "--spec", "signing-soft", "--token", "ref"]), 22);
    assert_eq!(e.code(&["check", "signing", "--at", "2030-01-01T00:00:00Z"]), 0);
    let o = e.run(&["check", "signing", "--ignore-validity"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_shared_said!(stderr(&o));
    let o = e.run(&["check", "signing", "--at", "2030-01-01"]);
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert_shared_said!(stderr(&o));
    // The test asserts a usage error (2), whatever clap's wording is.
    let o = e.run(&["check", "signing", "--at", "2030-01-01T00:00:00Z", "--ignore-validity"]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
}
