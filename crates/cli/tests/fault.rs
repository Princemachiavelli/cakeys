//! Tests with `p11-fault` (`crates/p11-fault`, `docs/FAULT_SHIM.md`). A focused pass-through test
//! runs every verb and object class through the shim in front of `SoftHSM` with no plan and checks
//! parity against `SoftHSM` directly; a client that is not cakeys (`pkcs11-tool`) runs through the
//! shim; and the other tests check what cakeys does when the module fails a call.
//!
//! The tests need what `tests/softhsm.rs` needs, plus `P11_FAULT_MODULE` naming `SoftHSM`, which
//! the per-test runner (nix/test-tokens.sh) sets, and `libp11_fault.so` built next to the test
//! binaries.

mod common;

use common::*;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, ObjectClass};
use std::fmt::Write as _;
use std::process::Command;

const MODULE_VAR: &str = "P11_FAULT_MODULE";
const REQUIRE_VAR: &str = "CAKEYS_FAULT_REQUIRE";

/// Returns a test's directory with the reference tokens on the shim, a plan file and a trace file,
/// or `None` (the test is skipped) without `P11_FAULT_MODULE`.
fn faulted(name: &str, plan: &str) -> Option<(Workdir, std::path::PathBuf, std::path::PathBuf)> {
    suite_var(MODULE_VAR, REQUIRE_VAR, name)?;
    let w = Workdir::new(name);
    let (plan_path, trace) = (w.dir.join("plan.toml"), w.dir.join("trace.jsonl"));
    std::fs::write(&plan_path, plan).unwrap();
    w.write_config(&(reference_tokens(&fault_shim(), &w.dir) + &EC_SPEC.replace("NAME", name)));
    Some((w, plan_path, trace))
}

const EC_SPEC: &str = "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
                       [specs.k]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
                       tokens.ref = { locator = { CKA_LABEL = \"NAME\" }, origin = \"create\" }\n";

/// With no fault plan, `p11-fault` forwards every PKCS#11 call transparently across verbs
/// (`validate`, `create`, `lock`, `check`, `resolve`, `delete`, `gc`) and object classes
/// (EC P-256, RSA-2048, Ed25519, AES-256, generic secret, certificate, data), and `SoftHSM`
/// directly agrees with every locked identity and mode.
#[test]
fn passthrough_forwards_every_verb_and_object_class() {
    let name = "fault-passthrough";
    let Some(real) = suite_var(MODULE_VAR, REQUIRE_VAR, name) else { return };
    let w = Workdir::new(name);
    let trace = w.dir.join("trace.jsonl");

    // Plant a certificate and a data object on SoftHSM for adoption alongside generated keys.
    let s = open_session(&real, "kmtest", "1234");
    s.create_object(&cert_object(include_bytes!("fixtures/adopt-cert.der"), b"pt-cert", None)).unwrap();
    s.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Label(b"pt-data".to_vec()),
        Attribute::Value(b"passthrough-data-payload".to_vec()),
    ])
    .unwrap();
    drop(s);

    w.write_config(&format!(
        "{}\
[objects.ec]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
[objects.rsa]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048\n\n\
[objects.ed]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\"\n\n\
[objects.aes]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32\n\n\
[objects.mac]\nclass = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_GENERIC_SECRET\"\nvalueLen = 32\n\n\
[objects.cert]\nclass = \"CKO_CERTIFICATE\"\ncertificateType = \"CKC_X_509\"\n\n\
[objects.data]\nclass = \"CKO_DATA\"\n\n\
[specs.ec]\nobject = \"ec\"\nattributes = {{ CKA_SIGN = true }}\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-ec\" }}, origin = \"create\" }}\n\n\
[specs.rsa]\nobject = \"rsa\"\nattributes = {{ CKA_DECRYPT = true }}\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-rsa\" }}, origin = \"create\", binding = \"pop-decrypt\" }}\n\n\
[specs.ed]\nobject = \"ed\"\nattributes = {{ CKA_SIGN = true }}\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-ed\" }}, origin = \"create\" }}\n\n\
[specs.aes]\nobject = \"aes\"\nattributes = {{ CKA_SIGN = true, CKA_ENCRYPT = true, CKA_DECRYPT = true, CKA_WRAP = true }}\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-aes\" }}, origin = \"create\" }}\n\n\
[specs.mac]\nobject = \"mac\"\nattributes = {{ CKA_SIGN = true }}\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-mac\" }}, origin = \"create\" }}\n\n\
[specs.cert]\nobject = \"cert\"\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-cert\" }}, origin = \"adopt\" }}\n\n\
[specs.data]\nobject = \"data\"\n\
tokens.ref = {{ locator = {{ CKA_LABEL = \"pt-data\" }}, origin = \"adopt\" }}\n",
        reference_tokens(&fault_shim(), &w.dir)
    ));

    let env = [("P11_FAULT_TRACE", trace.as_path())];
    let o = w.run_env(&["validate"], &env);
    assert_eq!(code(&o), 0, "{}", stderr(&o));

    // Create the generated keys and lock the adopted objects through the shim.
    let o = w.run_env(&["create", "--token", "ref"], &env);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let o = w.run_env(&["lock", "--spec", "cert", "--token", "ref"], &env);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let o = w.run_env(&["lock", "--spec", "data", "--token", "ref"], &env);
    assert_eq!(code(&o), 22, "{}", stderr(&o));

    // Check, resolve, and idempotent lock through the shim.
    for args in [
        &["check", "--token", "ref"][..],
        &["resolve", "ec", "--token", "ref"][..],
        &["lock", "ec", "rsa", "ed", "aes", "mac", "cert", "data", "--token", "ref"][..],
    ] {
        let o = w.run_env(args, &env);
        assert_eq!(code(&o), 0, "{args:?}: {}", stderr(&o));
    }

    // Direct SoftHSM (bypassing the shim) agrees with every locked identity and mode.
    let direct = format!("ref={real}");
    let o = w.run(&["--module", &direct, "check", "--token", "ref"]);
    assert_eq!(code(&o), 0, "direct SoftHSM disagreed: {}", stderr(&o));

    // Delete and gc through the shim.
    let o = w.run_env(&["delete", "ec", "--token", "ref"], &env);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let o = w.run_env(&["gc"], &env);
    assert_eq!(code(&o), 0, "{}", stderr(&o));

    // The trace saw forwarded calls for every phase and fired no fault rule.
    assert!(fired(&trace).is_empty(), "pass-through fired rules: {:?}", fired(&trace));
    for f in [
        "C_GenerateKeyPair",
        "C_GenerateKey",
        "C_FindObjects",
        "C_GetAttributeValue",
        "C_Sign",
        "C_Decrypt",
        "C_DestroyObject",
    ] {
        assert!(calls(&trace, f) > 0, "expected forwarded {f} in trace");
    }
}

/// Any client can load the shim: `pkcs11-tool` lists the token through it, and under a plan that
/// fails `C_GetSlotList`, `pkcs11-tool` reports that return value.
#[test]
fn another_client_loads_the_shim_and_meets_its_plan() {
    let Some((_w, plan, trace)) =
        faulted("fault-any-client", "[[rule]]\nfn = \"C_GetSlotList\"\nrv = \"CKR_DEVICE_ERROR\"\n")
    else {
        return;
    };
    let list = |with_plan: bool| {
        let mut c = Command::new("pkcs11-tool");
        c.args(["--module", &fault_shim(), "--list-slots"]).env("P11_FAULT_TRACE", &trace);
        if with_plan {
            c.env("P11_FAULT_PLAN", &plan);
        }
        let o = c.output().expect("pkcs11-tool (opensc) on PATH");
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    let (ok, said) = list(false);
    assert!(ok && said.contains("kmtest"), "{said}");
    let (ok, said) = list(true);
    assert!(!ok, "{said}");
    assert_said!(said, @"
    error: PKCS11 function C_GetSlotList(NULL) failed: rv = CKR_DEVICE_ERROR (0x30)
    Aborting.
    ");
    let fired = fired(&trace);
    assert_eq!((fired.len(), fired[0]["fn"].as_str()), (1, Some("C_GetSlotList")), "{fired:?}");
}

/// A copy named `libp11_fault-<tag>.so` reads only its own variables, so shims can be stacked: a
/// tagged copy in front of the untagged shim in front of `SoftHSM` lists the token and writes a
/// trace through both. A shim that is configured to forward to itself reports that and fails
/// instead of waiting forever.
#[test]
fn tagged_copies_stack_and_a_shim_cannot_load_itself() {
    let Some((w, _, trace)) = faulted("fault-tagged", "") else { return };
    let tagged = w.dir.join("libp11_fault-outer.so");
    std::fs::copy(fault_shim(), &tagged).unwrap();
    let outer = w.dir.join("outer.jsonl");
    let list = |module: &std::path::Path, env: &[(&str, &std::ffi::OsStr)]| {
        let mut c = Command::new("pkcs11-tool");
        c.arg("--module").arg(module).arg("--list-slots").envs(env.iter().copied());
        let o = c.output().expect("pkcs11-tool (opensc) on PATH");
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    // The untagged P11_FAULT_MODULE (SoftHSM, set by the runner) belongs to the inner shim. The
    // outer shim forwards to the inner shim through its own variable.
    let (ok, said) = list(
        &tagged,
        &[
            ("P11_FAULT_MODULE_OUTER", fault_shim().as_ref()),
            ("P11_FAULT_TRACE_OUTER", outer.as_os_str()),
            ("P11_FAULT_TRACE", trace.as_os_str()),
        ],
    );
    assert!(ok && said.contains("kmtest"), "{said}");
    let lines = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default().lines().count();
    assert!(lines(&outer) > 0 && lines(&trace) > 0, "both shims trace: {} {}", lines(&outer), lines(&trace));
    // Untagged variables do not reach a tagged copy, so without its own variable it forwards to
    // nothing.
    let (ok, said) = list(&tagged, &[]);
    assert!(!ok, "{said}");
    assert_said!(said, @"
    p11-fault: P11_FAULT_MODULE_OUTER names no module to forward to
    C_GetFunctionList failed 5error: Failed to load pkcs11 module
    Aborting.
    ");
    // A shim in front of itself fails at once and gives the reason.
    let (ok, said) = list(fault_shim().as_ref(), &[("P11_FAULT_MODULE", fault_shim().as_ref())]);
    assert!(!ok, "{said}");
    assert_said!(said, @"
    p11-fault: P11_FAULT_MODULE [BINS]/libp11_fault.so is this shim itself
    C_GetFunctionList failed 5error: Failed to load pkcs11 module
    Aborting.
    ");
}

/// A module whose `C_DestroyObject` returns `CKR_OK` and destroys nothing (the shim returns the
/// value without forwarding the call). `delete` searches again, finds the key under its locator,
/// and reports it (`delete-kept`, 16), and the lock keeps the realisation. The key is still there
/// and still passes `check`.
#[test]
fn a_delete_the_module_does_not_do_keeps_the_lock() {
    let plan = "[[rule]]\nfn = \"C_DestroyObject\"\nrv = \"CKR_OK\"\n";
    let Some((w, plan_path, trace)) = faulted("fault-destroy-kept", plan) else { return };
    assert_eq!(w.code(&["create", "--spec", "k", "--token", "ref"]), 22, "no plan: transparent");
    let lock = w.dir.join("keys.lock");
    let before = std::fs::read(&lock).unwrap();
    let o = w.run_env(
        &["delete", "--spec", "k", "--token", "ref"],
        &[("P11_FAULT_PLAN", &plan_path), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"error: unavailable: 2 of the 2 object(s) of CKO_PRIVATE_KEY deleted on 'ref' are still under its locator { CKA_LABEL = "fault-destroy-kept" }: the module said it destroyed them"#);
    assert!(fired(&trace).iter().any(|l| l["fn"].as_str() == Some("C_DestroyObject")), "the rule fired");
    assert_eq!(std::fs::read(&lock).unwrap(), before, "the lock keeps the realisation");
    assert_eq!(w.code(&["check", "--spec", "k", "--token", "ref"]), 0, "the key is there and checks");
}

/// A module whose `C_Login` returns `CKR_OK` and leaves the session public (the shim returns the
/// value without forwarding the call) hides every private object. The session's state is read
/// after every login, and a login that the state does not show is unavailable (16), with the lock
/// unchanged: `delete` does not read the key as absent, and `check` does not report it as not
/// found.
#[test]
fn a_login_the_session_does_not_show_is_unavailable() {
    let plan = "[[rule]]\nfn = \"C_Login\"\nrv = \"CKR_OK\"\n";
    let Some((w, plan_path, trace)) = faulted("fault-login-kept-public", plan) else { return };
    assert_eq!(w.code(&["create", "--spec", "k", "--token", "ref"]), 22, "no plan: transparent");
    let lock = w.dir.join("keys.lock");
    let before = std::fs::read(&lock).unwrap();
    let mut said = String::new();
    for verb in [["delete", "--spec", "k", "--token", "ref"], ["check", "--spec", "k", "--token", "ref"]] {
        let o = w.run_env(&verb, &[("P11_FAULT_PLAN", &plan_path), ("P11_FAULT_TRACE", &trace)]);
        assert_eq!(code(&o), 16, "{verb:?}: {}", stderr(&o));
        let _ = write!(said, "{}: {}", verb[0], stderr(&o));
    }
    assert_said!(said, @"
    delete: error: unavailable: token 'ref': C_Login (User) succeeded, but the session is not logged in (C_GetSessionInfo: RwPublic): the module would hide every private object, so nothing it finds or misses is trusted
    check: error: unavailable: token 'ref': C_Login (User) succeeded, but the session is not logged in (C_GetSessionInfo: RoPublic): the module would hide every private object, so nothing it finds or misses is trusted
    ");
    assert!(fired(&trace).iter().all(|l| l["fn"].as_str() == Some("C_Login")), "only the login lied");
    assert_eq!(std::fs::read(&lock).unwrap(), before, "the lock keeps the realisation");
    assert_eq!(w.code(&["check", "--spec", "k", "--token", "ref"]), 0, "the key is there and checks");
}

/// cakeys against a module that fails a call that should succeed: the message names the failing
/// call, the exit code is unavailable (16), and nothing is recorded. A login that is refused after
/// the module accepted it gives the same result. When the module refuses a proof's mechanism for
/// the key (`CKR_MECHANISM_INVALID`, as a key policy that the module does not report would cause),
/// the result is unsupported (15) instead, and the message names the opt-out.
#[test]
fn a_failing_module_call_is_unavailable() {
    let plan = "[[rule]]\nfn = \"C_FindObjects\"\nrv = \"CKR_DEVICE_ERROR\"\n\n\
                [[rule]]\nfn = \"C_Login\"\nwhen = \"after\"\nrv = \"CKR_PIN_INCORRECT\"\n";
    let Some((w, plan_path, trace)) = faulted("fault-module-fails", plan) else { return };
    assert_eq!(w.code(&["create", "--spec", "k", "--token", "ref"]), 22, "no plan: transparent");
    let o = w.run_env(
        &["check", "--spec", "k", "--token", "ref"],
        &[("P11_FAULT_PLAN", &plan_path), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    let said = stderr(&o);
    // The message names the return value by its constant, which the `YubiKey` suites' latch
    // reads (`YubikeyTurn::checked`).
    assert_eq!(failed_login(&said).as_deref(), Some("CKR_PIN_INCORRECT"), "{said}");
    assert_said!(said, @"error: unavailable: C_Login: CKR_PIN_INCORRECT");
    assert_eq!(fired(&trace).last().unwrap()["fn"].as_str(), Some("C_Login"));
    // When the login is not refused, the search fails instead.
    let find_only = w.dir.join("find.toml");
    std::fs::write(&find_only, "[[rule]]\nfn = \"C_FindObjects\"\nrv = \"CKR_DEVICE_ERROR\"\n").unwrap();
    let o = w.run_env(
        &["check", "--spec", "k", "--token", "ref"],
        &[("P11_FAULT_PLAN", &find_only), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: unavailable: C_FindObjects: Function::FindObjects: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.");
    assert_eq!(fired(&trace).last().unwrap()["rv"].as_str(), Some("CKR_DEVICE_ERROR"));
    let refused = w.dir.join("refused.toml");
    std::fs::write(&refused, "[[rule]]\nfn = \"C_SignInit\"\nrv = \"CKR_MECHANISM_INVALID\"\n").unwrap();
    let o = w.run_env(
        &["check", "--spec", "k", "--token", "ref"],
        &[("P11_FAULT_PLAN", &refused), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"error: unsupported: token 'ref' refused to sign with the private key (CKR_MECHANISM_INVALID: Function::SignInit: PKCS11 error: An invalid mechanism was specified to the cryptographic operation.  This error code is an appropriate return value if an unknown mechanism was specified or if the mechanism specified cannot be used in the selected token with the selected function.); proving possession needs CKA_SIGN, or opt in with binding = "token-asserted""#);
    assert_eq!(fired(&trace).last().unwrap()["rv"].as_str(), Some("CKR_MECHANISM_INVALID"));
}

/// Returns a token on the shim that holds `k` (P-256, signs), `d` (P-256, derives), `r` (RSA,
/// decrypts), `u` (RSA, unwraps) and `a` (RSA, signs with a per-use PIN), each realised and
/// recorded with no plan. Next to each of `k`, `d`, `r` and `u` is another key of the same kind
/// under `<name>-other`, which no spec names. keys.toml also declares `new` (P-256), which is not
/// created.
fn lying(name: &str) -> Option<Workdir> {
    let real = suite_var(MODULE_VAR, REQUIRE_VAR, name)?;
    let w = Workdir::new(name);
    let key = |name: &str, ty: &str, usage: &str, binding: &str| {
        format!(
            "[objects.{name}]\nclass = \"CKO_PRIVATE_KEY\"\n{ty}\n\n[specs.{name}]\nobject = \"{name}\"\n\
             attributes = {{ {usage} = true }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"create\", binding = \"{binding}\" }}\n\n"
        )
    };
    let (ec, rsa) = ("keyType = \"CKK_EC\"\ncurve = \"secp256r1\"", "keyType = \"CKK_RSA\"\nmodulusBits = 2048");
    w.write_config(
        &[
            reference_tokens(&fault_shim(), &w.dir),
            key("k", ec, "CKA_SIGN", "pop-sign"),
            key("d", ec, "CKA_DERIVE", "pop-ecdh"),
            key("r", rsa, "CKA_DECRYPT", "pop-decrypt"),
            key("u", rsa, "CKA_UNWRAP", "pop-unwrap"),
            key("a", rsa, "CKA_ALWAYS_AUTHENTICATE = true, CKA_SIGN", "pop-sign"),
            key("new", ec, "CKA_SIGN", "pop-sign"),
        ]
        .concat(),
    );
    for spec in ["k", "d", "r", "u", "a"] {
        let o = w.run(&["create", "--spec", spec, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{spec}, no plan: {}", stderr(&o));
    }
    // The other keys are made on the real module itself.
    let s = open_session(&real, "kmtest", "1234");
    let label = |name: &str| Attribute::Label(format!("{name}-other").into_bytes());
    for (name, usage) in [("k", Attribute::Sign(true)), ("d", Attribute::Derive(true))] {
        let public = [Attribute::Token(true), label(name), Attribute::EcParams(P256.to_vec())];
        s.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &[Attribute::Token(true), label(name), usage]).unwrap();
    }
    for (name, usage) in [("r", Attribute::Decrypt(true)), ("u", Attribute::Unwrap(true))] {
        let public = [
            Attribute::Token(true),
            label(name),
            Attribute::ModulusBits(2048.into()),
            Attribute::PublicExponent(vec![1, 0, 1]),
        ];
        let (_, private) = s
            .generate_key_pair(&Mechanism::RsaPkcsKeyPairGen, &public, &[Attribute::Token(true), label(name), usage])
            .unwrap();
        // Set the public key that the module reports for the key (SoftHSM sets none, and accepts
        // any).
        let asserted = Attribute::PublicKeyInfo(oracle_spki(&s, &format!("{name}-other")));
        s.update_attributes(private, &[asserted]).unwrap();
    }
    Some(w)
}

/// A rule that does nothing is never traced as fired. A `use_label` that names no object fails the
/// call with an error, as `from_label` does, and no trace line names the rule. Otherwise the shim
/// would run the caller's own key under a rule traced as fired, and a test of an injected fault
/// would pass although no fault was injected.
#[test]
fn a_substitution_of_nothing_is_the_plans_mistake() {
    let Some((w, plan, trace)) =
        faulted("fault-use-nothing", "[[rule]]\nfn = \"C_SignInit\"\nuse_label = \"no-such-key\"\n")
    else {
        return;
    };
    assert_eq!(w.code(&["create", "--spec", "k", "--token", "ref"]), 22);
    let o = w.run_env(
        &["check", "--spec", "k", "--token", "ref"],
        &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)],
    );
    // The shim returns CKR_GENERAL_ERROR, which is unavailable (16) like any failed call
    // (docs/FAULT_SHIM.md).
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_said!(stderr(&o), @"
    p11-fault: use_label: no object labelled no-such-key of the key's class
    error: unavailable: C_Sign (proof of possession) on token 'ref': CKR_GENERAL_ERROR: Function::SignInit: PKCS11 error: Some horrible, unrecoverable error has occurred.  In the worst case, it is possible that the function only partially succeeded, and that the computer and/or token is in an inconsistent state.
    ");
    assert_eq!(fired(&trace), [] as [serde_json::Value; 0], "a rule that substituted nothing is traced as fired");
}

/// When the answer is unknown, cakeys tries. An ECDH proof proves with the extractable secret
/// instead when the module refuses the sealed derivation in every template (`derive_any`: as asked,
/// with its length, and without each policy default), or when the module does not compute a MAC
/// with the derived secret. When the extractable secret is refused too, the message names both
/// refusals. A derivation that ran for another key is a conflict. A derivation that failed in
/// another way (a device error, a key that may not derive) is the proof's result, and it is never
/// retried.
#[test]
fn an_ecdh_proof_falls_back_to_the_extractable_secret() {
    let Some(w) = lying("fault-ecdh-fallback") else { return };
    let run = |name: &str, plan: &str| {
        let (path, trace) = (w.dir.join(format!("{name}.toml")), w.dir.join(format!("{name}.jsonl")));
        std::fs::write(&path, plan).unwrap();
        let o = w.run_env(
            &["check", "--spec", "d", "--token", "ref"],
            &[("P11_FAULT_PLAN", &path), ("P11_FAULT_TRACE", &trace)],
        );
        (code(&o), stderr(&o), fired(&trace).len())
    };
    let refused = "rv = \"CKR_ATTRIBUTE_VALUE_INVALID\"";
    let sealed = (1..=6).fold(String::new(), |mut s, n| {
        let _ = write!(s, "[[rule]]\nfn = \"C_DeriveKey\"\ncall = {n}\n{refused}\n\n");
        s
    });
    let (exit, said, fired) = run("sealed", &sealed);
    assert_eq!((exit, fired), (0, 6), "{said}");
    // A sealed secret that the module derives but does not compute a MAC with (tpm2-pkcs11
    // [run]) is handled in the same way.
    let (exit, said, fired) = run("mac", "[[rule]]\nfn = \"C_SignInit\"\nrv = \"CKR_KEY_FUNCTION_NOT_PERMITTED\"\n");
    assert_eq!((exit, fired), (0, 1), "{said}");
    let (exit, said, _) = run("both", &format!("[[rule]]\nfn = \"C_DeriveKey\"\n{refused}\n"));
    assert_eq!(exit, 16, "{said}");
    assert_said!(said, @"error: unavailable: C_DeriveKey (proof of possession) on token 'ref': CKR_ATTRIBUTE_VALUE_INVALID: Function::DeriveKey: PKCS11 error: An invalid value was specified for a particular attribute in a template.  See Section 4.1 for more information. (sealed: unavailable: C_DeriveKey (proof of possession) on token 'ref': CKR_ATTRIBUTE_VALUE_INVALID: Function::DeriveKey: PKCS11 error: An invalid value was specified for a particular attribute in a template.  See Section 4.1 for more information.)");
    let (exit, said, _) = run("other", "[[rule]]\nfn = \"C_DeriveKey\"\nof_label = \"d\"\nuse_label = \"d-other\"\n");
    assert_eq!(exit, 13, "{said}");
    // Every C_DeriveKey fails in the same way, so the first derivation fires the rule, and the
    // extractable derivation is never tried.
    let mut failed = String::new();
    for (rv, want) in [("CKR_DEVICE_ERROR", 16), ("CKR_KEY_FUNCTION_NOT_PERMITTED", 15)] {
        let (exit, said, fired) = run(rv, &format!("[[rule]]\nfn = \"C_DeriveKey\"\nrv = \"{rv}\"\n"));
        assert_eq!((exit, fired), (want, 1), "{rv}: {said}");
        let _ = write!(failed, "{rv}: {said}");
    }
    assert_said!(failed, @r#"
    CKR_DEVICE_ERROR: error: unavailable: C_DeriveKey (proof of possession) on token 'ref': CKR_DEVICE_ERROR: Function::DeriveKey: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.
    CKR_KEY_FUNCTION_NOT_PERMITTED: error: unsupported: token 'ref' refused to derive with the private key (CKR_KEY_FUNCTION_NOT_PERMITTED: Function::DeriveKey: PKCS11 error: An attempt has been made to use a key for a cryptographic purpose that the key’s attributes are not set to allow it to do.  For example, to use a key for performing encryption, that key MUST have its CKA_ENCRYPT attribute set to CK_TRUE (the fact that the key MUST have a CKA_ENCRYPT attribute implies that the key cannot be a private key).  This return value has lower priority than CKR_KEY_TYPE_INCONSISTENT.); proving possession needs CKA_DERIVE, or opt in with binding = "token-asserted"
    "#);
}

/// An OAEP proof tries the next hash (SHA-1, SHA-256, SHA-384, SHA-512) only when the token refuses a
/// hash's parameters before the operation began (Cloud KMS binds each key to one hash \[run\]). A
/// refused `C_DecryptInit` moves on to the next hash, here to the hashes that `SoftHSM` itself
/// refuses, while a `C_Decrypt` that failed is never tried again (tpm2-pkcs11 leaves such an
/// operation active \[run\]). The unwrap proof behaves in the same way, on its one call.
#[test]
fn an_oaep_proof_tries_the_next_hash_only_when_refused_before_it_began() {
    let Some(w) = lying("fault-oaep-hash") else { return };
    let run = |name: &str, spec: &str, plan: &str| {
        let (path, trace) = (w.dir.join(format!("{name}.toml")), w.dir.join(format!("{name}.jsonl")));
        std::fs::write(&path, plan).unwrap();
        let o =
            w.run_env(&["check", spec, "--token", "ref"], &[("P11_FAULT_PLAN", &path), ("P11_FAULT_TRACE", &trace)]);
        (code(&o), stderr(&o), calls(&trace, "C_DecryptInit"), calls(&trace, "C_UnwrapKey"))
    };
    // The rule refuses every hash, not only the first, so the exit code comes from the rule,
    // whatever the module does with the other hashes. The refusal of the last hash is the
    // proof's result, and the message names its call and return value.
    let refused = "rv = \"CKR_MECHANISM_PARAM_INVALID\"";
    let (exit, said, inits, _) = run("init", "r", &format!("[[rule]]\nfn = \"C_DecryptInit\"\n{refused}\n"));
    assert_eq!((exit, inits), (16, 4), "{said}");
    assert_said!(said, @"error: unavailable: C_Decrypt (proof of possession) on token 'ref': CKR_MECHANISM_PARAM_INVALID: Function::DecryptInit: PKCS11 error: Invalid parameters were supplied to the mechanism specified to the cryptographic operation.  Which parameter values are supported by a given mechanism can vary from token to token.");
    let (exit, said, inits, _) = run("mid", "r", "[[rule]]\nfn = \"C_Decrypt\"\nrv = \"CKR_DEVICE_ERROR\"\n");
    assert_eq!((exit, inits), (16, 1), "{said}");
    let (exit, said, _, unwraps) = run("unwrap", "u", &format!("[[rule]]\nfn = \"C_UnwrapKey\"\n{refused}\n"));
    assert_eq!((exit, unwraps), (16, 4), "{said}");
    assert_said!(said, @"error: unavailable: C_UnwrapKey (proof of possession) on token 'ref': CKR_MECHANISM_PARAM_INVALID: Function::UnwrapKey: PKCS11 error: Invalid parameters were supplied to the mechanism specified to the cryptographic operation.  Which parameter values are supported by a given mechanism can vary from token to token.");
    // An unwrap refused as read-only runs again from the first hash in a read-write session,
    // once: a refusal there too is the proof's result.
    let read_only = |n: usize| {
        (1..=n).fold(String::new(), |mut s, c| {
            let _ = write!(s, "[[rule]]\nfn = \"C_UnwrapKey\"\ncall = {c}\nrv = \"CKR_SESSION_READ_ONLY\"\n\n");
            s
        })
    };
    let (exit, said, _, unwraps) = run("read-only", "u", &read_only(1));
    assert_eq!((exit, unwraps), (0, 2), "{said}");
    let (exit, said, _, unwraps) = run("read-only-twice", "u", &read_only(2));
    assert_eq!((exit, unwraps), (16, 2), "{said}");
    assert_said!(said, @"error: unavailable: C_UnwrapKey (proof of possession) on token 'ref': CKR_SESSION_READ_ONLY: Function::UnwrapKey: PKCS11 error: The specified session was unable to accomplish the desired action because it is a read-only session.  This return value has lower priority than CKR_TOKEN_WRITE_PROTECTED.");
    // With no plan, SHA-1 proves on the first try, as before.
    let (exit, said, inits, _) = run("none", "r", "");
    assert_eq!((exit, inits), (0, 1), "{said}");
}

/// A public key found for an RSA private key that exposes no material of its own must be an RSA
/// key. Here the key's `CKA_PUBLIC_EXPONENT` is hidden, and both it and its public key object
/// report a P-256 key (the curve's generator) as their `CKA_PUBLIC_KEY_INFO`, which is the only
/// public key left to find. The run is a conflict that names both types, before any proof.
#[test]
fn a_public_key_of_another_type_is_not_an_rsa_keys_identity() {
    const P256_G: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004\
                          6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                          4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    let Some(w) = lying("fault-rsa-ec-info") else { return };
    let (plan, trace) = (w.dir.join("plan.toml"), w.dir.join("trace.jsonl"));
    let rule = |attribute: &str, does: &str| {
        format!("[[rule]]\nfn = \"C_GetAttributeValue\"\nof_label = \"r\"\nattribute = \"{attribute}\"\n{does}\n\n")
    };
    let rules =
        rule("CKA_PUBLIC_EXPONENT", "drop = true") + &rule("CKA_PUBLIC_KEY_INFO", &format!("value = \"{P256_G}\""));
    std::fs::write(&plan, rules).unwrap();
    let o = w.run_env(&["check", "r", "--token", "ref"], &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)]);
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert_said!(stderr(&o), @"error: conflict: token 'ref': the public key found for the private key is secp256r1 ([SRI]), but the private key is RSA");
    assert_eq!(calls(&trace, "C_DecryptInit"), 0, "no proof runs");
}

/// Refused operations leave nothing behind (docs/DESIGN.md §8.1). A key that was created and then
/// not identified (because its proof of possession failed) is removed again. When the module does
/// not remove it either, cakeys reports that the key is still there.
#[test]
fn a_creation_that_cannot_be_identified_is_undone_or_reported() {
    let Some(w) = lying("fault-undo") else { return };
    let real = std::env::var(MODULE_VAR).unwrap();
    let left = || open_session(&real, "kmtest", "1234").labelled("new").len();
    let run = |name: &str, plan: &str| {
        let (path, trace) = (w.dir.join(format!("{name}.toml")), w.dir.join(format!("{name}.jsonl")));
        std::fs::write(&path, plan).unwrap();
        let o = w.run_env(
            &["create", "--spec", "new", "--token", "ref", "--no-update-lock"],
            &[("P11_FAULT_PLAN", &path), ("P11_FAULT_TRACE", &trace)],
        );
        assert_eq!(code(&o), 16, "{}", stderr(&o));
        (stderr(&o), fired(&trace).len())
    };
    // Fail the second C_Sign (the first asks for the length), after the real call, because a
    // C_Sign that fails ends the signing operation, as PKCS#11 specifies. If the shim returned the
    // error instead of the module, or failed the length query, the real operation would stay open
    // and refuse the cleanup's search.
    let sign_fails = "[[rule]]\nfn = \"C_Sign\"\ncall = 2\nwhen = \"after\"\nrv = \"CKR_DEVICE_ERROR\"\n";
    let (said, fired_rules) = run("undone", sign_fails);
    assert_said!(said, @"
    created 'new' (spec 'new') on token 'ref'
    removed 2 object(s) just created for 'new' (spec 'new') on token 'ref': its identity could not be established
    error: unavailable: C_Sign (proof of possession) on token 'ref': CKR_DEVICE_ERROR: Function::Sign: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.
    ");
    assert_eq!((left(), fired_rules), (0, 1));
    let (said, fired_rules) =
        run("kept", &format!("{sign_fails}\n[[rule]]\nfn = \"C_DestroyObject\"\nrv = \"CKR_DEVICE_ERROR\"\n"));
    assert_said!(said, @"
    created 'new' (spec 'new') on token 'ref'
    the key just created for 'new' (spec 'new') on token 'ref' is still on the token (its identity could not be established, and removing it failed: unavailable: C_DestroyObject: Function::DestroyObject: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.)
    error: unavailable: C_Sign (proof of possession) on token 'ref': CKR_DEVICE_ERROR: Function::Sign: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.
    ");
    assert!(left() == 2 && fired_rules >= 2, "{} left, {fired_rules} fired", left());
    // When the key is hidden from every search after it is made, the result is not found (11), and
    // a second key is never made: the trace shows one generation, and the token holds only the kept
    // pair and this run's pair.
    let (hidden, trace) = (w.dir.join("hidden.toml"), w.dir.join("hidden.jsonl"));
    std::fs::write(&hidden, "[[rule]]\nfn = \"C_FindObjects\"\nhide_label = \"new\"\n").unwrap();
    let o = w.run_env(
        &["create", "--spec", "new", "--token", "ref", "--no-update-lock"],
        &[("P11_FAULT_PLAN", &hidden), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 11, "{}", stderr(&o));
    assert_said!(stderr(&o), @"
    created 'new' (spec 'new') on token 'ref'
    error: not found: 'new' (spec 'new') on token 'ref' vanished after creation
    ");
    assert_eq!(calls(&trace, "C_GenerateKeyPair"), 1, "generated again");
    assert_eq!(left(), 4, "the kept pair and this run's, nothing more");
}

/// Returns the number of calls of `function` in a trace (every call is traced, whether a rule
/// fired or not).
fn calls(trace: &std::path::Path, function: &str) -> usize {
    let text = std::fs::read_to_string(trace).unwrap_or_default();
    text.lines().filter(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["fn"] == function).count()
}

/// `create` records each key when it makes it. When the run is killed at the second pair's
/// `C_GenerateKeyPair`, it leaves the first key on the token and in the lock file, and never on the
/// token alone. The next run verifies the first key and makes the second.
#[test]
fn a_create_killed_part_way_has_recorded_what_it_made() {
    let plan = "[[rule]]\nfn = \"C_GenerateKeyPair\"\ncall = 2\nabort = true\n";
    let Some((w, plan_path, trace)) = faulted("fault-killed-create", plan) else { return };
    let spec = |n: &str| {
        format!(
            "[objects.{n}]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.{n}]\nobject = \"{n}\"\nattributes = {{ CKA_SIGN = true }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"killed-{n}\" }}, origin = \"create\" }}\n\n"
        )
    };
    w.write_config(&(reference_tokens(&fault_shim(), &w.dir) + &spec("k1") + &spec("k2")));
    let real = std::env::var(MODULE_VAR).unwrap();
    let on_token = |n: &str| open_session(&real, "kmtest", "1234").labelled(&format!("killed-{n}")).len();
    let create = ["create", "--token", "ref"];
    let o = w.run_env(&create, &[("P11_FAULT_PLAN", &plan_path), ("P11_FAULT_TRACE", &trace)]);
    assert_eq!(o.status.code(), None, "the plan did not end the run: {}", stderr(&o));
    assert_eq!((on_token("k1"), on_token("k2")), (2, 0), "the first pair's key, both halves");
    let lock = w.lock();
    assert!(lock["realisations"]["k1"].get("ref").is_some(), "made before the kill, not recorded: {lock}");
    assert!(lock["realisations"].get("k2").is_none(), "{lock}");
    let o = w.run(&create);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!((on_token("k1"), on_token("k2")), (2, 2));
}

/// A module that fails after it made the key: `C_GenerateKeyPair` generates the key and then
/// returns `CKR_DEVICE_ERROR`. The locator was empty before, so what is under it comes from this
/// creation. cakeys removes it and reports that, and never leaves it on the token unrecorded, where
/// the next run would refuse it with 19.
#[test]
fn a_creation_that_fails_after_the_write_is_undone() {
    let plan = "[[rule]]\nfn = \"C_GenerateKeyPair\"\nwhen = \"after\"\nrv = \"CKR_DEVICE_ERROR\"\n";
    let Some((w, plan_path, trace)) = faulted("fault-late-error", plan) else { return };
    let real = std::env::var(MODULE_VAR).unwrap();
    let left = || open_session(&real, "kmtest", "1234").labelled("fault-late-error").len();
    let create = ["create", "--spec", "k", "--token", "ref"];
    let o = w.run_env(&create, &[("P11_FAULT_PLAN", &plan_path), ("P11_FAULT_TRACE", &trace)]);
    // The module's CKR_DEVICE_ERROR is returned after the undo.
    assert_eq!(code(&o), 16, "{}", stderr(&o));
    assert_eq!(fired(&trace).len(), 1, "the generation, once");
    assert_said!(stderr(&o), @"
    note: create: 'k' (spec 'k') on token 'ref': token 'ref': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    removed 2 object(s) just created for 'k' (spec 'k') on token 'ref': the creation failed
    error: unavailable: generating key on 'ref': CKR_DEVICE_ERROR (Function::GenerateKeyPair: PKCS11 error: Some problem has occurred with the token and/or slot.  This error code can be returned by more than just the functions mentioned above; in particular, it is possible for C_GetSlotInfo to return CKR_DEVICE_ERROR.)
    ");
    assert_eq!(left(), 0, "the pair the module made is still under the locator");
    // Nothing is left under the locator, so the next run creates the key.
    let o = w.run(&create);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!(left(), 2);
}

/// A curve that is refused by OID is generated once more by name only when the token's profile
/// says that only its name generates it (ykcs11's edwards25519), or when nothing is known about
/// it. `SoftHSM`'s profile says that it generates edwards25519 by OID, so its
/// refusal is reported as it was given, with no second generation on the token.
#[test]
fn a_refused_curve_is_tried_by_name_only_where_the_profile_says_so() {
    let refuse = "[[rule]]\nfn = \"C_GenerateKeyPair\"\nrv = \"CKR_DOMAIN_PARAMS_INVALID\"\n";
    let Some((w, plan, trace)) = faulted("fault-by-name", refuse) else { return };
    w.write_config(
        &(reference_tokens(&fault_shim(), &w.dir)
            + "[objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\"\n\n\
               [specs.k]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
               tokens.ref = { locator = { CKA_LABEL = \"fault-by-name\" }, origin = \"create\" }\n"),
    );
    let o = w.run_env(
        &["create", "--spec", "k", "--token", "ref", "--no-update-lock"],
        &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)],
    );
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert_said!(stderr(&o), @"
    note: create: 'k' (spec 'k') on token 'ref': token 'ref': no provider named and nothing recorded in the lock, so its profile is known only when it opens (deferred: placement, own-generation, templates, capability)
    error: unsupported: generating key on 'ref': CKR_DOMAIN_PARAMS_INVALID (Function::GenerateKeyPair: PKCS11 error: Invalid or unsupported domain parameters were supplied to the function.  Which representation methods of domain parameters are supported by a given mechanism can vary from token to token.)
    ");
    let text = std::fs::read_to_string(&trace).unwrap();
    let generations = text.lines().filter(|l| l.contains("\"C_GenerateKeyPair\"")).count();
    assert_eq!(generations, 1, "{text}");
}

/// What the lock recorded about a token decides when the token is opened, as in `validate`.
/// A curve that an earlier run generated only by name is tried by name again,
/// whatever the shipped profile says, and `create` records `via = "by-name"` for the key that it
/// made in this way. The `SoftHSM` profile has a plain yes for edwards25519, and the shim refuses
/// the first generation, by OID.
#[test]
fn a_curve_the_lock_records_by_name_is_tried_by_name() {
    let refuse_first = "[[rule]]\nfn = \"C_GenerateKeyPair\"\ncall = 1\nrv = \"CKR_DOMAIN_PARAMS_INVALID\"\n";
    let Some((w, plan, trace)) = faulted("fault-recorded-by-name", refuse_first) else { return };
    let row = "generate.CKK_EC_EDWARDS.edwards25519";
    let config = std::fs::read_to_string(w.dir.join("keys.toml")).unwrap();
    w.write_config(
        &(config
            + "\n[objects.e]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC_EDWARDS\"\ncurve = \"edwards25519\"\n\n\
               [specs.e]\nobject = \"e\"\nattributes = { CKA_SIGN = true }\n\
               tokens.ref = { locator = { CKA_LABEL = \"fault-recorded-e\" }, origin = \"create\" }\n"),
    );
    // A first key, created without a fault, records the token's observation, and the test adds
    // an earlier run's by-name answer to it.
    assert_eq!(w.code(&["create", "--spec", "k", "--token", "ref"]), 22);
    let lock_path = w.dir.join("keys.lock");
    let mut lock: toml::Table = toml::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
    let observations = lock["observations"].as_table_mut().unwrap();
    assert_eq!(observations.len(), 1, "{observations:?}");
    let observed = observations.iter_mut().next().unwrap().1.as_table_mut().unwrap();
    let answers = observed.entry("capabilities").or_insert_with(|| toml::Table::new().into());
    let by_name: toml::Table = toml::from_str("answer = \"yes\"\nvia = \"by-name\"").unwrap();
    answers.as_table_mut().unwrap().insert(row.into(), by_name.into());
    std::fs::write(&lock_path, toml::to_string(&lock).unwrap()).unwrap();
    let o = w.run_env(
        &["create", "--spec", "e", "--token", "ref"],
        &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)],
    );
    let text = std::fs::read_to_string(&trace).unwrap();
    let generations = text.lines().filter(|l| l.contains("\"C_GenerateKeyPair\"")).count();
    assert_eq!(generations, 2, "{text}\n{}", stderr(&o));
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    // This run records the key that it made by name with `via = "by-name"`.
    let lock: toml::Table = toml::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
    let recorded: Vec<_> =
        lock["observations"].as_table().unwrap().values().filter_map(|o| o.get("capabilities")?.get(row)).collect();
    assert!(!recorded.is_empty(), "{lock:?}");
    for r in recorded {
        assert_eq!(r.get("via").and_then(toml::Value::as_str), Some("by-name"), "{lock:?}");
    }
}

/// One resolve reads the key's public key once: its identity, the check of the public objects under
/// its locator, its attestation and a transport key's `publicKey` all use that one value. The test
/// counts, in the trace, the `C_GetAttributeValue` calls that read `CKA_EC_PARAMS` and
/// `CKA_EC_POINT` together, which only the SPKI read makes. cryptoki reads a present value in two
/// calls (first its length, then the value), so one SPKI of an EC private key takes three calls
/// (one call for the private key's own pair, which has no point, and two calls for its public
/// object), and the check of the one public object under the locator takes two more. It was eight,
/// because that check read the SPKI again.
#[test]
fn a_resolve_reads_the_public_key_once() {
    let Some(w) = lying("fault-spki-once") else { return };
    let (plan, trace) = (w.dir.join("plan.toml"), w.dir.join("trace.jsonl"));
    std::fs::write(&plan, "").unwrap();
    for (args, want) in
        [(&["check", "--spec", "k", "--token", "ref"][..], 5), (&["check", "k", "--token", "ref"][..], 5)]
    {
        let _ = std::fs::remove_file(&trace);
        let o = w.run_env(args, &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)]);
        assert_eq!(code(&o), 0, "{args:?}: {}", stderr(&o));
        let text = std::fs::read_to_string(&trace).unwrap();
        let point_reads = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|c| c["fn"] == "C_GetAttributeValue" && c["attributes"] == serde_json::json!([0x180, 0x181]))
            .count();
        assert_eq!(point_reads, want, "{args:?}");
    }
}

/// A failed attribute read is unavailable (16) wherever it happens in the run, and it is never
/// taken as a value. Each `C_GetAttributeValue` of `resolve`, `check` and `lock` fails in turn with
/// `CKR_DEVICE_ERROR` until the rule no longer fires, and every run exits 16. A policy flag whose
/// read failed is not left out (that would read as 14, "changed since it was realised", and
/// `lock` would record it as missing), and a public key object's point whose read failed is not
/// "no key material" (13). A module that refuses only the attribute (`CKR_ARGUMENTS_BAD`, as
/// ykcs11 refuses `CKA_PUBLIC_KEY_INFO`) still leaves an optional attribute out: there the run
/// passes, and `lock` writes what a run without faults writes. (A policy flag that is refused in this way is not
/// something that the token can show, and `lock` records that.)
#[test]
fn a_failed_attribute_read_is_never_an_answer() {
    const PUBLIC_KEY_INFO: u64 = 0x129;
    const ALLOWED_MECHANISMS: u64 = 0x4000_0600;
    let Some(w) = lying("fault-reads") else { return };
    let lock = w.dir.join("keys.lock");
    let before = std::fs::read(&lock).unwrap();
    let relock = |spec: &'static str| vec!["lock", "--spec", spec, "--token", "ref"];
    // What a `lock` without faults writes, starting from the same lock.
    let clean: Vec<Vec<u8>> = ["k", "r"]
        .iter()
        .map(|spec| {
            std::fs::write(&lock, &before).unwrap();
            assert_eq!(w.code(&relock(spec)), 0, "{spec}");
            std::fs::read(&lock).unwrap()
        })
        .collect();
    let mut wrong = Vec::new();
    for (rv, strict) in [("CKR_DEVICE_ERROR", true), ("CKR_ARGUMENTS_BAD", false)] {
        for (s, spec) in ["k", "r"].into_iter().enumerate() {
            let runs: [(&str, Vec<&str>); 3] = [
                ("check", vec!["check", "--spec", spec, "--token", "ref"]),
                ("check", vec!["check", spec, "--token", "ref"]),
                ("lock", relock(spec)),
            ];
            for (verb, args) in runs {
                for n in 1.. {
                    std::fs::write(&lock, &before).unwrap();
                    let (plan, trace) = (w.dir.join("plan.toml"), w.dir.join(format!("trace-{verb}-{spec}-{n}.jsonl")));
                    let rule = format!("[[rule]]\nfn = \"C_GetAttributeValue\"\ncall = {n}\nrv = \"{rv}\"\n");
                    std::fs::write(&plan, rule).unwrap();
                    let o = w.run_env(&args, &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)]);
                    let Some(hit) = fired(&trace).pop() else {
                        assert!(n > 5, "{verb} {spec}: only {n} reads");
                        break;
                    };
                    let read: Vec<u64> =
                        hit["attributes"].as_array().unwrap().iter().filter_map(serde_json::Value::as_u64).collect();
                    let optional = matches!(read.as_slice(), [PUBLIC_KEY_INFO | ALLOWED_MECHANISMS]);
                    let exit = code(&o);
                    let last = stderr(&o).lines().last().unwrap_or("").to_owned();
                    let said = format!("{rv} {verb} {spec} call {n} {read:x?}: exit {exit}: {last}");
                    if (strict && exit != 16) || (!strict && optional && exit != 0) {
                        wrong.push(said);
                    } else if verb == "lock" && optional && std::fs::read(&lock).unwrap() != clean[s] {
                        wrong.push(format!("{said}: the lock is not what a clean run writes"));
                    }
                }
            }
        }
    }
    std::fs::write(&lock, &before).unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Returns a token on the shim for [`each_lie_kind_fires`], and the path of the real module
/// behind the shim. Each object has its own name as its label, and cakeys made it with no plan,
/// so that an object that stands in for another differs from it only in material. The objects
/// are `k`, `k2` and `k-other` (P-256, signing); `s` and `s-other` (generic secrets with no usage
/// bit, so they are identified by wrap-rebind: wrapped, unwrapped as a session copy, and committed
/// with an HMAC on the copy); `w` (AES that only wraps, so its commitment is a wrap); and `n`
/// (AES), which is declared but not made.
fn told(name: &str) -> Option<(Workdir, String)> {
    let real = suite_var(MODULE_VAR, REQUIRE_VAR, name)?;
    let w = Workdir::new(name);
    let object = |name: &str, kind: &str, attributes: &str| {
        format!(
            "[objects.{name}]\n{kind}\n\n[specs.{name}]\nobject = \"{name}\"\nattributes = {{ {attributes} }}\n\
             tokens.ref = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"create\" }}\n\n"
        )
    };
    let ec = "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"";
    let secret = "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_GENERIC_SECRET\"\nvalueLen = 32";
    let aes = "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32";
    let rebound = "CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = true";
    let wraps = "CKA_WRAP = true, CKA_UNWRAP = true, CKA_SIGN = false, CKA_ENCRYPT = false, CKA_SENSITIVE = true, \
                 CKA_EXTRACTABLE = false";
    w.write_config(
        &[
            reference_tokens(&fault_shim(), &w.dir),
            object("k", ec, "CKA_SIGN = true"),
            object("k2", ec, "CKA_SIGN = true"),
            object("k-other", ec, "CKA_SIGN = true"),
            object("s", secret, rebound),
            object("s-other", secret, rebound),
            object("w", aes, wraps),
            object("n", aes, "CKA_SIGN = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false"),
        ]
        .concat(),
    );
    for spec in TOLD {
        let o = w.run(&["create", "--spec", spec, "--token", "ref"]);
        assert_eq!(code(&o), 22, "{spec}, no plan: {}", stderr(&o));
    }
    Some((w, real))
}

/// The objects that [`told`] makes.
const TOLD: [&str; 6] = ["k", "k2", "k-other", "s", "s-other", "w"];

/// One row of [`each_lie_kind_fires`].
#[derive(Default)]
struct Lie {
    /// The rule of the fault plan.
    rule: String,
    /// The arguments of the run in which the rule applies.
    run: Vec<&'static str>,
    /// The run's exit code, where that exit code is the effect of the fault.
    exit: Option<i32>,
    /// Text that cakeys must print on stderr.
    says: &'static str,
    /// The functions on which the trace shows that the rule fired, each of them and no other
    /// (`*` means any function). It is empty for a fault that targets something outside the run,
    /// which must not fire.
    fires: &'static [&'static str],
    /// For each trace line on which the rule fired, which call of its function it was (`n`),
    /// where the row tests a count of calls.
    n: &'static [u64],
    /// The process's call (`seq`) from which the rule fired on every call, and before which it
    /// fired on none.
    from_seq: Option<u64>,
}

/// Returns the rows of [`each_lie_kind_fires`]. `signs` is the `seq` of the process's first
/// `C_SignInit` in a `check` of `k` without faults.
fn lies(signs: u64) -> Vec<Lie> {
    let (check, lock) = (told_check, told_lock);
    let k_read = "fn = \"C_GetAttributeValue\"\nof_label = \"k\"\nrv = \"CKR_DEVICE_ERROR\"";
    let aes = "fn = \"C_GenerateKey\"\nkey_type = \"CKK_AES\"\nrv = \"CKR_DEVICE_ERROR\"";
    vec![
        // The shim wraps another key (`wrap_label`), so the session copy on which wrap-rebind
        // computes its commitment is another key's, and the identity does not match the lock.
        Lie {
            rule: "fn = \"C_WrapKey\"\nof_label = \"s\"\nwrap_label = \"s-other\"".into(),
            run: check("s"),
            exit: Some(10),
            says: "hash mismatch in identity of",
            fires: &["C_WrapKey"],
            ..Lie::default()
        },
        // A return value for the calls on one object (`of_label`): k's attribute reads fail,
        // and k2's reads are not changed.
        Lie {
            rule: k_read.into(),
            run: check("k"),
            exit: Some(16),
            says: "C_GetAttributeValue",
            fires: &["C_GetAttributeValue"],
            ..Lie::default()
        },
        Lie { rule: k_read.into(), run: check("k2"), exit: Some(0), ..Lie::default() },
        // `nth` counts the calls that match the rule's other matchers: the first signing with k
        // is the run's second `C_SignInit`, after k2's.
        Lie {
            rule: "fn = \"C_SignInit\"\nof_label = \"k\"\nnth = 1\nuse_label = \"k-other\"".into(),
            run: lock("k2", "k"),
            exit: Some(13),
            says: "did not sign for the public key",
            fires: &["C_SignInit"],
            n: &[2],
            ..Lie::default()
        },
        // `from`: from the third `C_Sign` onward, which is k2's signature and not k's (each proof
        // first asks for the length, which is not an output to change).
        Lie {
            rule: "fn = \"C_Sign\"\nfrom = 3\ncorrupt = true".into(),
            run: lock("k", "k2"),
            exit: Some(13),
            says: "did not sign for the public key",
            fires: &["C_Sign"],
            n: &[4],
            ..Lie::default()
        },
        // Every function (`fn = "*"`) from the run's first `C_SignInit` onward: the module is
        // removed from that call on, and it was present before.
        Lie {
            rule: format!("fn = \"*\"\nfrom_seq = {signs}\nrv = \"CKR_DEVICE_REMOVED\""),
            run: check("k"),
            exit: Some(16),
            says: "CKR_DEVICE_REMOVED",
            fires: &["*"],
            from_seq: Some(signs),
            ..Lie::default()
        },
        // `mechanism`: the signing mechanism is refused, and another mechanism is not changed.
        Lie {
            rule: "fn = \"C_SignInit\"\nmechanism = \"CKM_ECDSA_SHA256\"\nrv = \"CKR_MECHANISM_INVALID\"".into(),
            run: check("k"),
            exit: Some(15),
            says: "refused to sign",
            fires: &["C_SignInit"],
            ..Lie::default()
        },
        Lie {
            rule: "fn = \"C_SignInit\"\nmechanism = \"CKM_ECDSA\"\nrv = \"CKR_MECHANISM_INVALID\"".into(),
            run: check("k"),
            exit: Some(0),
            ..Lie::default()
        },
        // `class`: the search for the public key fails, and a search for another class does not.
        Lie {
            rule: "fn = \"C_FindObjectsInit\"\nclass = \"CKO_PUBLIC_KEY\"\nrv = \"CKR_DEVICE_ERROR\"".into(),
            run: check("k"),
            exit: Some(16),
            says: "C_FindObjects",
            fires: &["C_FindObjectsInit"],
            ..Lie::default()
        },
        Lie {
            rule: "fn = \"C_FindObjectsInit\"\nclass = \"CKO_DATA\"\nrv = \"CKR_DEVICE_ERROR\"".into(),
            run: check("k"),
            exit: Some(0),
            ..Lie::default()
        },
        // `key_type`: generating an AES key fails, but wrap-rebind's session KEK, whose template
        // names no key type, is made.
        Lie {
            rule: aes.into(),
            run: vec!["create", "--spec", "n", "--token", "ref"],
            exit: Some(16),
            says: "generating key on",
            fires: &["C_GenerateKey"],
            ..Lie::default()
        },
        Lie { rule: aes.into(), run: check("s"), exit: Some(0), ..Lie::default() },
    ]
}

/// The row of [`each_lie_kind_fires`] for `P11_FAULT_RECORD_VALUES = public`. The trace of a
/// `check` of k must record k's EC point as the token (`real`, read directly) holds it, and no
/// value outside the public attributes. Any other setting of the variable is refused, and never
/// ignored. Returns a description of each problem.
fn public_values_recorded(w: &Workdir, real: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    let values = w.dir.join("values.jsonl");
    let record = |value: &'static str| {
        let env = [("P11_FAULT_TRACE", values.as_path()), ("P11_FAULT_RECORD_VALUES", std::path::Path::new(value))];
        w.run_env(&told_check("k"), &env)
    };
    let o = record("public");
    let text = std::fs::read_to_string(&values).unwrap_or_default();
    let recorded: Vec<(u64, String)> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .flat_map(|l| l["values"].as_array().cloned().unwrap_or_default())
        .map(|v| (v[0].as_u64().unwrap(), v[1].as_str().unwrap().to_owned()))
        .collect();
    let s = open_session(real, "kmtest", "1234");
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    let held: Vec<String> = s
        .labelled("k")
        .into_iter()
        .filter_map(|h| s.get_attributes(h, &[cryptoki::object::AttributeType::EcPoint]).ok())
        .flatten()
        .filter_map(|a| if let Attribute::EcPoint(point) = a { Some(hex(&point)) } else { None })
        .collect();
    // CKA_EC_PARAMS, CKA_EC_POINT, CKA_MODULUS, CKA_PUBLIC_EXPONENT, CKA_PUBLIC_KEY_INFO,
    // CKA_TPM2_PUB_BLOB: the public attributes (p11-fault's record.rs).
    let public = [0x180, 0x181, 0x120, 0x122, 0x129, 0x8F00_0002];
    let points: Vec<&String> = recorded.iter().filter(|(t, _)| *t == 0x181).map(|(_, v)| v).collect();
    let only_public = recorded.iter().all(|(t, _)| public.contains(t));
    if code(&o) != 0 || points.is_empty() || !points.iter().all(|p| held.contains(p)) || !only_public {
        let types: Vec<u64> = recorded.iter().map(|(t, _)| *t).collect();
        wrong.push(format!("values recorded: exit {}, types {types:?}, points {points:?}, held {held:?}", code(&o)));
    }
    let o = record("all");
    if code(&o) == 0 || !stderr(&o).contains("p11-fault: P11_FAULT_RECORD_VALUES = all: only \"public\"") {
        wrong.push(format!("all values: exit {}: {}", code(&o), stderr(&o)));
    }
    wrong
}

/// Returns the arguments of a `check` of one of [`told`]'s objects.
fn told_check(spec: &'static str) -> Vec<&'static str> {
    vec!["check", "--spec", spec, "--token", "ref"]
}

/// Returns the arguments of a `lock` of two of [`told`]'s objects, in this order.
fn told_lock(a: &'static str, b: &'static str) -> Vec<&'static str> {
    vec!["lock", "--spec", a, "--spec", b, "--token", "ref"]
}

/// Returns the rows of [`each_lie_kind_fires`] that change what a search finds or what a function
/// returns.
fn output_lies() -> Vec<Lie> {
    let (check, lock) = (told_check, told_lock);
    vec![
        // The search finds another object under the locator (`replace_label`): k-other's key pair
        // stands in for k's, so the identity does not match the lock.
        Lie {
            rule: "fn = \"C_FindObjects\"\nof_label = \"k\"\nreplace_label = \"k-other\"".into(),
            run: check("k"),
            exit: Some(10),
            says: "hash mismatch in identity of",
            fires: &["C_FindObjects"],
            ..Lie::default()
        },
        // A changed wrap commitment (`corrupt` on `C_WrapKey`).
        Lie {
            rule: "fn = \"C_WrapKey\"\ncorrupt = true".into(),
            run: check("w"),
            exit: Some(10),
            says: "hash mismatch in identity of",
            fires: &["C_WrapKey"],
            ..Lie::default()
        },
        // A wrapped blob that makes a round trip through the module but is not the blob that the
        // module made (`transcode`). wrap-rebind, which only unwraps the blob, still verifies. A
        // wrap commitment, which hashes the blob, does not.
        Lie {
            rule: "fn = \"C_WrapKey\"\ntranscode = true".into(),
            run: check("s"),
            exit: Some(0),
            fires: &["C_WrapKey", "C_UnwrapKey"],
            ..Lie::default()
        },
        Lie {
            rule: "fn = \"C_WrapKey\"\ntranscode = true".into(),
            run: check("w"),
            exit: Some(10),
            says: "hash mismatch in identity of",
            fires: &["C_WrapKey"],
            ..Lie::default()
        },
        // The shim returns an earlier output again (`replay_output`), so k2's proof is k's
        // signature.
        Lie {
            rule: "fn = \"C_Sign\"\nreplay_output = 1".into(),
            run: lock("k", "k2"),
            exit: Some(13),
            says: "did not sign for the public key",
            fires: &["C_Sign"],
            n: &[4],
            ..Lie::default()
        },
    ]
}

/// Each kind of fault that `p11-fault` injects beyond the first table (`docs/FAULT_SHIM.md`), with
/// one row per kind: the rule, the run in which it applies, the exit code where that is the fault's
/// effect, the text that cakeys prints, and the functions on which the trace shows that the rule
/// fired. Every row leaves the lock as it was, and with no plan every object still verifies
/// afterward, so each effect came from the fault. Every row runs before any row is judged, so one
/// run of the suite names every row that is wrong.
#[test]
fn each_lie_kind_fires() {
    let Some((w, real)) = told("fault-each-lie") else { return };
    let check = |spec: &'static str| vec!["check", "--spec", spec, "--token", "ref"];
    // Find the run's first `C_SignInit` in a run without faults. The calls up to it are the same
    // under a plan.
    let honest = w.dir.join("honest.jsonl");
    assert_eq!(code(&w.run_env(&check("k"), &[("P11_FAULT_TRACE", &honest)])), 0);
    let lines = std::fs::read_to_string(&honest).unwrap();
    let lines = lines.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap());
    let signs = lines.filter(|l| l["fn"] == "C_SignInit").map(|l| l["seq"].as_u64().unwrap()).next().unwrap();
    let rows = lies(signs).into_iter().chain(output_lies());
    let lock_path = w.dir.join("keys.lock");
    let locked = std::fs::read(&lock_path).unwrap();
    let mut wrong = Vec::new();
    for (i, Lie { rule, run, exit, says, fires, n, from_seq }) in rows.enumerate() {
        let (plan, trace) = (w.dir.join("plan.toml"), w.dir.join(format!("lie-{i}.jsonl")));
        std::fs::write(&plan, format!("[[rule]]\n{rule}\n")).unwrap();
        let o = w.run_env(&run, &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)]);
        let lines = fired(&trace);
        let fired: Vec<String> = lines.iter().map(|l| l["fn"].as_str().unwrap_or("?").to_owned()).collect();
        let said = stderr(&o);
        let named = |f: &String| fires.contains(&"*") || fires.contains(&f.as_str());
        let each = fires.iter().all(|f| *f == "*" || fired.iter().any(|g| g == f));
        let mut as_said = fired.is_empty() == fires.is_empty() && fired.iter().all(named) && each;
        let counts: Vec<u64> = lines.iter().map(|l| l["n"].as_u64().unwrap_or(0)).collect();
        as_said &= n.is_empty() || counts == n;
        if let Some(from) = from_seq {
            let all = std::fs::read_to_string(&trace).unwrap_or_default();
            as_said &= all
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .all(|l| (l["seq"].as_u64() >= Some(from)) == (l["rule"] == 1 && l["rv"] == "CKR_DEVICE_REMOVED"));
        }
        let kept = std::fs::read(&lock_path).unwrap() == locked;
        if exit.is_some_and(|e| e != code(&o)) || !said.contains(says) || !as_said || !kept {
            wrong.push(format!(
                "row {i}: {rule}\n  {run:?}: exit {}, fired {fired:?} at {counts:?}, lock kept {kept}: {said}",
                code(&o)
            ));
        }
    }
    wrong.extend(public_values_recorded(&w, &real));
    // With no plan, the same token still verifies, so every effect above came from the fault.
    for spec in TOLD {
        let o = w.run(&check(spec));
        if code(&o) != 0 {
            wrong.push(format!("{spec} with no plan: exit {}: {}", code(&o), stderr(&o)));
        }
    }
    // CKR_OK without effect, on one object (`of_label` on `rv = "CKR_OK"`): the delete of k2
    // receives CKR_OK for each destroy, and k2's two objects are still on the token. This row runs
    // last, because the lock may change. The test does not check the exit code of cakeys here.
    let (plan, trace) = (w.dir.join("plan.toml"), w.dir.join("destroy.jsonl"));
    std::fs::write(&plan, "[[rule]]\nfn = \"C_DestroyObject\"\nof_label = \"k2\"\nrv = \"CKR_OK\"\n").unwrap();
    let o = w.run_env(
        &["delete", "--spec", "k2", "--token", "ref"],
        &[("P11_FAULT_PLAN", &plan), ("P11_FAULT_TRACE", &trace)],
    );
    let destroyed: Vec<serde_json::Value> = fired(&trace).into_iter().map(|l| l["fn"].clone()).collect();
    let left = open_session(&real, "kmtest", "1234").labelled("k2").len();
    if destroyed.is_empty() || destroyed.iter().any(|f| f != "C_DestroyObject") || left != 2 {
        wrong.push(format!("destroy of k2: fired {destroyed:?}, {left} left: exit {}: {}", code(&o), stderr(&o)));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `check --format certificate-pem` reads the certificate's value again for the PEM, and prints
/// it only if it still hashes to the certhash that the check verified. A module that serves
/// another certificate's value on that second read (`from_label`) fails the check with a
/// mismatch (10), and stdout stays empty. The read to fault is found in the trace of a run whose
/// rule never fires: the last of its `CKA_VALUE` reads, each a length query and a value.
#[test]
fn a_certificate_pem_is_the_checked_certificate_or_nothing() {
    let name = "fault-cert-pem";
    let plan = |when: &str| {
        format!(
            "[[rule]]\nfn = \"C_GetAttributeValue\"\nof_label = \"{name}\"\nattribute = \"CKA_VALUE\"\n{when}\n\
             from_label = \"{name}-other\"\n"
        )
    };
    let Some((w, plan_path, trace)) = faulted(name, &plan("nth = 1000")) else { return };
    let real = suite_var(MODULE_VAR, REQUIRE_VAR, name).unwrap();
    let s = open_session(&real, "kmtest", "1234");
    for (der, label) in [
        (&include_bytes!("fixtures/adopt-cert.der")[..], name.to_owned()),
        (include_bytes!("fixtures/adopt-cert-p384.der"), format!("{name}-other")),
    ] {
        s.create_object(&cert_object(der, label.as_bytes(), None)).unwrap();
    }
    w.write_config(&format!(
        "{}[objects.c]\nclass = \"CKO_CERTIFICATE\"\ncertificateType = \"CKC_X_509\"\n\n\
         [specs.c]\nobject = \"c\"\ntokens.ref = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"adopt\" }}\n",
        reference_tokens(&fault_shim(), &w.dir)
    ));
    assert_eq!(w.code(&["lock", "--spec", "c", "--token", "ref"]), 22, "no plan: transparent");
    let pem = ["check", "c", "--format", "certificate-pem"];
    assert_eq!(code(&w.run(&pem)), 0, "no plan: the PEM");
    let faults = [("P11_FAULT_PLAN", plan_path.as_path()), ("P11_FAULT_TRACE", trace.as_path())];
    assert_eq!(code(&w.run_env(&pem, &faults)), 0, "a rule that never fires");
    let reads: Vec<u64> = std::fs::read_to_string(&trace)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|l| l["fn"] == "C_GetAttributeValue" && l["attributes"] == serde_json::json!([17]))
        .map(|l| l["n"].as_u64().unwrap())
        .collect();
    assert_eq!(reads.len(), 4, "the check's read and the PEM's, two calls each: {reads:?}");
    std::fs::write(&plan_path, plan(&format!("from = {}", reads[2]))).unwrap();
    std::fs::remove_file(&trace).unwrap();
    let o = w.run_env(&pem, &faults);
    assert_eq!(code(&o), 10, "{}", stderr(&o));
    assert!(o.stdout.is_empty(), "{}", stdout(&o));
    assert_said!(stderr(&o), @r#"
    error: hash mismatch in identity of 'c' (the value read after the check):
      specified: [SRI]
         got:    [SRI]
    "#);
    assert_eq!(fired(&trace).len(), 2, "the rule fired on the PEM's read, and only there");
}
