//! `camigrate` integration tests that import into `tpm2-pkcs11` through `tpm2_ptool` (swtpm).
//! Kept in their own binary so `nix/test-tokens.sh` starts a software TPM only for tests that
//! touch it.

#[path = "../../cli/tests/common/mod.rs"]
mod common;

use common::xref::{Env, Ref, env};
use common::*;
use cryptoki::object::{Attribute, KeyType, ObjectClass};

const CREATE: &str = ", origin = \"create\"";
const IMPORT: &str = ", origin = \"import\"";

/// Checks `tpm2_ptool import` under a locator that names a `CKA_ID`. The key lands under that ID,
/// so `cakeys check` finds it by label and ID together. (The tool stores the text that it is given
/// as the ID's bytes. Given cakeys' hex as that text, the key would land under `30 61` for `0a`,
/// and nothing would find it.) An ID that the tool cannot take as text is refused (17) before
/// anything reaches the TPM.
#[test]
fn tpm2_ptool_imports_under_the_locator_id() {
    let Some(e) = env("ptool-id") else { return };
    let Some([soft, tpm]) = e.needs("ptool-id", ["softhsm", "tpm2"]) else { return };
    let attributes = "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n";
    let target = |spec: &str, id: &str| {
        format!(
            "[specs.{spec}]\nobject = \"pid\"\n{attributes}\
             tokens.tpm2 = {{ locator = {{ CKA_LABEL = \"{spec}\", CKA_ID = \"{id}\" }}, origin = \"import\" }}\n\n"
        )
    };
    let body = "[objects.pid]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n".to_owned()
        + &Env::spec("pid-src", "pid", attributes, &[soft], "pid-src", CREATE)
        + &target("pid-tpm", "0a01")
        + &target("pid-bad", "ff")
        + &target("pid-path", "0a02");
    e.config(&body);
    let o = e.cakeys(soft, &["create", "--spec", "pid-src", "--token", "softhsm"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let migrate = |spec: &'static str| {
        ["migrate", "pid", "--from", "softhsm", "--to", "tpm2", "--spec", spec, "--allow-host-plaintext"]
    };
    let o = e.run(soft, &migrate("pid-tpm"));
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    let v = e.cakeys(tpm, &["check", "--spec", "pid-tpm", "--token", "tpm2"]);
    assert_eq!(code(&v), 0, "the key is not under CKA_ID 0a01: {}", stderr(&v));
    // No text spells the byte ff, so the ID is refused before the tool runs, and nothing lands
    // under the label.
    let o = e.run_alone(soft, &migrate("pid-bad"));
    assert_eq!(code(&o), 17, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    softhsm -> tpm2 (capabilities: softhsm from the token, tpm2 from the token)
      pid                      tpm2-ptool                 host      ready
          note: not sealed: tpm2 (tpm2-pkcs11) unwraps nothing
          note: tpm2 can attest the key's residence, not its generation (CKA_LOCAL = false)
          note: the key enters tpm2_ptool's own process, which cakeys cannot zeroize, through an in-memory file, never a file on disk
          note: tpm2_ptool takes tpm2's user PIN only on its command line, where other local users can read it while it runs
    pid: not moved: invalid: tpm2: tpm2_ptool takes CKA_ID as text, and the locator's CKA_ID 'ff' is not UTF-8 text
    error: invalid: tpm2: tpm2_ptool takes CKA_ID as text, and the locator's CKA_ID 'ff' is not UTF-8 text
    "#);
    let lock = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock.contains("pid-bad"), "{lock}");
    let list = std::process::Command::new("pkcs11-tool")
        .args(["--module", &tpm.module, "--token-label", tpm.token_label, "--login", "--pin", "1234", "--list-objects"])
        .output()
        .unwrap();
    assert!(list.status.success(), "{}", String::from_utf8_lossy(&list.stderr));
    assert!(!String::from_utf8_lossy(&list.stdout).contains("pid-bad"), "an object was left on the TPM under pid-bad");
    // Without `tpm2_ptool` on PATH, the path is one that this host cannot take (15), not a
    // failure of the tool (16), and the lock records nothing.
    let bare = e.dir.join("no-tools");
    std::fs::create_dir_all(&bare).unwrap();
    let mut vars: Vec<(&'static str, &str)> = soft.env.to_vec();
    vars.push(("PATH", bare.to_str().unwrap()));
    let o = e.run_alone(&Ref { env: ref_env(&vars), ..soft.clone() }, &migrate("pid-path"));
    assert_eq!(code(&o), 15, "{}", stderr(&o));
    assert!(stderr(&o).contains("tpm2_ptool is not on PATH"), "{}", stderr(&o));
    let lock = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock.contains("pid-path"), "{lock}");
}

/// Checks that `tpm2_ptool import` is refused (13), in the plan and in the run, where the key's
/// public half already sits under the locator. The tool creates the whole key pair, so it cannot
/// reuse that public key object as an import through the module would, and the TPM is left as it
/// was.
#[test]
fn tpm2_ptool_refuses_a_locator_that_holds_the_public_half() {
    let Some(e) = env("ptool-half") else { return };
    let Some([soft, tpm]) = e.needs("ptool-half", ["softhsm", "tpm2"]) else { return };
    let attributes = "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n";
    let body = "[objects.ph]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_RSA\"\nmodulusBits = 2048\n\n".to_owned()
        + &Env::spec("ph-src", "ph", attributes, &[soft], "ph-src", CREATE)
        + &Env::spec("ph-tpm", "ph", attributes, &[tpm], "ph-tpm", IMPORT);
    e.config(&body);
    let o = e.cakeys(soft, &["create", "--spec", "ph-src", "--token", "softhsm"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    // The key's public half, planted on the TPM under the target's label.
    let source = open_session(&soft.module, soft.token_label, "1234");
    let public = source
        .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::Label(b"ph-src".to_vec())])
        .unwrap();
    let parts = source
        .get_attributes(
            public[0],
            &[cryptoki::object::AttributeType::Modulus, cryptoki::object::AttributeType::PublicExponent],
        )
        .unwrap();
    drop(source);
    let mut t = vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::RSA),
        Attribute::Token(true),
        Attribute::Label(b"ph-tpm".to_vec()),
    ];
    t.extend(parts);
    open_session(&tpm.module, tpm.token_label, "1234").create_object(&t).unwrap();
    let lock = std::fs::read(e.dir.join("keys.lock")).unwrap();
    let args = ["migrate", "ph", "--from", "softhsm", "--to", "tpm2", "--spec", "ph-tpm", "--allow-host-plaintext"];
    let o = e.run(soft, &args);
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert!(stderr(&o).contains("objects already sit under the locator of 'ph'"), "{}", stderr(&o));
    assert_eq!(std::fs::read(e.dir.join("keys.lock")).unwrap(), lock, "a refused move changed the lock");
    assert_eq!(open_session(&tpm.module, tpm.token_label, "1234").labelled("ph-tpm").len(), 1, "the tool ran");
}

/// Checks the reopen after `tpm2_ptool import`, which opens the token again to see the key. A
/// reopen that fails leaves the key in the TPM without a record, and the run says so and says how
/// to resolve it. `cakeys lock`, as the message says, then records the key. tpm2-pkcs11 runs behind
/// p11-fault, which answers the reopen's `C_Login` itself, so nothing reaches the TPM. The reopen's
/// login is the last login of a run, and the test counts the logins on a move of the same shape
/// without a fault.
#[test]
fn a_failed_reopen_after_ptool_says_what_is_in_the_tpm() {
    let Some(e) = env("ptool-reopen") else { return };
    let Some([soft, tpm]) = e.needs("ptool-reopen", ["softhsm", "tpm2"]) else { return };
    let (soft, tpm) = (soft.clone(), tpm.clone());
    let shimmed = Ref { module: fault_shim(), ..tpm.clone() };
    let e = Env { dir: e.dir.clone(), refs: vec![soft.clone(), shimmed] };
    let attributes = "attributes = { CKA_SIGN = true, CKA_EXTRACTABLE = true }\n";
    let body = "[objects.pr]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n".to_owned()
        + &Env::spec("pr-src", "pr", attributes, &[&soft], "pr-src", CREATE)
        + &Env::spec("pr-a", "pr", attributes, &[&tpm], "pr-a", IMPORT)
        + &Env::spec("pr-b", "pr", attributes, &[&tpm], "pr-b", IMPORT);
    e.config(&body);
    assert_eq!(code(&e.cakeys(&soft, &["create", "--spec", "pr-src", "--token", "softhsm"])), 22);
    let faulted = |name: &str, plan: &str, spec: &str| {
        let (path, trace) = (e.dir.join(format!("{name}.toml")), e.dir.join(format!("{name}.jsonl")));
        std::fs::write(&path, plan).unwrap();
        let _ = std::fs::remove_file(&trace);
        let env = ref_env(&[
            ("P11_FAULT_MODULE", &tpm.module),
            ("P11_FAULT_PLAN", &path.display().to_string()),
            ("P11_FAULT_TRACE", &trace.display().to_string()),
        ]);
        let args = ["migrate", "pr", "--from", "softhsm", "--to", "tpm2", "--spec", spec, "--allow-host-plaintext"];
        let o = e.run_alone(&Ref { env, ..soft.clone() }, &args);
        let logins =
            std::fs::read_to_string(&trace).unwrap_or_default().lines().filter(|l| l.contains("\"C_Login\"")).count();
        (o, logins)
    };
    // With a rule that never fires, the move goes through, and its logins are counted.
    let (o, logins) = faulted("count", "[[rule]]\nfn = \"C_Login\"\ncall = 999\nrv = \"CKR_DEVICE_ERROR\"\n", "pr-a");
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert!(logins >= 2, "the import and the reopen each log in: {logins}");
    let plan = format!("[[rule]]\nfn = \"C_Login\"\ncall = {logins}\nrv = \"CKR_DEVICE_ERROR\"\n");
    let (o, _) = faulted("reopen", &plan, "pr-b");
    assert_ne!(code(&o), 0, "{}", stderr(&o));
    assert_said!(stderr(&o));
    let lock = std::fs::read_to_string(e.dir.join("keys.lock")).unwrap();
    assert!(!lock.contains("pr-b"), "{lock}");
    // As the note says, the key is recorded where it is, and it verifies (through the shim, with
    // no fault plan).
    let through = Ref { env: ref_env(&[("P11_FAULT_MODULE", &tpm.module)]), ..tpm.clone() };
    let o = e.cakeys(&through, &["lock", "--spec", "pr-b", "--token", "tpm2"]);
    assert_eq!(code(&o), 22, "{}", stderr(&o));
    assert_eq!(code(&e.cakeys(&through, &["check", "--spec", "pr-b", "--token", "tpm2"])), 0);
}
