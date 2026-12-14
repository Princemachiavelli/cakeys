//! The reference-token suite (`tests/reference/`) against a kryoptic token (PKCS#11 3.2).
//!
//! The tests need `KRYOPTIC_CONF` (which ends with the token's `[[slots]]` table) and
//! `CAKEYS_KRYOPTIC_MODULE` (the path to `libkryoptic_pkcs11.so`), with an initialized token
//! labeled `kmtest` and the user PIN `1234` (the Nix build's preCheck sets this up). The tests are
//! skipped when `CAKEYS_KRYOPTIC_MODULE` is unset, unless `CAKEYS_KRYOPTIC_REQUIRE=1` is set.

mod common;
mod reference;
// The object matrix is included here and in tests/softhsm.rs, but not in tests/fault.rs. The
// header of reference/matrix.rs says why.
#[path = "reference/matrix.rs"]
mod matrix;

const REF: &common::Reference = &common::KRYOPTIC;

/// wrap-rebind on a module that makes its own GCM IV (p11-fault's `module_iv` in front of
/// kryoptic, as an HSM that expects a zeroed `pIv` and fills it): with only `CKM_AES_GCM` left of
/// its wraps, the copy is unwrapped with the IV that the wrap left in `pIv`, so `create` records
/// the key's identity and `check` finds it again. An unwrap with the zero IV that went in would
/// fail GCM's tag check.
#[test]
fn wrap_rebind_unwraps_with_the_iv_that_the_module_made() {
    let name = "kryoptic_module_iv";
    let Some(module) = common::suite_var(REF.module_var, REF.require_var, name) else { return };
    let e = common::Suite::new(name, common::fault_shim(), common::reference_tokens);
    let (plan, trace) = (e.dir.join("plan.toml"), e.dir.join("trace.jsonl"));
    std::fs::write(
        &plan,
        "[[rule]]\nfn = \"C_GetMechanismList\"\n\
         hide_mechanisms = [\"CKM_AES_KEY_WRAP_PAD\", \"CKM_AES_KEY_WRAP\", \"CKM_AES_CBC_PAD\"]\n\n\
         [[rule]]\nfn = \"C_WrapKey\"\nmechanism = \"CKM_AES_GCM\"\nmodule_iv = true\n",
    )
    .unwrap();
    e.config(
        r#"
[objects.k]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32

[specs.k]
object = "k"
attributes = { CKA_SIGN = false, CKA_SENSITIVE = true, CKA_EXTRACTABLE = true }
tokens.ref = { locator = { CKA_LABEL = "module-iv" }, origin = "create" }
"#,
    );
    let env = [
        ("P11_FAULT_MODULE", std::path::Path::new(&module)),
        ("P11_FAULT_PLAN", plan.as_path()),
        ("P11_FAULT_TRACE", trace.as_path()),
    ];
    let o = e.run_env(&["create", "--spec", "k", "--token", "ref"], &env);
    assert_eq!(common::code(&o), 22, "{}", common::stderr(&o));
    assert_eq!(e.lock()["realisations"]["k"]["ref"]["mode"].as_str(), Some("wrap-rebind"));
    let o = e.run_env(&["check", "k", "--spec", "k"], &env);
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    let text = std::fs::read_to_string(&trace).unwrap();
    let module_iv =
        text.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|l| l["rule"] == 2);
    assert!(module_iv.count() >= 4, "the module made the IV of both runs' wraps and their length queries");
}
