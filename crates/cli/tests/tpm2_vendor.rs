//! Vendor-mechanism TPM2 attestation tests (`CKM_TPM2_CERTIFY` via `CAKEYS_TPM_VENDOR_MODULE`,
//! `nix/tpm2-pkcs11-vendor.nix`) against tpm2-pkcs11 on a software TPM (nix/tpm2-test-env.sh).

mod common;
mod tpm2_support;

use common::*;
use std::fmt::Write as _;
use tpm2_support::{labelled, no_attestation_off_swtpm, on_swtpm, persistent_handles, swtpm_or_skip};

/// Returns the suite on the module with tpm2-pkcs11's vendor mechanisms
/// (`CAKEYS_TPM_VENDOR_MODULE`: the nixpkgs module with the patches of upstream/tpm2-pkcs11/,
/// nix/tpm2-pkcs11-vendor.nix). It runs next to the module of `env`, which has no vendor
/// mechanisms.
fn vendor_env(name: &str) -> Option<Suite> {
    let module = suite_var("CAKEYS_TPM_VENDOR_MODULE", "CAKEYS_TPM_VENDOR_REQUIRE", name)?;
    Some(Suite::new(&format!("tpm2-{name}"), module, tpm2_tokens).checking(no_attestation_off_swtpm))
}

/// Returns the nixpkgs module (`CAKEYS_TPM_MODULE`), which the vendor suites run next to their own
/// module. It has no vendor mechanisms, and it uses the same TPM and store.
fn store_module(name: &str) -> String {
    suite_var("CAKEYS_TPM_MODULE", "CAKEYS_TPM_REQUIRE", name)
        .unwrap_or_else(|| panic!("{name}: the vendor module is set, CAKEYS_TPM_MODULE is not"))
}

/// Returns a `[tokens.<name>]` table for `module` and the suite's token `kmtest`, logged in, with
/// the `extra` lines.
fn token_of(e: &Suite, name: &str, module: &str, extra: &str) -> String {
    format!(
        "[tokens.{name}]\nmodule = \"{module}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\nprobe = {{ scratch = true }}\n{extra}\n\n",
        e.dir.join("pin").display()
    )
}

/// Returns the spec of one attested P-256 key `label`, which is created on token `tpm` and adopted
/// on the tokens in `others`.
fn p256_spec(label: &str, others: &[&str]) -> String {
    let head = format!(
        "[objects.p256]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
         [specs.p256]\nobject = \"p256\"\nattributes = {{ CKA_SIGN = true }}\n\
         tokens.tpm = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"create\", attestation = true }}\n"
    );
    let adopted = others.iter().map(|t| {
        format!("tokens.{t} = {{ locator = {{ CKA_LABEL = \"{label}\" }}, origin = \"adopt\", attestation = true }}\n")
    });
    head + &adopted.collect::<String>()
}

/// A module with `CKM_TPM2_CERTIFY` certifies the key itself, and the attestation equals the one
/// that the store path makes of the same key: the same ID and the same root (the persistent
/// Attestation Key is still the signer). The vendor token is configured with a store that does not
/// exist, so reading a store would fail. The `store` token uses the nixpkgs module, without the
/// mechanism, on the same TPM and store.
#[test]
fn tpm2_vendor_module_attests_as_the_store_path_does() {
    let Some(e) = vendor_env("vendor-same") else { return };
    let store_module = store_module("vendor-same");
    e.write_config(
        &(token_of(&e, "tpm", &e.module, "options = { tpm2Store = \"/nonexistent\" }")
            + &token_of(&e, "store", &store_module, "")
            + &p256_spec("vendor-p256", &["store"])),
    );
    let first = e.run(&["create", "--spec", "p256", "--token", "tpm", "--no-update-lock"]);
    assert_eq!(code(&first), 18, "{}", stderr(&first));
    let resolve = |token: &str| -> (serde_json::Value, String) {
        let o = e.run(&["resolve", "--spec", "p256", "--token", token]);
        assert_eq!(code(&o), 0, "{token}: {}", stderr(&o));
        (serde_json::from_str(&stdout(&o)).unwrap(), format!("{token}: {}", stderr(&o)))
    };
    let ((vendor, said_tpm), (store, said_store)) = (resolve("tpm"), resolve("store"));
    // The persistent AK is read from the TPM, so cakeys prints no caveat about the signer, unlike
    // for akLabel.
    assert_said!(said_tpm + &said_store, @r#"
    tpm: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    store: WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000001
    "#);
    assert!(vendor["attestation"]["id"].as_str().unwrap().starts_with("sha256-"));
    assert_eq!(vendor["attestation"]["id"], store["attestation"]["id"], "one key, one attestation ID");
    assert_eq!(vendor["attestation"]["root"], store["attestation"]["root"], "the same persistent AK signed");
    // Each realisation, locked through its own path, verifies, because both paths pinned the same
    // ID and root.
    for token in ["tpm", "store"] {
        assert_eq!(e.code(&recording(&["lock", "--spec", "p256", "--token", token, "--dry-run"])), 22, "{token}");
    }
    assert_eq!(e.locked_attestation("p256", "tpm"), e.locked_attestation("p256", "store"));
    for token in ["tpm", "store"] {
        assert_eq!(e.code(&["check", "--spec", "p256", "--token", token]), 0, "{token}");
    }
}

/// An Attestation Key that is an object of the token (`akLabel`, `CKM_TPM2_AK_PAIR_GEN`). `lock`
/// makes it, and a read never does, and the attestation needs no TCTI, no TPM handle and no store
/// (the token is configured with a TCTI and a store that do not exist). It is a different key from
/// the persistent AK, so it gives a different root. A key that is not an Attestation Key is never
/// trusted as one, and cakeys reports a module that lacks the mechanisms.
#[test]
fn tpm2_vendor_token_attestation_key_needs_no_tpm_handle_or_store() {
    let Some(e) = vendor_env("vendor-ak") else { return };
    let none = "tcti = \"device:/nonexistent\", tpm2Store = \"/nonexistent\"";
    let config = |options: &str| {
        e.write_config(
            &(token_of(&e, "tpm", &e.module, &format!("options = {{ {options} }}"))
                + &p256_spec("vendor-ak-p256", &[])),
        );
    };
    config(&format!("akLabel = \"cakeys-ak\", {none}"));
    let before = on_swtpm().then(persistent_handles);
    let first = e.run(&["create", "--spec", "p256", "--token", "tpm", "--no-update-lock"]);
    assert_eq!(code(&first), 18, "{}", stderr(&first));
    assert_eq!(e.code(&recording(&["lock", "--spec", "p256", "--token", "tpm", "--dry-run"])), 22);
    let att = e.locked_attestation("p256", "tpm");
    assert_eq!(att["kind"].as_str(), Some("tpm-certify"));
    let mut said = String::new();
    for _ in 0..2 {
        // Each run reports what this signer cannot establish: only the module vouches for it.
        let o = e.run(&["check", "--spec", "p256", "--token", "tpm"]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        said += &stderr(&o);
        assert_eq!(e.code(&["check", "p256.id.tpm-certify", "--token", "tpm"]), 0);
    }
    assert_said!(said, @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    warning: 'p256' (spec 'p256') on token 'tpm': its tpm-certify signer (akLabel) is a key only the module vouches for: the attestation is as trustworthy as the module, not the TPM; akHandle reads the Attestation Key from the TPM
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    warning: 'p256' (spec 'p256') on token 'tpm': its tpm-certify signer (akLabel) is a key only the module vouches for: the attestation is as trustworthy as the module, not the TPM; akHandle reads the Attestation Key from the TPM
    "#);
    // No persistent AK was made, so the TPM's handles are as they were.
    assert_eq!(before.map(|b| b == persistent_handles()), on_swtpm().then_some(true));
    // The Attestation Key is on the token, and the next run reuses it, so the root does not
    // change.
    assert!(labelled(&e.session(), "cakeys-ak") >= 1);
    let again = e.run(&["resolve", "--spec", "p256", "--token", "tpm"]);
    let got: serde_json::Value = serde_json::from_str(&stdout(&again)).unwrap();
    assert_eq!(got["attestation"]["root"].as_str(), att["root"].as_str());

    // Reads never make an Attestation Key, so another label is a downgrade (14), and the message
    // names the label.
    config(&format!("akLabel = \"other-ak\", {none}"));
    let mut said = String::new();
    for _ in 0..2 {
        let o = e.run(&["check", "--spec", "p256", "--token", "tpm"]);
        assert_eq!(code(&o), 14, "{}", stderr(&o));
        said += &stderr(&o);
    }
    assert_said!(said, @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: precondition failed: identity downgrade for 'p256' (spec 'p256') on token 'tpm': it was realised with a tpm-certify attestation, which it cannot compute now: unavailable: no Attestation Key labelled "other-ak" on this token; `lock` makes it
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: precondition failed: identity downgrade for 'p256' (spec 'p256') on token 'tpm': it was realised with a tpm-certify attestation, which it cannot compute now: unavailable: no Attestation Key labelled "other-ak" on this token; `lock` makes it
    "#);
    // An ordinary key is not an Attestation Key, because it could sign a forged statement (13).
    config(&format!("akLabel = \"vendor-ak-p256\", {none}"));
    let o = e.run(&["check", "--spec", "p256", "--token", "tpm"]);
    assert_eq!(code(&o), 13, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    error: conflict: the key labelled "vendor-ak-p256" is not a cakeys Attestation Key (a restricted P-256 ECDSA-SHA256 signing key, fixedTPM and fixedParent): an unrestricted key could sign forged attestations; rename it or set tokens.<t>.options.akLabel to another
    "#);
    // Both an `akLabel` and an `akHandle` give two answers to one question, so the configuration
    // is invalid (17).
    config("akLabel = \"cakeys-ak\", akHandle = \"0x81000017\"");
    assert_eq!(e.code(&["check", "--spec", "p256", "--token", "tpm"]), 17);

    // The nixpkgs module has no such mechanism. When the configuration asks for it, cakeys reports
    // the missing mechanism and does not use another way, because an attestation that cannot be
    // computed is a downgrade of the locked one (14).
    let store_module = store_module("vendor-ak");
    e.write_config(
        &(token_of(&e, "tpm", &store_module, "options = { akLabel = \"cakeys-ak\" }")
            + &p256_spec("vendor-ak-p256", &[])),
    );
    let o = e.run(&["check", "--spec", "p256", "--token", "tpm"]);
    assert_eq!(code(&o), 14, "{}", stderr(&o));
    assert_said!(stderr(&o), @r#"
    WARNING: Listing FAPI token objects failed: "fapi:[..]"
    Please see https://github.com/tpm2-software/tpm2-pkcs11/blob/[TPM2_VER]/docs/FAPI.md for more details
    WARNING: FAPI backend was not initialized.
    ERROR: Mechanism not supported, got: 0x8f000002
    error: precondition failed: identity downgrade for 'p256' (spec 'p256') on token 'tpm': it was realised with a tpm-certify attestation, which it cannot compute now: unsupported: tokens.tpm.options.akLabel needs a tpm2-pkcs11 that lists CKM_TPM2_AK_PAIR_GEN and CKM_TPM2_CERTIFY_OBJECT; this module ([TPM2_VER]) does not
    "#);
}

/// A vendor module that lists only one of the token-key mechanisms cannot attest with `akLabel`:
/// p11-fault hides the other from `C_GetMechanismInfo`, and a check of the locked attestation is a
/// downgrade (14), although the module would still run both. Hiding `CKM_TPM2_CERTIFY`, which
/// `akLabel` does not use, changes nothing. A module that reports an empty `CKA_TPM2_PUB_BLOB` for
/// the key reports no public area to certify, and cakeys does not try to read one from it.
#[test]
fn tpm2_vendor_attestation_needs_each_part_of_the_module() {
    let Some(e) = vendor_env("vendor-parts") else { return };
    let none = "tcti = \"device:/nonexistent\", tpm2Store = \"/nonexistent\"";
    let config = |module: &str| {
        e.write_config(
            &(token_of(&e, "tpm", module, &format!("options = {{ akLabel = \"cakeys-ak\", {none} }}"))
                + &p256_spec("vendor-parts-p256", &[])),
        );
    };
    config(&e.module);
    let first = e.run(&["create", "--spec", "p256", "--token", "tpm", "--no-update-lock"]);
    assert_eq!(code(&first), 18, "{}", stderr(&first));
    assert_eq!(e.code(&["lock", "--spec", "p256", "--token", "tpm"]), 22);

    config(&fault_shim());
    let plan = e.dir.join("plan.toml");
    let module = std::path::Path::new(&e.module);
    let check = |rule: &str| {
        std::fs::write(&plan, format!("[[rule]]\n{rule}\n")).unwrap();
        e.run_env(
            &["check", "--spec", "p256", "--token", "tpm"],
            &[("P11_FAULT_MODULE", module), ("P11_FAULT_PLAN", &plan)],
        )
    };
    let hidden = |mechanism: &str| {
        check(&format!("fn = \"C_GetMechanismInfo\"\nmechanism = {mechanism}\nrv = \"CKR_MECHANISM_INVALID\""))
    };
    let o = hidden("0x8F000001");
    assert_eq!(code(&o), 0, "CKM_TPM2_CERTIFY hidden: {}", stderr(&o));
    let mut said = String::new();
    for (mechanism, name) in [("0x8F000002", "CKM_TPM2_AK_PAIR_GEN"), ("0x8F000003", "CKM_TPM2_CERTIFY_OBJECT")] {
        let o = hidden(mechanism);
        assert_eq!(code(&o), 14, "{name} hidden: {}", stderr(&o));
        let _ = write!(said, "{name} hidden: {}", stderr(&o));
    }
    let o =
        check("fn = \"C_GetAttributeValue\"\nof_label = \"vendor-parts-p256\"\nattribute = 0x8F000002\nvalue = \"\"");
    assert_eq!(code(&o), 14, "{}", stderr(&o));
    let _ = write!(said, "an empty CKA_TPM2_PUB_BLOB: {}", stderr(&o));
    assert_said!(said);
}

/// False results of the module's own attestation (`CKM_TPM2_CERTIFY`) (`tests/fault_matrix/tpm2.toml`).
/// The vendor module runs behind p11-fault on the suite's swtpm. Each injected fault produces a
/// statement that passes every check of it except one (another signature, another run's nonce,
/// another public area, another certified object), and cakeys refuses each one (13). A secret key
/// and an `ekCertificate` are refused (15) before any certify. Every cell runs in the same way as
/// `tests/fault_matrix.rs` runs the table of cakeys ([`fault_matrix::run_cells`]).
#[test]
fn tpm2_vendor_attestation_fault_matrix() {
    let name = "vendor-fault-matrix";
    let Some(module) = suite_var("CAKEYS_TPM_VENDOR_MODULE", "CAKEYS_TPM_VENDOR_REQUIRE", name) else { return };
    if !swtpm_or_skip(
        name,
        "an attestation provisions the persistent Attestation Key, and this is not the suite's swtpm",
    ) {
        return;
    }
    let table = fault_matrix::Table::tpm2();
    let (f, mut wrong) = vendor_fault_matrix(module, &table);
    let cells = table.cells();
    wrong.extend(fault_matrix::run_cells(&table, &cells, &f));
    assert!(
        wrong.is_empty(),
        "{} wrong in the {} cells and their runs:\n{}",
        wrong.len(),
        cells.len(),
        wrong.join("\n")
    );
}

/// Builds the fixture of `tests/fault_matrix/tpm2.toml` on the vendor `module`. `tpm2_ptool` makes each
/// object next to its decoy `<name>-other`. The tokens `tpm`, `tpm-b` and `tpm-ek` all name the
/// one token behind the shim, and each is configured with a store that does not exist (so the
/// module certifies); `tpm-ek` also has an `ekCertificate`. The objects `ec-sign` and `ec-adopt`
/// are also placed on `tpm-b` by the specs `ec-sign-b` and `ec-adopt-b`, because an address names
/// one token, so a run with two specs has two pairs. Both pairs of `ec-sign` are locked, which
/// provisions the Attestation Key. The function also returns each invariant of the runner that a
/// setup run broke.
fn vendor_fault_matrix(module: String, table: &fault_matrix::Table) -> (fault_matrix::Fixture, Vec<String>) {
    use std::fmt::Write as _;
    let w = Workdir::new("tpm2-vendor-fault-matrix");
    let token = |name: &str, options: &str| {
        format!(
            "[tokens.{name}]\nmodule = \"{}\"\ntokenLabel = \"kmtest\"\npinFile = \"{}\"\n\
             options = {{ tpm2Store = \"/nonexistent\"{options} }}\n\n",
            fault_shim(),
            w.dir.join("pin").display()
        )
    };
    let ek = concat!(env!("CARGO_MANIFEST_DIR"), "/../tpm2-pkcs11/tests/fixtures/amd-ftpm-ek-ecc.pem");
    let mut config = token("tpm", "") + &token("tpm-b", "") + &token("tpm-ek", &format!(", ekCertificate = \"{ek}\""));
    for (name, o) in &table.objects {
        let (kind, attributes, algorithm, binding) = match o.class.as_str() {
            "private" => (
                "class = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"",
                "CKA_SIGN = true",
                "ecc256",
                ", binding = \"token-asserted\"",
            ),
            "secret" => (
                "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_AES\"\nvalueLen = 32",
                "CKA_ENCRYPT = true, CKA_SENSITIVE = true",
                "aes256",
                "",
            ),
            class => panic!("the fixture has no {class} object"),
        };
        let _ = writeln!(config, "[objects.{name}]\n{kind}\n");
        let specs = if ["ec-sign", "ec-adopt"].contains(&name.as_str()) {
            vec![(name.clone(), "tpm"), (format!("{name}-b"), "tpm-b")]
        } else {
            vec![(name.clone(), o.token.as_str())]
        };
        for (spec, t) in specs {
            let _ = writeln!(
                config,
                "[specs.{spec}]\nobject = \"{name}\"\nattributes = {{ {attributes} }}\n\
                 tokens.{t} = {{ locator = {{ CKA_LABEL = \"{name}\" }}, origin = \"adopt\", attestation = true{binding} }}\n"
            );
        }
        for label in [name.clone(), format!("{name}-other")] {
            ptool(&["addkey", &format!("--algorithm={algorithm}"), &format!("--key-label={label}")]);
        }
    }
    no_attestation_off_swtpm(&config);
    w.write_config(&config);
    let f = fault_matrix::Fixture { w, real: module, planted: Vec::new() };
    let mut wrong = Vec::new();
    for spec in ["ec-sign", "ec-sign-b"] {
        let (out, problems) = f.held(&["lock", "--spec", spec], None, None);
        assert_eq!(code(&out), 22, "planting {spec}: {}", stderr(&out));
        wrong.extend(problems);
    }
    let planted = std::fs::read(f.lock()).unwrap();
    (fault_matrix::Fixture { planted, ..f }, wrong)
}
