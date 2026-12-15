//! Shared harness helpers for the `tpm2`, `tpm2_attest`, and `tpm2_vendor` integration test
//! binaries (`nix/tpm2-test-env.sh`).
#![allow(dead_code, reason = "each tpm2 test binary uses a subset of the shared helpers")]

use crate::common::*;
use cryptoki::object::Attribute;
use cryptoki::session::Session;
use std::process::Command;

pub(crate) const HMAC_VALUE: &[u8; 32] = b"key-management hmac test vector!";

/// Returns the suite for test `name` ([`tpm2_tokens`]), or `None` (the test is skipped). A
/// tpm2-pkcs11 session sees only the objects that existed when it was opened, so call
/// [`Suite::session`] after the run that made the objects.
pub(crate) fn env(name: &str) -> Option<Suite> {
    let module = suite_var("CAKEYS_TPM_MODULE", "CAKEYS_TPM_REQUIRE", name)?;
    Some(Suite::new(&format!("tpm2-{name}"), module, tpm2_tokens).checking(no_attestation_off_swtpm))
}

/// Checks every keys.toml that a test writes. An attestation provisions a persistent Attestation
/// Key, so a keys.toml that asks for an attestation may be written only against the suite's swtpm
/// (docs/DEVELOPMENT.md, "Hardware rules").
pub(crate) fn no_attestation_off_swtpm(text: &str) {
    assert!(
        !text.contains("attestation = true") || on_swtpm(),
        "an attestation makes a persistent TPM object: only against the suite's swtpm"
    );
}

impl Suite {
    /// Returns the attestation that a realisation pins (docs/DESIGN.md §3.7: the attestation is
    /// stored per realisation, and never in the object's ids).
    pub(crate) fn locked_attestation(&self, spec: &str, token: &str) -> toml::Value {
        self.lock()["realisations"][spec][token]["attestation"].clone()
    }
}

pub(crate) fn labelled(s: &Session, label: &str) -> usize {
    s.find_objects(&[Attribute::Label(label.as_bytes().to_vec())]).unwrap().len()
}

/// Returns whether this suite's TPM is the software TPM that `nix/tpm2-test-env.sh` started (its
/// private bus is named for it). The same suite can be pointed at a real TPM
/// (`nix/ftpm-test-env.sh`), so a test that changes TPM state beyond the token's own objects runs
/// only when this returns true. If `CAKEYS_TPM_SWTPM` is set on a non-swtpm TPM, the harness is
/// misconfigured, and the function panics. It also panics when a suite that requires the TPM
/// (`CAKEYS_TPM_REQUIRE`) runs on any other TPM, because the steps that change the TPM are part of
/// what the suite requires, and they are never skipped silently. The check asks the TPM, not the
/// D-Bus address, whose name can change.
pub(crate) fn on_swtpm() -> bool {
    let said = std::env::var_os("CAKEYS_TPM_SWTPM").is_some();
    let software = said && tpm_is_software();
    assert!(!said || software, "CAKEYS_TPM_SWTPM is set, but the TPM's vendor strings are not swtpm's");
    assert!(
        software || std::env::var_os("CAKEYS_TPM_REQUIRE").is_none(),
        "CAKEYS_TPM_REQUIRE is set, but this is not the suite's swtpm (nix/tpm2-test-env.sh sets CAKEYS_TPM_SWTPM)"
    );
    software
}

/// Returns [`on_swtpm`]. When it is false, the function skips the steps of test `test` that only
/// the suite's swtpm may take, and gives `why` as the reason. The skip goes through [`skip`], which
/// panics instead when `CAKEYS_TPM_REQUIRE` requires the suite.
pub(crate) fn swtpm_or_skip(test: &str, why: &str) -> bool {
    let software = on_swtpm();
    if !software {
        skip(test, "CAKEYS_TPM_REQUIRE", why);
    }
    software
}

/// Returns whether the TPM's fixed properties carry swtpm's vendor strings
/// (`TPM2_PT_VENDOR_STRING_1` and `_2`, "SW  " and " TPM").
fn tpm_is_software() -> bool {
    let out = Command::new("tpm2_getcap").arg("properties-fixed").output().unwrap();
    assert!(out.status.success(), "tpm2_getcap properties-fixed: {}", stderr(&out));
    let text = stdout(&out);
    let raw = |name: &str| {
        let mut lines = text.lines().skip_while(|l| l.trim_end() != format!("{name}:"));
        lines.nth(1).map(|l| l.trim().to_owned())
    };
    raw("TPM2_PT_VENDOR_STRING_1").as_deref() == Some("raw: 0x53572020")
        && raw("TPM2_PT_VENDOR_STRING_2").as_deref() == Some("raw: 0x2054504D")
}

/// Returns what `tpm2_getcap handles-persistent` lists, which is the TPM's persistent handles.
pub(crate) fn persistent_handles() -> String {
    let out = Command::new("tpm2_getcap").arg("handles-persistent").output().unwrap();
    assert!(out.status.success(), "tpm2_getcap handles-persistent: {}", stderr(&out));
    stdout(&out)
}

/// Runs `tpm2_<tool> <args>` against the suite's software TPM.
pub(crate) fn tpm2_tool(tool: &str, args: &[&str]) {
    assert!(on_swtpm(), "tpm2_{tool} changes the TPM: only against the suite's swtpm");
    let out = Command::new(format!("tpm2_{tool}")).args(args).output().unwrap();
    assert!(out.status.success(), "tpm2_{tool} {args:?}: {}", stderr(&out));
}
