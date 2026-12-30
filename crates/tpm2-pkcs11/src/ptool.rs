//! The plaintext import of tpm2-pkcs11 (docs/CAMIGRATE.md `tpm2-ptool`, phase 4). The module
//! creates keys from values only through `tpm2_ptool import`, which is a runtime dependency of
//! this path.
//!
//! Every plan that uses this path states its costs. First, the key reaches the Python process of
//! `tpm2_ptool`, which cakeys cannot zeroize. The key travels through an in-memory file
//! (`memfd`), never through a file on disk. The tool opens the file through cakeys' own
//! `/proc/<pid>/fd/N` path. The tool's `tpm2_import` child does not inherit the descriptor, but
//! it can open the same path. Second, `tpm2_ptool` takes the user PIN only on its command line
//! (`--userpin`), where other local users can read it while the tool runs.

use crate::attest::{Tpm2Options, store_dir_of};
use cakeys_core::config::CkaId;
use cakeys_core::types::{KeyType, ObjectClass};
use cakeys_core::{KmError, Result};
use cakeys_pkcs11::provider::ImportCtx;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::process::Command;
use zeroize::Zeroizing;

/// Runs `tpm2_ptool import` of `ctx.key` into the token's store, under the key's locator.
///
/// # Errors
///
/// Returns `Validation` for a `CKA_ID` that is not the text that `tpm2_ptool` takes. Returns
/// `Unsupported` for a key type that the tool cannot import, or when `tpm2_ptool` is not on
/// `PATH`. Returns `Unavailable` without a user PIN, or when the tool fails (with the tool's
/// message, from which the PIN is removed).
pub(crate) fn import(ctx: &ImportCtx<'_>) -> Result<()> {
    let opts = Tpm2Options::of(ctx.token_name, &ctx.cfg.options)?;
    let store = store_dir_of(ctx.token_name, ctx.cfg, &opts)?;
    let pin = ctx.pin.ok_or_else(|| {
        KmError::Unavailable(
            format!("tpm2_ptool import into '{}' needs the user PIN: configure pinFile or pinEnv", ctx.token_name)
                .into(),
        )
    })?;
    let (algorithm, contents) = match (ctx.object.class, ctx.object.key_type) {
        (ObjectClass::PrivateKey, Some(KeyType::Ec)) => ("ecc", pem(ctx.key)),
        (ObjectClass::PrivateKey, Some(KeyType::Rsa)) => ("rsa", pem(ctx.key)),
        (ObjectClass::SecretKey, Some(kt)) => {
            (hmac(kt).ok_or_else(|| unsupported(ctx))?, Zeroizing::new(ctx.key.to_vec()))
        }
        _ => return Err(unsupported(ctx)),
    };
    let label = ctx.locator.label();
    let id = ctx.locator.id().map(|id| id_text(ctx.token_name, id)).transpose()?;
    // The key never touches a disk. It goes into an anonymous in-memory file, which stays open in
    // this process until the tool is done, and is overwritten with zeros before close.
    let fd = rustix::fs::memfd_create("cakeys-import", rustix::fs::MemfdFlags::CLOEXEC)
        .map_err(|e| KmError::Unavailable(format!("memfd_create: {e}").into()))?;
    let mut memfd = ScrubbedMemfd { file: std::fs::File::from(fd), len: contents.len() };
    memfd
        .file
        .write_all(&contents)
        .map_err(|e| KmError::Unavailable(format!("writing the in-memory key file: {e}").into()))?;
    drop(contents);
    let userpin_arg = Zeroizing::new(format!("--userpin={pin}"));
    let mut cmd = Command::new("tpm2_ptool");
    cmd.arg("import")
        .arg(format!("--label={}", ctx.cfg.token_label))
        .arg(userpin_arg.as_str())
        .arg(format!("--privkey=/proc/{}/fd/{}", std::process::id(), memfd.file.as_raw_fd()))
        .arg(format!("--algorithm={algorithm}"))
        .arg(format!("--path={}", store.display()));
    if let Some(l) = label {
        cmd.arg(format!("--key-label={l}"));
    }
    if let Some(i) = id {
        cmd.arg(format!("--id={i}"));
    }
    // The tool finds the TPM as the module does.
    cmd.envs(&ctx.cfg.module_environment);
    if let Some(tcti) = opts.tcti() {
        cmd.env("TPM2_PKCS11_TCTI", tcti).env("TPM2TOOLS_TCTI", tcti);
    }
    let out = cmd.output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            KmError::Unsupported("tpm2_ptool is not on PATH: the tpm2-ptool import needs it".into())
        }
        _ => KmError::Unavailable(format!("running tpm2_ptool: {e}").into()),
    })?;
    drop(userpin_arg);
    drop(memfd);
    if !out.status.success() {
        let redact = |bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            let trimmed = text.trim();
            if pin.is_empty() { trimmed.to_owned() } else { trimmed.replace(pin, "<pin>") }
        };
        let said = redact(&out.stderr);
        let detail = if said.is_empty() {
            let stdout = redact(&out.stdout);
            if stdout.is_empty() { format!("exited with {}", out.status) } else { stdout }
        } else {
            said
        };
        return Err(KmError::Unavailable(format!("tpm2_ptool import into '{}': {detail}", ctx.token_name).into()));
    }
    Ok(())
}

struct ScrubbedMemfd {
    file: std::fs::File,
    len: usize,
}

impl Drop for ScrubbedMemfd {
    fn drop(&mut self) {
        use std::io::Seek as _;
        if self.file.rewind().is_ok() {
            let zeros = [0u8; 4096];
            let mut left = self.len;
            while left > 0 {
                let n = left.min(zeros.len());
                if self.file.write_all(&zeros[..n]).is_err() {
                    break;
                }
                left -= n;
            }
        }
    }
}

/// Returns the `--id` value that makes `tpm2_ptool` store the `CKA_ID` that the locator names.
/// The tool stores the text that it is given as the ID's bytes
/// (`CKA_ID = hexlify(id.encode())` in `commandlets_keys.py` of tpm2-pkcs11 1.10), so the function
/// passes the text that those bytes spell. Bytes that do not spell such a text (bytes that are
/// not UTF-8, a NUL byte, or no bytes at all) cannot reach the tool, so they are refused before
/// the tool runs.
fn id_text(token: &str, id: &CkaId) -> Result<String> {
    let refuse = |why: &str| {
        KmError::Validation(
            format!("{token}: tpm2_ptool takes CKA_ID as text, and the locator's CKA_ID '{id}' {why}").into(),
        )
    };
    if id.as_bytes().is_empty() {
        return Err(refuse("is empty"));
    }
    let text = String::from_utf8(id.as_bytes().to_vec()).map_err(|_| refuse("is not UTF-8 text"))?;
    if text.contains('\0') {
        return Err(refuse("holds a NUL byte"));
    }
    Ok(text)
}

/// Returns a PKCS#8 key as the PEM text that `tpm2_ptool` reads.
fn pem(der: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::Engine as _;
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    // The buffer has its final size from the start, because growing it would free copies of the
    // key that are not zeroized.
    let (head, tail) = (b"-----BEGIN PRIVATE KEY-----\n", b"-----END PRIVATE KEY-----\n");
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + b64.len() + b64.len() / 64 + 1 + tail.len()));
    out.extend_from_slice(head);
    for line in b64.as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(tail);
    out
}

/// Returns the algorithm name that `tpm2_ptool` uses for an HMAC key type.
fn hmac(kt: KeyType) -> Option<&'static str> {
    Some(match kt {
        KeyType::GenericSecret => "hmac",
        KeyType::Sha1Hmac => "hmac:sha1",
        KeyType::Sha256Hmac => "hmac:sha256",
        KeyType::Sha384Hmac => "hmac:sha384",
        KeyType::Sha512Hmac => "hmac:sha512",
        _ => return None,
    })
}

fn unsupported(ctx: &ImportCtx<'_>) -> KmError {
    let what = match ctx.object.key_type {
        Some(kt) => format!("{} ({kt})", ctx.object.class),
        None => ctx.object.class.to_string(),
    };
    KmError::Unsupported(
        format!("tpm2_ptool imports EC and RSA private keys and HMAC keys, not a {what} on '{}'", ctx.token_name)
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cakeys_core::config::{Locator, ObjectCfg, parse_config_with};

    /// The import refuses these cases before `tpm2_ptool` runs: no PIN, and a key that the tool
    /// cannot import. The test also checks the
    /// algorithm name of each HMAC key type, and that a failed run reports the failure without
    /// the PIN.
    #[test]
    fn imports_are_refused_before_the_tool_runs() {
        let text = "[tokens.t]\ntokenLabel = \"t\"\n[tokens.t.options]\ntpm2Store = \"/nonexistent/store\"\n";
        let cfg = parse_config_with(text, std::path::Path::new("keys.toml"), &|_| None).unwrap();
        let labelled = Locator::Both { label: "k".into(), id: CkaId::new(b"k".to_vec()) };
        let ec = ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Ec));
        let run = |pin: Option<&str>, object: &ObjectCfg, locator: &Locator| {
            import(&ImportCtx { cfg: &cfg.tokens()["t"], token_name: "t", pin, object, locator, key: b"not a key" })
        };
        let e = run(None, &ec, &labelled).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("needs the user PIN")), "{e}");
        for object in [
            ObjectCfg::new(ObjectClass::SecretKey, Some(KeyType::Aes)),
            ObjectCfg::new(ObjectClass::Certificate, None),
            ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::EcEdwards)),
        ] {
            let e = run(Some("987654"), &object, &labelled).unwrap_err();
            assert!(matches!(&e, KmError::Unsupported(m) if m.contains("imports EC and RSA private keys")), "{e}");
        }
        // An HMAC key is not refused: the tool itself runs on a store that does not exist (or
        // there is no tool at all), and the failure never repeats the PIN.
        let hmac_key = ObjectCfg::new(ObjectClass::SecretKey, Some(KeyType::Sha256Hmac));
        let e = run(Some("987654"), &hmac_key, &labelled).unwrap_err();
        assert!(
            matches!(&e, KmError::Unavailable(m) | KmError::Unsupported(m) if !m.contains("imports EC and RSA"))
                && !e.to_string().contains("987654"),
            "{e}"
        );
        let types =
            [KeyType::GenericSecret, KeyType::Sha1Hmac, KeyType::Sha256Hmac, KeyType::Sha384Hmac, KeyType::Sha512Hmac];
        let names = ["hmac", "hmac:sha1", "hmac:sha256", "hmac:sha384", "hmac:sha512"].map(Some);
        assert_eq!(types.map(hmac), names);
        assert_eq!(hmac(KeyType::Sha224Hmac), None);
        assert!(pem(&[0u8; 100]).starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
    }

    /// `--id` is the text that the locator's ID bytes spell, because the tool stores its text as
    /// the ID (the `CKA_ID` "3061" of the store fixture is the text "0a"). An ID that spells no
    /// text is refused before the tool runs, and is never imported under other bytes.
    #[test]
    fn the_id_is_passed_as_the_text_its_bytes_spell() {
        let text = |hex: &str| id_text("t", &hex.parse().unwrap());
        assert_eq!(text("3061").unwrap(), "0a");
        assert_eq!(text("6b6579").unwrap(), "key");
        assert_eq!(text("C3A9").unwrap(), "é");
        assert_eq!(text("0a01").unwrap(), "\n\u{1}");
        for (hex, why) in [("ff", "not UTF-8"), ("6b00", "NUL"), ("", "empty")] {
            let e = text(hex).unwrap_err();
            assert!(
                matches!(&e, KmError::Validation(m) if m.contains("takes CKA_ID as text") && m.contains(why)),
                "{hex}: {e}"
            );
        }
        // `import` itself refuses it, before the tool would run.
        let text = "[tokens.t]\ntokenLabel = \"t\"\n[tokens.t.options]\ntpm2Store = \"/nonexistent/store\"\n";
        let cfg = parse_config_with(text, std::path::Path::new("keys.toml"), &|_| None).unwrap();
        let ec = ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Ec));
        let locator = Locator::Both { label: "k".into(), id: CkaId::new(vec![0xff]) };
        let e = import(&ImportCtx {
            cfg: &cfg.tokens()["t"],
            token_name: "t",
            pin: Some("987654"),
            object: &ec,
            locator: &locator,
            key: b"not a key",
        })
        .unwrap_err();
        assert!(matches!(&e, KmError::Validation(m) if m.contains("not UTF-8")), "{e}");
    }
}
