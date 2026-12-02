//! The transport file (docs/CAMIGRATE.md D3). It holds a target's transport key in the form that
//! a source needs to wrap keys to that target without a connection to it.

use cakeys_core::{KmError, Result};
use serde::{Deserialize, Serialize};

use crate::trust::Claimed;

/// The transport file (`camigrate transport`, docs/CAMIGRATE.md D3). It holds what a source needs
/// to wrap keys to a target's transport key without a connection to the target: the public key,
/// its locked identity, and the target's provider and mechanisms for planning.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transport {
    pub format: String,
    pub version: u32,
    pub token: String,
    pub provider: String,
    pub object: String,
    pub rfc7093m4: String,
    /// Base64 of the canonical SPKI DER.
    pub spki: String,
    pub mechanisms: Vec<String>,
}

pub(crate) const TRANSPORT_FORMAT: &str = "cakeys-transport";
pub(crate) const TRANSPORT_VERSION: u32 = 1;

impl Transport {
    /// Returns the transport file for `object`'s public key on `token`.
    ///
    /// # Errors
    ///
    /// `Validation` (17) when `spki` is not a public key that cakeys can canonicalize, or when it
    /// is smaller than a transport key may be.
    pub(crate) fn new(
        token: &str,
        provider: &str,
        object: &str,
        spki: &[u8],
        mechanisms: &[String],
    ) -> Result<Transport> {
        use base64::Engine;
        let spki = cakeys_core::id::spki_canonical(spki)?;
        crate::sealed::check_transport_size(&spki)?;
        Ok(Transport {
            format: TRANSPORT_FORMAT.into(),
            version: TRANSPORT_VERSION,
            token: token.into(),
            provider: provider.into(),
            object: object.into(),
            rfc7093m4: cakeys_core::id::sri(&spki).to_string(),
            spki: base64::engine::general_purpose::STANDARD.encode(&spki),
            mechanisms: mechanisms.to_vec(),
        })
    }

    /// Reads a transport file and checks that its identity is the hash of its public key, so that
    /// a file that was edited to wrap to another key fails here. The names in the file are only
    /// claimed until the file is bound to the target that the operator names and to the lock
    /// (`trust::BoundTransport::from_file`).
    ///
    /// # Errors
    ///
    /// `Validation` (17) for another format or version, malformed base64, a key smaller than a
    /// transport key may be, or an identity that is not the public key's.
    pub(crate) fn parse(text: &str, path: &std::path::Path) -> Result<Claimed<Transport>> {
        let t: Transport =
            toml::from_str(text).map_err(|e| KmError::Validation(format!("{}: {e}", path.display()).into()))?;
        if t.format != TRANSPORT_FORMAT || t.version != TRANSPORT_VERSION {
            return Err(KmError::Validation(
                format!("{}: not a {TRANSPORT_FORMAT} version {TRANSPORT_VERSION} file", path.display()).into(),
            ));
        }
        let spki = t.spki()?;
        // A small key is refused when the file is read, as `new` and `BoundTransport::with_key`
        // refuse it, so that a dry run reports it too, not only the export.
        crate::sealed::check_transport_size(&spki)
            .map_err(|e| KmError::Validation(format!("{}: {}", path.display(), msg_of(e)).into()))?;
        let computed = cakeys_core::id::sri(&spki);
        if computed != t.rfc7093m4 {
            return Err(KmError::Validation(
                format!(
                    "{}: rfc7093m4 {} is not the identity of its public key ({computed})",
                    path.display(),
                    t.rfc7093m4
                )
                .into(),
            ));
        }
        Ok(Claimed::new(t))
    }

    /// Returns the file's text.
    ///
    /// # Errors
    ///
    /// `Unavailable` (16) when the file does not serialize, so that an empty file is never written
    /// in its place.
    pub(crate) fn to_toml(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| KmError::Unavailable(format!("serializing the transport file: {e}").into()))
    }

    /// Returns the canonical SPKI DER.
    ///
    /// # Errors
    ///
    /// `Validation` (17) for malformed base64 or for a public key that cakeys cannot canonicalize.
    pub(crate) fn spki(&self) -> Result<Vec<u8>> {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(&self.spki)
            .map_err(|e| KmError::Validation(format!("transport key: {e}").into()))?;
        cakeys_core::id::spki_canonical(&der)
    }
}

/// Returns the text of an error's message without its error class.
fn msg_of(e: KmError) -> String {
    e.into_msg().map_or_else(String::new, cakeys_core::Msg::into_text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// Checks that a transport file reads back as written, and that a file that was edited to name
    /// another key's identity is refused.
    #[test]
    fn transport_files_check_their_identity() {
        // Any RSA public key is suitable, so the test uses a 2048-bit modulus of 0xc5 bytes.
        let n = [0xc5u8; 256];
        let spki = cakeys_core::id::rsa_spki(&n, &[1, 0, 1]).unwrap();
        let t = Transport::new("kryoptic", "kryoptic", "import-kek", &spki, &["CKM_RSA_PKCS_OAEP".into()]).unwrap();
        let text = t.to_toml().unwrap();
        let path = std::path::Path::new("t.toml");
        assert_eq!(*Transport::parse(&text, path).unwrap().unverified(), t);
        let other = text.replace(&t.rfc7093m4, cakeys_core::id::sri(b"another key").as_str());
        assert!(Transport::parse(&other, path).unwrap_err().to_string().contains("is not the identity"));
        let old = text.replace("version = 1", "version = 2");
        assert_eq!(Transport::parse(&old, path).unwrap_err().exit_code(), 17);
        // A transport key has at least 2048 bits, so a smaller key makes no transport file.
        let small = cakeys_core::id::rsa_spki(&[0xc5u8; 128], &[1, 0, 1]).unwrap();
        let e = Transport::new("kryoptic", "kryoptic", "import-kek", &small, &[]).unwrap_err();
        assert!(e.to_string().contains("at least 2048 bits; this one has 1024"), "{e}");
        // A file that was edited to hold a smaller key, with its identity changed to match, does
        // not read either. The dry run refuses it as the export would.
        let edited = Transport {
            spki: base64::engine::general_purpose::STANDARD.encode(&small),
            rfc7093m4: cakeys_core::id::sri(&cakeys_core::id::spki_canonical(&small).unwrap()).to_string(),
            ..t
        };
        let e = Transport::parse(&edited.to_toml().unwrap(), path).unwrap_err();
        assert!(e.exit_code() == 17 && e.to_string().contains("this one has 1024"), "{e}");
    }
}
