//! PEM block scanning shared by certificate chains, file tokens, and `camigrate`.

use std::fmt;

/// Errors returned by [`blocks`] when scanning PEM text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PemBlockError {
    /// A `-----BEGIN ` marker had no closing `-----`.
    UnterminatedBegin,
    /// A `-----BEGIN <label>-----` block had no matching `-----END <label>-----`.
    MissingEnd(String),
}

impl fmt::Display for PemBlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnterminatedBegin => f.write_str("a PEM BEGIN line without its end"),
            Self::MissingEnd(label) => write!(f, "a PEM {label} block without its END line"),
        }
    }
}

impl std::error::Error for PemBlockError {}

/// Splits PEM text into `(label, block)` pairs, where `block` spans from
/// `-----BEGIN <label>-----` through `-----END <label>-----`.
///
/// Text between blocks (such as OpenSSL `Bag Attributes` or comments) is skipped, and a block is
/// found wherever its `-----BEGIN ` marker appears.
///
/// # Errors
///
/// Returns [`PemBlockError::UnterminatedBegin`] for a `-----BEGIN ` marker without its closing
/// `-----`, or [`PemBlockError::MissingEnd`] for a block without its matching
/// `-----END <label>-----`.
pub fn blocks(text: &str) -> Result<Vec<(&str, &str)>, PemBlockError> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let block = &rest[start..];
        let after_begin = &block[BEGIN.len()..];
        let line_end = after_begin.find(['\r', '\n']).unwrap_or(after_begin.len());
        let label_len = after_begin[..line_end].find(DASHES).ok_or(PemBlockError::UnterminatedBegin)?;
        let label = &after_begin[..label_len];
        let end_line = format!("-----END {label}-----");
        let end = block.find(&end_line).ok_or_else(|| PemBlockError::MissingEnd(label.to_owned()))?;
        let full = &block[..end + end_line.len()];
        rest = &block[full.len()..];
        out.push((label, full));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{PemBlockError, blocks};

    #[test]
    fn scans_multiple_blocks_and_skips_inter_block_text() {
        let first = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let second = "-----BEGIN PRIVATE KEY-----\r\nBBBB\r\n-----END PRIVATE KEY-----";
        let text = format!("Bag Attributes\n  friendlyName: test\n{first}\ncomment\n  {second}\ntrailing\n");
        assert_eq!(blocks(&text).unwrap(), vec![("CERTIFICATE", first), ("PRIVATE KEY", second)]);
        assert_eq!(blocks("plain text without pem").unwrap(), Vec::<(&str, &str)>::new());
    }

    #[test]
    fn rejects_unterminated_begin_and_missing_end() {
        let e = blocks("-----BEGIN CERTIFICATE\nAAAA\n").unwrap_err();
        assert_eq!(e, PemBlockError::UnterminatedBegin);
        assert_eq!(e.to_string(), "a PEM BEGIN line without its end");

        let e = blocks("-----BEGIN CERTIFICATE-----\nAAAA\n-----END OTHER-----\n").unwrap_err();
        assert_eq!(e, PemBlockError::MissingEnd("CERTIFICATE".into()));
        assert_eq!(e.to_string(), "a PEM CERTIFICATE block without its END line");

        // A missing closing `-----` on the BEGIN line must not scan past the newline into the
        // body (which may hold a private key) and leak it in MissingEnd.
        let secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw";
        for nl in ["\n", "\r\n"] {
            let malformed = format!("-----BEGIN PRIVATE KEY{nl}{secret}{nl}-----END PRIVATE KEY-----{nl}");
            let e = blocks(&malformed).unwrap_err();
            assert_eq!(e, PemBlockError::UnterminatedBegin);
            assert!(!e.to_string().contains(secret), "error leaked PEM body: {e}");
        }
    }
}
