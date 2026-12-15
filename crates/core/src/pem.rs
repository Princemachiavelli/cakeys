//! PEM block scanning shared by certificate chains, file tokens, and `camigrate`.

/// Maximum byte length accepted for a PEM encapsulation label (`-----BEGIN <label>-----`).
const MAX_LABEL_LEN: usize = 64;

/// Returns whether `label` is a valid PEM encapsulation label: non-empty, within
/// [`MAX_LABEL_LEN`], and made only of ASCII uppercase letters, digits, spaces, hyphens, or `#`
/// (covering RFC 7468 labels and `PKCS#11 PROVIDER URI`, while rejecting base64 payloads and
/// JSON-escaped `\n` sequences so malformed headers never leak key material into error messages).
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && label.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-' | b'#'))
}

/// Splits PEM text into `(label, block)` pairs, where `block` spans from
/// `-----BEGIN <label>-----` through `-----END <label>-----`.
///
/// Text between blocks (such as OpenSSL `Bag Attributes` or comments) is skipped, and a block is
/// found wherever its `-----BEGIN ` marker appears.
///
/// # Errors
///
/// Returns an error message when a `-----BEGIN ` marker has no valid closing `-----` on the same
/// line, or when a `-----BEGIN <label>-----` block has no matching `-----END <label>-----`.
pub fn blocks(text: &str) -> Result<Vec<(&str, &str)>, String> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let block = &rest[start..];
        let after_begin = &block[BEGIN.len()..];
        let line_end = after_begin.find(['\r', '\n']).unwrap_or(after_begin.len());
        let label_len =
            after_begin[..line_end].find(DASHES).ok_or_else(|| "a PEM BEGIN line without its end".to_owned())?;
        let label = &after_begin[..label_len];
        if !valid_label(label) {
            return Err("a PEM BEGIN line without its end".to_owned());
        }
        let end_line = format!("-----END {label}-----");
        let end = block.find(&end_line).ok_or_else(|| format!("a PEM {label} block without its END line"))?;
        let full = &block[..end + end_line.len()];
        rest = &block[full.len()..];
        out.push((label, full));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::blocks;

    #[test]
    fn scans_multiple_blocks_and_skips_inter_block_text() {
        let first = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let second = "-----BEGIN PKCS#11 PROVIDER URI-----\r\nBBBB\r\n-----END PKCS#11 PROVIDER URI-----";
        let third = "-----BEGIN X-509 KEY-----\nCCCC\n-----END X-509 KEY-----";
        let text = format!("Bag Attributes\n  friendlyName: test\n{first}\ncomment\n  {second}\n{third}\ntrailing\n");
        assert_eq!(
            blocks(&text).unwrap(),
            vec![("CERTIFICATE", first), ("PKCS#11 PROVIDER URI", second), ("X-509 KEY", third)]
        );
        assert_eq!(blocks("plain text without pem").unwrap(), Vec::<(&str, &str)>::new());
    }

    #[test]
    fn rejects_unterminated_begin_and_missing_end() {
        let e = blocks("-----BEGIN CERTIFICATE\nAAAA\n").unwrap_err();
        assert_eq!(e, "a PEM BEGIN line without its end");

        let e = blocks("-----BEGIN -----\nAAAA\n-----END -----\n").unwrap_err();
        assert_eq!(e, "a PEM BEGIN line without its end");

        let e = blocks("-----BEGIN CERTIFICATE-----\nAAAA\n-----END OTHER-----\n").unwrap_err();
        assert_eq!(e, "a PEM CERTIFICATE block without its END line");

        // A missing closing `-----` on the BEGIN line must not scan past the newline into the
        // body (which may hold a private key) and leak it in the error message.
        let secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw";
        for nl in ["\n", "\r\n", r"\n"] {
            let malformed = format!("-----BEGIN PRIVATE KEY{nl}{secret}{nl}-----END PRIVATE KEY-----{nl}");
            let e = blocks(&malformed).unwrap_err();
            assert_eq!(e, "a PEM BEGIN line without its end");
            assert!(!e.contains(secret), "error leaked PEM body: {e}");
        }

        // Labels up to MAX_LABEL_LEN (64 bytes) are accepted; longer ones are rejected before
        // formatting them into MissingEnd.
        let exact = "A".repeat(64);
        assert_eq!(
            blocks(&format!("-----BEGIN {exact}-----\n")).unwrap_err(),
            format!("a PEM {exact} block without its END line")
        );
        let too_long = "A".repeat(65);
        assert_eq!(blocks(&format!("-----BEGIN {too_long}-----\n")).unwrap_err(), "a PEM BEGIN line without its end");
    }
}
