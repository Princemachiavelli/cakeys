//! Minimal DER tag-length-value (TLV) encoding and decoding helpers shared across the workspace.
//!
//! The decoder ([`element`], [`contents`]) is a lenient single-byte-tag parser intended for
//! trusted or already-validated input (such as SPKI/certificate structures parsed by `x509-cert`
//! or `pkcs8`): it does not enforce minimal DER length encoding or high-tag-number form, and it
//! supports definite lengths up to 65,535 bytes (whereas [`tlv`] / [`tlv_into`] encode arbitrary
//! `usize` lengths).

/// Writes the DER definite length octets of `len` into `out` (when given) and returns the number
/// of octets written (or needed).
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "a short length is below 0x80, and a long one's byte count is at most a usize's 8"
)]
pub fn write_length(out: Option<&mut Vec<u8>>, len: usize) -> usize {
    if len < 0x80 {
        if let Some(out) = out {
            out.push(len as u8);
        }
        return 1;
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let used = &bytes[skip..];
    if let Some(out) = out {
        out.push(0x80 + used.len() as u8);
        out.extend_from_slice(used);
    }
    1 + used.len()
}

/// Appends one DER tag-length-value (`tag`, definite length, `content`) to `out`.
pub fn tlv_into(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    let _ = write_length(Some(out), content.len());
    out.extend_from_slice(content);
}

/// Returns one DER tag-length-value (`tag`, definite length, `content`).
#[must_use]
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + write_length(None, content.len()) + content.len());
    tlv_into(tag, content, &mut out);
    out
}

/// Splits `der` into its first complete DER TLV element (with its tag and length) and the bytes
/// that follow it. Supports definite lengths up to 65535 bytes (short form and 1- or 2-byte long
/// form).
#[must_use]
pub fn element(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (head, len) = header(der)?;
    der.split_at_checked(head + len)
}

/// Returns the content bytes of a single DER TLV element `tlv`.
#[must_use]
pub fn contents(tlv: &[u8]) -> Option<&[u8]> {
    let (head, len) = header(tlv)?;
    let body = tlv.get(head..)?;
    (body.len() == len).then_some(body)
}

fn header(der: &[u8]) -> Option<(usize, usize)> {
    match *der.get(1)? {
        n @ 0..=0x7f => Some((2, usize::from(n))),
        0x81 => Some((3, usize::from(*der.get(2)?))),
        0x82 => Some((4, usize::from(u16::from_be_bytes([*der.get(2)?, *der.get(3)?])))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DER length octets use the short form below 128, and otherwise the long form with as few
    /// bytes as can hold the length.
    #[test]
    fn der_lengths_are_short_then_long() {
        let octets = |n: usize| {
            let mut out = Vec::new();
            let count = write_length(Some(&mut out), n);
            assert_eq!(count, write_length(None, n));
            assert_eq!(count, out.len());
            out
        };
        assert_eq!(octets(0), [0]);
        assert_eq!(octets(0x7f), [0x7f]);
        assert_eq!(octets(0x80), [0x81, 0x80]);
        assert_eq!(octets(0xcb), [0x81, 0xcb]);
        assert_eq!(octets(0x132), [0x82, 0x01, 0x32]);
    }

    /// A DER element reads back as what was encoded across short, one-byte, and two-byte length
    /// forms, and rejects truncated or unsupported headers.
    #[test]
    fn a_der_element_reads_back_as_encoded() {
        for n in [0, 127, 128, 200, 255, 256, 1000] {
            let body = vec![0x5a; n];
            let encoded = tlv(0x04, &body);
            let after = [&encoded[..], b"rest"].concat();
            assert_eq!(element(&after), Some((&encoded[..], &b"rest"[..])), "{n}");
            assert_eq!(contents(&encoded), Some(&body[..]), "{n}");
            assert_eq!(contents(&after), None, "trailing bytes rejected for {n}");
        }
        assert_eq!(element(&[]), None);
        assert_eq!(element(&[0x04]), None);
        assert_eq!(element(&[0x04, 0x80]), None);
        assert_eq!(element(&[0x04, 0x83, 0x01, 0x00, 0x00]), None);
        assert_eq!(element(&[0x04, 0x02, 0xaa]), None);
        assert_eq!(contents(&[0x04, 0x02, 0xaa]), None);
    }
}
