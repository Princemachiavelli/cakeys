//! Properties that are checked in two ways (docs/OPEN.md, "Fuzzing"): with random inputs by the
//! proptests below (plus an exhaustive unit test for small hex inputs), and under libFuzzer by
//! the fuzz targets (`fuzz/fuzz_targets/hex.rs`, `attest_encoding.rs`). Each property panics when
//! what it checks does not hold.

use crate::hex::{decode, encode};
use crate::id::attest_encoding;

/// Checks that `encode` returns hex that `decode` reads back, in lower case and in upper case.
///
/// # Panics
///
/// Panics when `decode` does not read the hex back.
pub fn hex_round_trips(bytes: &[u8]) {
    assert_eq!(decode(&encode(bytes)).as_deref(), Some(bytes));
    assert_eq!(decode(&encode(bytes).to_ascii_uppercase()).as_deref(), Some(bytes));
}

/// Checks that `decode` accepts exactly the hex text of whole bytes, in upper or lower case, and
/// that `encode` returns the lower-case form of that text.
///
/// # Panics
///
/// Panics when `decode` accepts text that is not the hex of whole bytes, refuses text that is,
/// or reads bytes that `encode` does not write back as the text.
pub fn only_hex_decodes(text: &str) {
    let hex = text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit());
    match decode(text) {
        Some(v) => assert!(hex && encode(&v).eq_ignore_ascii_case(text), "{text:?}"),
        None => assert!(!hex, "{text:?}"),
    }
}

/// Checks that the attestation encoding, before it is hashed, determines its fields. The fields
/// read back from the left, so two attestations give the same input to the hash only when every
/// field is the same (`attestation_ids_are_injective` in tests/properties.rs checks the IDs
/// themselves). The check covers both encodings, the two fields of `tpm-certify` and the six
/// fields of `piv-attestation`, built from `a`, `b` and `c`.
///
/// # Panics
///
/// Panics when the fields do not read back.
pub fn attest_encoding_reads_back(a: &[u8], b: &[u8], c: &[u8]) {
    let tag = b"cakeys/tpm-certify/v1\0";
    assert_eq!(unframe(&attest_encoding(tag, &[a, b]), tag, 2), Some(vec![a, b]));
    let tag = b"cakeys/piv-attestation/v1\0";
    let fields = [a, b, c, b"", a, c];
    assert_eq!(unframe(&attest_encoding(tag, &fields), tag, 6).as_deref(), Some(&fields[..]));
}

/// Checks that keys.lock text that cakeys reads is written back in a form that cakeys reads as the
/// same lock, and that a second write gives the same text. So the next run loads what `save_lock`
/// writes without a change. Text that does not load is refused as invalid (17), and never causes a
/// panic.
///
/// # Panics
///
/// Panics when a lock that loads does not survive its own write.
pub fn lock_round_trips(text: &str) {
    let path = std::path::Path::new("keys.lock");
    let lock = match crate::config::parse_lock(text, path) {
        Ok(lock) => lock,
        Err(e) => return assert_eq!(e.exit_code(), 17, "{e}"),
    };
    let written = toml::to_string_pretty(&lock).expect("a lock that loads serializes");
    let again = crate::config::parse_lock(&written, path).unwrap_or_else(|e| panic!("{e}\n{written}"));
    // This compares every field as it was read. A field that the write drops is detected here,
    // even though both writes would give the same text.
    assert_eq!(format!("{again:?}"), format!("{lock:?}"), "the lock read back differs:\n{written}");
    assert_eq!(toml::to_string_pretty(&again).unwrap(), written, "the lock changed on its second write");
}

/// Returns the fields that `attest_encoding` framed after `tag`, read back from the left. Returns
/// `None` unless `v` is exactly `tag` followed by `n` length-prefixed fields.
fn unframe<'a>(v: &'a [u8], tag: &[u8], n: usize) -> Option<Vec<&'a [u8]>> {
    let mut rest = v.strip_prefix(tag)?;
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let (len, after) = rest.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
        let (field, after) = after.split_at_checked(len)?;
        fields.push(field);
        rest = after;
    }
    rest.is_empty().then_some(fields)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    /// Generates text that is often hex or nearly hex, because random strings rarely are.
    fn text() -> impl Strategy<Value = String> {
        let nearly_hex = vec(prop::sample::select(b"0123456789abcdefABCDEFgx \xc3\xa9".to_vec()), 0..64)
            .prop_filter_map("not UTF-8", |b| String::from_utf8(b).ok());
        prop_oneof![any::<String>(), nearly_hex]
    }

    /// The locks in the repository round-trip. This test uses them because random text rarely
    /// loads.
    #[test]
    fn the_repository_locks_round_trip() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        for lock in ["crates/cli/tests/fixtures/keys.lock", "examples/yubikey-secureboot.lock"] {
            let text = std::fs::read_to_string(format!("{root}/{lock}")).unwrap();
            crate::config::parse_lock(&text, std::path::Path::new(lock)).unwrap();
            super::lock_round_trips(&text);
        }
    }

    /// Visits `buf[..len]` and every valid UTF-8 extension up to 4 bytes, counting visited
    /// strings.
    fn visit_utf8_up_to_4(buf: &mut [u8; 4], len: usize, count: &mut u64) {
        super::only_hex_decodes(std::str::from_utf8(&buf[..len]).unwrap());
        *count += 1;
        let rem = 4 - len;
        if rem >= 1 {
            for b0 in 0..=0x7f_u8 {
                buf[len] = b0;
                visit_utf8_up_to_4(buf, len + 1, count);
            }
        }
        if rem >= 2 {
            for b0 in 0xc2..=0xdf_u8 {
                buf[len] = b0;
                for b1 in 0x80..=0xbf_u8 {
                    buf[len + 1] = b1;
                    visit_utf8_up_to_4(buf, len + 2, count);
                }
            }
        }
        if rem >= 3 {
            for b0 in 0xe0..=0xef_u8 {
                let r1 = match b0 {
                    0xe0 => 0xa0..=0xbf_u8,
                    0xed => 0x80..=0x9f_u8,
                    _ => 0x80..=0xbf_u8,
                };
                buf[len] = b0;
                for b1 in r1 {
                    buf[len + 1] = b1;
                    for b2 in 0x80..=0xbf_u8 {
                        buf[len + 2] = b2;
                        visit_utf8_up_to_4(buf, len + 3, count);
                    }
                }
            }
        }
    }

    /// Checks every valid UTF-8 string of 1..=4 bytes whose first byte is `b0`.
    fn visit_utf8_leading(b0: u8) -> u64 {
        let mut buf = [0_u8; 4];
        let mut count = 0_u64;
        buf[0] = b0;
        match b0 {
            0x00..=0x7f => visit_utf8_up_to_4(&mut buf, 1, &mut count),
            0xc2..=0xdf => {
                for b1 in 0x80..=0xbf_u8 {
                    buf[1] = b1;
                    visit_utf8_up_to_4(&mut buf, 2, &mut count);
                }
            }
            0xe0..=0xef => {
                let r1 = match b0 {
                    0xe0 => 0xa0..=0xbf_u8,
                    0xed => 0x80..=0x9f_u8,
                    _ => 0x80..=0xbf_u8,
                };
                for b1 in r1 {
                    buf[1] = b1;
                    for b2 in 0x80..=0xbf_u8 {
                        buf[2] = b2;
                        visit_utf8_up_to_4(&mut buf, 3, &mut count);
                    }
                }
            }
            0xf0..=0xf4 => {
                let r1 = match b0 {
                    0xf0 => 0x90..=0xbf_u8,
                    0xf4 => 0x80..=0x8f_u8,
                    _ => 0x80..=0xbf_u8,
                };
                for b1 in r1 {
                    buf[1] = b1;
                    for b2 in 0x80..=0xbf_u8 {
                        buf[2] = b2;
                        for b3 in 0x80..=0xbf_u8 {
                            buf[3] = b3;
                            super::only_hex_decodes(std::str::from_utf8(&buf).unwrap());
                            count += 1;
                        }
                    }
                }
            }
            _ => unreachable!("only valid UTF-8 leading bytes are scheduled"),
        }
        count
    }

    /// Exhaustive check of `hex_round_trips` for every 0..=2 byte slice (65,793 inputs) and
    /// `only_hex_decodes` for every valid UTF-8 text of 0..=4 bytes (385,939,457 inputs, matching
    /// the bound of the removed Kani proof).
    ///
    /// Ignored in debug builds (including the mutation gate's `mutants` profile, where parallel
    /// jobs would otherwise oversubscribe cores and risk timeouts); release checks still run it.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "exhaustive 386M-input hex scan runs in release checks only")]
    fn hex_properties_hold_exhaustively() {
        super::hex_round_trips(&[]);
        for a in 0..=u8::MAX {
            super::hex_round_trips(&[a]);
            for b in 0..=u8::MAX {
                super::hex_round_trips(&[a, b]);
            }
        }
        super::only_hex_decodes("");
        let leading: Vec<u8> = (0x00..=0x7f).chain(0xc2..=0xf4).collect();
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let checked: u64 = std::thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|tid| {
                    let leading = &leading;
                    s.spawn(move || {
                        leading.iter().skip(tid).step_by(threads).map(|&b0| visit_utf8_leading(b0)).sum::<u64>()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(1 + checked, 385_939_457);
    }

    proptest! {
        #[test]
        fn hex_round_trips(bytes in vec(any::<u8>(), 0..64)) {
            super::hex_round_trips(&bytes);
        }

        #[test]
        fn only_hex_decodes(text in text()) {
            super::only_hex_decodes(&text);
        }

        #[test]
        fn lock_round_trips(text in text()) {
            super::lock_round_trips(&text);
        }

        #[test]
        fn attest_encoding_reads_back(
            a in vec(any::<u8>(), 0..64),
            b in vec(any::<u8>(), 0..64),
            c in vec(any::<u8>(), 0..64),
        ) {
            super::attest_encoding_reads_back(&a, &b, &c);
        }
    }
}
