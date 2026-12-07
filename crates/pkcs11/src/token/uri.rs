//! RFC 7512 URIs, and the locator attributes from which they are built.

#[allow(
    clippy::wildcard_imports,
    reason = "the token/ split files work on the parent module's imports; `expect` is not fulfilled on a `use` item"
)]
use super::*;

impl Token {
    /// Returns the RFC 7512 URI of the object that consumers use. For a key that was adopted
    /// with `publicOnly`, this is still the private key, because only its verification went
    /// through the public half.
    #[must_use]
    pub fn uri(&self, object: &ObjectCfg, loc: &Locator) -> String {
        let kind = match class_of(object) {
            c if c == ObjectClass::PRIVATE_KEY => "private",
            c if c == ObjectClass::PUBLIC_KEY => "public",
            c if c == ObjectClass::CERTIFICATE => "cert",
            c if c == ObjectClass::DATA => "data",
            _ => "secret-key",
        };
        locator_uri(
            self.label.as_bytes(),
            self.token.serial.as_bytes(),
            loc.label().map(str::as_bytes),
            loc.id().map(cakeys_core::config::CkaId::as_bytes),
            kind,
        )
    }
}

/// Returns the URI that [`Token::uri`] returns, from its parts: the token's label and serial (an
/// empty serial is left out), the locator's label and id, and the RFC 7512 `type`. The URI is
/// only a locator. The module that realised it is recorded separately (`ModuleInfo`).
fn locator_uri(label: &[u8], serial: &[u8], object: Option<&[u8]>, id: Option<&[u8]>, kind: &str) -> String {
    // The serial number distinguishes tokens that share a label (RFC 7512 `serial`).
    let mut parts = vec![format!("token={}", pct(label))];
    if !serial.is_empty() {
        parts.push(format!("serial={}", pct(serial)));
    }
    if let Some(l) = object {
        parts.push(format!("object={}", pct(l)));
    }
    if let Some(i) = id {
        parts.push(format!("id={}", pct_all(i)));
    }
    parts.push(format!("type={kind}"));
    format!("pkcs11:{}", parts.join(";"))
}

/// The way in which a consumer of a checked URI gets the token's user PIN (the query attributes
/// of RFC 7512 §2.3).
pub enum PinRef {
    /// `pin-source=file:<path>`: keys.toml's `pinFile`.
    File(std::path::PathBuf),
    /// `pin-source=env:<var>`: keys.toml's `pinEnv`. This is an extension of pkcs11-provider,
    /// because RFC 7512 and p11-kit support only files.
    Env(String),
    /// `pin-value=<pin>`: the PIN itself, which appears wherever the output goes.
    Value(Zeroizing<String>),
}

/// Returns the token's user PIN in the form in which a consumer should get it. That is by
/// reference (`pinEnv`, or otherwise `pinFile`, as cakeys reads it, with the file made absolute
/// against the working directory), or by value when `by_value` is true.
///
/// # Errors
///
/// `Validation` when keys.toml gives the token no PIN. `Unavailable` when `by_value` is true and
/// the PIN cannot be read.
pub fn pin_ref(name: &str, cfg: &TokenCfg, by_value: bool) -> Result<PinRef> {
    let none =
        || KmError::Validation(format!("token '{name}' has no PIN to put in the URI (set pinFile or pinEnv)").into());
    if by_value {
        return read_pin(name, cfg)?.map(PinRef::Value).ok_or_else(none);
    }
    if let Some(var) = &cfg.pin_env {
        return Ok(PinRef::Env(var.clone()));
    }
    let file = cfg.pin_path(name, &|var| std::env::var(var).ok())?.ok_or_else(none)?;
    std::path::absolute(&file)
        .map(PinRef::File)
        .map_err(|e| KmError::Validation(format!("token '{name}': pinFile {}: {e}", file.display()).into()))
}

/// Text that may contain the user PIN (`--uri-pin value`), as [`with_query`] and
/// [`provider_pem`] return it. It dereferences to the text, and it is wiped when it is dropped,
/// as `PinRef::Value` is, so that no copy of the PIN is left behind in freed memory.
/// Its `Debug` output shows none of the text.
pub struct PinText(Zeroizing<String>);

impl std::ops::Deref for PinText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PinText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for PinText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinText(..)")
    }
}

/// Returns the locator `uri` ([`Token::uri`]) in the form that a consumer uses, with
/// `module-path` and the user PIN as query attributes when they are requested. The lock never
/// records these attributes, and `check` adds them on request (docs/CAKEYS.md, "The contract with
/// programs"). The text is written into one buffer that is sized in advance, so a PIN value is
/// never in a copy that is not wiped.
#[must_use]
pub fn with_query(uri: &str, module_path: Option<&str>, pin: Option<&PinRef>) -> PinText {
    let mut query: Vec<(&str, &[u8])> = Vec::new();
    if let Some(m) = module_path {
        query.push(("module-path=", m.as_bytes()));
    }
    match pin {
        Some(PinRef::File(p)) => query.push(("pin-source=file:", p.as_os_str().as_encoded_bytes())),
        Some(PinRef::Env(v)) => query.push(("pin-source=env:", v.as_bytes())),
        Some(PinRef::Value(v)) => query.push(("pin-value=", v.as_bytes())),
        None => {}
    }
    // Each byte escapes to at most three characters.
    let room = uri.len() + query.iter().map(|(k, v)| 1 + k.len() + 3 * v.len()).sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(room));
    out.push_str(uri);
    for (i, (key, value)) in query.iter().enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        out.push_str(key);
        qpct_into(&mut out, value);
    }
    PinText(out)
}

/// Returns pkcs11-provider's "key file" for a private key URI, for programs that take a key only
/// as a PEM file. The file is `SEQUENCE { VisibleString "PKCS#11 Provider URI v1.0", UTF8String
/// uri }` in PEM armor with the label `PKCS#11 PROVIDER URI`. This is what pkcs11-provider's
/// `tools/uri2pem.py` writes and what its decoder reads (`src/pk11_uri.h`, 1.3). The URI may
/// contain the PIN, so the DER is written into one wiped buffer that is sized in advance, and the
/// PEM is a `PinText`, which is wiped when it is dropped.
///
/// # Errors
///
/// `Validation` when the URI cannot be encoded.
pub fn provider_pem(uri: &str) -> Result<PinText> {
    // der 0.8 has no `VisibleString` type, so the encoding is written by hand. The description
    // is ASCII.
    const DESCRIPTION: &[u8] = b"PKCS#11 Provider URI v1.0";
    let tlv = |len: usize| 1 + der_length(None, len) + len;
    let body = tlv(DESCRIPTION.len()) + tlv(uri.len());
    let mut der = Zeroizing::new(Vec::with_capacity(tlv(body)));
    der.push(0x30); // SEQUENCE
    der_length(Some(&mut der), body);
    der.push(0x1a); // VisibleString
    der_length(Some(&mut der), DESCRIPTION.len());
    der.extend_from_slice(DESCRIPTION);
    der.push(0x0c); // UTF8String
    der_length(Some(&mut der), uri.len());
    der.extend_from_slice(uri.as_bytes());
    der::pem::encode_string("PKCS#11 PROVIDER URI", der::pem::LineEnding::LF, &der)
        .map(|pem| PinText(Zeroizing::new(pem)))
        .map_err(|e| KmError::Validation(format!("PEM of a URI: {e}").into()))
}

/// Returns a certificate's DER in PEM armor with the label `CERTIFICATE` (RFC 7468 §5), for
/// `check --format certificate-pem`. A certificate is public, so the text is not wiped.
///
/// # Errors
///
/// `Validation` when the DER cannot be encoded.
pub fn certificate_pem(der: &[u8]) -> Result<String> {
    der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, der)
        .map_err(|e| KmError::Validation(format!("PEM of a certificate: {e}").into()))
}

/// Computes the DER length octets of `len` and appends them to `out` when `out` is given.
/// Returns the number of octets in both cases.
fn der_length(out: Option<&mut Vec<u8>>, len: usize) -> usize {
    let bytes = len.to_be_bytes();
    let used = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
    let octets: Vec<u8> = match u8::try_from(len) {
        Ok(short) if short < 0x80 => vec![short],
        // The long form is 0x80 ORed with the number of length bytes, followed by those bytes.
        // A `usize` needs at most eight bytes.
        _ => [&[0x80 | u8::try_from(used.len()).unwrap_or(8)][..], used].concat(),
    };
    if let Some(out) = out {
        out.extend_from_slice(&octets);
    }
    octets.len()
}

/// Returns the template attributes that put an object under `loc`: `CKA_LABEL`, `CKA_ID`, or
/// both.
#[must_use]
pub fn locator_attrs(loc: &Locator) -> Vec<Attribute> {
    let label = loc.label().map(|l| Attribute::Label(l.as_bytes().to_vec()));
    let id = loc.id().map(|i| Attribute::Id(i.as_bytes().to_vec()));
    label.into_iter().chain(id).collect()
}

/// Percent-encodes the value of a path attribute (`token=`, `serial=`, `object=`). Unreserved
/// characters stay as they are, and every other byte is escaped. `/` is escaped too, because
/// RFC 7512 §2.3 leaves it out of `pk11-pchar`.
fn pct(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Percent-encodes the value of a query attribute and appends it to `out` without making its own
/// copy, because a PIN goes through this function. It works as [`pct`], but it also keeps `/`
/// and `:` (RFC 7512 `pk11-qchar`), so that a path or `file:` stays readable as written. `&`,
/// `;` and `?` are always escaped.
fn qpct_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                out.push(char::from(b));
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0xf)]));
            }
        }
    }
}

#[expect(clippy::format_collect, reason = "the hex builder reads best as map-format-collect")]
pub(super) fn pct_all(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("%{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCATOR: &str = "pkcs11:token=kmtest;serial=7c1ab3d4e5f60718;object=ec-lifecycle;type=private";
    const MODULE: &str = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-softhsm-2.7.0/lib/softhsm/libsofthsm2.so";

    #[test]
    fn query_attributes_follow_the_locator_in_order_and_escape_separators() {
        assert_eq!(&*with_query(LOCATOR, None, None), LOCATOR);
        let pin = PinRef::File("/run/km/pin".into());
        assert_eq!(
            &*with_query(LOCATOR, Some(MODULE), Some(&pin)),
            format!("{LOCATOR}?module-path={MODULE}&pin-source=file:/run/km/pin")
        );
        assert_eq!(
            &*with_query(LOCATOR, None, Some(&PinRef::Env("KM_PIN".into()))),
            format!("{LOCATOR}?pin-source=env:KM_PIN")
        );
        // A separator in a value cannot end the attribute, because pkcs11-provider splits on
        // `;`, `?` and `&`.
        let value = PinRef::Value(Zeroizing::new("1;2?3&4 5%".into()));
        assert_eq!(&*with_query(LOCATOR, None, Some(&value)), format!("{LOCATOR}?pin-value=1%3B2%3F3%264%205%25"));
        assert_eq!(
            &*with_query(LOCATOR, Some("/odd dir/m;1.so"), None),
            format!("{LOCATOR}?module-path=/odd%20dir/m%3B1.so")
        );
    }

    /// Text that contains a PIN value is written into one buffer that is sized for it and never
    /// grows, because a reallocation leaves the old bytes behind without wiping
    /// them. The text shows nothing of itself in `Debug`.
    #[test]
    fn a_pin_value_is_in_one_wiped_buffer() {
        let worst = PinRef::Value(Zeroizing::new(";;;;".into()));
        let text = with_query(LOCATOR, Some("/a b"), Some(&worst));
        assert_eq!(&*text, format!("{LOCATOR}?module-path=/a%20b&pin-value=%3B%3B%3B%3B"));
        let room = LOCATOR.len() + (1 + "module-path=".len() + 3 * 4) + (1 + "pin-value=".len() + 3 * 4);
        assert_eq!(text.0.capacity(), room, "the buffer grew");
        assert_eq!(format!("{text:?}"), "PinText(..)");
        let pem = provider_pem(&text).unwrap();
        assert_eq!(format!("{pem:?}"), "PinText(..)");
    }

    /// RFC 7512 §2.3 makes `/` a `pk11-qchar`, but never a `pk11-pchar`.
    #[test]
    fn a_slash_is_escaped_in_the_path_and_kept_in_the_query() {
        assert_eq!(pct(b"a/b c"), "a%2Fb%20c");
        let mut q = String::new();
        qpct_into(&mut q, b"file:/a b");
        assert_eq!(q, "file:/a%20b");
    }

    /// The DER length octets use the short form below 128, and otherwise the long form with as
    /// few bytes as can hold the length.
    #[test]
    fn der_lengths_are_short_then_long() {
        let octets = |n: usize| {
            let mut out = Vec::new();
            let count = der_length(Some(&mut out), n);
            assert_eq!(count, der_length(None, n));
            out
        };
        assert_eq!(octets(0), [0]);
        assert_eq!(octets(0x7f), [0x7f]);
        assert_eq!(octets(0x80), [0x81, 0x80]);
        assert_eq!(octets(0xcb), [0x81, 0xcb]);
        assert_eq!(octets(0x132), [0x82, 0x01, 0x32]);
    }

    #[test]
    fn pin_ref_prefers_the_env_var_and_refuses_a_token_without_a_pin() {
        let cfg = |toml: &str| -> TokenCfg { toml::from_str(&format!("tokenLabel = \"t\"\n{toml}")).unwrap() };
        assert!(matches!(pin_ref("t", &cfg(""), false), Err(KmError::Validation(_))));
        assert!(matches!(pin_ref("t", &cfg(""), true), Err(KmError::Validation(_))));
        let both = cfg("pinFile = \"/p\"\npinEnv = \"KM_PIN\"");
        assert!(matches!(pin_ref("t", &both, false), Ok(PinRef::Env(v)) if v == "KM_PIN"));
        assert!(
            matches!(pin_ref("t", &cfg("pinFile = \"/p\""), false), Ok(PinRef::File(p)) if p == std::path::Path::new("/p"))
        );
        // A relative file is made absolute in the same way as cakeys itself reads it: against
        // the current working directory.
        let Ok(PinRef::File(rel)) = pin_ref("t", &cfg("pinFile = \"pin\""), false) else { panic!() };
        assert_eq!(rel, std::env::current_dir().unwrap().join("pin"));
    }

    /// The output matches, byte for byte, what `tools/uri2pem.py` of pkcs11-provider 1.3 writes
    /// for the same URIs. The cases cover the SEQUENCE's length in short form, then in long form
    /// on one byte and on two bytes (`30 81 CB`, `30 82 01 32`), and the 64-column base64 lines
    /// with the final newline.
    #[test]
    fn provider_pem_matches_uri2pem() {
        let short = "pkcs11:token=kmtest;object=k;type=private";
        assert_eq!(
            &*provider_pem(short).unwrap(),
            "-----BEGIN PKCS#11 PROVIDER URI-----\n\
             MEYaGVBLQ1MjMTEgUHJvdmlkZXIgVVJJIHYxLjAMKXBrY3MxMTp0b2tlbj1rbXRl\n\
             c3Q7b2JqZWN0PWs7dHlwZT1wcml2YXRl\n\
             -----END PKCS#11 PROVIDER URI-----\n"
        );
        let mid = format!("{LOCATOR}?module-path={MODULE}");
        assert_eq!(
            &*provider_pem(&mid).unwrap(),
            "-----BEGIN PKCS#11 PROVIDER URI-----\n\
             MIHLGhlQS0NTIzExIFByb3ZpZGVyIFVSSSB2MS4wDIGtcGtjczExOnRva2VuPWtt\n\
             dGVzdDtzZXJpYWw9N2MxYWIzZDRlNWY2MDcxODtvYmplY3Q9ZWMtbGlmZWN5Y2xl\n\
             O3R5cGU9cHJpdmF0ZT9tb2R1bGUtcGF0aD0vbml4L3N0b3JlLzAxMjM0NTY3ODlh\n\
             YmNkZmdoaWprbG1ucHFyc3Z3eHl6LXNvZnRoc20tMi43LjAvbGliL3NvZnRoc20v\n\
             bGlic29mdGhzbTIuc28=\n\
             -----END PKCS#11 PROVIDER URI-----\n"
        );
        let long = format!(
            "{mid}&pin-source=file:/build/cakeys-tests/check_pem_is_a_key_file_for_pkcs11_provider/pin&pin-value=12%3B34"
        );
        assert_eq!(
            &*provider_pem(&long).unwrap(),
            "-----BEGIN PKCS#11 PROVIDER URI-----\n\
             MIIBMhoZUEtDUyMxMSBQcm92aWRlciBVUkkgdjEuMAyCARNwa2NzMTE6dG9rZW49\n\
             a210ZXN0O3NlcmlhbD03YzFhYjNkNGU1ZjYwNzE4O29iamVjdD1lYy1saWZlY3lj\n\
             bGU7dHlwZT1wcml2YXRlP21vZHVsZS1wYXRoPS9uaXgvc3RvcmUvMDEyMzQ1Njc4\n\
             OWFiY2RmZ2hpamtsbW5wcXJzdnd4eXotc29mdGhzbS0yLjcuMC9saWIvc29mdGhz\n\
             bS9saWJzb2Z0aHNtMi5zbyZwaW4tc291cmNlPWZpbGU6L2J1aWxkL2Nha2V5cy10\n\
             ZXN0cy9jaGVja19wZW1faXNfYV9rZXlfZmlsZV9mb3JfcGtjczExX3Byb3ZpZGVy\n\
             L3BpbiZwaW4tdmFsdWU9MTIlM0IzNA==\n\
             -----END PKCS#11 PROVIDER URI-----\n"
        );
    }

    /// The vectors that checks.keys-toml holds nix/pkcs11/uri.nix to (tests/data/uri-vectors.json):
    /// what this encoder writes for texts that hold every byte a UTF-8 string can (all but 0x00),
    /// for random texts and ids, and for whole URIs from random parts, from a fixed seed.
    /// `UPDATE_EXPECT=1` writes the file again after a change to the encoder.
    /// xorshift64*: deterministic, so the vector file changes only with the encoder.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> usize {
            usize::try_from(self.next() % n).unwrap()
        }
        /// A code point from one of the four UTF-8 lengths, never U+0000 or a surrogate.
        fn char(&mut self) -> char {
            const RANGES: [(u32, u32); 4] = [(0x01, 0x7F), (0x80, 0x7FF), (0x800, 0xFFFF), (0x1_0000, 0x10_FFFF)];
            let (lo, hi) = RANGES[self.below(4)];
            loop {
                let offset = u32::try_from(self.below(u64::from(hi - lo + 1))).unwrap();
                if let Some(c) = char::from_u32(lo + offset) {
                    return c;
                }
            }
        }
        fn text(&mut self, max: u64) -> String {
            (0..self.below(max + 1)).map(|_| self.char()).collect()
        }
        fn bytes(&mut self, max: u64) -> Vec<u8> {
            (0..self.below(max + 1)).map(|_| u8::try_from(self.below(256)).unwrap()).collect()
        }
    }

    #[test]
    fn nix_uri_vectors_are_what_this_encoder_writes() {
        // Mixed case, as keys.toml may write an id.
        let hex = |b: &[u8]| -> String {
            b.iter()
                .enumerate()
                .map(|(i, b)| if i % 2 == 0 { format!("{b:02x}") } else { format!("{b:02X}") })
                .collect()
        };
        let mut rng = Rng(0x5EED_CAFE_F00D_0001);

        // Every ASCII byte but 0x00; every lead byte of a longer character (0xC2-0xF4); every
        // continuation byte (0x80-0xBF, as the second byte of U+0080-U+00BF).
        let mut texts: Vec<String> =
            (1u8..=0x7F).collect::<Vec<_>>().chunks(16).map(|c| c.iter().map(|&b| char::from(b)).collect()).collect();
        let lead = |b: u32| -> char {
            char::from_u32(match b {
                0xC2..=0xDF => (b - 0xC0) << 6,
                0xE0 => 0x800,
                0xE1..=0xEF => (b - 0xE0) << 12,
                0xF0 => 0x1_0000,
                _ => (b - 0xF0) << 18,
            })
            .unwrap()
        };
        texts.push((0xC2..=0xF4).map(lead).collect());
        texts.push((0x80..=0xBF).filter_map(char::from_u32).collect());
        texts.extend((0..150).map(|_| rng.text(24)));
        let escapes: Vec<_> = texts
            .iter()
            .map(|t| {
                let mut query = String::new();
                qpct_into(&mut query, t.as_bytes());
                serde_json::json!({ "text": t, "path": pct(t.as_bytes()), "query": query })
            })
            .collect();
        let ids: Vec<_> = (0..60)
            .map(|_| {
                let b = rng.bytes(20);
                serde_json::json!({ "hex": hex(&b), "id": pct_all(&b) })
            })
            .collect();
        let kinds = ["private", "public", "secret-key", "cert", "data"];
        let uris: Vec<_> = (0..80)
            .map(|_| {
                let label = rng.text(12);
                let serial = if rng.below(2) == 0 { String::new() } else { rng.text(8) };
                let object = (rng.below(3) != 0).then(|| rng.text(12));
                let id = (rng.below(2) == 0).then(|| rng.bytes(8));
                let kind = kinds[rng.below(5)];
                let module = (rng.below(2) == 0).then(|| format!("/{}", rng.text(16)));
                let (pin_env, pin_file) = match rng.below(3) {
                    0 => (None, None),
                    1 => (Some(rng.text(6)), None),
                    _ => (None, Some(format!("/{}", rng.text(10)))),
                };
                let pin = pin_env.clone().map(PinRef::Env).or_else(|| pin_file.clone().map(|f| PinRef::File(f.into())));
                let locator = locator_uri(
                    label.as_bytes(),
                    serial.as_bytes(),
                    object.as_deref().map(str::as_bytes),
                    id.as_deref(),
                    kind,
                );
                let uri = with_query(&locator, module.as_deref(), pin.as_ref());
                serde_json::json!({
                    "label": label,
                    "serial": (!serial.is_empty()).then_some(serial),
                    "object": object,
                    "id": id.map(|b| hex(&b)),
                    "type": kind,
                    "modulePath": module,
                    "pinEnv": pin_env,
                    "pinFile": pin_file,
                    "uri": &*uri,
                })
            })
            .collect();
        let vectors = serde_json::json!({ "escapes": escapes, "ids": ids, "uris": uris });
        expect_test::expect_file![concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/uri-vectors.json")]
            .assert_eq(&(serde_json::to_string_pretty(&vectors).unwrap() + "\n"));
    }
}
