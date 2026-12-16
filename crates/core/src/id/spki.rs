//! Canonical `SubjectPublicKeyInfo` (SPKI) normalization, curve parameters, and key-type matching.

use crate::Check;
use crate::config::ObjectCfg;
use crate::error::{KmError, Reason, Result};
use crate::types::KeyType;
use der::{Decode, Encode, asn1::OctetStringRef};
use pkcs8::EncodePublicKey;

type Bp256 = elliptic_curve::PublicKey<bp256::BrainpoolP256r1>;
type Bp384 = elliptic_curve::PublicKey<bp384::BrainpoolP384r1>;

/// The named curves for `CKK_EC` and `CKK_EC_EDWARDS`: the curves of `cakeys_names::Curve` for
/// which core has a key type (`in_core`). The table of `cakeys_names::Curve` gives each curve its
/// names, its parameters and its ECDSA hash. This enum holds only the curves with which core
/// computes, so a curve without a key type in core (a Montgomery curve) cannot reach a key here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
    /// NIST P-521 (`secp521r1`).
    P521,
    /// `secp256k1`.
    Secp256k1,
    /// `brainpoolP256r1`.
    BrainpoolP256r1,
    /// `brainpoolP384r1`.
    BrainpoolP384r1,
    /// Ed25519 (`edwards25519`, `CKK_EC_EDWARDS`).
    Ed25519,
    /// Ed448 (`edwards448`, `CKK_EC_EDWARDS`).
    Ed448,
}

/// The named curves that tokens offer and for which no `RustCrypto` crate exists to validate and
/// encode the keys.
pub(crate) const CURVES_WITHOUT_CRATE: [&str; 1] = ["brainpoolP512r1"];

/// Converts a curve to its entry in the names table, which gives the curve's names and its ECDSA
/// hash (`HashAlg::for_curve` uses this conversion for a curve of core).
impl From<Curve> for cakeys_names::Curve {
    fn from(c: Curve) -> Self {
        use cakeys_names::Curve as N;
        match c {
            Curve::P256 => N::P256,
            Curve::P384 => N::P384,
            Curve::P521 => N::P521,
            Curve::Secp256k1 => N::Secp256k1,
            Curve::BrainpoolP256r1 => N::BrainpoolP256r1,
            Curve::BrainpoolP384r1 => N::BrainpoolP384r1,
            Curve::Ed25519 => N::Ed25519,
            Curve::Ed448 => N::Ed448,
        }
    }
}

impl Curve {
    /// Every curve for which cakeys has a key type, the Weierstrass curves first and then the
    /// Edwards curves. These are the curves that keys.toml accepts and on which the probe
    /// generates keys (the probe also measures the Montgomery curves). They are the `in_core`
    /// curves of the names table, in the table's order (`the_curves_are_the_names_tables`).
    pub const ALL: [Curve; 8] = [
        Curve::P256,
        Curve::P384,
        Curve::P521,
        Curve::Secp256k1,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP384r1,
        Curve::Ed25519,
        Curve::Ed448,
    ];

    /// Returns the curve's entry in the names table.
    #[must_use]
    pub(crate) fn named(self) -> cakeys_names::Curve {
        self.into()
    }

    /// Parses `curve` in keys.toml for the given `keyType`. It accepts the canonical name, the
    /// display name (`P-256`, `Ed25519`), or OpenSSL's `prime256v1`.
    #[must_use]
    pub fn from_cfg(key_type: KeyType, name: &str) -> Option<Curve> {
        let edwards = match key_type {
            KeyType::Ec => false,
            KeyType::EcEdwards => true,
            _ => return None,
        };
        let named = |c: &Curve| name == c.name() || name == c.display() || (*c == Curve::P256 && name == "prime256v1");
        Curve::ALL.into_iter().find(|c| c.edwards() == edwards && named(c))
    }

    /// Returns the canonical `curve` name, as the lock records it.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.named().name()
    }

    /// Returns whether this is an Edwards curve (`CKK_EC_EDWARDS`) and not a Weierstrass curve
    /// (`CKK_EC`).
    #[must_use]
    pub fn edwards(self) -> bool {
        self.named().family() == cakeys_names::Family::Edwards
    }

    /// Returns the `CKA_EC_PARAMS` that a key generation uses: the DER OID (RFC 5480 or RFC 8410).
    #[must_use]
    pub fn params(self) -> &'static [u8] {
        self.named().params()
    }

    /// Returns the curve name encoded as a `PrintableString`, which PKCS#11 3.0 also allows in
    /// `CKA_EC_PARAMS` for an Edwards curve, or `None` for a curve without that form.
    #[must_use]
    pub fn params_by_name(self) -> Option<&'static [u8]> {
        self.named().params_by_name()
    }

    /// Returns the curve that a token's `CKA_EC_PARAMS` names.
    #[must_use]
    pub fn from_params(params: &[u8]) -> Option<Curve> {
        Curve::ALL.into_iter().find(|c| c.params() == params || c.params_by_name() == Some(params))
    }

    /// Returns the name that messages use for the curve, such as `P-256` or `Ed25519`.
    #[must_use]
    pub fn display(self) -> &'static str {
        self.named().display()
    }
}

/// The size in bits of an RSA modulus (`cakeys_names::modulus_bits`). It counts the significant
/// bits, not the number of bytes times eight.
pub use cakeys_names::modulus_bits;

/// The algorithm of a key, according to its `AlgorithmIdentifier`: a key on a
/// curve (including an Edwards curve) or an RSA key. These OIDs select the one parser that reads
/// the key, instead of a trial of each parser in turn, so the parser of the key's own type
/// reports a malformed key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    /// `id-ecPublicKey` on a named curve, or `id-Ed25519` / `id-Ed448` (RFC 8410).
    Ec(Curve),
    /// `rsaEncryption`.
    Rsa,
}

/// `id-ecPublicKey` (RFC 5480).
const EC_PUBLIC_KEY: pkcs8::ObjectIdentifier = pkcs8::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `rsaEncryption` (RFC 8017).
const RSA_ENCRYPTION: pkcs8::ObjectIdentifier = pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

impl KeyAlg {
    /// Returns the algorithm of the key that a `SubjectPublicKeyInfo` holds.
    ///
    /// # Errors
    ///
    /// Returns `Unsupported` for bytes that are not a `SubjectPublicKeyInfo`, or for a key of an
    /// algorithm or a curve that cakeys does not read.
    pub fn of_spki(spki: &[u8]) -> Result<KeyAlg> {
        KeyAlg::read_spki(spki).map(|(alg, _)| alg)
    }

    /// Returns the curve: `Some` for an EC or Edwards key, and `None` for RSA. Together with
    /// [`Self::of_spki`], it returns the curve of the key in a canonical SPKI.
    #[must_use]
    pub fn curve(self) -> Option<Curve> {
        match self {
            KeyAlg::Ec(c) => Some(c),
            KeyAlg::Rsa => None,
        }
    }

    /// Works as [`KeyAlg::of_spki`] and also returns the parsed SPKI, which the parser of the
    /// key's own type reads next, so that the bytes are decoded only once.
    pub(crate) fn read_spki(spki: &[u8]) -> Result<(KeyAlg, pkcs8::SubjectPublicKeyInfoRef<'_>)> {
        let info = pkcs8::SubjectPublicKeyInfoRef::from_der(spki)
            .map_err(|e| KmError::Unsupported(format!("not a SubjectPublicKeyInfo: {e}").into()))?;
        Ok((KeyAlg::of(&info.algorithm)?, info))
    }

    /// Returns the algorithm of the key that a PKCS#8 `PrivateKeyInfo` holds.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`KeyAlg::of_spki`], for a `PrivateKeyInfo`.
    pub(crate) fn of_pkcs8(der: &[u8]) -> Result<KeyAlg> {
        let info = pkcs8::PrivateKeyInfoRef::from_der(der)
            .map_err(|e| KmError::Unsupported(format!("not a PKCS#8 PrivateKeyInfo: {e}").into()))?;
        KeyAlg::of(&info.algorithm)
    }

    fn of(alg: &pkcs8::AlgorithmIdentifierRef<'_>) -> Result<KeyAlg> {
        let unread = |what: String| KmError::Unsupported(format!("{what}, which cakeys does not read").into());
        let curve_of_oid = |oid: pkcs8::ObjectIdentifier| {
            Curve::ALL.iter().copied().find(|c| c.params().get(2..) == Some(oid.as_bytes()))
        };
        if alg.oid == RSA_ENCRYPTION {
            return Ok(KeyAlg::Rsa);
        }
        if alg.oid == EC_PUBLIC_KEY {
            return alg
                .parameters_oid()
                .ok()
                .and_then(curve_of_oid)
                .filter(|c| !c.edwards())
                .map(KeyAlg::Ec)
                .ok_or_else(|| unread("an EC key on another curve".into()));
        }
        // The algorithm OID of an Edwards key is the OID of its curve (RFC 8410), which is the
        // value that `Curve::params` holds.
        curve_of_oid(alg.oid)
            .filter(|c| c.edwards())
            .map(KeyAlg::Ec)
            .ok_or_else(|| unread(format!("a key of algorithm {}", alg.oid)))
    }
}

impl Curve {
    /// Returns the canonical DER SPKI for a `CKA_EC_POINT`. That value is normally a DER OCTET
    /// STRING that contains the point (SEC1 for Weierstrass curves, RFC 8032 for Edwards curves),
    /// but some providers return the point without the OCTET STRING.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if the value, with or without the OCTET STRING, is not a valid point of
    /// this curve.
    pub fn spki_from_point(self, ec_point: &[u8]) -> Result<Vec<u8>> {
        // A raw point can look like an OCTET STRING, so the value is read as a raw point when the
        // point inside the OCTET STRING does not decode.
        <&OctetStringRef>::from_der(ec_point)
            .ok()
            .and_then(|o| self.spki_from_raw(o.as_bytes()).ok())
            .map_or_else(|| self.spki_from_raw(ec_point), Ok)
    }

    fn spki_from_raw(self, point: &[u8]) -> Result<Vec<u8>> {
        let bad = |e: &dyn std::fmt::Display| {
            KmError::Conflict(Reason::check(
                Check::PublicKeyType,
                format!("CKA_EC_POINT is not a {} point: {e}", self.display()),
            ))
        };
        match self {
            Curve::P256 => encode(&p256::PublicKey::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::P384 => encode(&p384::PublicKey::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::P521 => encode(&p521::PublicKey::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::Secp256k1 => encode(&k256::PublicKey::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::BrainpoolP256r1 => encode(&Bp256::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::BrainpoolP384r1 => encode(&Bp384::from_sec1_bytes(point).map_err(|e| bad(&e))?),
            Curve::Ed25519 => encode(&ed25519_dalek::VerifyingKey::try_from(point).map_err(|e| bad(&e))?),
            // No stable crate for Ed448 point arithmetic exists yet, so only the length of the
            // encoding is checked.
            Curve::Ed448 => encode(&ed448::pkcs8::PublicKeyBytes(point.try_into().map_err(|e| bad(&e))?)),
        }
    }
}

/// Returns the canonical DER SPKI for any encoding of an SPKI (`CKA_PUBLIC_KEY_INFO`, or the SPKI
/// of a certificate). The function decodes the SPKI with the crate for its algorithm and encodes
/// it again, so that differences in how providers encode an SPKI never change the hash.
///
/// # Errors
///
/// Returns `Unsupported` for bytes that are not an SPKI, for an SPKI of a key type that cakeys
/// does not hash ([`KeyAlg::of_spki`]), or for an SPKI that the parser of its algorithm refuses.
/// The error names the parser's reason.
pub fn spki_canonical(spki: &[u8]) -> Result<Vec<u8>> {
    let (alg, info) = KeyAlg::read_spki(spki)?;
    let bad = |e: &dyn std::fmt::Display| {
        let what = match alg {
            KeyAlg::Ec(c) => c.display(),
            KeyAlg::Rsa => "RSA",
        };
        KmError::Unsupported(format!("SPKI of a {what} key: {e}").into())
    };
    match alg {
        KeyAlg::Ec(Curve::P256) => encode(&p256::PublicKey::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::P384) => encode(&p384::PublicKey::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::P521) => encode(&p521::PublicKey::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::Secp256k1) => encode(&k256::PublicKey::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::BrainpoolP256r1) => encode(&Bp256::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::BrainpoolP384r1) => encode(&Bp384::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::Ed25519) => encode(&ed25519_dalek::VerifyingKey::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Ec(Curve::Ed448) => encode(&ed448::pkcs8::PublicKeyBytes::try_from(info).map_err(|e| bad(&e))?),
        KeyAlg::Rsa => encode(&rsa_of_spki_ref(&info).map_err(|e| bad(&e))?),
    }
}

/// Returns the RSA public key that a DER SPKI holds, whatever its size (`rsa_key`). It is for
/// code that reads a key without computing with it (its identity, its modulus and exponent, or
/// its size). The `rsa` crate's own parser refuses keys outside its limits.
///
/// # Errors
///
/// Returns the reason when the bytes are not an SPKI that holds an RSA key.
pub fn rsa_of_spki(spki: &[u8]) -> std::result::Result<rsa::PublicKey, String> {
    let info = pkcs8::spki::SubjectPublicKeyInfoRef::from_der(spki).map_err(|e| e.to_string())?;
    rsa_of_spki_ref(&info)
}

fn rsa_of_spki_ref(info: &pkcs8::SubjectPublicKeyInfoRef<'_>) -> std::result::Result<rsa::PublicKey, String> {
    if info.algorithm.oid != RSA_ENCRYPTION {
        return Err(format!("not an RSA SPKI ({})", info.algorithm.oid));
    }
    let bits = info.subject_public_key.as_bytes().ok_or("the key's bits are not whole bytes")?;
    let key = rsa::pkcs1::RsaPublicKeyRef::from_der(bits).map_err(|e| e.to_string())?;
    rsa_key(key.modulus.as_bytes(), key.public_exponent.as_bytes()).map_err(str::to_owned)
}

/// Returns the canonical DER SPKI for a `CKA_MODULUS` and a `CKA_PUBLIC_EXPONENT` (big-endian),
/// of any size.
///
/// # Errors
///
/// Returns `Conflict` if the values cannot be an RSA public key (`rsa_key`).
pub fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>> {
    let key = rsa_key(modulus, exponent)
        .map_err(|e| KmError::Conflict(Reason::check(Check::PublicKeyType, format!("invalid RSA public key: {e}"))))?;
    encode(&key)
}

/// Returns an RSA public key for a modulus and an exponent (big-endian), whatever its size. The
/// identity is a hash of public bytes and needs no key with which the `rsa` crate would compute, so
/// the limits of that crate (1024 to 8192 bits, and e ≤ 2^33−1) do not apply to cakeys. For
/// example, a legacy RSA-768 key and an RSA-16384 key both have an identity. The function refuses
/// the values only when they cannot be an RSA key: an even (or zero) modulus, an even exponent, an
/// exponent below 3, or an exponent that is not below the modulus.
fn rsa_key(modulus: &[u8], exponent: &[u8]) -> std::result::Result<rsa::PublicKey, &'static str> {
    // The values are big-endian, so the last byte is the lowest byte. An empty value is zero,
    // which is even.
    let odd = |v: &[u8]| v.last().is_some_and(|b| b & 1 == 1);
    if !odd(modulus) {
        return Err("the modulus is even");
    }
    if !odd(exponent) {
        return Err("the exponent is even or below 3");
    }
    let (n, e) = (rsa::BoxedUint::from_be_slice_vartime(modulus), rsa::BoxedUint::from_be_slice_vartime(exponent));
    if e < rsa::BoxedUint::from(3u64) {
        return Err("the exponent is even or below 3");
    }
    if e >= n {
        return Err("the exponent is not below the modulus");
    }
    Ok(rsa::PublicKey::new_unchecked(n, e))
}

/// Returns the canonical DER SPKI of a certificate's subject key, which links a certificate to
/// its key object.
///
/// # Errors
///
/// Returns `Conflict` if the value is not an X.509 certificate that parses. Returns `Unsupported`
/// if `spki_canonical` refuses the subject key.
pub fn cert_spki(cert: &[u8]) -> Result<Vec<u8>> {
    let cert = x509_cert::Certificate::from_der(cert).map_err(|e| {
        KmError::Conflict(Reason::check(
            Check::CertificateDecodes,
            format!("CKA_VALUE is not an X.509 certificate: {e}"),
        ))
    })?;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| KmError::Conflict(Reason::check(Check::CertificateDecodes, format!("encoding SPKI: {e}"))))?;
    spki_canonical(&spki)
}

/// Checks that the canonical SPKI `spki` is a key of `object`'s type: an RSA key of its
/// `modulusBits` when it declares them, or a key on its curve. A key read from a file is checked
/// so, because no token's `CKA_KEY_TYPE` describes it. Returns why it is not, in words that follow
/// "its key …" or "it holds …".
///
/// # Errors
///
/// The reason, when the key is not of the object's type or does not read.
pub fn spki_fits(spki: &[u8], object: &ObjectCfg) -> std::result::Result<(), String> {
    let curve = KeyAlg::of_spki(spki).map(KeyAlg::curve).map_err(|e| format!("its key: {e}"))?;
    let fits = match (object.key_type, curve) {
        (Some(KeyType::Rsa), None) => {
            use rsa::traits::PublicKeyParts as _;
            let key = rsa_of_spki(spki).map_err(|e| format!("its RSA key: {e}"))?;
            let bits = u64::from(key.n().bit_width_vartime());
            if let Some(want) = object.modulus_bits.filter(|w| *w != bits) {
                return Err(format!("its RSA key has {bits} bits, and the object declares {want}"));
            }
            true
        }
        (Some(KeyType::Ec | KeyType::EcEdwards), Some(c)) => object.curve().is_ok_and(|want| want == c),
        _ => false,
    };
    if fits {
        return Ok(());
    }
    let what = curve.map_or("an RSA key".to_owned(), |c| format!("a key on {}", c.name()));
    Err(format!("it holds {what}, and the object is {object}"))
}

pub(super) fn encode(key: &impl EncodePublicKey) -> Result<Vec<u8>> {
    Ok(key
        .to_public_key_der()
        .map_err(|e| KmError::Conflict(Reason::check(Check::PublicKeyType, format!("encoding SPKI: {e}"))))?
        .as_bytes()
        .to_vec())
}
