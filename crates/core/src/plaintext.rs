//! Plaintext key material on the `host` path (docs/CAMIGRATE.md D2, phase 4). This module parses
//! a private key, in the form that the source's `C_WrapKey` returns (PKCS#8 `PrivateKeyInfo`),
//! into the parts that a target's `C_CreateObject` takes. Every secret part is zeroized when it
//! is dropped, and no code here formats, logs or returns a secret in an error.

use crate::id::Curve;
use crate::types::KeyType;
use crate::{Check, KmError, Reason, Result};
use zeroize::Zeroizing;

/// The parts of a private key, as PKCS#11 names them.
pub enum PrivateParts {
    /// The private scalar of a key on a Weierstrass curve (`CKA_VALUE`), big-endian, with the
    /// curve's length.
    Ec(Zeroizing<Vec<u8>>),
    /// An Edwards private key (`CKA_VALUE`): the RFC 8410 seed.
    Edwards(Zeroizing<Vec<u8>>),
    /// An RSA private key.
    Rsa(Box<RsaParts>),
}

/// The parts of an RSA private key, big-endian, as `CKA_MODULUS` … `CKA_COEFFICIENT`.
pub struct RsaParts {
    /// `CKA_MODULUS`.
    pub modulus: Vec<u8>,
    /// `CKA_PUBLIC_EXPONENT`.
    pub public_exponent: Vec<u8>,
    /// `CKA_PRIVATE_EXPONENT`.
    pub private_exponent: Zeroizing<Vec<u8>>,
    /// `CKA_PRIME_1`.
    pub prime_1: Zeroizing<Vec<u8>>,
    /// `CKA_PRIME_2`.
    pub prime_2: Zeroizing<Vec<u8>>,
    /// `CKA_EXPONENT_1`.
    pub exponent_1: Zeroizing<Vec<u8>>,
    /// `CKA_EXPONENT_2`.
    pub exponent_2: Zeroizing<Vec<u8>>,
    /// `CKA_COEFFICIENT`.
    pub coefficient: Zeroizing<Vec<u8>>,
}

/// Converts a private scalar that its decoder returns by value, and wipes that copy too.
fn scalar<B: AsRef<[u8]> + zeroize::Zeroize>(bytes: B) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(bytes);
    Zeroizing::new(bytes.as_ref().to_vec())
}

/// Parses a PKCS#8 private key of `key_type` (and of `curve`, for EC and Edwards keys, as the
/// object was parsed) into its parts.
///
/// # Errors
///
/// Returns `Unsupported` for a key type or curve that has no parser here, and `Conflict` for
/// bytes that are not such a key (the message never includes the bytes).
pub fn private_from_pkcs8(der: &[u8], key_type: KeyType, curve: Option<Curve>) -> Result<PrivateParts> {
    use pkcs8::DecodePrivateKey as _;
    let bad = |what: &str| {
        KmError::Conflict(Reason::check(
            Check::HostKeyType,
            format!("the source's wrapped key is not a PKCS#8 {what} key"),
        ))
    };
    let ec = |value| Ok(PrivateParts::Ec(value));
    match (key_type, curve) {
        (KeyType::Ec, Some(Curve::P256)) => {
            ec(scalar(p256::SecretKey::from_pkcs8_der(der).map_err(|_| bad("P-256"))?.to_bytes()))
        }
        (KeyType::Ec, Some(Curve::P384)) => {
            ec(scalar(p384::SecretKey::from_pkcs8_der(der).map_err(|_| bad("P-384"))?.to_bytes()))
        }
        (KeyType::Ec, Some(Curve::P521)) => {
            ec(scalar(p521::SecretKey::from_pkcs8_der(der).map_err(|_| bad("P-521"))?.to_bytes()))
        }
        (KeyType::Ec, Some(Curve::Secp256k1)) => {
            ec(scalar(k256::SecretKey::from_pkcs8_der(der).map_err(|_| bad("secp256k1"))?.to_bytes()))
        }
        (KeyType::Ec, Some(Curve::BrainpoolP256r1)) => {
            ec(scalar(bp256::r1::SecretKey::from_pkcs8_der(der).map_err(|_| bad("brainpoolP256r1"))?.to_bytes()))
        }
        (KeyType::Ec, Some(Curve::BrainpoolP384r1)) => {
            ec(scalar(bp384::r1::SecretKey::from_pkcs8_der(der).map_err(|_| bad("brainpoolP384r1"))?.to_bytes()))
        }
        (KeyType::EcEdwards, Some(Curve::Ed25519)) => {
            let key = ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| bad("Ed25519"))?;
            Ok(PrivateParts::Edwards(scalar(key.to_bytes())))
        }
        (KeyType::Rsa, _) => rsa_parts(der).map(|p| PrivateParts::Rsa(Box::new(p))),
        (kt, _) => Err(KmError::Unsupported(
            format!(
                "no host-path parser for a {kt} private key{}",
                curve.map_or_else(String::new, |c| format!(" on {}", c.name()))
            )
            .into(),
        )),
    }
}

/// Returns the canonical SPKI of the public half of a PKCS#8 private key of any type that cakeys
/// parses. A key file does not name its object, so the identity of the key (`rfc7093m4` of this
/// SPKI) finds the object in the lock.
///
/// # Errors
///
/// Returns `Unsupported` for a key that no parser here takes, or for a key that the parser of its
/// algorithm refuses (the key's OIDs select the parser). Returns `Conflict` (13)
/// when the public half of a parsed key cannot be encoded.
pub fn spki_of_pkcs8(der: &[u8]) -> Result<Vec<u8>> {
    use crate::id::{Curve, KeyAlg};
    use pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
    let alg = KeyAlg::of_pkcs8(der).map_err(|e| {
        let said = e.into_msg().map_or_else(String::new, crate::Msg::into_text);
        KmError::Unsupported(format!("the key file's key: {said}").into())
    })?;
    let bad = |e: &dyn std::fmt::Display| {
        let what = match alg {
            KeyAlg::Ec(c) => c.display(),
            KeyAlg::Rsa => "RSA",
        };
        KmError::Unsupported(format!("the key file's {what} private key: {e}").into())
    };
    macro_rules! ec {
        ($key:ty) => {
            <$key>::from_pkcs8_der(der).map_err(|e| bad(&e))?.public_key().to_public_key_der()
        };
    }
    let spki = match alg {
        KeyAlg::Ec(Curve::P256) => ec!(p256::SecretKey),
        KeyAlg::Ec(Curve::P384) => ec!(p384::SecretKey),
        KeyAlg::Ec(Curve::P521) => ec!(p521::SecretKey),
        KeyAlg::Ec(Curve::Secp256k1) => ec!(k256::SecretKey),
        KeyAlg::Ec(Curve::BrainpoolP256r1) => ec!(bp256::r1::SecretKey),
        KeyAlg::Ec(Curve::BrainpoolP384r1) => ec!(bp384::r1::SecretKey),
        KeyAlg::Ec(Curve::Ed25519) => {
            ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|e| bad(&e))?.verifying_key().to_public_key_der()
        }
        KeyAlg::Ec(Curve::Ed448) => return Err(bad(&"no Ed448 private key is read here")),
        KeyAlg::Rsa => rsa::PrivateKey::from_pkcs8_der(der).map_err(|e| bad(&e))?.to_public_key().to_public_key_der(),
    };
    spki.map(|d| d.as_bytes().to_vec()).map_err(spki_err)
}

/// The error for a key that parsed but whose public half cannot be encoded. The fault is the
/// key's and not a token's, so the error is a conflict (13).
fn spki_err(e: impl std::fmt::Display) -> KmError {
    KmError::Conflict(Reason::check(Check::HostKeyType, format!("encoding the public key: {e}")))
}

/// The error for a multi-prime RSA key (RFC 8017's `otherPrimeInfos`), because PKCS#11 names only
/// two primes.
fn multi_prime() -> KmError {
    KmError::Unsupported(
        "the source's wrapped key is a multi-prime RSA key, which has no PKCS#11 form (CKA_PRIME_1 and \
         CKA_PRIME_2 only)"
            .into(),
    )
}

/// Returns whether `der` is a PKCS#8 RSA key with more than two primes, which the `rsa` decoder
/// refuses without a reason. It reads only the structure, and it borrows every part.
fn is_multi_prime(der: &[u8]) -> bool {
    use pkcs8::der::Decode as _;
    pkcs8::PrivateKeyInfoRef::from_der(der)
        .ok()
        .and_then(|info| rsa::pkcs1::RsaPrivateKeyRef::from_der(info.private_key.as_bytes()).ok())
        .is_some_and(|k| k.version() == rsa::pkcs1::Version::Multi)
}

fn rsa_parts(der: &[u8]) -> Result<RsaParts> {
    use pkcs8::DecodePrivateKey as _;
    let bad =
        || KmError::Conflict(Reason::check(Check::HostKeyType, "the source's wrapped key is not a PKCS#8 RSA key"));
    let key =
        rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| if is_multi_prime(der) { multi_prime() } else { bad() })?;
    rsa_key_parts(key)
}

/// Returns the parts of a decoded RSA key, with two primes, as PKCS#11 has them.
fn rsa_key_parts(mut key: rsa::PrivateKey) -> Result<RsaParts> {
    use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
    let bad =
        || KmError::Conflict(Reason::check(Check::HostKeyType, "the source's wrapped key is not a PKCS#8 RSA key"));
    key.precompute().map_err(|_| bad())?;
    // `into_vec` keeps the allocation, so that no second copy of a private part exists without
    // being zeroized.
    let be = |n: &rsa::BoxedUint| Zeroizing::new(n.to_be_bytes_trimmed_vartime().into_vec());
    let [p, q] = key.primes() else { return Err(multi_prime()) };
    Ok(RsaParts {
        modulus: key.n().to_be_bytes_trimmed_vartime().into_vec(),
        public_exponent: key.e().to_be_bytes_trimmed_vartime().into_vec(),
        private_exponent: be(key.d()),
        prime_1: be(p),
        prime_2: be(q),
        exponent_1: be(key.dp().ok_or_else(bad)?),
        exponent_2: be(key.dq().ok_or_else(bad)?),
        // `crt_coefficient` computes an owned copy, which is wiped when it is dropped, like the
        // key's own parts.
        coefficient: be(&Zeroizing::new(key.crt_coefficient().ok_or_else(bad)?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each parser accepts what the key's own PKCS#8 encoder writes, and returns the key's private
    /// value.
    #[test]
    fn pkcs8_keys_parse_into_their_parts() {
        use pkcs8::EncodePrivateKey as _;
        use pkcs8::EncodePublicKey as _;
        use rsa::traits::PublicKeyParts as _;
        let ec = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let der = ec.to_pkcs8_der().unwrap();
        let PrivateParts::Ec(v) = private_from_pkcs8(der.as_bytes(), KeyType::Ec, Some(Curve::P256)).unwrap() else {
            panic!("not EC")
        };
        assert_eq!(v.as_slice(), &[7u8; 32]);
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let der = ed.to_pkcs8_der().unwrap();
        let PrivateParts::Edwards(v) =
            private_from_pkcs8(der.as_bytes(), KeyType::EcEdwards, Some(Curve::Ed25519)).unwrap()
        else {
            panic!("not Edwards")
        };
        assert_eq!(v.as_slice(), &[9u8; 32]);
        let rsa = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let der = rsa.to_pkcs8_der().unwrap();
        let PrivateParts::Rsa(parts) = private_from_pkcs8(der.as_bytes(), KeyType::Rsa, None).unwrap() else {
            panic!("not RSA")
        };
        assert_eq!(parts.modulus, rsa.n().to_be_bytes_trimmed_vartime().to_vec());
        // The public half of a key file, whatever its type, is already the canonical SPKI.
        let rsa_spki = spki_of_pkcs8(der.as_bytes()).unwrap();
        assert_eq!(rsa_spki, rsa.to_public_key().to_public_key_der().unwrap().as_bytes());
        assert_eq!(crate::id::spki_canonical(&rsa_spki).unwrap(), rsa_spki);
        let ec_der = ec.to_pkcs8_der().unwrap();
        let ec_spki = spki_of_pkcs8(ec_der.as_bytes()).unwrap();
        assert_eq!(ec_spki, ec.public_key().to_public_key_der().unwrap().as_bytes());
        assert_eq!(crate::id::spki_canonical(&ec_spki).unwrap(), ec_spki);
        let ed25519_der = ed.to_pkcs8_der().unwrap();
        let ed25519_spki = spki_of_pkcs8(ed25519_der.as_bytes()).unwrap();
        assert_eq!(crate::id::spki_canonical(&ed25519_spki).unwrap(), ed25519_spki);
        // The wrong type, or bytes that are not a key, are refused, and the error never repeats
        // the bytes.
        assert!(matches!(
            private_from_pkcs8(der.as_bytes(), KeyType::Ec, Some(Curve::P256)),
            Err(KmError::Conflict(_))
        ));
        assert!(
            matches!(private_from_pkcs8(&[1, 2, 3], KeyType::Rsa, None), Err(KmError::Conflict(m)) if !m.contains("010203"))
        );
        // The error names a type without a parser as PKCS#11 names it.
        let e = private_from_pkcs8(der.as_bytes(), KeyType::Aes, None).err().unwrap();
        assert!(matches!(&e, KmError::Unsupported(m) if m.contains("a CKK_AES private key")), "{e}");
    }

    /// A multi-prime RSA key is an RSA key for which PKCS#11 has no attributes. It is unsupported
    /// (15) with a message that says so, and never "not an RSA key" (13).
    #[test]
    fn a_multi_prime_rsa_key_is_unsupported() {
        use pkcs8::EncodePrivateKey as _;
        use pkcs8::der::{Decode as _, Encode as _, asn1::OctetStringRef};
        use rsa::pkcs1::{EncodeRsaPrivateKey as _, OtherPrimeInfo, RsaPrivateKeyRef, UintRef};
        let rsa = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let two = rsa.to_pkcs1_der().unwrap();
        let mut key = RsaPrivateKeyRef::from_der(two.as_bytes()).unwrap();
        let r = UintRef::new(&[7]).unwrap();
        key.other_prime_infos = Some(vec![OtherPrimeInfo { prime: r, exponent: r, coefficient: r }]);
        let pkcs1 = key.to_der().unwrap();
        let p8 = rsa.to_pkcs8_der().unwrap();
        let mut info = pkcs8::PrivateKeyInfoRef::from_der(p8.as_bytes()).unwrap();
        info.private_key = OctetStringRef::new(&pkcs1).unwrap();
        let three = info.to_der().unwrap();
        let e = private_from_pkcs8(&three, KeyType::Rsa, None).err().unwrap();
        assert!(matches!(&e, KmError::Unsupported(m) if m.contains("multi-prime RSA key")), "{e}");
        // The original key with two primes still parses.
        assert!(private_from_pkcs8(p8.as_bytes(), KeyType::Rsa, None).is_ok());
    }
}
