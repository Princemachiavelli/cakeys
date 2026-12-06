//! The host's side of the post-quantum rows: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)
//! verification, pure and pre-hashed, and ML-KEM (FIPS 203) encapsulation, with the `RustCrypto`
//! crates. Neither signature crate implements the pre-hashed variants, so this file builds their
//! message `M'` (FIPS 204 Algorithm 5, FIPS 205 Algorithm 23) and verifies it with the crate's
//! internal verification, which takes `M'` as it is.

use cryptoki::mechanism::MechanismType;
use sha2::Digest as _;

/// Returns the DER encoding of the hash's OID (`2.16.840.1.101.3.4.2.<arc>`, 11 bytes), as `M'`
/// holds it, and the digest of `msg` with that hash, for each pre-hashed signing mechanism whose
/// hash the host computes. Returns `None` for a pure mechanism, and for SHAKE128 and SHAKE256,
/// which the host does not compute.
fn prehash(mech: MechanismType, msg: &[u8]) -> Option<(u8, Vec<u8>)> {
    use MechanismType as M;
    Some(match mech {
        M::HASH_ML_DSA_SHA224 | M::HASH_SLH_DSA_SHA224 => (4, sha2::Sha224::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA256 | M::HASH_SLH_DSA_SHA256 => (1, sha2::Sha256::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA384 | M::HASH_SLH_DSA_SHA384 => (2, sha2::Sha384::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA512 | M::HASH_SLH_DSA_SHA512 => (3, sha2::Sha512::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA3_224 | M::HASH_SLH_DSA_SHA3_224 => (7, sha3::Sha3_224::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA3_256 | M::HASH_SLH_DSA_SHA3_256 => (8, sha3::Sha3_256::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA3_384 | M::HASH_SLH_DSA_SHA3_384 => (9, sha3::Sha3_384::digest(msg).to_vec()),
        M::HASH_ML_DSA_SHA3_512 | M::HASH_SLH_DSA_SHA3_512 => (10, sha3::Sha3_512::digest(msg).to_vec()),
        _ => return None,
    })
}

/// Returns `M'` for `mech` over `msg` with an empty context, which is what the probe asks the
/// token for: `0 ‖ 0 ‖ msg` for a pure mechanism, and `1 ‖ 0 ‖ OID ‖ PH(msg)` for a pre-hashed
/// one. Returns `None` for a pre-hashed mechanism whose hash the host does not compute.
fn message(mech: MechanismType, msg: &[u8]) -> Option<Vec<u8>> {
    if mech == MechanismType::ML_DSA || mech == MechanismType::SLH_DSA {
        return Some([&[0, 0], msg].concat());
    }
    let (arc, digest) = prehash(mech, msg)?;
    Some([&[1, 0, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc][..], &digest].concat())
}

/// Verifies on the host a signature of the post-quantum signing mechanism `mech` over `msg`
/// (with an empty context) by the public key `public` (the `CKA_VALUE` of the public key) of the
/// parameter set `set`. Returns `Some(Ok)` when it verifies, `Some(Err)` with the host's finding
/// when it does not or when the key or the signature does not decode, and `None` when the host
/// does not compute the set or the mechanism's hash.
pub(super) fn verify(
    set: &str,
    mech: MechanismType,
    public: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Option<Result<(), String>> {
    use ml_dsa::KeyInit as _;
    let m = message(mech, msg)?;
    macro_rules! ml_dsa {
        ($p:ty) => {{
            let key = ml_dsa::VerifyingKey::<$p>::new_from_slice(public).ok();
            let sig = ml_dsa::EncodedSignature::<$p>::try_from(signature)
                .ok()
                .and_then(|s| ml_dsa::Signature::<$p>::decode(&s));
            key.zip(sig).is_some_and(|(k, s)| k.verify_internal(&m, &s))
        }};
    }
    macro_rules! slh_dsa {
        ($p:ty) => {{
            let key = slh_dsa::VerifyingKey::<$p>::try_from(public).ok();
            let sig = slh_dsa::Signature::<$p>::try_from(signature).ok();
            key.zip(sig).is_some_and(|(k, s)| k.slh_verify_internal(&[&m], &s).is_ok())
        }};
    }
    let verified = match set {
        "CKP_ML_DSA_44" => ml_dsa!(ml_dsa::MlDsa44),
        "CKP_ML_DSA_65" => ml_dsa!(ml_dsa::MlDsa65),
        "CKP_ML_DSA_87" => ml_dsa!(ml_dsa::MlDsa87),
        "CKP_SLH_DSA_SHA2_128S" => slh_dsa!(slh_dsa::Sha2_128s),
        "CKP_SLH_DSA_SHAKE_128S" => slh_dsa!(slh_dsa::Shake128s),
        "CKP_SLH_DSA_SHA2_128F" => slh_dsa!(slh_dsa::Sha2_128f),
        "CKP_SLH_DSA_SHAKE_128F" => slh_dsa!(slh_dsa::Shake128f),
        "CKP_SLH_DSA_SHA2_192S" => slh_dsa!(slh_dsa::Sha2_192s),
        "CKP_SLH_DSA_SHAKE_192S" => slh_dsa!(slh_dsa::Shake192s),
        "CKP_SLH_DSA_SHA2_192F" => slh_dsa!(slh_dsa::Sha2_192f),
        "CKP_SLH_DSA_SHAKE_192F" => slh_dsa!(slh_dsa::Shake192f),
        "CKP_SLH_DSA_SHA2_256S" => slh_dsa!(slh_dsa::Sha2_256s),
        "CKP_SLH_DSA_SHAKE_256S" => slh_dsa!(slh_dsa::Shake256s),
        "CKP_SLH_DSA_SHA2_256F" => slh_dsa!(slh_dsa::Sha2_256f),
        "CKP_SLH_DSA_SHAKE_256F" => slh_dsa!(slh_dsa::Shake256f),
        _ => return None,
    };
    Some(if verified { Ok(()) } else { Err("the module verifies a signature that the host rejects".into()) })
}

/// Encapsulates on the host to the ML-KEM public key `public` (its `CKA_VALUE`) of the parameter
/// set `set`. Returns the ciphertext and the shared secret, or `None` when the host does not
/// compute the set or the key does not decode.
pub(super) fn encapsulate(set: &str, public: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use ml_kem::kem::{Encapsulate as _, TryKeyInit as _};
    macro_rules! ml_kem {
        ($k:ty) => {{
            let (ct, ss) = <$k>::new_from_slice(public).ok()?.encapsulate();
            (ct.to_vec(), ss.to_vec())
        }};
    }
    Some(match set {
        "CKP_ML_KEM_512" => ml_kem!(ml_kem::EncapsulationKey512),
        "CKP_ML_KEM_768" => ml_kem!(ml_kem::EncapsulationKey768),
        "CKP_ML_KEM_1024" => ml_kem!(ml_kem::EncapsulationKey1024),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"cakeys probe";

    /// A pure ML-DSA signature that the crate makes with an empty context verifies through the
    /// `M'` that this file builds, so the two agree on the domain separator and the context. A
    /// pre-hashed mechanism's `M'` is not a pure one's, and another message does not verify.
    #[test]
    fn ml_dsa_verifies_through_the_built_message() {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[5u8; 32].into());
        let key = key.expanded_key();
        let public = key.verifying_key().encode().to_vec();
        let sig = key.sign_deterministic(MSG, &[]).unwrap().encode().to_vec();
        assert_eq!(verify("CKP_ML_DSA_44", MechanismType::ML_DSA, &public, MSG, &sig), Some(Ok(())));
        assert!(matches!(verify("CKP_ML_DSA_44", MechanismType::ML_DSA, &public, b"other", &sig), Some(Err(_))));
        let hashed = verify("CKP_ML_DSA_44", MechanismType::HASH_ML_DSA_SHA256, &public, MSG, &sig);
        assert!(matches!(hashed, Some(Err(_))));
        assert!(matches!(verify("CKP_ML_DSA_65", MechanismType::ML_DSA, &public, MSG, &sig), Some(Err(_))));
        assert_eq!(verify("CKP_ML_DSA_9", MechanismType::ML_DSA, &public, MSG, &sig), None);
    }

    /// The same for a pure SLH-DSA signature (on the fast SHA2-128f set).
    #[test]
    fn slh_dsa_verifies_through_the_built_message() {
        let key = slh_dsa::SigningKey::<slh_dsa::Sha2_128f>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let public = AsRef::<slh_dsa::VerifyingKey<_>>::as_ref(&key).to_vec();
        let sig = key.try_sign_with_context(MSG, &[], None).unwrap().to_vec();
        assert_eq!(verify("CKP_SLH_DSA_SHA2_128F", MechanismType::SLH_DSA, &public, MSG, &sig), Some(Ok(())));
        assert!(matches!(
            verify("CKP_SLH_DSA_SHA2_128F", MechanismType::SLH_DSA, &public, b"other", &sig),
            Some(Err(_))
        ));
    }

    /// The pre-hashed `M'` is `1 ‖ 0 ‖ OID ‖ PH(M)`, with the 11-byte DER of the hash's OID
    /// (NIST's arcs under `2.16.840.1.101.3.4.2`), and the host computes no SHAKE pre-hash.
    #[test]
    fn the_prehashed_message_names_its_hash() {
        let oid = |arc: u8| [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc];
        for (mech, arc, len) in [
            (MechanismType::HASH_ML_DSA_SHA224, 4, 28),
            (MechanismType::HASH_ML_DSA_SHA256, 1, 32),
            (MechanismType::HASH_SLH_DSA_SHA384, 2, 48),
            (MechanismType::HASH_SLH_DSA_SHA512, 3, 64),
            (MechanismType::HASH_ML_DSA_SHA3_224, 7, 28),
            (MechanismType::HASH_SLH_DSA_SHA3_256, 8, 32),
            (MechanismType::HASH_ML_DSA_SHA3_384, 9, 48),
            (MechanismType::HASH_SLH_DSA_SHA3_512, 10, 64),
        ] {
            let m = message(mech, MSG).unwrap();
            assert_eq!(m[..13], [&[1, 0][..], &oid(arc)].concat(), "{mech}");
            assert_eq!(m.len(), 13 + len, "{mech}");
        }
        assert_eq!(message(MechanismType::ML_DSA, MSG).unwrap(), [&[0, 0][..], MSG].concat());
        assert_eq!(message(MechanismType::HASH_ML_DSA_SHAKE128, MSG), None);
        assert_eq!(message(MechanismType::HASH_SLH_DSA_SHAKE256, MSG), None);
    }

    /// The host computes each parameter set that the probe names: ML-DSA and ML-KEM on a key of
    /// the set, and SLH-DSA, whose keys are slow to sign with, by its finding on a key that
    /// does not decode.
    #[test]
    fn the_host_computes_each_parameter_set() {
        use ml_kem::kem::KeyExport as _;
        macro_rules! ml_dsa {
            ($set:literal, $p:ty) => {{
                let key = ml_dsa::SigningKey::<$p>::from_seed(&[5u8; 32].into());
                let key = key.expanded_key();
                let public = key.verifying_key().encode().to_vec();
                let sig = key.sign_deterministic(MSG, &[]).unwrap().encode().to_vec();
                assert_eq!(verify($set, MechanismType::ML_DSA, &public, MSG, &sig), Some(Ok(())), $set);
            }};
        }
        ml_dsa!("CKP_ML_DSA_44", ml_dsa::MlDsa44);
        ml_dsa!("CKP_ML_DSA_65", ml_dsa::MlDsa65);
        ml_dsa!("CKP_ML_DSA_87", ml_dsa::MlDsa87);
        for set in ["128S", "128F", "192S", "192F", "256S", "256F"]
            .into_iter()
            .flat_map(|s| [format!("CKP_SLH_DSA_SHA2_{s}"), format!("CKP_SLH_DSA_SHAKE_{s}")])
        {
            assert!(matches!(verify(&set, MechanismType::SLH_DSA, &[0; 3], MSG, &[0; 3]), Some(Err(_))), "{set}");
        }
        macro_rules! ml_kem {
            ($set:literal, $k:ty) => {{
                let key = <$k>::from_seed([4u8; 64].into());
                let public = key.encapsulation_key().to_bytes().to_vec();
                assert!(encapsulate($set, &public).is_some(), $set);
            }};
        }
        ml_kem!("CKP_ML_KEM_512", ml_kem::DecapsulationKey512);
        ml_kem!("CKP_ML_KEM_768", ml_kem::DecapsulationKey768);
        ml_kem!("CKP_ML_KEM_1024", ml_kem::DecapsulationKey1024);
    }

    /// What the host encapsulates to an ML-KEM public key is what its private key decapsulates.
    #[test]
    fn ml_kem_encapsulates_to_the_key() {
        use ml_kem::kem::{Decapsulate as _, KeyExport as _};
        let key = ml_kem::DecapsulationKey512::from_seed([4u8; 64].into());
        let public = key.encapsulation_key().to_bytes().to_vec();
        let (ct, ss) = encapsulate("CKP_ML_KEM_512", &public).unwrap();
        assert_eq!(key.decapsulate_slice(&ct).unwrap().to_vec(), ss);
        assert!(encapsulate("CKP_ML_KEM_768", &public).is_none(), "a 512 key is no 768 key");
        assert!(encapsulate("CKP_ML_KEM_9", &public).is_none());
    }
}
