//! Host-side verification of `TPM2_Certify` statements, shared by both the direct-TPM path
//! ([`super::esys`]) and the vendor-mechanism path ([`super::vendor`]).
//!
//! Every check runs on the host: the AK's ECDSA-SHA256 signature over the exact marshaled
//! `TPMS_ATTEST` bytes, the qualifying nonce, the attested Name recomputed from the marshaled
//! `TPM2B_PUBLIC`, the signer's qualified Name, optional cross-checks against `TPM2_ReadPublic`,
//! and the key material against the PKCS#11 object's canonical SPKI.

use cakeys_core::id;
use cakeys_core::{Check, KmError, Reason, Result};
use tss_esapi::attributes::ObjectAttributes;
use tss_esapi::constants::tss::{TPM2_ALG_SHA256, TPM2_ALG_SHA384, TPM2_ALG_SHA512};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::structures::{Attest, AttestInfo, Name, Public, PublicBuffer, Signature};
use tss_esapi::traits::{Marshall, UnMarshall};

/// What a certify run proved, as verified by the host.
pub(crate) struct Certified {
    /// The attested Name (`nameAlg ‖ H(TPMT_PUBLIC)`), in the form that the commitment hashes.
    pub name: Vec<u8>,
    /// The attested qualified Name, which identifies the object's position in the AK's
    /// hierarchy.
    pub qualified_name: Vec<u8>,
    /// The canonical SPKI of the AK. The lock pins it as the anchor when no EK certificate
    /// verifies.
    pub ak_spki: Vec<u8>,
    /// The `CKA_LOCAL` value that the module derives from the signed `objectAttributes`
    /// (`sensitiveDataOrigin`).
    pub local: bool,
    /// The `CKA_EXTRACTABLE` value that the module derives from the signed `objectAttributes`
    /// (`!(fixedTPM | fixedParent)`).
    pub extractable: bool,
}

/// The canonical SPKI of a TPM public area and the `objectAttributes` that the area carries,
/// for the comparison with what the module reports. The SPKI is built from the ECC point in
/// `unique`, or from the RSA modulus and exponent (where an exponent of 0 means 65537, TPM 2.0
/// §12.2.3.4).
pub(crate) struct Material {
    /// The canonical SPKI, or `None` for a secret key.
    pub(crate) spki: Option<Vec<u8>>,
    /// The `objectAttributes` of the public area.
    pub(crate) attributes: ObjectAttributes,
}

/// Inputs to [`verify_statement`]: a certify statement together with the bytes the TPM signed,
/// the object's public blob, the AK's identity, and optional checks specific to each path.
pub(crate) struct StatementCheck<'a> {
    /// The parsed `TPMS_ATTEST`.
    pub attest: &'a Attest,
    /// The exact marshaled `TPMS_ATTEST` bytes that the signature covers.
    pub attest_bytes: &'a [u8],
    /// The AK's `TPMT_SIGNATURE` over `attest_bytes`.
    pub signature: &'a Signature,
    /// The freshness nonce: `attest.extra_data()` must equal this value.
    pub nonce: &'a [u8],
    /// The marshaled `TPM2B_PUBLIC` whose Name was certified.
    pub pub_blob: &'a [u8],
    /// Human-readable name for where `pub_blob` came from (store vs module), used in errors.
    pub blob_source: &'static str,
    /// Already-unmarshaled `Public` for `pub_blob`, if the caller already parsed it.
    pub public: Option<&'a Public>,
    /// Optional unauthenticated `TPM2_ReadPublic` answer to cross-check against `pub_blob`.
    pub live: Option<&'a (Public, Name, Name)>,
    /// Canonical SPKI of the Attestation Key.
    pub ak_spki: Vec<u8>,
    /// Expected qualified Name of the Attestation Key, when known from the TPM.
    pub ak_qualified_name: Option<&'a [u8]>,
    /// Expected canonical SPKI of the PKCS#11 object (`None` for a secret key).
    pub spki: Option<&'a [u8]>,
}

/// Splits a 2-byte big-endian length-prefixed `TPM2B` buffer into `(body, trailing)`.
pub(crate) fn tpm2b_split(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let size = usize::from(u16::from_be_bytes(*bytes.first_chunk::<2>()?));
    let body = bytes.get(2..2 + size)?;
    Some((body, &bytes[2 + size..]))
}

/// Unmarshals a marshaled `TPM2B_PUBLIC` (as the store or module holds it) into a tss-esapi
/// `Public`.
///
/// # Errors
///
/// Returns `Conflict` when the blob does not unmarshal, or is not a public area that tss-esapi
/// accepts.
#[expect(clippy::disallowed_methods, reason = "TPM2B_PUBLIC parser: unmarshal failures are malformed")]
pub(crate) fn unmarshal_public(pub_blob: &[u8]) -> Result<Public> {
    PublicBuffer::unmarshall(pub_blob)
        .map_err(|e| KmError::Conflict(Reason::malformed(format!("the TPM public blob does not unmarshal: {e}"))))
        .and_then(|b| {
            Public::try_from(b).map_err(|e| KmError::Conflict(Reason::malformed(format!("the TPM public blob: {e}"))))
        })
}

/// Returns the exact bytes that the TPM signed, which is the `TPMS_ATTEST` marshaled again. TPM
/// marshaling is canonical, and the magic field, which the safe view drops, is part of the
/// signed bytes, so an attestation that did not come from a TPM never verifies.
///
/// # Errors
///
/// Returns `Unavailable` if the attestation cannot be marshaled again (a TPM2 command error
/// code).
pub(crate) fn attest_bytes(attest: &Attest) -> Result<Vec<u8>> {
    attest.marshall().map_err(|e| KmError::Unavailable(format!("marshaling the attestation: {e}").into()))
}

/// Verifies the AK's ECDSA-SHA256 signature over the attestation bytes on the host. The TPM
/// offers `TPM2_VerifySignature`, but the party that produces the proof must not also verify it.
///
/// # Errors
///
/// Returns `Unsupported` when the AK signed with something other than ECDSA-SHA256 (another
/// scheme, or ECDSA over another hash). Returns `Conflict` when the signature does not verify
/// against the pinned AK, or when a component is too long for P-256.
fn verify_signature(signature: &Signature, ak_spki: &[u8], bytes: &[u8]) -> Result<()> {
    use cakeys_core::sig::{self, Encoding, HashAlg};
    let (r, s) = match signature {
        // The AK's restricted scheme makes the TPM sign with SHA-256. A signature that names
        // another hash would also fail to verify as SHA-256, but this error states the reason.
        Signature::EcDsa(ecc) if ecc.hashing_algorithm() != HashingAlgorithm::Sha256 => {
            return Err(KmError::Unsupported(
                format!("the AK signed with ECDSA over {:?}, not ECDSA-SHA256", ecc.hashing_algorithm()).into(),
            ));
        }
        Signature::EcDsa(ecc) => (ecc.signature_r().value(), ecc.signature_s().value()),
        s => return Err(KmError::Unsupported(format!("the AK signed with {s:?}, not ECDSA-SHA256").into())),
    };
    // r and s are minimal big-endian integers, so each is padded on the left to the 32-byte
    // field size. A longer value is not a P-256 signature (an error, never a panic).
    let mut raw = [0u8; 64];
    for (half, v) in raw.as_chunks_mut::<32>().0.iter_mut().zip([r, s]) {
        let at = 32usize.checked_sub(v.len()).ok_or_else(|| {
            KmError::Conflict(Reason::check(
                Check::AttestTpmSignature,
                format!("the AK's signature has a {}-byte component; P-256 has 32", v.len()),
            ))
        })?;
        half[at..].copy_from_slice(v);
    }
    match sig::ecdsa(ak_spki, bytes, &raw, Encoding::Raw, Some(HashAlg::Sha256)) {
        Some(Ok(())) => Ok(()),
        Some(Err(_)) => Err(KmError::Conflict(Reason::check(
            Check::AttestTpmSignature,
            "the attestation signature does not verify against the pinned AK",
        ))),
        None => {
            Err(KmError::Conflict(Reason::check(Check::AttestTpmSignature, "the AK's public key is not an ECDSA key")))
        }
    }
}

/// Returns the canonical SPKI and the signed attributes of a public area, against which the
/// module's objects can be checked.
///
/// # Errors
///
/// Returns `Unsupported` for a TPM curve for which cakeys encodes no SPKI, and `Conflict` when
/// the unique field is not a valid point or RSA key.
pub(crate) fn material_of(public: &Public) -> Result<Material> {
    match public {
        Public::Ecc { object_attributes, parameters, unique, .. } => {
            let (curve, coord_len) = match parameters.ecc_curve() {
                EccCurve::NistP256 => (id::Curve::P256, 32usize),
                EccCurve::NistP384 => (id::Curve::P384, 48usize),
                EccCurve::NistP521 => (id::Curve::P521, 66usize),
                c => {
                    return Err(KmError::Unsupported(
                        format!("TPM curve {c:?} (supported: NIST P-256/P-384/P-521)").into(),
                    ));
                }
            };
            // TPM2B_ECC_PARAMETER coordinates may omit leading zeros (notably P-521, ~50% of keys).
            let mut point = vec![0u8; 1 + 2 * coord_len];
            point[0] = 0x04;
            let (x_slot, y_slot) = point[1..].split_at_mut(coord_len);
            for (slot, coord) in [(x_slot, unique.x().value()), (y_slot, unique.y().value())] {
                let pad = coord_len.checked_sub(coord.len()).ok_or_else(|| {
                    KmError::Conflict(Reason::check(
                        Check::PublicKeyType,
                        format!(
                            "TPM {} coordinate is {} bytes; expected at most {coord_len}",
                            curve.display(),
                            coord.len()
                        ),
                    ))
                })?;
                slot[pad..].copy_from_slice(coord);
            }
            Ok(Material { spki: Some(curve.spki_from_point(&point)?), attributes: *object_attributes })
        }
        Public::Rsa { object_attributes, parameters, unique, .. } => {
            let exponent = match parameters.exponent().value() {
                0 => vec![1, 0, 1], // 0 means 65537 (TPM 2.0 §12.2.3.4)
                e => e.to_be_bytes().to_vec(),
            };
            Ok(Material { spki: Some(id::rsa_spki(unique.value(), &exponent)?), attributes: *object_attributes })
        }
        // Symmetric and keyed-hash objects expose no public key to compare. Their identity
        // remains the portable commitment together with the attested Name.
        Public::KeyedHash { object_attributes, .. } | Public::SymCipher { object_attributes, .. } => {
            Ok(Material { spki: None, attributes: *object_attributes })
        }
    }
}

/// Recomputes the Name of a public blob on the host, as `nameAlg ‖ H(TPMT_PUBLIC)` over the
/// blob's own marshaled bytes (the content after its size prefix). The result does not depend on
/// the TPM or on the way tss-esapi parses the blob.
///
/// # Errors
///
/// Returns `Conflict` when the blob is truncated (its size prefix points past its end), and
/// `Unsupported` for a `nameAlg` that is not SHA-256, SHA-384 or SHA-512.
#[expect(clippy::disallowed_methods, reason = "TPM2B_PUBLIC framing parser: truncated blobs are malformed")]
pub(crate) fn recompute_name(pub_blob: &[u8]) -> Result<Vec<u8>> {
    let (body, _) = tpm2b_split(pub_blob)
        .ok_or_else(|| KmError::Conflict(Reason::malformed("the TPM public blob is truncated")))?;
    tpmt_name(body)
}

/// Returns the Name of a marshaled `TPMT_PUBLIC`, `nameAlg ‖ H(TPMT_PUBLIC)`. Both
/// [`recompute_name`] and the credential's `name_of` use this one computation.
///
/// # Errors
///
/// Returns `Conflict` when the bytes are too short to name an algorithm, and `Unsupported` for
/// a `nameAlg` that is not SHA-256, SHA-384 or SHA-512.
#[expect(clippy::disallowed_methods, reason = "TPMT_PUBLIC parser: truncated headers are malformed")]
pub(crate) fn tpmt_name(tpmt: &[u8]) -> Result<Vec<u8>> {
    use sha2::Digest;
    let name_alg = u16::from_be_bytes(
        tpmt.get(2..4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| KmError::Conflict(Reason::malformed("a public area too short to name its nameAlg")))?,
    );
    let hash = match name_alg {
        TPM2_ALG_SHA256 => sha2::Sha256::digest(tpmt).to_vec(),
        TPM2_ALG_SHA384 => sha2::Sha384::digest(tpmt).to_vec(),
        TPM2_ALG_SHA512 => sha2::Sha512::digest(tpmt).to_vec(),
        a => return Err(KmError::Unsupported(format!("nameAlg 0x{a:04x} (supported: SHA-256/384/512)").into())),
    };
    let mut name = name_alg.to_be_bytes().to_vec();
    name.extend_from_slice(&hash);
    Ok(name)
}

/// Verifies a certify statement on the host. Checks statement kind, optional nonce, recomputed
/// Name against `pub_blob`, optional `TPM2_ReadPublic` agreement, AK signature, optional AK
/// qualified Name, and material cross-check against `spki`.
///
/// # Errors
///
/// Returns `Conflict` when the attestation, its nonce, its signer, its Names, or its material do
/// not match.
pub(crate) fn verify_statement(check: StatementCheck<'_>) -> Result<Certified> {
    let info = match check.attest.attested() {
        AttestInfo::Certify { info } => info,
        other => {
            return Err(KmError::Conflict(Reason::check(
                Check::AttestTpmStatement,
                format!("the attestation attests {other:?}, not a certify statement"),
            )));
        }
    };
    if check.attest.extra_data().value() != check.nonce {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmNonce,
            "the attestation names other qualifying data than this run's nonce",
        )));
    }
    let name = info.name().value().to_vec();
    let qualified_name = info.qualified_name().value().to_vec();
    if name != recompute_name(check.pub_blob)? {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            format!("the attested Name is not the Name of {}", check.blob_source),
        )));
    }
    if let Some((_, live_name, live_qn)) = check.live
        && (name != live_name.value() || qualified_name != live_qn.value())
    {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "the attested Names do not match the loaded object's",
        )));
    }
    verify_signature(check.signature, &check.ak_spki, check.attest_bytes)?;
    if let Some(ak_qn) = check.ak_qualified_name
        && check.attest.qualified_signer().value() != ak_qn
    {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmSigner,
            "the attestation was signed by another key than the AK",
        )));
    }
    let owned_public;
    let attested = if let Some(p) = check.public {
        p
    } else {
        owned_public = unmarshal_public(check.pub_blob)?;
        &owned_public
    };
    if let Some((live_public, _, _)) = check.live
        && live_public != attested
    {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "TPM2_ReadPublic answered another public area than the one the attested Name hashes",
        )));
    }
    let material = material_of(attested)?;
    cross_check(&material, check.spki)?;
    Ok(certified(name, qualified_name, check.ak_spki, &material))
}

/// Checks the material (docs/DESIGN.md §3.7): the attested public area must hold the same key that
/// the object's rfc7093m4 hashes, which is the value that verifies the identity on any other token.
/// A symmetric PKCS#11 object backed by an asymmetric TPM object (or the reverse) is a different
/// object.
///
/// # Errors
///
/// Returns `Conflict` when the attested material is a key other than `spki`, or a key of
/// another kind.
fn cross_check(material: &Material, spki: Option<&[u8]>) -> Result<()> {
    match (spki, &material.spki) {
        (Some(want), Some(attested)) if want != attested.as_slice() => Err(KmError::Conflict(Reason::check(
            Check::AttestTpmMaterial,
            format!(
                "the TPM attests the public key {}, but the object's material is {}",
                id::sri(attested),
                id::sri(want)
            ),
        ))),
        (Some(_), Some(_)) | (None, None) => Ok(()),
        (want, _) => Err(KmError::Conflict(Reason::check(
            Check::AttestTpmMaterial,
            format!(
                "the TPM object is {}, but the PKCS#11 object is {}",
                if material.spki.is_some() { "an asymmetric key" } else { "a symmetric object" },
                if want.is_some() { "an asymmetric key" } else { "a secret key" }
            ),
        ))),
    }
}

/// Returns what a certify run proved, from the Names that it attested and from the signed
/// attributes. The attributes are converted as the module derives its immutable attributes from
/// them (tpm2-pkcs11: `CKA_LOCAL` = sensitiveDataOrigin, `CKA_EXTRACTABLE` =
/// !(fixedTPM|fixedParent)).
#[must_use]
fn certified(name: Vec<u8>, qualified_name: Vec<u8>, ak_spki: Vec<u8>, material: &Material) -> Certified {
    let attributes = material.attributes;
    Certified {
        name,
        qualified_name,
        ak_spki,
        local: attributes.sensitive_data_origin(),
        extractable: !(attributes.fixed_tpm() || attributes.fixed_parent()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::esys;
    use super::*;
    use tss_esapi::attributes::ObjectAttributesBuilder;
    use tss_esapi::structures::{EccParameter, EccSignature, PublicKeyRsa, RsaSignature};

    /// The Name is the `nameAlg` followed by the digest of the public area with that algorithm,
    /// for each hash that tpm2-pkcs11 may use. Any other algorithm and a truncated blob are
    /// refused.
    #[test]
    fn names_are_recomputed_by_their_name_alg() {
        use tss_esapi::constants::tss::{TPM2_ALG_NULL, TPM2_ALG_SHA256, TPM2_ALG_SHA384, TPM2_ALG_SHA512};
        let with_alg = |alg: u16| {
            let mut blob = esys::tests::pub_blob();
            blob[4..6].copy_from_slice(&alg.to_be_bytes());
            recompute_name(&blob)
        };
        for (alg, len) in [(TPM2_ALG_SHA256, 32), (TPM2_ALG_SHA384, 48), (TPM2_ALG_SHA512, 64)] {
            let name = with_alg(alg).unwrap();
            assert_eq!((&name[..2], name.len()), (&alg.to_be_bytes()[..], 2 + len), "{alg:#06x}");
        }
        assert!(matches!(with_alg(TPM2_ALG_NULL), Err(KmError::Unsupported(_))));
        assert!(matches!(with_alg(0x0004), Err(KmError::Unsupported(m)) if m.contains("0x0004")));
        assert!(matches!(recompute_name(&esys::tests::pub_blob()[..40]), Err(KmError::Conflict(_))));
    }

    /// The host checks the AK's signature. Each of these is refused: an ECDSA signature that does
    /// not verify, a signature that is too long for P-256, an AK that is not an EC key, and a
    /// signature of another scheme.
    #[test]
    fn attestation_signatures_are_verified_on_the_host() {
        let ak = material_of(&unmarshal_public(&esys::tests::pub_blob()).unwrap()).unwrap().spki.unwrap();
        let ecdsa = |r: Vec<u8>, s: Vec<u8>| {
            Signature::EcDsa(
                EccSignature::create(
                    HashingAlgorithm::Sha256,
                    EccParameter::try_from(r).unwrap(),
                    EccParameter::try_from(s).unwrap(),
                )
                .unwrap(),
            )
        };
        let forged = verify_signature(&ecdsa(vec![1; 32], vec![1; 32]), &ak, b"attest");
        assert!(matches!(forged, Err(KmError::Conflict(m)) if m.contains("does not verify")));
        let long = verify_signature(&ecdsa(vec![1; 33], vec![1; 32]), &ak, b"attest");
        assert!(matches!(long, Err(KmError::Conflict(m)) if m.contains("33-byte component")));
        let rsa_ak = id::rsa_spki(&[0xc5; 256], &[1, 0, 1]).unwrap();
        let not_ec = verify_signature(&ecdsa(vec![1; 32], vec![1; 32]), &rsa_ak, b"attest");
        assert!(matches!(not_ec, Err(KmError::Conflict(m)) if m.contains("not an ECDSA key")));
        // ECDSA over a hash other than the AK's SHA-256 gets an error that names the hash, not
        // only "does not verify".
        let sha384 = Signature::EcDsa(
            EccSignature::create(
                HashingAlgorithm::Sha384,
                EccParameter::try_from(vec![1; 32]).unwrap(),
                EccParameter::try_from(vec![1; 32]).unwrap(),
            )
            .unwrap(),
        );
        let other_hash = verify_signature(&sha384, &ak, b"attest");
        assert!(
            matches!(&other_hash, Err(KmError::Unsupported(m)) if m.contains("Sha384") && m.contains("not ECDSA-SHA256")),
            "{:?}",
            other_hash.err()
        );
        let rsa_sig = RsaSignature::create(HashingAlgorithm::Sha256, PublicKeyRsa::try_from(vec![1; 256]).unwrap());
        let other = verify_signature(&Signature::RsaSsa(rsa_sig.unwrap()), &ak, b"attest");
        assert!(matches!(other, Err(KmError::Unsupported(m)) if m.contains("not ECDSA-SHA256")));
    }

    /// The module derives `CKA_EXTRACTABLE` as neither fixedTPM nor fixedParent, and `CKA_LOCAL`
    /// as sensitiveDataOrigin. A key with either fixed attribute is not extractable.
    #[test]
    fn certified_attributes_are_the_modules() {
        for (fixed_tpm, fixed_parent, origin, extractable) in [
            (true, true, true, false),
            (true, false, false, false),
            (false, true, true, false),
            (false, false, false, true),
        ] {
            let attributes = ObjectAttributesBuilder::new()
                .with_fixed_tpm(fixed_tpm)
                .with_fixed_parent(fixed_parent)
                .with_sensitive_data_origin(origin)
                .build()
                .unwrap();
            let c = certified(vec![1], vec![2], vec![3], &Material { spki: None, attributes });
            assert_eq!((c.local, c.extractable), (origin, extractable), "{attributes:?}");
        }
    }
}
