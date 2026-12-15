//! The `tpm-certify` attestation through the vendor mechanisms of tpm2-pkcs11
//! (`src/tpm2-pkcs11-vendor.h` of a module that has `CKM_TPM2_CERTIFY`). The module runs
//! `TPM2_Certify` for the object, so cakeys opens neither the module's sqlite store nor the
//! token's wrapping key, and needs no TPM handle for the object. This module checks the
//! statement against the object's public area and the signer's public key. How much of the
//! statement the TPM guarantees, as opposed to the module, depends on the signer.
//!
//! There are two kinds of signer. A persistent Attestation Key that the caller owns
//! (`akHandle`, the default) is named by its TPM handle (`CKM_TPM2_CERTIFY`). cakeys reaches the
//! TPM to provision and read that key, so the signer is the TPM's key, and the root that a lock
//! pinned stays the same. A token object (`akLabel`, with `CKM_TPM2_AK_PAIR_GEN` and
//! `CKM_TPM2_CERTIFY_OBJECT`) needs no TCTI at all, but it is a different key: it has a
//! different root, and only the module reports its public area and attributes (`check_ak`
//! detects a mislabeled key, but not a module that reports false values). Every run with such a
//! key prints a warning about this: the module is trusted more than on the store path.

use super::{Tpm2Options, esys};
use cakeys_core::{Check, KmError, Reason, Result};
use cakeys_pkcs11::provider::AttestCtx;
use cakeys_pkcs11::token::rv_of;
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use std::ffi::c_ulong;
use tss_esapi::structures::{Attest, AttestInfo, Public, Signature};
use tss_esapi::traits::{Marshall, UnMarshall};

/// The base of the module's vendor range, `CKA_VENDOR_DEFINED | 0x0F000000`, to which each
/// number `n` is added. The same range is used for attributes and mechanisms.
const VENDOR: c_ulong = 0x8F00_0000;
/// The object's TPM public area, a `TPM2B_PUBLIC`.
const CKA_TPM2_PUB_BLOB: c_ulong = VENDOR | 2;
/// `TPM2_Certify` with a persistent TPM key as the signer.
const CKM_TPM2_CERTIFY: c_ulong = VENDOR | 1;
/// Generates an attestation key as an object of the token (`C_GenerateKeyPair`).
const CKM_TPM2_AK_PAIR_GEN: c_ulong = VENDOR | 2;
/// `TPM2_Certify` with an attestation key of the token as the signer.
const CKM_TPM2_CERTIFY_OBJECT: c_ulong = VENDOR | 3;

/// The parameter of both certify mechanisms. `CK_TPM2_CERTIFY_PARAMS` (the signer's persistent
/// TPM handle) and `CK_TPM2_CERTIFY_OBJECT_PARAMS` (the signer's object handle) are each one
/// `CK_ULONG`.
#[repr(C)]
struct Signer(c_ulong);

/// The DER of the curve OID of NIST P-256, as `CKA_EC_PARAMS`. This is the only curve that
/// `esys::verify_signature` verifies (ECDSA-SHA256).
const P256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

fn mechanism_type(n: c_ulong) -> Result<MechanismType> {
    MechanismType::new_vendor_defined(n).map_err(|e| KmError::Unavailable(format!("mechanism {n:#x}: {e}").into()))
}

/// Returns whether the module has the vendor mechanism `n`. The check calls
/// `C_GetMechanismInfo` for the mechanism (through the context's `has_mechanism`) and does not
/// read the list that `C_GetMechanismList` returns.
fn lists(ctx: &AttestCtx<'_>, n: c_ulong) -> bool {
    mechanism_type(n).is_ok_and(|m| (ctx.has_mechanism)(m))
}

/// Whether the module attests, and how.
pub(crate) enum Route {
    /// Attestation through the module's vendor mechanisms (this file).
    Module,
    /// The module has no vendor mechanisms, so attestation uses its sqlite store and the TPM
    /// (`esys`).
    Store,
}

/// Returns the way to attest through this module: its vendor mechanisms when it lists them, and
/// otherwise the store. For a module that lists the mechanisms, cakeys never bypasses them: a
/// failure of the module is an error, not a reason to open the store.
///
/// # Errors
///
/// Returns `Unsupported` for `akLabel` on a module without the token-key mechanisms, because a
/// persistent signer cannot be a token object, so there is no other way to do what was asked.
pub(crate) fn route(ctx: &AttestCtx<'_>, opts: &Tpm2Options) -> Result<Route> {
    if opts.ak_label.is_some() {
        return if lists(ctx, CKM_TPM2_AK_PAIR_GEN) && lists(ctx, CKM_TPM2_CERTIFY_OBJECT) {
            Ok(Route::Module)
        } else {
            Err(KmError::Unsupported(
                format!(
                    "tokens.{}.options.akLabel needs a tpm2-pkcs11 that lists CKM_TPM2_AK_PAIR_GEN and \
                     CKM_TPM2_CERTIFY_OBJECT; this module ({}) does not",
                    ctx.token_name, ctx.module_version
                )
                .into(),
            ))
        };
    }
    Ok(if lists(ctx, CKM_TPM2_CERTIFY) { Route::Module } else { Route::Store })
}

/// The module's statement, parsed: the attested bytes (what the signature covers) and the
/// signature.
#[derive(Debug)]
pub(crate) struct Output {
    /// The `TPMS_ATTEST` the TPM signed, as the module returned it.
    pub attest_bytes: Vec<u8>,
    /// The same `TPMS_ATTEST`, parsed.
    pub attest: Attest,
    /// The signature over `attest_bytes`.
    pub signature: Signature,
}

/// Parses what `CKM_TPM2_CERTIFY` returns: a `TPM2B_ATTEST` followed by a `TPMT_SIGNATURE`, each
/// as the TPM marshals it, with nothing after them.
///
/// # Errors
///
/// Returns `Conflict` for any other input: truncated input, another magic value, a trailing
/// byte, or a structure that does not marshal back to the bytes that it was read from.
#[expect(
    clippy::disallowed_methods,
    reason = "parser of CKM_TPM2_CERTIFY output: what does not unmarshal is malformed"
)]
pub(crate) fn parse_output(bytes: &[u8]) -> Result<Output> {
    let bad = |why: &str| KmError::Conflict(Reason::malformed(format!("the module's certify output {why}")));
    let size = usize::from(u16::from_be_bytes(*bytes.first_chunk::<2>().ok_or_else(|| bad("is empty"))?));
    let attest_bytes = bytes.get(2..2 + size).ok_or_else(|| bad("is cut short in the attestation"))?;
    let rest = &bytes[2 + size..];
    // `Attest` checks the TPM2_GENERATED magic. Neither parser rejects trailing bytes, so each
    // structure must marshal back to exactly the bytes that it was read from.
    let attest = Attest::unmarshall(attest_bytes).map_err(|e| bad(&format!("has no attestation: {e}")))?;
    if attest.marshall().ok().as_deref() != Some(attest_bytes) {
        return Err(bad("has an attestation that is not canonical"));
    }
    let signature = Signature::unmarshall(rest).map_err(|e| bad(&format!("has no signature: {e}")))?;
    if signature.marshall().ok().as_deref() != Some(rest) {
        return Err(bad("has a signature that is not canonical, or bytes after it"));
    }
    Ok(Output { attest_bytes: attest_bytes.to_vec(), attest, signature })
}

/// Returns the `CKA_TPM2_PUB_BLOB` of `object`.
fn pub_blob(ctx: &AttestCtx<'_>, object: ObjectHandle) -> Result<Vec<u8>> {
    let attr = AttributeType::VendorDefined(CKA_TPM2_PUB_BLOB);
    let got = ctx.session.get_attributes(object, &[attr]).map_err(|e| {
        KmError::Unavailable(
            format!("C_GetAttributeValue (CKA_TPM2_PUB_BLOB): {e} (the module needs the user login)").into(),
        )
        .with_rv(rv_of(&e))
    })?;
    match got.into_iter().next() {
        Some(Attribute::VendorDefined((_, blob))) if !blob.is_empty() => Ok(blob),
        _ => Err(KmError::Unavailable("the object exposes no CKA_TPM2_PUB_BLOB".into())),
    }
}

/// The signer of the statement: its public key, against which the signature is checked, and,
/// when it is a key that the host also reads from the TPM, the qualified Name by which the
/// statement names it.
struct Statement {
    spki: Vec<u8>,
    qualified: Option<Vec<u8>>,
}

/// Runs the whole attestation through the module: it reads the object's public area, has the
/// module run `TPM2_Certify` over a new nonce, and checks what came back. The host's checks are
/// the same as on the store path, except for the live `TPM2_ReadPublic` of the loaded object,
/// because only the module has loaded the object. Instead, the Name is checked against the
/// public area that the module reports, which the signature covers, and that public area is
/// checked against the object's own material.
///
/// # Errors
///
/// Returns `Unavailable` without the token's user PIN, when the module refuses, or when a
/// request to the TPM fails. Returns `Conflict` when the statement or the signer is not what it
/// must be.
pub(crate) fn certify(ctx: &AttestCtx<'_>, opts: &Tpm2Options) -> Result<esys::Certified> {
    if ctx.pin.is_none() {
        return Err(KmError::Unavailable(
            "attesting through the module needs the token's user PIN (pinFile/pinEnv)".into(),
        ));
    }
    let blob = pub_blob(ctx, ctx.key)?;
    let public = esys::unmarshal_public(&blob)?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| KmError::Unavailable(format!("OS RNG: {e}").into()))?;

    let (signer, raw) = if let Some(label) = &opts.ak_label {
        let (ak, spki) = token_ak(ctx, label)?;
        let raw = sign(ctx, CKM_TPM2_CERTIFY_OBJECT, &Signer(ak.handle()), &nonce)?;
        (Statement { spki, qualified: None }, raw)
    } else {
        let handle = opts.ak_handle(ctx.token_name)?;
        let (spki, qualified) = {
            let mut tpm = esys::context(&super::tcti(ctx, opts)?)?;
            let (_, public, qualified) = esys::attestation_key(&mut tpm, handle, ctx.provision)?;
            let spki = esys::material_of(&public)?.spki.ok_or_else(|| {
                KmError::Conflict(Reason::check(Check::AttestTpmAk, "the Attestation Key exposes no public key"))
            })?;
            (spki, qualified.value().to_vec())
        };
        let raw = sign(ctx, CKM_TPM2_CERTIFY, &Signer(c_ulong::from(handle)), &nonce)?;
        (Statement { spki, qualified: Some(qualified) }, raw)
    };
    check_statement(&parse_output(&raw)?, &nonce, (&blob, &public), signer, ctx.spki)
}

/// Checks the certify statement that the module returned (`out`) and needs no session, so a unit
/// test can call it. The statement must be a certify statement over this run's `nonce` and over
/// the Name of the public area that the module reports for the object (`blob`, parsed as
/// `public`), and `signer`'s key must have signed it. When the host read the signer from the TPM
/// (`signer.qualified` is set), the statement must name that qualified Name as its signer, and the
/// material in the public area must be the object's key (`spki`).
///
/// # Errors
///
/// Returns `Conflict` when the statement, its signer, its Name or the material is not what it
/// must be.
fn check_statement(
    out: &Output,
    nonce: &[u8],
    (blob, public): (&[u8], &Public),
    signer: Statement,
    spki: Option<&[u8]>,
) -> Result<esys::Certified> {
    let info = match out.attest.attested() {
        AttestInfo::Certify { info } => info,
        other => {
            return Err(KmError::Conflict(Reason::check(
                Check::AttestTpmStatement,
                format!("the attestation attests {other:?}, not a certify statement"),
            )));
        }
    };
    if out.attest.extra_data().value() != nonce {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmNonce,
            "the attestation names other qualifying data than this run's nonce",
        )));
    }
    let name = info.name().value().to_vec();
    if name != esys::recompute_name(blob)? {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "the attested Name is not the Name of the public area the module reports for the object",
        )));
    }
    esys::verify_signature(&out.signature, &signer.spki, &out.attest_bytes)?;
    if let Some(qualified) = &signer.qualified
        && out.attest.qualified_signer().value() != qualified.as_slice()
    {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmSigner,
            "the attestation was signed by another key than the AK",
        )));
    }
    let material = esys::material_of(public)?;
    esys::cross_check(&material, spki)?;
    Ok(esys::certified(name, info.qualified_name().value().to_vec(), signer.spki, &material))
}

/// Runs `C_SignInit` and `C_Sign` on the object to attest with `mechanism`, and returns the
/// statement and its signature.
fn sign(ctx: &AttestCtx<'_>, mechanism: c_ulong, signer: &Signer, nonce: &[u8]) -> Result<Vec<u8>> {
    let mech = Mechanism::VendorDefined(VendorDefinedMechanism::new(mechanism_type(mechanism)?, Some(signer)));
    ctx.session.sign(&mech, ctx.key, nonce).map_err(|e| {
        KmError::Unavailable(format!("C_Sign (CKM_TPM2_CERTIFY, mechanism {mechanism:#x}): {e}").into())
            .with_rv(rv_of(&e))
    })
}

/// Returns the object handle and the public key of the token's Attestation Key with the label
/// `label`. The key is found, or `lock` makes it (`provision`), and it is checked to be a key
/// that cannot sign a forged statement: a restricted, fixed signing key.
fn token_ak(ctx: &AttestCtx<'_>, label: &str) -> Result<(ObjectHandle, Vec<u8>)> {
    let find = || {
        ctx.session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::KeyType(KeyType::EC),
                Attribute::Label(label.as_bytes().to_vec()),
            ])
            .map_err(|e| {
                KmError::Unavailable(format!("C_FindObjects (the Attestation Key {label:?}): {e}").into())
                    .with_rv(rv_of(&e))
            })
    };
    let ak = match find()?.as_slice() {
        [one] => *one,
        [] if ctx.provision => {
            let mech = Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
                mechanism_type(CKM_TPM2_AK_PAIR_GEN)?,
                None,
            ));
            let public = [
                Attribute::Token(true),
                Attribute::EcParams(P256.to_vec()),
                Attribute::Label(label.as_bytes().to_vec()),
            ];
            let private =
                [Attribute::Token(true), Attribute::Private(true), Attribute::Label(label.as_bytes().to_vec())];
            ctx.session.generate_key_pair(&mech, &public, &private).map_err(|e| {
                KmError::Unavailable(format!("making the Attestation Key {label:?} (CKM_TPM2_AK_PAIR_GEN): {e}").into())
                    .with_rv(rv_of(&e))
            })?;
            match find()?.as_slice() {
                [one] => *one,
                found => {
                    return Err(KmError::Unavailable(
                        format!("the Attestation Key {label:?} just made is not found ({} objects)", found.len())
                            .into(),
                    ));
                }
            }
        }
        [] => {
            return Err(KmError::Unavailable(
                format!("no Attestation Key labelled {label:?} on this token; `lock` makes it").into(),
            ));
        }
        many => {
            return Err(KmError::Conflict(Reason::check(
                Check::AttestTpmAk,
                format!("{} private keys are labelled {label:?}: the Attestation Key must be one", many.len()),
            )));
        }
    };
    let public = esys::unmarshal_public(&pub_blob(ctx, ak)?)?;
    check_ak(&public, label)?;
    let spki = esys::material_of(&public)?.spki.ok_or_else(|| {
        KmError::Conflict(Reason::check(Check::AttestTpmAk, "the Attestation Key exposes no public key"))
    })?;
    Ok((ak, spki))
}

/// Checks that `public` is an Attestation Key as the module makes one, as far as the host can
/// read it from the public area: ECDSA over NIST P-256 with SHA-256, restricted (it signs only
/// what the TPM itself generates), and fixed to the TPM and to its parent. Any other key could
/// sign a forged statement, and a lock would pin that key on first use.
fn check_ak(public: &Public, label: &str) -> Result<()> {
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::structures::{EccScheme, HashScheme};
    let ok = match public {
        Public::Ecc { object_attributes: a, parameters, .. } => {
            parameters.ecc_curve() == EccCurve::NistP256
                && parameters.ecc_scheme() == EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256))
                && a.restricted()
                && a.sign_encrypt()
                && !a.decrypt()
                && a.fixed_tpm()
                && a.fixed_parent()
        }
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(KmError::Conflict(Reason::check(
        Check::AttestTpmAk,
        format!(
            "the key labelled {label:?} is not a cakeys Attestation Key (a restricted P-256 ECDSA-SHA256 \
             signing key, fixedTPM and fixedParent): an unrestricted key could sign forged attestations; \
             rename it or set tokens.<t>.options.akLabel to another"
        ),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tpm2b(bytes: &[u8]) -> Vec<u8> {
        let mut v = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(bytes);
        v
    }

    /// Returns a certify statement as the TPM marshals it (`TPMS_ATTEST`) for `nonce`, and an
    /// ECDSA `TPMT_SIGNATURE` over P-256. Together they are what `CKM_TPM2_CERTIFY` returns,
    /// built without a TPM.
    fn statement(nonce: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let name = [&[0x00, 0x0b][..], &[7; 32]].concat();
        let mut attest = vec![0xff, b'T', b'C', b'G', 0x80, 0x17];
        attest.extend(tpm2b(&[&[0x00, 0x0b][..], &[1; 32]].concat()));
        attest.extend(tpm2b(nonce));
        attest.extend([0u8; 8]); // clock
        attest.extend([0u8; 4]); // resetCount
        attest.extend([0u8; 4]); // restartCount
        attest.push(1); // safe
        attest.extend([0u8; 8]); // firmwareVersion
        attest.extend(tpm2b(&name));
        attest.extend(tpm2b(&name));
        let mut signature = vec![0x00, 0x18, 0x00, 0x0b];
        signature.extend(tpm2b(&[0x11; 32]));
        signature.extend(tpm2b(&[0x22; 32]));
        (attest, signature)
    }

    fn output(attest: &[u8], signature: &[u8]) -> Vec<u8> {
        [tpm2b(attest), signature.to_vec()].concat()
    }

    /// `TPM2B_ATTEST ‖ TPMT_SIGNATURE` is parsed into the statement and its signature, and any
    /// input that is not exactly that is refused, because the module is not trusted to frame
    /// the TPM's bytes.
    #[test]
    fn the_modules_output_is_read_exactly_or_refused() {
        let (attest, signature) = statement(b"nonce");
        let out = parse_output(&output(&attest, &signature)).unwrap();
        assert_eq!(out.attest_bytes, attest);
        assert_eq!(out.attest.extra_data().value(), b"nonce");
        assert!(matches!(out.signature, Signature::EcDsa(_)));

        let refused = |bytes: &[u8], why: &str| {
            let e = parse_output(bytes).unwrap_err();
            assert!(matches!(&e, KmError::Conflict(m) if m.contains(why)), "{why}: {e}");
        };
        refused(&[], "is empty");
        refused(&output(&attest, &signature)[..30], "cut short");
        refused(&[output(&attest, &signature), vec![0]].concat(), "bytes after it");
        refused(&output(&attest, &signature[..signature.len() - 1]), "has no signature");
        // The attestation's own framing: a byte after the attestation inside the TPM2B, and
        // another magic value.
        refused(&output(&[attest.clone(), vec![0]].concat(), &signature), "not canonical");
        let mut magic = attest;
        magic[0] = 0;
        refused(&output(&magic, &signature), "has no attestation");
    }

    /// This test calls `check_statement` with a correct statement and with statements that each
    /// differ from it in one field. The correct statement is accepted both when the host knows the
    /// AK's qualified Name and when it does not (a token AK). Each other statement must be
    /// refused: one that names another qualified signer although the AK's key signed it, one that
    /// another key signed, one with another nonce, one over another object's Name, and one whose
    /// material is not the object's key. The check is apart from `certify`, so it runs without a
    /// session.
    #[test]
    fn check_statement_refuses_a_statement_with_a_wrong_field() {
        use super::super::esys::tests::{blob_of, certify_statement};
        use p256::ecdsa::SigningKey;
        let key_of = |k: u8| SigningKey::from_slice(&[k; 32]).unwrap();
        let (ak, other, key) = (key_of(1), key_of(4), key_of(2));
        let blob = blob_of(&key);
        let public = esys::unmarshal_public(&blob).unwrap();
        let spki_of = |b: &[u8]| esys::material_of(&esys::unmarshal_public(b).unwrap()).unwrap().spki.unwrap();
        let (ak_spki, key_spki) = (spki_of(&blob_of(&ak)), spki_of(&blob));
        let (ak_qn, other_qn) = (vec![0x0b; 34], vec![0x0d; 34]);
        let (name, other_name) =
            (esys::recompute_name(&blob).unwrap(), esys::recompute_name(&blob_of(&other)).unwrap());
        // The closure builds a statement and checks it. Its arguments are the key that signs the
        // statement, the qualified signer Name written in the statement, the certified Name, the
        // nonce, the object's SPKI, and the AK's qualified Name if the host knows it.
        let check = |signer: &SigningKey,
                     signed_qn: &[u8],
                     name: &[u8],
                     nonce: [u8; 32],
                     spki: &[u8],
                     known: Option<&Vec<u8>>| {
            let (attest, signature) = certify_statement(signer, signed_qn, name, &[0x0c; 34]);
            let out = Output { attest_bytes: esys::attest_bytes(&attest).unwrap(), attest, signature };
            let signer = Statement { spki: ak_spki.clone(), qualified: known.cloned() };
            check_statement(&out, &nonce, (&blob, &public), signer, Some(spki))
        };
        // The helper `certify_statement` always writes this nonce into the extraData field.
        let nonce = [5; 32];
        let honest = check(&ak, &ak_qn, &name, nonce, &key_spki, Some(&ak_qn)).unwrap();
        assert_eq!((honest.name, honest.ak_spki), (name.clone(), ak_spki.clone()));
        check(&ak, &other_qn, &name, nonce, &key_spki, None).unwrap();
        for (what, run, why) in [
            (
                "another qualified signer",
                check(&ak, &other_qn, &name, nonce, &key_spki, Some(&ak_qn)),
                "signed by another key than the AK",
            ),
            (
                "another key's signature",
                check(&other, &ak_qn, &name, nonce, &key_spki, Some(&ak_qn)),
                "does not verify against the pinned AK",
            ),
            (
                "another nonce",
                check(&ak, &ak_qn, &name, [6; 32], &key_spki, Some(&ak_qn)),
                "other qualifying data than this run's nonce",
            ),
            (
                "another object's Name",
                check(&ak, &ak_qn, &other_name, nonce, &key_spki, Some(&ak_qn)),
                "not the Name of the public area",
            ),
            ("another material", check(&ak, &ak_qn, &name, nonce, &ak_spki, Some(&ak_qn)), "attests the public key"),
        ] {
            assert!(
                matches!(&run, Err(KmError::Conflict(m)) if m.contains(why)),
                "the statement with {what} was not refused as expected: {:?}",
                run.map(|c| c.name)
            );
        }
    }

    /// A token AK passes only as the module makes it: a restricted P-256 ECDSA-SHA256 signing key,
    /// fixedTPM and fixedParent, that cannot decrypt. A key that differs in any one of these, or
    /// that is not ECC, is refused (13) with its label named.
    #[test]
    fn check_ak_refuses_every_key_but_the_modules_ak() {
        use tss_esapi::attributes::ObjectAttributesBuilder;
        use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm, RsaSchemeAlgorithm};
        use tss_esapi::interface_types::ecc::EccCurve;
        use tss_esapi::interface_types::key_bits::RsaKeyBits;
        use tss_esapi::structures::{
            EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, PublicBuilder, PublicEccParametersBuilder,
            PublicKeyRsa, PublicRsaParametersBuilder, RsaExponent, RsaScheme,
        };
        // The attributes of the module's AK, with the changes that `edit` makes.
        let attrs = |edit: &dyn Fn(ObjectAttributesBuilder) -> ObjectAttributesBuilder| {
            let good = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_sensitive_data_origin(true)
                .with_user_with_auth(true)
                .with_sign_encrypt(true)
                .with_decrypt(false)
                .with_restricted(true);
            edit(good).build().unwrap()
        };
        let ecc = |curve, hash, edit: &dyn Fn(ObjectAttributesBuilder) -> ObjectAttributesBuilder| {
            let params = PublicEccParametersBuilder::new()
                .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(hash)))
                .with_curve(curve)
                .with_is_signing_key(true)
                .with_is_decryption_key(false)
                .with_restricted(true)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                .build()
                .unwrap();
            PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::Ecc)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(attrs(edit))
                .with_ecc_parameters(params)
                .with_ecc_unique_identifier(EccPoint::default())
                .build()
                .unwrap()
        };
        let same = |b: ObjectAttributesBuilder| b;
        let (p256, sha256) = (EccCurve::NistP256, HashingAlgorithm::Sha256);
        check_ak(&ecc(p256, sha256, &same), "ak").unwrap();
        let rsa = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Rsa)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs(&same))
            .with_rsa_parameters(
                PublicRsaParametersBuilder::new_unrestricted_signing_key(
                    RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(sha256)).unwrap(),
                    RsaKeyBits::Rsa2048,
                    RsaExponent::default(),
                )
                .build()
                .unwrap(),
            )
            .with_rsa_unique_identifier(PublicKeyRsa::default())
            .build()
            .unwrap();
        for (what, public) in [
            ("P-384", ecc(EccCurve::NistP384, sha256, &same)),
            ("ECDSA-SHA384", ecc(p256, HashingAlgorithm::Sha384, &same)),
            ("unrestricted", ecc(p256, sha256, &|b| b.with_restricted(false))),
            ("not signing", ecc(p256, sha256, &|b| b.with_sign_encrypt(false))),
            ("decrypting", ecc(p256, sha256, &|b| b.with_decrypt(true))),
            ("not fixedTPM", ecc(p256, sha256, &|b| b.with_fixed_tpm(false))),
            ("not fixedParent", ecc(p256, sha256, &|b| b.with_fixed_parent(false))),
            ("RSA", rsa),
        ] {
            let e = check_ak(&public, "ak").unwrap_err();
            assert!(
                matches!(&e, KmError::Conflict(m) if m.contains("the key labelled \"ak\" is not a cakeys Attestation Key")),
                "{what}: {e}"
            );
        }
    }

    /// The vendor numbers match the module's numbers (`src/tpm2-pkcs11-vendor.h`):
    /// `CKA_VENDOR_DEFINED`, combined with the module's `0x0F000000` range and then with `n`.
    #[test]
    fn the_vendor_numbers_are_the_modules() {
        assert_eq!(CKM_TPM2_CERTIFY, 0x8F00_0001);
        assert_eq!(CKM_TPM2_AK_PAIR_GEN, 0x8F00_0002);
        assert_eq!(CKM_TPM2_CERTIFY_OBJECT, 0x8F00_0003);
        assert_eq!(CKA_TPM2_PUB_BLOB, 0x8F00_0002);
        assert_eq!(std::mem::size_of::<Signer>(), std::mem::size_of::<c_ulong>());
    }

    /// The route follows the vendor mechanisms that the module answers `C_GetMechanismInfo` for:
    /// `akLabel` needs both token-key mechanisms (15 with one or none), and `akHandle` takes the
    /// module's certify when it has `CKM_TPM2_CERTIFY` and the store otherwise.
    #[test]
    fn swtpm_the_route_needs_every_mechanism_it_uses() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_the_route_needs_every_mechanism_it_uses", false) else {
            return;
        };
        let session = tpm.module("CAKEYS_TPM_MODULE").session();
        let (key, spki) = tpm.p256(&session, "route");
        let object = super::super::swtpm::p256_object();
        let route_with = |options: &str, listed: &[c_ulong]| {
            let cfg = super::super::swtpm::token(options);
            let has = |m: MechanismType| listed.iter().any(|n| mechanism_type(*n).unwrap() == m);
            let ctx = super::super::swtpm::ctx(&session, &cfg, &object, &has, (key, &spki), false);
            route(&ctx, &Tpm2Options::of("tpm", &cfg.options).unwrap())
        };
        let token_key = [CKM_TPM2_AK_PAIR_GEN, CKM_TPM2_CERTIFY_OBJECT];
        assert!(matches!(route_with("akLabel = \"ak\"", &token_key), Ok(Route::Module)));
        for listed in [&[CKM_TPM2_AK_PAIR_GEN][..], &[CKM_TPM2_CERTIFY_OBJECT], &[CKM_TPM2_CERTIFY], &[]] {
            let e = route_with("akLabel = \"ak\"", listed).err().unwrap();
            assert!(matches!(&e, KmError::Unsupported(m) if m.contains("akLabel needs")), "{listed:?}: {e}");
        }
        assert!(matches!(route_with("", &[CKM_TPM2_CERTIFY]), Ok(Route::Module)));
        assert!(matches!(route_with("", &token_key), Ok(Route::Store)));
        assert!(matches!(route_with("", &[]), Ok(Route::Store)));
    }

    /// On the software TPM, the vendor module certifies a key it generated with a persistent AK
    /// (`akHandle`), and with an AK that is an object of the token (`akLabel`). Only `lock`
    /// (`provision`) makes the token's AK: a read without one is unavailable, and a read after
    /// `lock` finds it. Only the token's AK has the caveat that the module vouches for it.
    #[test]
    fn swtpm_the_module_certifies_a_key() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_the_module_certifies_a_key", true) else { return };
        let module = tpm.module("CAKEYS_TPM_VENDOR_MODULE");
        let session = module.session();
        let (key, spki) = tpm.p256(&session, "vendor-certified");
        let object = super::super::swtpm::p256_object();
        let has = |m| module.has(m);
        let attest = |options: &str, provision: bool| {
            let cfg = super::super::swtpm::token(options);
            super::super::attest(&super::super::swtpm::ctx(&session, &cfg, &object, &has, (key, &spki), provision))
        };
        let handle = attest("akHandle = \"0x81000022\"", true).unwrap();
        assert_eq!(handle.caveat, None);
        let read = attest("akHandle = \"0x81000022\"", false).unwrap();
        assert_eq!((read.id, read.root), (handle.id.clone(), handle.root.clone()));
        let e = attest("akLabel = \"vendor-ak\"", false).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("no Attestation Key labelled")), "{e}");
        let token = attest("akLabel = \"vendor-ak\"", true).unwrap();
        assert!(token.caveat.is_some_and(|c| c.contains("only the module vouches for")));
        assert_eq!(token.id, handle.id, "one key, one Name");
        assert_ne!(token.root, handle.root, "another AK");
        assert_eq!(attest("akLabel = \"vendor-ak\"", false).unwrap().root, token.root);
    }

    /// A `CKA_TPM2_PUB_BLOB` that the module reports empty is no public area: the object exposes
    /// none (16), and no empty blob is parsed.
    #[test]
    fn swtpm_an_empty_pub_blob_is_none() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_an_empty_pub_blob_is_none", true) else { return };
        let module = tpm.module("CAKEYS_TPM_VENDOR_MODULE");
        let session = module.session();
        let data = session
            .create_object(&[
                Attribute::Class(ObjectClass::DATA),
                Attribute::Token(false),
                Attribute::Label(b"empty-blob".to_vec()),
                Attribute::Value(b"data".to_vec()),
                Attribute::VendorDefined((AttributeType::VendorDefined(CKA_TPM2_PUB_BLOB), Vec::new())),
            ])
            .unwrap();
        let cfg = super::super::swtpm::token("");
        let object = super::super::swtpm::p256_object();
        let has = |m| module.has(m);
        let e =
            pub_blob(&super::super::swtpm::ctx(&session, &cfg, &object, &has, (data, b""), false), data).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("exposes no CKA_TPM2_PUB_BLOB")), "{e}");
    }
}
