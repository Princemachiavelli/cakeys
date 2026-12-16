//! Endorsement key discovery, salted HMAC sessions, and `TPM2_ActivateCredential` (docs/DESIGN.md
//! §3.7). Used by `esys` to bind the Attestation Key to the TPM whose EK certificate verified.

use cakeys_core::{Check, KmError, Reason, Result, id};
use tss_esapi::Context;
use tss_esapi::abstraction::{AsymmetricAlgorithmSelection, ek};
use tss_esapi::attributes::SessionAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{AuthHandle, KeyHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{Digest, EncryptedSecret, IdObject, Nonce, Public, SymmetricDefinition};
use tss_esapi::traits::Marshall as _;
use zeroize::Zeroizing;

use super::credential;
use super::verify::material_of;

/// Returns every EK certificate that the TPM keeps in NV (TCG EK Credential Profile §2.2.1.4):
/// the P-256 certificate at 0x01c0000a and the RSA-2048 certificate at 0x01c00002, in that order.
/// Returns an empty list when neither index is defined. The function only reads: cakeys never
/// defines or writes an NV index.
///
/// # Errors
///
/// Returns `Unavailable` when the TPM cannot be queried or an index that exists cannot be read.
pub(crate) fn nv_ek_certificates(ctx: &mut Context) -> Result<Vec<Vec<u8>>> {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    let mut certs = Vec::new();
    for (alg, index) in [
        (AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256), "0x01c0000a"),
        (AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048), "0x01c00002"),
    ] {
        match ek::retrieve_ek_pubcert(ctx, alg) {
            Ok(der) => certs.push(der),
            Err(tss_esapi::Error::Tss2Error(rc)) if rc.kind() == Some(Tss2ResponseCodeKind::Handle) => {}
            Err(e) => {
                return Err(KmError::Unavailable(
                    format!("reading the EK certificate at NV index {index}: {e}").into(),
                ));
            }
        }
    }
    Ok(certs)
}

/// Creates the TPM's endorsement key again from the TCG default template (with an empty
/// endorsement auth) for the key of a verified EK certificate, `ek_spki`. The public area must
/// hold that key, because ESYS encrypts the session salt ([`salted_session`]) to the public
/// area that `CreatePrimary` returned. A public area that the certificate does not name would
/// salt the session to whichever party answered.
///
/// # Errors
///
/// Returns `Unsupported` for an EK that is neither RSA-2048 nor P-256, `Unavailable` when the
/// EK cannot be created (the endorsement auth is not empty), and `Conflict` when its key is not
/// the certificate's key.
pub(super) fn endorsement_key(ctx: &mut Context, ek_spki: &[u8]) -> Result<KeyHandle> {
    use rsa::traits::PublicKeyParts as _;
    let alg = match id::KeyAlg::of_spki(ek_spki) {
        Ok(id::KeyAlg::Rsa)
            if id::rsa_of_spki(ek_spki)
                .is_ok_and(|k| id::modulus_bits(&k.n().to_be_bytes_trimmed_vartime()) == 2048) =>
        {
            AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048)
        }
        Ok(id::KeyAlg::Ec(id::Curve::P256)) => AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256),
        _ => {
            return Err(KmError::Unsupported(
                "an EK certificate for other than the default RSA-2048 or P-256 EK".into(),
            ));
        }
    };
    let template = ek::create_ek_public_from_default_template_2(alg, None)
        .map_err(|e| KmError::Validation(format!("EK template: {e}").into()))?;
    let created = ctx
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.create_primary(Hierarchy::Endorsement, template, None, None, None, None)
        })
        .map_err(|e| {
            KmError::Unavailable(format!("creating the endorsement key (is endorsement auth empty?): {e}").into())
        })?;
    let ek = created.key_handle;
    if material_of(&created.out_public).map(|m| m.spki).ok().flatten().as_deref() != Some(ek_spki) {
        let _ = ctx.flush_context(ek.into());
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmEkCertificate,
            "the EK certificate names another key than this TPM's endorsement key",
        )));
    }
    Ok(ek)
}

/// Starts an HMAC session salted to the endorsement key `ek` (from [`endorsement_key`], so the
/// salt is encrypted to the certificate's key). Only the TPM that holds that EK learns the
/// session key. The session's authorizations never send an auth value (neither the seal auth
/// derived from the PIN nor the object's auth), and every response that it covers carries an
/// HMAC that ESYS checks. With `encrypt` set (for the unseal), the response parameter is
/// encrypted (AES-128-CFB). The caller flushes the session.
///
/// # Errors
///
/// Returns `Unavailable` when the TPM does not start the session (because it cannot decrypt
/// the salt, which means it holds another EK).
pub(super) fn salted_session(ctx: &mut Context, ek: KeyHandle) -> Result<AuthSession> {
    let session = ctx
        .start_auth_session(
            Some(ek),
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| KmError::Unavailable(format!("starting the session salted to the EK: {e}").into()))?
        .ok_or_else(|| KmError::Unavailable("the TPM started no session salted to the EK".into()))?;
    if let Err(e) = session_attributes(ctx, session, false) {
        let _ = ctx.flush_context(SessionHandle::from(session).into());
        return Err(e);
    }
    Ok(session)
}

/// Sets the attributes of `session`: continueSession, and response encryption when `encrypt` is
/// set (the unseal uses it, and a command with no response parameter to encrypt must not ask
/// for it). A password session has no attributes to set.
pub(super) fn session_attributes(ctx: &mut Context, session: AuthSession, encrypt: bool) -> Result<()> {
    if session == AuthSession::Password {
        return Ok(());
    }
    let (attributes, mask) = SessionAttributesBuilder::new().with_continue_session(true).with_encrypt(encrypt).build();
    ctx.tr_sess_set_attributes(session, attributes, mask)
        .map_err(|e| KmError::Unavailable(format!("setting the salted session's attributes: {e}").into()))
}

/// Proves that the AK at `ak` (with the public area `ak_public`) resides in the TPM whose
/// endorsement key is `ek_spki` (the key of a verified EK certificate), loaded at `ek`
/// ([`endorsement_key`]). The host makes a credential to that EK, bound to the AK's Name
/// ([`credential::make_credential`]), and has the TPM activate it. Only a TPM that holds both
/// that EK and an object with that Name can recover the secret, and an AK that is fixedTPM (as
/// `esys::check_ak` requires) has never left that TPM.
///
/// # Errors
///
/// Returns `Unavailable` when the TPM cannot be reached, and `Conflict` when the TPM refuses
/// the credential or returns a wrong secret.
#[expect(clippy::disallowed_methods, reason = "AK TPMT_PUBLIC marshaling failure is malformed")]
pub(super) fn activate(
    ctx: &mut Context,
    ak: KeyHandle,
    ak_public: &Public,
    ek: KeyHandle,
    ek_spki: &[u8],
) -> Result<()> {
    let ak_tpmt =
        ak_public.marshall().map_err(|e| KmError::Conflict(Reason::malformed(format!("the AK's public area: {e}"))))?;
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(&mut secret).map_err(|e| KmError::Unavailable(format!("OS RNG: {e}").into()))?;
    let cred = credential::make_credential(ek_spki, &ak_tpmt, &secret)?;
    let recovered = activate_with_ek(ctx, ak, ek, cred)?;
    if !cakeys_core::pop::ct_eq(&recovered, &secret) {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmCredential,
            "the TPM activated the credential to another secret",
        )));
    }
    Ok(())
}

/// Runs `TPM2_ActivateCredential` with the AK (empty auth) and the EK. The EK's default policy
/// is `PolicySecret(TPM_RH_ENDORSEMENT)`, so the function satisfies a policy session with the
/// endorsement hierarchy's (empty) auth, and flushes the session whatever happens.
fn activate_with_ek(
    ctx: &mut Context,
    ak: KeyHandle,
    ek: KeyHandle,
    cred: credential::Credential,
) -> Result<Zeroizing<Vec<u8>>> {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    let unavailable = |what: &str, e: tss_esapi::Error| KmError::Unavailable(format!("{what}: {e}").into());
    let blob = IdObject::try_from(cred.blob).map_err(|e| unavailable("the credential blob", e))?;
    let secret = EncryptedSecret::try_from(cred.secret).map_err(|e| unavailable("the credential's secret", e))?;
    let session = ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| unavailable("starting the EK's policy session", e))?
        .ok_or_else(|| KmError::Unavailable("the TPM started no policy session for the EK".into()))?;
    let out = (|| {
        let policy = PolicySession::try_from(session).map_err(|e| unavailable("the EK's policy session", e))?;
        ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.policy_secret(
                policy,
                AuthHandle::Endorsement,
                Nonce::default(),
                Digest::default(),
                Nonce::default(),
                None,
            )
        })
        .map_err(|e| unavailable("PolicySecret(endorsement) for the EK (is endorsement auth empty?)", e))?;
        ctx.execute_with_sessions((Some(AuthSession::Password), Some(session), None), |ctx| {
            ctx.activate_credential(ak, ek, blob, secret)
        })
        .map(|digest| Zeroizing::new(digest.value().to_vec()))
        .map_err(|e| match e {
            // The TPM checked the credential and refused it: either its HMAC does not match the
            // AK's Name, or its seed was not encrypted to this EK.
            tss_esapi::Error::Tss2Error(rc)
                if matches!(
                    rc.kind(),
                    Some(
                        Tss2ResponseCodeKind::Integrity
                            | Tss2ResponseCodeKind::Value
                            | Tss2ResponseCodeKind::Size
                            | Tss2ResponseCodeKind::EccPoint
                    )
                ) =>
            {
                KmError::Conflict(Reason::check(
                    Check::AttestTpmCredential,
                    format!("the TPM refused the credential: the AK is not in the TPM the EK certificate names ({e})"),
                ))
            }
            e => unavailable("TPM2_ActivateCredential", e),
        })
    })();
    let _ = ctx.flush_context(SessionHandle::from(session).into());
    out
}

#[cfg(test)]
mod tests {
    use super::super::esys;
    use super::*;

    /// A password session has no attributes to set. A salted session's attributes are set in ESYS,
    /// which refuses a session that it does not hold.
    #[test]
    fn only_a_salted_session_has_attributes_to_set() {
        let mut ctx = esys::tests::mute_tpm();
        session_attributes(&mut ctx, AuthSession::Password, true).unwrap();
        let unknown = SessionHandle::from(tss_esapi::handles::ObjectHandle::from(0x00ff_0000));
        let salted = AuthSession::create(SessionType::Hmac, unknown, HashingAlgorithm::Sha256).unwrap();
        let e = session_attributes(&mut ctx, salted, true).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("salted session's attributes")), "{e}");
    }

    /// `endorsement_key` accepts only RSA-2048 and P-256 EKs; an RSA key of any other modulus size
    /// is refused as `Unsupported` before contacting the TPM.
    #[test]
    fn endorsement_key_refuses_non_default_rsa_size() {
        let mut ctx = esys::tests::mute_tpm();
        let rsa3072 = id::rsa_spki(&vec![0xc5u8; 384], &[1, 0, 1]).unwrap();
        let e = endorsement_key(&mut ctx, &rsa3072).unwrap_err();
        assert!(matches!(&e, KmError::Unsupported(m) if m.contains("RSA-2048")), "{e}");
    }

    /// The swtpm keeps no EK certificate in NV: the read finds neither index and says so (`None`),
    /// so the AK is trusted on first use.
    #[test]
    fn swtpm_nv_holds_no_ek_certificate() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_nv_holds_no_ek_certificate", false) else { return };
        assert_eq!(nv_ek_certificates(&mut tpm.esys()).unwrap(), Vec::<Vec<u8>>::new());
    }

    /// On the software TPM, the AK activates a credential made to the TPM's own EK and bound to the
    /// AK's Name. The EK is created again only for the key that the certificate names. A
    /// credential bound to another Name is refused by the TPM (13), and an activation that fails
    /// for another reason (an `ek` that is no decryption key) is unavailable (16).
    #[test]
    fn swtpm_an_ak_activates_a_credential_to_its_ek() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_an_ak_activates_a_credential_to_its_ek", false) else {
            return;
        };
        let mut ctx = tpm.esys();
        let (ak, ak_public, _) = esys::attestation_key(&mut ctx, 0x8100_0021, true).unwrap();
        let template =
            ek::create_ek_public_from_default_template_2(AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256), None)
                .unwrap();
        let created = ctx
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.create_primary(Hierarchy::Endorsement, template, None, None, None, None)
            })
            .unwrap();
        ctx.flush_context(created.key_handle.into()).unwrap();
        let ek_spki = material_of(&created.out_public).unwrap().spki.unwrap();
        let ak_spki = material_of(&ak_public).unwrap().spki.unwrap();
        let e = endorsement_key(&mut ctx, &ak_spki).unwrap_err();
        assert_eq!(e.exit_code(), 13, "{e}");
        let ek = endorsement_key(&mut ctx, &ek_spki).unwrap();
        activate(&mut ctx, ak, &ak_public, ek, &ek_spki).unwrap();
        let secret = [7u8; 32];
        let other = created.out_public.marshall().unwrap();
        let cred = credential::make_credential(&ek_spki, &other, &secret).unwrap();
        let e = activate_with_ek(&mut ctx, ak, ek, cred).unwrap_err();
        assert!(matches!(&e, KmError::Conflict(m) if m.contains("refused the credential")), "{e}");
        let cred = credential::make_credential(&ek_spki, &ak_public.marshall().unwrap(), &secret).unwrap();
        let e = activate_with_ek(&mut ctx, ak, ak, cred).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("TPM2_ActivateCredential")), "{e}");
        ctx.flush_context(ek.into()).unwrap();
    }
}
