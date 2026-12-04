//! The native `TPM2_Certify` attestation path for tpm2-pkcs11 tokens (docs/DESIGN.md §3.7).
//!
//! (For a module that has the `CKM_TPM2_CERTIFY` vendor mechanism, see [`super::vendor`]. This
//! file is the path for the other modules, and it holds the checks that both paths share.)
//!
//! tpm2-pkcs11 exposes no attestation through PKCS#11, so cakeys reaches the TPM itself. It
//! reads the object's TPM blobs from the module's store, loads them under the token's primary
//! parent, and has them certified by an Attestation Key (AK) that cakeys provisions in the
//! owner hierarchy. `TPM2_Load` checks the integrity of the private blob under the parent
//! again, and `TPM2_Certify` signs the object's Name, so a store that misrepresents what it
//! holds cannot produce a matching attestation.
//!
//! The host checks everything that it can check itself. It verifies the attestation with
//! `RustCrypto` against the AK's public key, recomputes the Name from the store's public blob,
//! and compares the key material in that blob (never the unauthenticated copy from
//! `TPM2_ReadPublic`) with the object's SPKI. The qualifying data is a new random nonce, so the
//! response proves that the object is *currently loaded in that TPM*.
#![expect(
    clippy::disallowed_methods,
    reason = "a parser of TPM structures (the store's blobs and wrapped auth values, a public area, the AK's signature): what does not unmarshal is malformed, not a failed check"
)]

use super::credential;
use super::store::{Parent, Store, TObject};
use cakeys_core::id;
use cakeys_core::{Check, KmError, Reason, Result};
use std::convert::TryFrom;

use aes_gcm::aead::{Aead, KeyInit};
use tss_esapi::Context;
use tss_esapi::abstraction::{AsymmetricAlgorithmSelection, ek};
use tss_esapi::attributes::{ObjectAttributes, ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{AuthHandle, KeyHandle, PersistentTpmHandle, SessionHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::dynamic_handles::Persistent;
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::{Hierarchy, Provision};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::interface_types::structure_tags::AttestationType;
use tss_esapi::structures::{
    Attest, AttestInfo, Auth, Data, Digest, EccPoint, EccScheme, EncryptedSecret, HashScheme, IdObject,
    KeyDerivationFunctionScheme, MaxBuffer, Name, Nonce, Private, Public, PublicBuffer, PublicBuilder,
    PublicEccParametersBuilder, Signature, SignatureScheme, SymmetricDefinition,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use zeroize::Zeroizing;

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
    /// (sensitiveDataOrigin).
    pub local: bool,
    /// The `CKA_EXTRACTABLE` value that the module derives from the signed `objectAttributes`
    /// (neither fixedTPM nor fixedParent).
    pub(crate) extractable: bool,
}

/// Opens a context to the same TPM that the module uses.
///
/// # Errors
///
/// Returns `Unavailable` when the TCTI connection cannot be made.
pub(crate) fn context(conf: &tss_esapi::Tcti) -> Result<Context> {
    Context::new(conf.clone()).map_err(|e| KmError::Unavailable(format!("connecting to the TPM: {e}").into()))
}

/// Runs `f` with the transient object `handle`, and then flushes the object whatever `f`
/// returned. Without a resource manager (`swtpm:`, `device:/dev/tpm0`), a transient object
/// remains after the connection closes, and the TPM runs out of object slots after a few runs.
fn flushing<T>(ctx: &mut Context, handle: KeyHandle, f: impl FnOnce(&mut Context) -> Result<T>) -> Result<T> {
    let out = f(ctx);
    let _ = ctx.flush_context(handle.into());
    out
}

/// Returns the attestation key: a persistent restricted signing key in the owner hierarchy with
/// an empty auth value. cakeys provisions it on the first attestation, and the realisation's
/// `attestation.root` pins it. The owner auth must be empty (as on swtpm and most desktop TPMs).
/// Returns the key's handle, its public area and its *qualified name* (the
/// `TPMS_ATTEST.qualifiedSigner` in the statements that it signs).
///
/// A key that is already at the handle is used only if it *is* such a key: it must have the
/// public area of cakeys' template, be a restricted signing key, and be fixedTPM. An
/// unrestricted key at the handle could sign a forged `TPMS_ATTEST`, and the lock would pin
/// that key on first use. Only `provision` (set under `lock`) creates a key, and a read never
/// changes the TPM.
///
/// # Errors
///
/// Returns `Validation` for a malformed handle. Returns `Unavailable` when no key is at the
/// handle and `provision` is off, when the TPM cannot be asked what is at the handle, or when
/// creating or evicting the key fails. Returns `Conflict` when the object at the handle is not a
/// cakeys Attestation Key.
pub(crate) fn attestation_key(ctx: &mut Context, handle: u32, provision: bool) -> Result<(KeyHandle, Public, Name)> {
    let persistent = PersistentTpmHandle::new(handle)
        .map_err(|e| KmError::Validation(format!("akHandle {handle:#010x}: {e}").into()))?;
    let template = ak_template()?;
    if let Some(tr) = ak_at(handle, ctx.tr_from_tpm_public(TpmHandle::Persistent(persistent)))? {
        // The key is already provisioned, so read it at its handle. (Evicting a persistent
        // object again would remove the object from the handle and do nothing else.)
        let key = KeyHandle::from(tr);
        let (public, _name, qualified_name) = read_public(ctx, key)?;
        check_ak(&public, &template, handle)?;
        return Ok((key, public, qualified_name));
    }
    if !provision {
        return Err(KmError::Unavailable(
            format!("no Attestation Key at {handle:#010x} on this TPM; `lock` provisions it").into(),
        ));
    }
    let transient = ctx
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
        })
        .map_err(|e| {
            KmError::Unavailable(
                format!("creating the Attestation Key in the owner hierarchy (is owner auth empty?): {e}").into(),
            )
        })?
        .key_handle;
    // From now on, the persistent copy is the key. The transient copy is flushed whether or not
    // the eviction succeeds.
    let persisted = flushing(ctx, transient, |ctx| {
        ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.evict_control(Provision::Owner, transient.into(), Persistent::Persistent(persistent))
        })
        .map_err(|e| {
            KmError::Unavailable(
                format!("making the Attestation Key persistent at {handle:#010x} (is the handle free?): {e}").into(),
            )
        })
    })?;
    let key = KeyHandle::from(persisted);
    read_public(ctx, key).map(|(public, _name, qualified_name)| (key, public, qualified_name))
}

/// Returns what `Esys_TR_FromTPMPublic` found at the AK handle: the object, or `None` when the
/// TPM returns `TPM_RC_HANDLE` because no object is there. Any other failure (of the transport,
/// or of a TPM in failure mode) does not answer the question, so it is never treated as an
/// empty handle that `lock` would then provision.
///
/// # Errors
///
/// Returns `Unavailable` for any failure other than `TPM_RC_HANDLE`.
fn ak_at<T>(handle: u32, found: tss_esapi::Result<T>) -> Result<Option<T>> {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    match found {
        Ok(object) => Ok(Some(object)),
        Err(tss_esapi::Error::Tss2Error(rc)) if rc.kind() == Some(Tss2ResponseCodeKind::Handle) => Ok(None),
        Err(e) => Err(KmError::Unavailable(
            format!("reading the Attestation Key's handle {handle:#010x} from the TPM: {e}").into(),
        )),
    }
}

/// Returns the Attestation Key's public area as cakeys provisions it (`unique` is left for the
/// TPM to fill). A restricted signing key may sign only structures that the TPM generates (such
/// as those of `TPM2_Certify`), never data that the caller chooses.
fn ak_template() -> Result<Public> {
    let params = PublicEccParametersBuilder::new()
        .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
        .with_curve(EccCurve::NistP256)
        .with_is_signing_key(true)
        .with_is_decryption_key(false)
        .with_restricted(true)
        .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
        .build()
        .map_err(|e| KmError::Validation(format!("AK template: {e}").into()))?;
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_decrypt(false)
        .with_restricted(true)
        .build()
        .map_err(|e| KmError::Validation(format!("AK attributes: {e}").into()))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(params)
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
        .map_err(|e| KmError::Validation(format!("AK public area: {e}").into()))
}

/// Checks that the key found at the AK handle is a key that cakeys would have provisioned. Every
/// part of the template except `unique` (the key itself) must match: the attributes
/// (restricted, sign-only, fixedTPM and fixedParent, generated by the TPM), the scheme and
/// curve, the name algorithm, and the absence of a policy.
fn check_ak(public: &Public, template: &Public, handle: u32) -> Result<()> {
    let same = match (public, template) {
        (
            Public::Ecc { object_attributes: a, name_hashing_algorithm: n, auth_policy: p, parameters: q, .. },
            Public::Ecc { object_attributes: ta, name_hashing_algorithm: tn, auth_policy: tp, parameters: tq, .. },
        ) => a == ta && n == tn && p == tp && q == tq,
        _ => false,
    };
    if same {
        return Ok(());
    }
    Err(KmError::Conflict(Reason::check(
        Check::AttestTpmAk,
        format!(
            "the object at akHandle {handle:#010x} is not a cakeys Attestation Key (a restricted P-256 \
         ECDSA-SHA256 signing key, fixedTPM, empty policy): an unrestricted key could sign forged \
         attestations; free the handle or set tokens.<t>.akHandle to another"
        ),
    )))
}

fn read_public(ctx: &mut Context, key: KeyHandle) -> Result<(Public, Name, Name)> {
    ctx.read_public(key).map_err(|e| KmError::Unavailable(format!("TPM2_ReadPublic: {e}").into()))
}

/// Returns the seal object's auth value: SHA-256(PIN ‖ salt) truncated to 16 bytes, *as the hex
/// string that encodes those bytes*. tpm2-pkcs11 authorizes with the ASCII hex text, not with
/// the raw digest (utils.c `ssl_util_hash_pass` and `set_esys_auth`).
///
/// This value unseals the wrapping key just as the PIN does, so the digest is wiped, and the hex
/// text is returned in a single buffer that `Zeroizing` wipes.
fn seal_auth(pin: &[u8], salt: &str) -> Zeroizing<Vec<u8>> {
    use sha2::Digest;
    use zeroize::Zeroize;
    let mut h = sha2::Sha256::new();
    h.update(pin);
    h.update(salt.as_bytes());
    let mut digest = h.finalize();
    // `into_bytes` reuses the string's buffer, so the hex text is never copied.
    let auth = Zeroizing::new(cakeys_core::hex::encode(&digest[..16]).into_bytes());
    digest.as_mut_slice().zeroize();
    auth
}

/// Loads the seal object and unseals the token's wrapping key with the user PIN. This is the
/// same protocol that the module runs at login (`backend_token_unseal_wrapping_key`): the sealed
/// payload is the wrapping key *as a hex string*, and the AES key is the 32 decoded bytes. The
/// unseal is authorized through `auth`, and a salted session encrypts the unsealed key on its
/// way back.
///
/// # Errors
///
/// Returns `Unavailable` when the seal object cannot be loaded or the unseal fails (in practice,
/// because of a wrong PIN). Returns `Conflict` when the unsealed payload is not 32 bytes of hex
/// text.
pub(crate) fn wrapping_key(
    ctx: &mut Context,
    store: &Store,
    pin: &[u8],
    auth: AuthSession,
) -> Result<Zeroizing<Vec<u8>>> {
    let session = auth;
    let auth = Auth::try_from(seal_auth(pin, &store.seal.auth_salt).as_slice())
        .map_err(|e| KmError::Unavailable(format!("seal auth: {e}").into()))?;
    // `TPM2_Load` needs no session other than the parent's, and `Esys_TR_FromTPMPublic` runs
    // `TPM2_ReadPublic`, which takes no session at all, so both stay outside the unseal's
    // session.
    let seal = load(ctx, &store.parent, &store.seal.priv_blob, &store.seal.pub_blob, session)?;
    let unsealed = flushing(ctx, seal, |ctx| {
        ctx.tr_set_auth(seal.into(), auth)
            .map_err(|e| KmError::Unavailable(format!("setting the seal auth: {e}").into()))?;
        session_attributes(ctx, session, true)?;
        let unsealed = ctx.execute_with_session(Some(session), |ctx| {
            ctx.unseal(seal.into()).map_err(|e| {
                KmError::Unavailable(
                    format!("TPM2_Unseal of the token's wrapping key (is the user PIN right?): {e}").into(),
                )
            })
        });
        session_attributes(ctx, session, false)?;
        unsealed
    })?;
    let hex = Zeroizing::new(
        String::from_utf8(unsealed.value().to_vec())
            .map_err(|_| KmError::Conflict(Reason::malformed("the unsealed wrapping key is not hex text")))?,
    );
    let key = Zeroizing::new(super::store::hex(&hex)?);
    if key.len() != 32 {
        return Err(KmError::Conflict(Reason::malformed(format!(
            "token wrapping key is {} bytes, expected 32",
            key.len()
        ))));
    }
    Ok(key)
}

/// Decrypts the object auth that is wrapped with GCM (`<iv>:<tag>:<ct>` in hex) under the
/// token's wrapping key, as the module's `aes256_gcm_decrypt` reads it. The plaintext is the
/// object's authValue.
///
/// # Errors
///
/// Returns `Conflict` when the value is not `<iv>:<tag>:<ct>` with the right lengths, or does
/// not decrypt under the token's wrapping key.
pub(crate) fn unwrap_objauth(wrapping_key: &[u8], wrapped: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || KmError::Conflict(Reason::malformed("CKA_TPM2_OBJAUTH_ENC is not <iv>:<tag>:<ct>"));
    let mut parts = wrapped.split(':');
    let iv = super::store::hex(parts.next().ok_or_else(bad)?)?;
    let tag = super::store::hex(parts.next().ok_or_else(bad)?)?;
    let ct = super::store::hex(parts.next().ok_or_else(bad)?)?;
    if parts.next().is_some() || iv.len() != 12 || tag.len() != 16 {
        return Err(bad());
    }
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| bad())?;
    let mut ct_tag = ct;
    ct_tag.extend_from_slice(&tag);
    let iv: [u8; 12] = iv.as_slice().try_into().map_err(|_| bad())?;
    let nonce: &aes_gcm::Nonce<aes_gcm::aead::consts::U12> = (&iv).into();
    cipher.decrypt(nonce, ct_tag.as_ref()).map(Zeroizing::new).map_err(|_| {
        KmError::Conflict(Reason::malformed("the object's authValue does not decrypt under the token wrapping key"))
    })
}

/// Runs `TPM2_Load` for a key blob under the token's primary parent, with the parent authorized
/// through `auth` (the default primary of tpm2-pkcs11 has an empty auth value).
fn load(ctx: &mut Context, parent: &Parent, priv_blob: &[u8], pub_blob: &[u8], auth: AuthSession) -> Result<KeyHandle> {
    let parent_tr = ctx
        .tr_from_tpm_public(TpmHandle::Persistent(
            PersistentTpmHandle::new(parent.handle)
                .map_err(|e| KmError::Unavailable(format!("parent handle {:#010x}: {e}", parent.handle).into()))?,
        ))
        .map_err(|e| KmError::Unavailable(format!("loading the token primary {:#010x}: {e}", parent.handle).into()))?;
    let parent_key = KeyHandle::from(parent_tr);
    ctx.tr_set_auth(
        parent_tr,
        Auth::try_from(parent.auth.clone()).map_err(|e| KmError::Unavailable(format!("parent auth: {e}").into()))?,
    )
    .map_err(|e| KmError::Unavailable(format!("setting the parent auth: {e}").into()))?;
    let (private, public) = blobs(priv_blob, pub_blob)?;
    ctx.execute_with_session(Some(auth), |ctx| ctx.load(parent_key, private, public))
        .map_err(|e| KmError::Unavailable(format!("TPM2_Load of the object's blob: {e}").into()))
}

/// Returns the content of one store blob that has a size prefix, after checking the prefix.
fn blob_content<'a>(blob: &'a [u8], what: &str) -> Result<&'a [u8]> {
    let truncated = || KmError::Conflict(Reason::malformed(format!("the store's {what} blob is truncated")));
    let size = u16::from_be_bytes(*blob.first_chunk::<2>().ok_or_else(truncated)?) as usize;
    blob.get(2..2 + size).ok_or_else(truncated)
}

/// Converts the store's marshaled `TPM2B_PRIVATE` and `TPM2B_PUBLIC` into tss-esapi values. The
/// buffer types of tss-esapi hold the content without the size prefix, so the function checks
/// and removes the prefix.
fn blobs(priv_blob: &[u8], pub_blob: &[u8]) -> Result<(Private, Public)> {
    let private = Private::try_from(blob_content(priv_blob, "private")?.to_vec())
        .map_err(|e| KmError::Conflict(Reason::malformed(format!("the store's private blob: {e}"))))?;
    Ok((private, unmarshal_public(pub_blob)?))
}

/// Unmarshals a marshaled `TPM2B_PUBLIC` (as the store holds it) into a tss-esapi `Public`.
///
/// # Errors
///
/// Returns `Conflict` when the blob does not unmarshal, or is not a public area that tss-esapi
/// accepts.
pub(crate) fn unmarshal_public(pub_blob: &[u8]) -> Result<Public> {
    PublicBuffer::unmarshall(pub_blob)
        .map_err(|e| KmError::Conflict(Reason::malformed(format!("the store's public blob does not unmarshal: {e}"))))
        .and_then(|b| {
            Public::try_from(b)
                .map_err(|e| KmError::Conflict(Reason::malformed(format!("the store's public blob: {e}"))))
        })
}

/// Certifies the loaded `key` with the AK. The qualifying data is a new random nonce, which
/// proves freshness. The object is authorized through `auth`, and the AK's empty auth value is
/// sent as a password.
///
/// # Errors
///
/// Returns `Unavailable` when the OS RNG, the auth setup or `TPM2_Certify` fails. Returns
/// `Conflict` when the response is not a certify statement for this run's nonce, so another
/// statement or a replayed statement is never accepted.
pub(crate) fn certify(
    ctx: &mut Context,
    key: KeyHandle,
    key_auth: &[u8],
    ak: KeyHandle,
    auth: AuthSession,
) -> Result<(Attest, Signature)> {
    let mut nonce = vec![0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| KmError::Unavailable(format!("OS RNG: {e}").into()))?;
    ctx.tr_set_auth(
        key.into(),
        Auth::try_from(key_auth.to_vec()).map_err(|e| KmError::Unavailable(format!("object auth: {e}").into()))?,
    )
    .map_err(|e| KmError::Unavailable(format!("setting the object auth: {e}").into()))?;
    let data = Data::try_from(nonce.clone()).map_err(|e| KmError::Unavailable(format!("nonce: {e}").into()))?;
    let (attest, signature) = ctx
        .execute_with_sessions((Some(auth), Some(AuthSession::Password), None), |ctx| {
            ctx.certify(key.into(), ak, data, SignatureScheme::Null)
        })
        .map_err(|e| KmError::Unavailable(format!("TPM2_Certify: {e}").into()))?;
    // The response must be a certify statement for this run's nonce, never another statement or
    // a replayed one.
    if attest.attestation_type() != AttestationType::Certify {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmStatement,
            format!("the attestation is a {:?}, not a certify statement", attest.attestation_type()),
        )));
    }
    if attest.extra_data().value() != nonce {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmNonce,
            "the attestation names other qualifying data than this run's nonce",
        )));
    }
    Ok((attest, signature))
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
pub(crate) fn verify_signature(signature: &Signature, ak_spki: &[u8], bytes: &[u8]) -> Result<()> {
    use cakeys_core::sig::{self, Encoding, HashAlg};
    let (r, s) = match signature {
        // The AK's restricted scheme makes the TPM sign with SHA-256. A signature that names
        // another hash would also fail to verify as SHA-256, but this error states the reason.
        Signature::EcDsa(ecc) if ecc.hashing_algorithm() != HashingAlgorithm::Sha256 => {
            return Err(KmError::Unsupported(
                format!("the AK signed with ECDSA over {:?}, not ECDSA-SHA256", ecc.hashing_algorithm()).into(),
            ));
        }
        Signature::EcDsa(ecc) => (ecc.signature_r().value().to_vec(), ecc.signature_s().value().to_vec()),
        s => return Err(KmError::Unsupported(format!("the AK signed with {s:?}, not ECDSA-SHA256").into())),
    };
    // r and s are minimal big-endian integers, so each is padded on the left to the 32-byte
    // field size. A longer value is not a P-256 signature (an error, never a panic).
    let mut raw = [0u8; 64];
    for (half, v) in raw.as_chunks_mut::<32>().0.iter_mut().zip([&r, &s]) {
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
            let curve = match parameters.ecc_curve() {
                EccCurve::NistP256 => id::Curve::P256,
                EccCurve::NistP384 => id::Curve::P384,
                EccCurve::NistP521 => id::Curve::P521,
                c => {
                    return Err(KmError::Unsupported(
                        format!("TPM curve {c:?} (supported: NIST P-256/P-384/P-521)").into(),
                    ));
                }
            };
            let mut point = vec![0x04];
            point.extend_from_slice(unique.x().value());
            point.extend_from_slice(unique.y().value());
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
/// store's own marshaled bytes (the blob content after its size prefix). The result does not
/// depend on the TPM or on the way tss-esapi parses the blob.
///
/// # Errors
///
/// Returns `Conflict` when the blob is truncated (its size prefix points past its end), and
/// `Unsupported` for a `nameAlg` that is not SHA-256, SHA-384 or SHA-512.
pub(crate) fn recompute_name(pub_blob: &[u8]) -> Result<Vec<u8>> {
    let truncated = || KmError::Conflict(Reason::malformed("the store's public blob is truncated"));
    let size = u16::from_be_bytes(*pub_blob.first_chunk::<2>().ok_or_else(truncated)?) as usize;
    tpmt_name(pub_blob.get(2..2 + size).ok_or_else(truncated)?)
}

/// Returns the Name of a marshaled `TPMT_PUBLIC`, `nameAlg ‖ H(TPMT_PUBLIC)`. Both
/// [`recompute_name`] and the credential's `name_of` use this one computation.
///
/// # Errors
///
/// Returns `Conflict` when the bytes are too short to name an algorithm, and `Unsupported` for
/// a `nameAlg` that is not SHA-256, SHA-384 or SHA-512.
pub(crate) fn tpmt_name(tpmt: &[u8]) -> Result<Vec<u8>> {
    use sha2::Digest;
    let name_alg = u16::from_be_bytes(
        tpmt.get(2..4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| KmError::Conflict(Reason::malformed("a public area too short to name its nameAlg")))?,
    );
    let hash = match name_alg {
        0x000B => sha2::Sha256::digest(tpmt).to_vec(),
        0x000C => sha2::Sha384::digest(tpmt).to_vec(),
        0x0010 => sha2::Sha512::digest(tpmt).to_vec(),
        a => return Err(KmError::Unsupported(format!("nameAlg 0x{a:04x} (supported: SHA-256/384/512)").into())),
    };
    let mut name = name_alg.to_be_bytes().to_vec();
    name.extend_from_slice(&hash);
    Ok(name)
}

/// What the certified object must be. It is either the key that the object's `rfc7093m4` names
/// (an asymmetric key, whose SPKI is compared with the attested public area), or the secret key
/// whose HMAC commitment the TPM computes again with the object that it certified (before this
/// check, a secret key's attestation was bound to no material).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Expected<'a> {
    /// The canonical SPKI.
    Spki(&'a [u8]),
    /// One HMAC commitment that the run computed through PKCS#11.
    Commitment(Bind<'a>),
}

impl<'a> Expected<'a> {
    /// Returns the SPKI that the attested public area must hold, or `None` for a secret key.
    fn spki(self) -> Option<&'a [u8]> {
        match self {
            Expected::Spki(spki) => Some(spki),
            Expected::Commitment(_) => None,
        }
    }
}

/// A secret key's HMAC commitment, in the form that the TPM computes it: the hash, the input
/// that the token signed (`Commit::input`), and the ID that the output produced through
/// PKCS#11.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bind<'a> {
    /// The hash of the HMAC ([`hmac_algorithm`]).
    pub hash: HashingAlgorithm,
    /// The bytes that the commitment covers.
    pub input: &'a [u8],
    /// The SRI digest of the commitment's output, as the lock records it.
    pub id: &'a id::Sri,
}

/// Returns the TPM's algorithm for the hash of an HMAC commitment.
///
/// # Errors
///
/// Returns `Unsupported` for SHA-224, which the TPM does not define.
pub(crate) fn hmac_algorithm(hash: id::HmacHash) -> Result<HashingAlgorithm> {
    match hash {
        id::HmacHash::Sha1 => Ok(HashingAlgorithm::Sha1),
        id::HmacHash::Sha256 => Ok(HashingAlgorithm::Sha256),
        id::HmacHash::Sha384 => Ok(HashingAlgorithm::Sha384),
        id::HmacHash::Sha512 => Ok(HashingAlgorithm::Sha512),
        id::HmacHash::Sha224 => Err(KmError::Unsupported(
            "the TPM defines no SHA-224: a CKK_SHA224_HMAC key's commitment cannot be computed in it, so its \
             attestation could not be bound to it"
                .into(),
        )),
    }
}

/// Binds the secret key to the certified object. `hmac` is `TPM2_HMAC` with the same object that
/// the TPM loaded and certified ([`certify_loaded`] passes the loaded key, whose auth [`certify`]
/// set, and its session). The TPM computes the key's HMAC commitment with it, and the result must
/// equal the commitment that the run computed through PKCS#11. Without this check, a module or a
/// store row that points to another TPM object would cause that object's attestation to be pinned
/// for this key.
///
/// # Errors
///
/// Returns `Unavailable` when `TPM2_HMAC` fails, and `Conflict` when it returns a different
/// commitment.
fn bound(bind: Bind<'_>, hmac: impl FnOnce(MaxBuffer, HashingAlgorithm) -> tss_esapi::Result<Digest>) -> Result<()> {
    let buffer = MaxBuffer::try_from(bind.input.to_vec())
        .map_err(|e| KmError::Unavailable(format!("the commitment's input: {e}").into()))?;
    let digest = hmac(buffer, bind.hash).map_err(|e| {
        KmError::Unavailable(format!("TPM2_HMAC of the commitment with the certified object: {e}").into())
    })?;
    if id::sri(digest.value()) == *bind.id {
        return Ok(());
    }
    Err(KmError::Conflict(Reason::check(
        Check::AttestTpmMaterial,
        "the TPM object certified is another key: its HMAC commitment is not the one the key computes through \
         PKCS#11",
    )))
}

/// Loads, certifies, verifies and pins one key of the token (docs/DESIGN.md §3.7). The key is the
/// store row `tobj` whose PKCS#11 object is being attested, and it must match `want`. For an
/// asymmetric key, the SPKI is compared with the attestation (the attested key must be the key that
/// the object's `rfc7093m4` names). For a secret key, the certified object computes the HMAC
/// commitment again ([`bound`]). `provision` allows a missing Attestation Key to be created (only
/// under `lock`).
///
/// With `ek`, the public key of a verified EK certificate, every authorization of the run goes
/// through a session salted to that EK ([`salted_session`]). In that session, the auth values
/// never cross the transport, the unsealed wrapping key crosses it encrypted, and the responses
/// are authenticated. The run then proves that the AK that signed resides in that EK's TPM
/// ([`activate`]). Without `ek`, the run uses password sessions, as before.
///
/// # Errors
///
/// Returns `Unavailable` without a PIN to unseal the object's auth value, or when any TPM call
/// fails. Returns `Conflict` when the store row or the attestation does not match (a Name that
/// is not the blob's, another signer, or material other than `want`), or when the activation
/// fails its check. Returns `Unsupported` when the store object has no private blob to
/// certify.
#[expect(
    clippy::too_many_arguments,
    reason = "the store row, its PIN, the AK and what to check it against, all from attest()"
)]
pub(crate) fn certify_key(
    ctx: &mut Context,
    store: &Store,
    tobj: &TObject,
    pin: Option<&[u8]>,
    ak_handle: u32,
    provision: bool,
    want: Expected<'_>,
    ek: Option<&[u8]>,
) -> Result<Certified> {
    let pin = pin.ok_or_else(|| {
        KmError::Unavailable(
            "TPM2_Certify needs the token's user PIN to unseal the object's auth value (pinFile/pinEnv)".into(),
        )
    })?;
    let Some(ek_spki) = ek else {
        return certify_under(ctx, store, tobj, pin, ak_handle, provision, want, AuthSession::Password)
            .map(|(certified, ..)| certified);
    };
    let ek = endorsement_key(ctx, ek_spki)?;
    flushing(ctx, ek, |ctx| {
        let session = salted_session(ctx, ek)?;
        let out = certify_under(ctx, store, tobj, pin, ak_handle, provision, want, session).and_then(
            |(certified, ak, ak_public)| {
                // The credential is bound to the public area whose key verified the certify
                // statement.
                activate(ctx, ak, &ak_public, ek, ek_spki).map(|()| certified)
            },
        );
        let _ = ctx.flush_context(SessionHandle::from(session).into());
        out
    })
}

/// Runs [`certify_key`] with every authorization of the token's objects through `auth`. It also
/// returns the AK's handle and public area, which the activation needs.
#[expect(clippy::too_many_arguments, reason = "certify_key's arguments, and the session it chose")]
fn certify_under(
    ctx: &mut Context,
    store: &Store,
    tobj: &TObject,
    pin: &[u8],
    ak_handle: u32,
    provision: bool,
    want: Expected<'_>,
    auth: AuthSession,
) -> Result<(Certified, KeyHandle, Public)> {
    let wrapping = wrapping_key(ctx, store, pin, auth)?;
    let objauth_enc = tobj.objauth_enc.as_deref().ok_or_else(|| {
        KmError::Conflict(Reason::malformed("the store object carries no encrypted auth value to unwrap"))
    })?;
    let objauth = unwrap_objauth(&wrapping, objauth_enc)?;
    let priv_blob = tobj
        .priv_blob
        .as_deref()
        .ok_or_else(|| KmError::Unsupported("the store object carries no private blob to certify".into()))?;
    // The AK is read first, because it is persistent, so nothing is left to flush if it is
    // missing.
    let (ak, ak_public, ak_qualified_name) = attestation_key(ctx, ak_handle, provision)?;
    let key = load(ctx, &store.parent, priv_blob, &tobj.pub_blob, auth)?;
    let certified = flushing(ctx, key, |ctx| {
        certify_loaded(ctx, key, &objauth, tobj, auth, (ak, &ak_public, &ak_qualified_name), want)
    })?;
    Ok((certified, ak, ak_public))
}

/// Runs the certify and its host verification for the object `key` that was loaded from `tobj`,
/// authorized through `auth`. `ak` is the AK's handle, public area and qualified Name. For a
/// secret key, the same loaded object computes the commitment again after the statement
/// verified.
fn certify_loaded(
    ctx: &mut Context,
    key: KeyHandle,
    objauth: &[u8],
    tobj: &TObject,
    auth: AuthSession,
    (ak, ak_public, ak_qualified_name): (KeyHandle, &Public, &Name),
    want: Expected<'_>,
) -> Result<Certified> {
    let live = read_public(ctx, key)?;
    let (attest, signature) = certify(ctx, key, objauth, ak, auth)?;
    let certified =
        verify_certified(&attest, &signature, &tobj.pub_blob, &live, ak_public, ak_qualified_name, want.spki())?;
    if let Expected::Commitment(bind) = want {
        bound(bind, |buffer, hash| ctx.execute_with_session(Some(auth), |ctx| ctx.hmac(key.into(), buffer, hash)))?;
    }
    Ok(certified)
}

/// Verifies a certify statement on the host. The function checks the AK's signature over the
/// exact attestation bytes, the attested Names against both the store's public blob and the
/// loaded object (`live`, which `TPM2_ReadPublic` returned), the signer, and the material.
///
/// The material and attributes come from `pub_blob`, which holds the bytes whose Name was
/// signed. The public area in `live` is unauthenticated (no session covers `ReadPublic`, and
/// ESYS does not recompute its Name), so it only has to agree. An interposer that answers
/// `ReadPublic` with another key's public area together with the certified object's Name is
/// refused (13).
///
/// # Errors
///
/// Returns `Conflict` when the attestation, its signer, its Names or the material do not
/// match.
fn verify_certified(
    attest: &Attest,
    signature: &Signature,
    pub_blob: &[u8],
    live: &(Public, Name, Name),
    ak_public: &Public,
    ak_qualified_name: &Name,
    spki: Option<&[u8]>,
) -> Result<Certified> {
    let (live_public, live_name, live_qn) = live;
    let certify_info = match attest.attested() {
        AttestInfo::Certify { info } => info,
        info => {
            return Err(KmError::Conflict(Reason::check(
                Check::AttestTpmStatement,
                format!("the attestation attests {info:?}, not a certify statement"),
            )));
        }
    };
    let name = certify_info.name().value().to_vec();
    let qualified_name = certify_info.qualified_name().value().to_vec();
    if name != recompute_name(pub_blob)? {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "the attested Name is not the Name of the public blob in the store",
        )));
    }
    if name != live_name.value() || qualified_name != live_qn.value() {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "the attested Names do not match the loaded object's",
        )));
    }
    let ak_material = material_of(ak_public)?;
    let ak_spki = ak_material.spki.ok_or_else(|| {
        KmError::Conflict(Reason::check(Check::AttestTpmAk, "the Attestation Key exposes no public key"))
    })?;
    verify_signature(signature, &ak_spki, &attest_bytes(attest)?)?;
    if attest.qualified_signer().value() != ak_qualified_name.value() {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmSigner,
            "the attestation was signed by another key than the AK",
        )));
    }
    // The attested public area is the store blob that the signed Name hashes, never the
    // unauthenticated copy from ReadPublic, and the material check uses it.
    let attested = unmarshal_public(pub_blob)?;
    if *live_public != attested {
        return Err(KmError::Conflict(Reason::check(
            Check::AttestTpmName,
            "TPM2_ReadPublic answered another public area than the one the attested Name hashes",
        )));
    }
    let material = material_of(&attested)?;
    cross_check(&material, spki)?;
    Ok(certified(name, qualified_name, ak_spki, &material))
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
pub(crate) fn cross_check(material: &Material, spki: Option<&[u8]>) -> Result<()> {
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
pub(crate) fn certified(name: Vec<u8>, qualified_name: Vec<u8>, ak_spki: Vec<u8>, material: &Material) -> Certified {
    let attributes = material.attributes;
    Certified {
        name,
        qualified_name,
        ak_spki,
        local: attributes.sensitive_data_origin(),
        extractable: !(attributes.fixed_tpm() || attributes.fixed_parent()),
    }
}

/// Returns the EK certificate that the TPM keeps in NV (TCG EK Credential Profile §2.2.1.4):
/// the P-256 certificate at 0x01c0000a, or otherwise the RSA-2048 certificate at 0x01c00002.
/// Returns `None` when neither index is defined. The function only reads: cakeys never defines
/// or writes an NV index.
///
/// # Errors
///
/// Returns `Unavailable` when the TPM cannot be queried or an index that exists cannot be read.
pub(crate) fn nv_ek_certificate(ctx: &mut Context) -> Result<Option<Vec<u8>>> {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    for (alg, index) in [
        (AsymmetricAlgorithmSelection::Ecc(EccCurve::NistP256), "0x01c0000a"),
        (AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048), "0x01c00002"),
    ] {
        match ek::retrieve_ek_pubcert(ctx, alg) {
            Ok(der) => return Ok(Some(der)),
            Err(tss_esapi::Error::Tss2Error(rc)) if rc.kind() == Some(Tss2ResponseCodeKind::Handle) => {}
            Err(e) => {
                return Err(KmError::Unavailable(
                    format!("reading the EK certificate at NV index {index}: {e}").into(),
                ));
            }
        }
    }
    Ok(None)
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
pub(crate) fn endorsement_key(ctx: &mut Context, ek_spki: &[u8]) -> Result<KeyHandle> {
    let alg = match id::KeyAlg::of_spki(ek_spki) {
        Ok(id::KeyAlg::Rsa) => AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048),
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
pub(crate) fn salted_session(ctx: &mut Context, ek: KeyHandle) -> Result<AuthSession> {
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
fn session_attributes(ctx: &mut Context, session: AuthSession, encrypt: bool) -> Result<()> {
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
/// [`check_ak`] requires) has never left that TPM.
///
/// # Errors
///
/// Returns `Unavailable` when the TPM cannot be reached, and `Conflict` when the TPM refuses
/// the credential or returns a wrong secret.
pub(crate) fn activate(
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
    if recovered.as_slice() != secret.as_slice() {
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

/// The unit tests of this module. The helpers `blob_of` and `certify_statement` are `pub(crate)`
/// because the tests in vendor.rs use them to build certify statements too.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cakeys_core::testing::assert_fires;
    use tss_esapi::structures::{EccParameter, EccSignature, PublicKeyRsa, RsaSignature};

    /// The `TPM2B_PUBLIC` of a P-256 key from the store fixture
    /// (tests/fixtures/tobject-private.yaml).
    const PUB_BLOB: &str = "00560023000b000600720000001000100003001000204fabc9186000e8016add3f0bd535700c7b7cab33c93f6c65271254321d58e4c200207a0468724ee74b1cf1496b782172a37bd56f583e4866963a76640c74a7891e90";

    fn pub_blob() -> Vec<u8> {
        crate::attest::store::hex(PUB_BLOB).unwrap()
    }

    /// The TPM computes a secret key's HMAC commitment again with the TPM algorithm of its hash.
    /// SHA-224, which the TPM does not define, would leave the attestation unbound, so it is
    /// refused. An `Expected` names an SPKI only for an asymmetric key.
    #[test]
    fn a_secret_keys_commitment_names_a_tpm_hash() {
        for (hash, tpm) in [
            (id::HmacHash::Sha1, HashingAlgorithm::Sha1),
            (id::HmacHash::Sha256, HashingAlgorithm::Sha256),
            (id::HmacHash::Sha384, HashingAlgorithm::Sha384),
            (id::HmacHash::Sha512, HashingAlgorithm::Sha512),
        ] {
            assert_eq!(hmac_algorithm(hash).unwrap(), tpm, "{hash:?}");
        }
        assert!(matches!(hmac_algorithm(id::HmacHash::Sha224), Err(KmError::Unsupported(_))));
        let bind = Bind { hash: HashingAlgorithm::Sha256, input: b"label", id: &id::sri(b"x") };
        assert_eq!(Expected::Commitment(bind).spki(), None);
        assert_eq!(Expected::Spki(b"spki").spki(), Some(&b"spki"[..]));
    }

    /// The certified object binds a secret key only when the TPM's HMAC of the commitment's input,
    /// with the commitment's hash, is the commitment that the lock records. Another digest is
    /// another key (13, `attest.tpm.material`), and a failed `TPM2_HMAC` is unavailable (16).
    #[test]
    fn a_secret_key_is_bound_only_by_its_own_commitment() {
        use tss_esapi::constants::response_code::Tss2ResponseCode;
        let recorded = id::sri(b"commitment");
        let bind = || Bind { hash: HashingAlgorithm::Sha384, input: b"label", id: &recorded };
        let tpm = |digest: &'static [u8]| {
            move |input: MaxBuffer, hash| {
                assert_eq!((input.value(), hash), (&b"label"[..], HashingAlgorithm::Sha384));
                Ok(Digest::try_from(digest.to_vec()).unwrap())
            }
        };
        bound(bind(), tpm(b"commitment")).unwrap();
        assert_fires(&bound(bind(), tpm(b"another key")), Check::AttestTpmMaterial);
        let failed = bound(bind(), |_, _| Err(tss_esapi::Error::Tss2Error(Tss2ResponseCode::from(0x101))));
        assert!(matches!(&failed, Err(KmError::Unavailable(m)) if m.contains("TPM2_HMAC")), "{failed:?}");
    }

    /// The Name is the `nameAlg` followed by the digest of the public area with that algorithm,
    /// for each hash that tpm2-pkcs11 may use. Any other algorithm and a truncated blob are
    /// refused.
    #[test]
    fn names_are_recomputed_by_their_name_alg() {
        let with_alg = |alg: u16| {
            let mut blob = pub_blob();
            blob[4..6].copy_from_slice(&alg.to_be_bytes());
            recompute_name(&blob)
        };
        for (alg, len) in [(0x000B, 32), (0x000C, 48), (0x0010, 64)] {
            let name = with_alg(alg).unwrap();
            assert_eq!((&name[..2], name.len()), (&alg.to_be_bytes()[..], 2 + len), "{alg:#06x}");
        }
        assert!(matches!(with_alg(0x0004), Err(KmError::Unsupported(m)) if m.contains("0x0004")));
        assert!(matches!(recompute_name(&pub_blob()[..40]), Err(KmError::Conflict(_))));
    }

    /// The wrapped object auth is `<iv>:<tag>:<ct>` under the token's wrapping key. It decrypts
    /// to the value that was encrypted, and another shape or another key is refused (13).
    #[test]
    fn object_auth_unwraps_only_in_its_own_shape_and_key() {
        let key = [7u8; 32];
        let iv = [1u8; 12];
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = cipher.encrypt((&iv).into(), b"secret".as_ref()).unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        let hex = |b: &[u8]| b.iter().fold(String::new(), |s, x| s + &format!("{x:02x}"));
        let wrapped = format!("{}:{}:{}", hex(&iv), hex(tag), hex(ct));
        assert_eq!(unwrap_objauth(&key, &wrapped).unwrap().as_slice(), b"secret");
        // A tag of 17 bytes is refused, although the same bytes split at the right place decrypt.
        let (ct_short, tag_long) = sealed.split_at(ct.len() - 1);
        let long_tag = format!("{}:{}:{}", hex(&iv), hex(tag_long), hex(ct_short));
        for bad in ["00", &format!("{wrapped}:00"), &format!("00:{}:{}", hex(tag), hex(ct)), &long_tag] {
            assert!(matches!(unwrap_objauth(&key, bad), Err(KmError::Conflict(m)) if m.contains("<iv>:<tag>:<ct>")));
        }
        assert!(
            matches!(unwrap_objauth(&[8u8; 32], &wrapped), Err(KmError::Conflict(m)) if m.contains("does not decrypt"))
        );
    }

    /// The host checks the AK's signature. Each of these is refused: an ECDSA signature that does
    /// not verify, a signature that is too long for P-256, an AK that is not an EC key, and a
    /// signature of another scheme.
    #[test]
    fn attestation_signatures_are_verified_on_the_host() {
        let ak = material_of(&unmarshal_public(&pub_blob()).unwrap()).unwrap().spki.unwrap();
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

    /// The seal auth matches the one tpm2-pkcs11 computes: the hex text of the first 16 bytes of
    /// SHA-256(PIN ‖ salt), held in a buffer that is wiped. The known answer was computed
    /// separately from the code (`printf 123456abcd | sha256sum`).
    #[test]
    fn the_seal_auth_is_the_modules_and_wiped() {
        let auth: Zeroizing<Vec<u8>> = seal_auth(b"123456", "abcd");
        assert_eq!(auth.as_slice(), b"7eb6640227367c8ff142d877496ca3ec");
    }

    /// Only the TPM's `TPM_RC_HANDLE` means that there is no AK at the handle (and `lock` then
    /// provisions one). Any other failure of `Esys_TR_FromTPMPublic` is unavailable (16), and
    /// the error names the handle and the failure, never "no AK".
    #[test]
    fn only_tpm_rc_handle_means_no_attestation_key() {
        use tss_esapi::WrapperErrorKind;
        use tss_esapi::constants::response_code::Tss2ResponseCode;
        let tss = |rc: u32| Err::<u8, _>(tss_esapi::Error::Tss2Error(Tss2ResponseCode::from(rc)));
        assert_eq!(ak_at(0x8100_0100, Ok(7u8)).unwrap(), Some(7));
        // TPM_RC_HANDLE + TPM_RC_1 means that the handle of TPM2_ReadPublic names no object.
        assert_eq!(ak_at(0x8100_0100, tss(0x18b)).unwrap(), None);
        // These failures are TPM_RC_FAILURE, TPM_RC_RETRY, a TCTI I/O error, and a wrapper
        // error.
        let wrapper = Err(tss_esapi::Error::WrapperError(WrapperErrorKind::InternalError));
        for found in [tss(0x101), tss(0x922), tss(0x000a_000a), wrapper] {
            let e = ak_at(0x8100_0100, found).unwrap_err();
            assert!(matches!(&e, KmError::Unavailable(m) if m.contains("0x81000100")), "{e}");
        }
    }

    /// Returns the fixture's P-256 public blob with its `unique` point replaced by the point of
    /// `key`.
    pub(crate) fn blob_of(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        use p256::pkcs8::EncodePublicKey;
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let point = &spki.as_bytes()[spki.as_bytes().len() - 64..];
        let mut blob = pub_blob();
        let n = blob.len();
        // The blob ends with `0020 ‖ x ‖ 0020 ‖ y`.
        blob[n - 66..n - 34].copy_from_slice(&point[..32]);
        blob[n - 32..].copy_from_slice(&point[32..]);
        blob
    }

    /// Returns a `TPMS_ATTEST` that certifies `name` and `qn`, signed by `ak` as the TPM would
    /// sign it.
    pub(crate) fn certify_statement(
        ak: &p256::ecdsa::SigningKey,
        ak_qn: &[u8],
        name: &[u8],
        qn: &[u8],
    ) -> (Attest, Signature) {
        use p256::ecdsa::signature::Signer;
        let tpm2b = |b: &[u8]| [&u16::try_from(b.len()).unwrap().to_be_bytes()[..], b].concat();
        let bytes = [
            &0xff54_4347u32.to_be_bytes()[..], // TPM_GENERATED_VALUE
            &0x8017u16.to_be_bytes(),          // TPM_ST_ATTEST_CERTIFY
            &tpm2b(ak_qn),
            &tpm2b(&[5; 32]), // extraData: the nonce, checked by `certify`
            &[0; 17],         // clockInfo
            &[0; 8],          // firmwareVersion
            &tpm2b(name),
            &tpm2b(qn),
        ]
        .concat();
        let attest = Attest::unmarshall(&bytes).unwrap();
        // The bytes as the TPM sent them, so a statement verifies only when `attest_bytes`
        // marshals it back to them.
        let sig: p256::ecdsa::Signature = ak.sign(&bytes);
        let raw = sig.to_bytes();
        let (r, s) = raw.split_at(32);
        let ecc = EccSignature::create(
            HashingAlgorithm::Sha256,
            EccParameter::try_from(r.to_vec()).unwrap(),
            EccParameter::try_from(s.to_vec()).unwrap(),
        );
        (attest, Signature::EcDsa(ecc.unwrap()))
    }

    /// The material and attributes come from the store blob, which holds the bytes that the
    /// signed Name hashes, and never from the public area of `TPM2_ReadPublic`, which nothing
    /// authenticates. An interposer that answers `ReadPublic` with a victim key's public area
    /// together with the certified object's Names is refused, also when the object's SPKI is
    /// the victim's SPKI.
    #[test]
    fn the_material_is_the_attested_blobs_not_read_publics() {
        let ak = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let key = p256::ecdsa::SigningKey::from_slice(&[2; 32]).unwrap();
        let victim = p256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap();
        let (ak_public, blob, victim_public) =
            (unmarshal_public(&blob_of(&ak)).unwrap(), blob_of(&key), unmarshal_public(&blob_of(&victim)).unwrap());
        let ak_qn = Name::try_from(vec![0x0b; 34]).unwrap();
        let (name, qn) = (recompute_name(&blob).unwrap(), vec![0x0c; 34]);
        let (attest, signature) = certify_statement(&ak, ak_qn.value(), &name, &qn);
        let names = (Name::try_from(name).unwrap(), Name::try_from(qn).unwrap());
        let spki_of = |p: &Public| material_of(p).unwrap().spki.unwrap();
        let (key_spki, victim_spki) = (spki_of(&unmarshal_public(&blob).unwrap()), spki_of(&victim_public));
        let verify = |live: &Public, spki: &[u8]| {
            let live = (live.clone(), names.0.clone(), names.1.clone());
            verify_certified(&attest, &signature, &blob, &live, &ak_public, &ak_qn, Some(spki))
        };
        // When ReadPublic returns the correct public area, the blob's key passes, with the
        // blob's signed attributes.
        let honest = verify(&unmarshal_public(&blob).unwrap(), &key_spki).unwrap();
        assert_eq!((honest.local, honest.extractable), (true, false));
        // When ReadPublic returns the victim's public area instead, the result is refused,
        // whichever SPKI is expected.
        for spki in [&victim_spki, &key_spki] {
            assert_fires(&verify(&victim_public, spki).map(|_| ()), Check::AttestTpmName);
        }
        // The material check refuses the victim's SPKI against the correct blob.
        assert_fires(&verify(&unmarshal_public(&blob).unwrap(), &victim_spki).map(|_| ()), Check::AttestTpmMaterial);
    }

    /// A statement counts as the AK's statement only when the AK signed it under its own name. The
    /// signature check refuses a statement that another key signed, whether it names the AK's
    /// qualified Name or the other key's own. The Name check refuses a statement that the AK's key
    /// signed but that names another qualified signer. The AK's own statement of the same object
    /// verifies.
    #[test]
    fn a_statement_by_another_signer_is_refused() {
        let ak = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let other = p256::ecdsa::SigningKey::from_slice(&[4; 32]).unwrap();
        let key = p256::ecdsa::SigningKey::from_slice(&[2; 32]).unwrap();
        let (ak_public, blob) = (unmarshal_public(&blob_of(&ak)).unwrap(), blob_of(&key));
        let (ak_qn, other_qn) = (Name::try_from(vec![0x0b; 34]).unwrap(), vec![0x0d; 34]);
        let (name, qn) = (recompute_name(&blob).unwrap(), vec![0x0c; 34]);
        let live = (
            unmarshal_public(&blob).unwrap(),
            Name::try_from(name.clone()).unwrap(),
            Name::try_from(qn.clone()).unwrap(),
        );
        let spki = material_of(&live.0).unwrap().spki.unwrap();
        let verify = |signer: &p256::ecdsa::SigningKey, signer_qn: &[u8]| {
            let (attest, signature) = certify_statement(signer, signer_qn, &name, &qn);
            verify_certified(&attest, &signature, &blob, &live, &ak_public, &ak_qn, Some(&spki))
        };
        verify(&ak, ak_qn.value()).unwrap();
        for qualified in [ak_qn.value(), other_qn.as_slice()] {
            assert_fires(&verify(&other, qualified).map(|_| ()), Check::AttestTpmSignature);
        }
        assert_fires(&verify(&ak, &other_qn).map(|_| ()), Check::AttestTpmSigner);
    }

    /// The attested Name and qualified Name must each be the loaded object's. A `TPM2_ReadPublic`
    /// answer that agrees on one of them only is refused (13, `attest.tpm.name`).
    #[test]
    fn both_attested_names_must_be_the_loaded_objects() {
        let ak = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let key = p256::ecdsa::SigningKey::from_slice(&[2; 32]).unwrap();
        let (ak_public, blob) = (unmarshal_public(&blob_of(&ak)).unwrap(), blob_of(&key));
        let ak_qn = Name::try_from(vec![0x0b; 34]).unwrap();
        let (name, qn) = (recompute_name(&blob).unwrap(), vec![0x0c; 34]);
        let (attest, signature) = certify_statement(&ak, ak_qn.value(), &name, &qn);
        let verify = |live_name: &[u8], live_qn: &[u8]| {
            let live = (
                unmarshal_public(&blob).unwrap(),
                Name::try_from(live_name.to_vec()).unwrap(),
                Name::try_from(live_qn.to_vec()).unwrap(),
            );
            let spki = material_of(&live.0).unwrap().spki.unwrap();
            verify_certified(&attest, &signature, &blob, &live, &ak_public, &ak_qn, Some(&spki)).map(|_| ())
        };
        let other = vec![0x0d; 34];
        verify(&name, &qn).unwrap();
        assert_fires(&verify(&name, &other), Check::AttestTpmName);
        assert_fires(&verify(&other, &qn), Check::AttestTpmName);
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

    /// A key at the AK handle is the AK only with every part of cakeys' template except `unique`:
    /// another key of the template passes, and a change of any one part, or a key of another
    /// type, is refused (13, `attest.tpm.ak`).
    #[test]
    fn only_a_key_of_the_ak_template_is_the_ak() {
        let template = ak_template().unwrap();
        let Public::Ecc { object_attributes, name_hashing_algorithm, auth_policy, parameters, .. } = template.clone()
        else {
            unreachable!("the AK template is ECC")
        };
        let ak = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let Public::Ecc { unique, .. } = unmarshal_public(&blob_of(&ak)).unwrap() else { unreachable!() };
        let with = |a: ObjectAttributes, n: HashingAlgorithm, p: Digest, q| Public::Ecc {
            object_attributes: a,
            name_hashing_algorithm: n,
            auth_policy: p,
            parameters: q,
            unique: unique.clone(),
        };
        check_ak(&with(object_attributes, name_hashing_algorithm, auth_policy.clone(), parameters), &template, 1)
            .unwrap();
        let unrestricted = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_sign_encrypt(true)
            .build()
            .unwrap();
        let p384_params = PublicEccParametersBuilder::new()
            .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha384)))
            .with_curve(EccCurve::NistP384)
            .with_is_signing_key(true)
            .with_is_decryption_key(false)
            .with_restricted(true)
            .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
            .build()
            .unwrap();
        let policy = Digest::try_from(vec![1; 32]).unwrap();
        let ek_rsa =
            ek::create_ek_public_from_default_template_2(AsymmetricAlgorithmSelection::Rsa(RsaKeyBits::Rsa2048), None)
                .unwrap();
        for other in [
            with(unrestricted, name_hashing_algorithm, auth_policy.clone(), parameters),
            with(object_attributes, HashingAlgorithm::Sha384, auth_policy.clone(), parameters),
            with(object_attributes, name_hashing_algorithm, policy, parameters),
            with(object_attributes, name_hashing_algorithm, auth_policy.clone(), p384_params),
            ek_rsa,
        ] {
            assert_fires(&check_ak(&other, &template, 1), Check::AttestTpmAk);
        }
    }

    /// A store blob is its size prefix and that many bytes. A prefix that points past the end, or
    /// no prefix, is a truncated blob (13).
    #[test]
    fn a_blob_is_its_size_prefix_and_content() {
        assert_eq!(blob_content(&[0, 3, 7, 8, 9], "public").unwrap(), [7, 8, 9]);
        assert_eq!(blob_content(&[0, 3, 7, 8, 9, 10], "public").unwrap(), [7, 8, 9]);
        for truncated in [&[0, 4, 7, 8, 9][..], &[0], &[]] {
            let e = blob_content(truncated, "public").unwrap_err();
            assert!(matches!(&e, KmError::Conflict(m) if m.contains("public blob is truncated")), "{e}");
        }
    }

    /// Returns a context on a "TPM" that answers every command with zeros, which no TPM sends:
    /// each command fails in the TCTI or in ESYS, as on a TPM that cannot be reached.
    pub(crate) fn mute_tpm() -> Context {
        context(&"device:/dev/zero".parse().unwrap()).unwrap()
    }

    /// When the TPM does not answer, each step that needs it is unavailable (16) at that step.
    /// None of them returns a value: no wrapping key, no "no EK certificate" (which would mean
    /// trust on first use), and no activated credential.
    #[test]
    fn a_tpm_that_does_not_answer_is_unavailable_at_each_step() {
        let unavailable = |r: Result<()>, step: &str| {
            assert!(matches!(&r, Err(KmError::Unavailable(m)) if m.contains(step)), "{step}: {r:?}");
        };
        unavailable(nv_ek_certificate(&mut mute_tpm()).map(drop), "EK certificate at NV index 0x01c0000a");
        let store = Store {
            parent: Parent { handle: 0x8100_0001, auth: vec![] },
            seal: super::super::store::Seal { pub_blob: pub_blob(), priv_blob: vec![0, 0], auth_salt: "ab".into() },
            tobjects: vec![],
            refused: vec![],
            path: "tpm2_pkcs11.sqlite3".into(),
        };
        unavailable(wrapping_key(&mut mute_tpm(), &store, b"123456", AuthSession::Password).map(drop), "token primary");
        let p256 = material_of(&unmarshal_public(&pub_blob()).unwrap()).unwrap().spki.unwrap();
        let rsa = id::rsa_spki(&[0xc5; 256], &[1, 0, 1]).unwrap();
        for ek_spki in [&p256, &rsa] {
            unavailable(endorsement_key(&mut mute_tpm(), ek_spki).map(drop), "creating the endorsement key");
        }
        let ed25519 =
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &[7; 32]].concat();
        let other = endorsement_key(&mut mute_tpm(), &ed25519);
        assert!(matches!(&other, Err(KmError::Unsupported(m)) if m.contains("RSA-2048 or P-256")), "{other:?}");
        let ak = ak_template().unwrap();
        unavailable(activate(&mut mute_tpm(), KeyHandle::Null, &ak, KeyHandle::Null, &p256), "EK's policy session");
    }

    /// A password session has no attributes to set. A salted session's attributes are set in ESYS,
    /// which refuses a session that it does not hold.
    #[test]
    fn only_a_salted_session_has_attributes_to_set() {
        let mut ctx = mute_tpm();
        session_attributes(&mut ctx, AuthSession::Password, true).unwrap();
        let unknown = SessionHandle::from(tss_esapi::handles::ObjectHandle::from(0x00ff_0000));
        let salted = AuthSession::create(SessionType::Hmac, unknown, HashingAlgorithm::Sha256).unwrap();
        let e = session_attributes(&mut ctx, salted, true).unwrap_err();
        assert!(matches!(&e, KmError::Unavailable(m) if m.contains("salted session's attributes")), "{e}");
    }

    /// On the software TPM: no Attestation Key is made outside `lock` (`provision`), and a read
    /// that finds none is unavailable (16) and leaves the handle free. Under `lock` the key is made,
    /// and a later read finds the same key without `provision`.
    #[test]
    fn swtpm_an_attestation_key_is_made_only_under_lock() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_an_attestation_key_is_made_only_under_lock", false) else {
            return;
        };
        let mut ctx = tpm.esys();
        let handle = 0x8100_0020;
        for _ in 0..2 {
            let e = attestation_key(&mut ctx, handle, false).unwrap_err();
            assert!(matches!(&e, KmError::Unavailable(m) if m.contains("`lock` provisions it")), "{e}");
        }
        let (_, made, name) = attestation_key(&mut ctx, handle, true).unwrap();
        let (_, read, again) = attestation_key(&mut ctx, handle, false).unwrap();
        assert_eq!((read, again), (made, name));
    }

    /// The swtpm keeps no EK certificate in NV: the read finds neither index and says so (`None`),
    /// so the AK is trusted on first use.
    #[test]
    fn swtpm_nv_holds_no_ek_certificate() {
        let Some(tpm) = super::super::swtpm::tpm("swtpm_nv_holds_no_ek_certificate", false) else { return };
        assert_eq!(nv_ek_certificate(&mut tpm.esys()).unwrap(), None);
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
        let (ak, ak_public, _) = attestation_key(&mut ctx, 0x8100_0021, true).unwrap();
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
