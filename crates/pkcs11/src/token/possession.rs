//! The proof of possession on the token (`cakeys_core::pop`, docs/DESIGN.md §3.6). The token
//! signs, derives with, decrypts or unwraps a fresh challenge, and the host checks the result.

mod plan;

pub(crate) use plan::proof_mechanisms;
pub use plan::{
    Derived, Fallback, OAEP, ProofSide, derive_any, digest_info, is_policy_default, oaep_of, oaep_params,
    proof_refusal, show, template_refusal,
};

use super::{
    Access, Attribute, AttributeType, AuthPin, Binding, Check, CkError, EcKdf, Ecdh1DeriveParams, EddsaParams,
    EddsaSignatureScheme, KeyType, KmError, Mechanism, MechanismType, Object, ObjectHandle, Reason, Result, RvError,
    Session, SessionKey, SessionObject, Token, Topic, UserType, Zeroizing, id, key_type_of, rv_name, rv_of,
};
use cakeys_core::pop;
use cakeys_core::sig::digest;
use cakeys_profile::{Capability, Profile};
use cryptoki::context::Function;
use plan::{RSA_SIGN, after_sealed, ecdsa_hash, oaep_hash_refused, permitted, rsa_sign, rsa_signature};

impl Token {
    /// Returns the binding with which the private key `h` is proven and recorded, starting from
    /// the `planned` binding (`cakeys_core::plan::binding`). `pop-sign` becomes `pop-sign-pin`
    /// when the token reports the key as `CKA_ALWAYS_AUTHENTICATE`. The function uses the
    /// attribute that it observes on the token, whether or not the spec declares it
    /// (docs/DESIGN.md §3.6).
    ///
    /// # Errors
    ///
    /// `Unavailable` for `pop-ecdh`, `pop-decrypt` or `pop-unwrap` on a `CKA_ALWAYS_AUTHENTICATE`
    /// key, because only the sign path performs the login for each use.
    pub fn recorded_binding(&self, h: ObjectHandle, planned: Option<Binding>) -> Result<Option<Binding>> {
        let Some(b) = planned.filter(|b| b != &Binding::TokenAsserted) else { return Ok(planned) };
        let always =
            matches!(self.attr(h, AttributeType::AlwaysAuthenticate)?, Some(Attribute::AlwaysAuthenticate(true)));
        Ok(Some(match b {
            _ if !always => b,
            Binding::PopSign | Binding::PopSignPin => Binding::PopSignPin,
            _ => {
                return Err(KmError::Unavailable(
                    format!(
                        "the private key on token '{}' is CKA_ALWAYS_AUTHENTICATE; only binding = \"pop-sign\" \
                     proves possession with its per-use PIN; adopt it publicOnly, or opt in with binding = \
                     \"token-asserted\"",
                        self.name
                    )
                    .into(),
                ));
            }
        }))
    }

    /// Runs the proof of possession (`cakeys_core::pop`, docs/DESIGN.md §3.6) with the [recorded
    /// binding](Self::recorded_binding). The proof shows that the private key `h` holds the
    /// private half of `spki`, which is the public key that the identity hashes, and it uses the
    /// capability that the binding names. A proof that does not verify is a `Conflict`. A token
    /// that cannot give the proof returns `Unsupported` or `Unavailable`, and the proof never
    /// passes in that case. `token-asserted` proves nothing. `caprobe` uses this function to
    /// measure a token's `prove.*` capabilities on keys that it generated, so the probe measures
    /// the same proof that the verbs run.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::check_proof`]. `Conflict` for a proof that does not verify.
    /// `Unsupported` or `Unavailable` for a proof that the token cannot give.
    pub fn prove_binding(&self, h: ObjectHandle, object: Object<'_>, spki: &[u8], binding: Binding) -> Result<()> {
        self.check_proof(object, binding)?;
        let msg = pop::challenge(spki)?;
        match binding {
            Binding::PopSign | Binding::PopSignPin => self.prove_sign(h, object, spki, &msg, binding),
            Binding::PopEcdh => self.prove_ecdh(h, spki, &msg),
            Binding::PopDecrypt => self.prove_decrypt(h, spki),
            Binding::PopUnwrap => self.prove_unwrap(h, spki, &msg),
            Binding::TokenAsserted | Binding::HostPlaintext => Ok(()),
        }
    }

    /// `pop-sign`: the token signs the challenge, and the host verifies the signature. When
    /// `binding` is `pop-sign-pin`, a context-specific login authorizes the signature. An RSA key
    /// signs with the mechanism and the scheme that [`rsa_signature`] chooses for it.
    fn prove_sign(&self, h: ObjectHandle, object: Object<'_>, spki: &[u8], msg: &[u8], binding: Binding) -> Result<()> {
        // The allowed mechanisms are read once. They narrow the mechanism here, and they choose
        // the RSA signature below.
        let allowed = self.allowed_if_readable(h)?;
        let permits = |m| permitted(allowed.as_deref(), m);
        let usable = |m: MechanismType| self.has(m) && permits(m);
        let none_allowed = |ms: &[MechanismType]| self.none_allowed(ms);
        let mut rsa = pop::RsaSignature::Pkcs1v15(pop::HashAlg::Sha256);
        let (mech, data) = match key_type_of(object)? {
            KeyType::EC => {
                let hash = ecdsa_hash(object)?;
                let hashed = match hash {
                    pop::HashAlg::Sha256 => Mechanism::EcdsaSha256,
                    pop::HashAlg::Sha384 => Mechanism::EcdsaSha384,
                    pop::HashAlg::Sha512 => Mechanism::EcdsaSha512,
                };
                let raw = MechanismType::ECDSA;
                if usable(hashed.mechanism_type()) {
                    (hashed, msg.to_vec())
                } else if permits(raw) {
                    (Mechanism::Ecdsa, digest(hash, msg))
                } else {
                    return Err(none_allowed(&[hashed.mechanism_type(), raw]));
                }
            }
            KeyType::EC_EDWARDS => {
                if !permits(MechanismType::EDDSA) {
                    return Err(none_allowed(&[MechanismType::EDDSA]));
                }
                (self.runnable(Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure))), msg.to_vec())
            }
            KeyType::RSA => {
                let Some((m, scheme)) = rsa_signature(allowed.as_deref(), |m| self.has(m)) else {
                    return Err(none_allowed(&RSA_SIGN.map(|(m, _)| m)));
                };
                rsa = scheme;
                rsa_sign(m, scheme, msg)
            }
            kt => return Err(KmError::Unsupported(format!("proof of possession for {kt}").into())),
        };
        let refused = self.proof_failed(Check::PopSign, "C_Sign", "sign", "CKA_SIGN");
        let sig = if binding == Binding::PopSignPin {
            self.sign_with_pin(&mech, h, &data, refused)?
        } else {
            self.session.sign(&mech, h, &data).map_err(refused)?
        };
        pop::verify(spki, msg, &sig, rsa)
    }

    /// Signs with a `CKA_ALWAYS_AUTHENTICATE` key, which needs a login for each use. The sequence
    /// is `C_SignInit`, then the context-specific login, then a single-part `C_Sign` (PKCS#11 3.2
    /// §5.1), which every signing mechanism offers. The login happens exactly once and is never
    /// retried. The PIN is the one that opened the session, so it cannot be wrong, and a
    /// successful login uses up no retry. A failure (for example, because another process locked
    /// the PIN in the meantime) is `Unavailable`. The sign after `C_SignInit` is cryptoki's
    /// `Session::sign_single`.
    fn sign_with_pin(
        &self,
        mech: &Mechanism,
        h: ObjectHandle,
        data: &[u8],
        refused: impl Fn(CkError) -> KmError,
    ) -> Result<Vec<u8>> {
        let pin = self.pin.as_deref().ok_or_else(|| {
            KmError::Unavailable(
                format!(
                    "token '{}': the private key is CKA_ALWAYS_AUTHENTICATE and needs the user PIN per use; \
                 configure pinFile or pinEnv",
                    self.name
                )
                .into(),
            )
        })?;
        self.session.sign_init(mech, h).map_err(&refused)?;
        if let Err(e) =
            self.session.login(UserType::ContextSpecific, Some(&AuthPin::new(Box::<str>::from(pin.as_str()))))
        {
            // `C_SignFinal` always ends the operation, so the session stays usable for the next
            // proof.
            let _ = self.session.sign_final();
            return Err(KmError::Unavailable(
                format!(
                    "C_Login(CKU_CONTEXT_SPECIFIC) for the CKA_ALWAYS_AUTHENTICATE key on token '{}': {}; \
                 not retried",
                    self.name,
                    rv_name(&e)
                )
                .into(),
            )
            .with_rv(rv_of(&e)));
        }
        self.session.sign_single(data).map_err(refused)
    }

    /// `pop-ecdh`: the host holds an ephemeral key and the MAC of the challenge under the shared
    /// secret. The token derives the same secret with `CKM_ECDH1_DERIVE` into a non-extractable
    /// session key and computes the MAC of the challenge with it. The two MACs are equal only if
    /// the token's private key is the one that `spki` names. A token without HMAC, or a token
    /// whose profile says that it derives only into an extractable secret
    /// (`derive.ecdh.sealed` is no, as for ykcs11 \[src\]), uses [`Self::prove_ecdh_extractable`]
    /// instead. A token that refuses the sealed form, when its profile does not decide
    /// `derive.ecdh.sealed`, also falls back to [`Self::prove_ecdh_extractable`].
    fn prove_ecdh(&self, h: ObjectHandle, spki: &[u8], msg: &[u8]) -> Result<()> {
        if !self.proof_permits(h)?(MechanismType::ECDH1_DERIVE) {
            return Err(self.none_allowed(&[MechanismType::ECDH1_DERIVE]));
        }
        let ch = pop::ecdh_challenge(spki, msg)?;
        if !self.ecdh_seals() {
            return self.prove_ecdh_extractable(h, spki, &ch);
        }
        // Run the extractable form after the sealed form failed for the reason `why`. A failure of
        // the extractable form also names `why`.
        let extractable_after =
            |why: String| self.prove_ecdh_extractable(h, spki, &ch).map_err(|e| after_sealed(e, &why));
        // An unknown answer means that the run tries. When the module refuses to derive into a
        // sealed secret, the proof uses the extractable secret. Only a refusal of the template
        // causes this fallback. A key that may not derive, or a derivation that failed, is the
        // result of the proof, and the proof does not derive again.
        let failed = self.proof_failed(Check::PopEcdh, "C_DeriveKey", "derive", "CKA_DERIVE");
        let sealed = self.proof_secret(Binding::PopEcdh, true)?;
        let (derived, rw) = match self.derive_for_proof(h, &ch.peer, &sealed, ch.secret.len())? {
            Ok(derived) => derived,
            Err(e) if template_refusal(&e) => return extractable_after(failed(e).to_string()),
            Err(e) => return Err(failed(e)),
        };
        let session = rw.as_ref().unwrap_or(&self.session);
        let derived = SessionObject::new(session, derived);
        let tag = match session.sign(&Mechanism::Sha256Hmac, derived.handle(), msg) {
            Ok(tag) => tag,
            // The module does not compute a MAC with a sealed secret (tpm2-pkcs11 [run], which
            // reports `CKR_GENERAL_ERROR`). No operation began, so the extractable form is tried,
            // as for a refused derivation, unless the device or session itself failed.
            Err(e @ CkError::Pkcs11(rv, cryptoki::context::Function::SignInit))
                if matches!(rv, RvError::GeneralError) || !super::device_failed(&e) =>
            {
                drop(derived);
                return extractable_after(format!("C_SignInit with the sealed secret: {e}"));
            }
            Err(e) => {
                return Err(KmError::Unavailable(
                    format!("C_Sign (ECDH proof of possession) on token '{}': {e}", self.name).into(),
                )
                .with_rv(rv_of(&e)));
            }
        };
        drop(derived);
        if !pop::ct_eq(&ch.mac, &tag) {
            return Err(KmError::Conflict(Reason::check(
                Check::PopEcdh,
                format!(
                    "proof of possession failed: the private key did not derive for the public key {}",
                    id::sri(spki)
                ),
            )));
        }
        Ok(())
    }

    /// `pop-ecdh` on a token that derives only into an extractable secret. The token derives the
    /// secret into a session object, and the host reads the object's `CKA_VALUE` and compares it
    /// with the shared secret that the host computed itself. The secret comes from a single-use
    /// ephemeral key that the host generated, so reading it reveals nothing that the host did not
    /// already hold.
    fn prove_ecdh_extractable(&self, h: ObjectHandle, spki: &[u8], ch: &pop::EcdhChallenge) -> Result<()> {
        let failed = self.proof_failed(Check::PopEcdh, "C_DeriveKey", "derive", "CKA_DERIVE");
        let (derived, rw) = self
            .derive_for_proof(h, &ch.peer, &self.proof_secret(Binding::PopEcdh, false)?, ch.secret.len())?
            .map_err(failed)?;
        let session = rw.as_ref().unwrap_or(&self.session);
        let derived = SessionObject::new(session, derived);
        let value = session.get_attributes(derived.handle(), &[AttributeType::Value]);
        drop(derived);
        // The value is zeroized, as the host's copy of the same secret is,
        // although it reveals nothing.
        let value = match value.map(|v| v.into_iter().next()) {
            Ok(Some(Attribute::Value(v))) => Zeroizing::new(v),
            Ok(_) => {
                return Err(KmError::Unavailable(
                    format!("token '{}': the derived secret has no CKA_VALUE", self.name).into(),
                ));
            }
            Err(e) => {
                return Err(KmError::Unavailable(
                    format!("C_GetAttributeValue (ECDH proof of possession) on token '{}': {e}", self.name).into(),
                )
                .with_rv(rv_of(&e)));
            }
        };
        if !pop::ct_eq(&ch.secret, &value) {
            return Err(KmError::Conflict(Reason::check(
                Check::PopEcdh,
                format!(
                    "proof of possession failed: the private key did not derive for the public key {}",
                    id::sri(spki)
                ),
            )));
        }
        Ok(())
    }

    /// Calls `C_DeriveKey` for a proof, with the ephemeral public key `peer`. The derivation runs
    /// in the verb's session. When that session refuses it as read-only, the derivation runs in a
    /// read-write session that is opened for it. tpm2-pkcs11 needs this, because it stores derived
    /// secrets as rows in its store and therefore derives only in a read-write session
    /// (`derive.read-only = false` \[run\]). The read-write session is returned, so that the
    /// caller uses and destroys the secret in the session where it exists. The module's refusal is
    /// returned unchanged as the inner error, so that the caller can tell a refused template from
    /// a failed derivation.
    fn derive_for_proof(
        &self,
        h: ObjectHandle,
        peer: &[u8],
        template: &[Attribute],
        len: usize,
    ) -> Result<std::result::Result<(ObjectHandle, Option<Session>), CkError>> {
        let mech = Mechanism::Ecdh1Derive(Ecdh1DeriveParams::new(EcKdf::null(), peer));
        // When a module refuses the policy defaults in the template, `derive_any` derives
        // without them, because the proof needs only the shared secret.
        Ok(match derive_any(&self.session, &mech, h, template, len) {
            Ok(derived) => Ok((derived.handle, None)),
            Err(CkError::Pkcs11(RvError::SessionReadOnly, _)) => {
                let rw = self.extra_session(Access::Write)?;
                derive_any(&rw, &mech, h, template, len).map(|derived| (derived.handle, Some(rw)))
            }
            Err(e) => Err(e),
        })
    }

    /// `pop-decrypt`: the host encrypts a fresh secret ([`pop::secret`]) to the public key with
    /// RSA-OAEP, or with PKCS #1 v1.5 when the token or the key's allowed mechanisms offer only
    /// `CKM_RSA_PKCS`. The token decrypts it with the private key. The plaintext matches only if
    /// the token's private key is the one that `spki` names. OAEP uses the first hash in [`OAEP`]
    /// that the token does not refuse before it decrypts.
    fn prove_decrypt(&self, h: ObjectHandle, spki: &[u8]) -> Result<()> {
        // The secret is 32 bytes and not the 78-byte challenge, because OAEP with SHA-256 cannot
        // carry 78 bytes in a 1024-bit key.
        let secret = pop::secret()?;
        let msg = secret.as_slice();
        let permits = self.proof_permits(h)?;
        let usable = |m: MechanismType| self.has(m) && permits(m);
        let (oaep, v15) = (MechanismType::RSA_PKCS_OAEP, MechanismType::RSA_PKCS);
        let failed = self.proof_failed(Check::PopDecrypt, "C_Decrypt", "decrypt", "CKA_DECRYPT");
        let plain = if usable(oaep) || (permits(oaep) && !usable(v15)) {
            // Try each hash in turn. The refusal of the last hash is the result of the proof.
            let mut plain = None;
            for (i, padding) in OAEP.into_iter().enumerate() {
                let Some((params, _)) = oaep_params(padding) else { continue };
                let cipher = pop::rsa_encrypt(spki, padding, msg)?;
                match self.session.decrypt(&Mechanism::RsaPkcsOaep(params), h, &cipher) {
                    Ok(p) => {
                        plain = Some(p);
                        break;
                    }
                    Err(e) if i + 1 < OAEP.len() && oaep_hash_refused(&e, Function::DecryptInit) => {}
                    Err(e) => return Err(failed(e)),
                }
            }
            plain.ok_or_else(|| {
                KmError::Unavailable(format!("token '{}': no OAEP hash to decrypt with", self.name).into())
            })?
        } else if permits(v15) {
            let cipher = pop::rsa_encrypt(spki, pop::RsaPadding::Pkcs1v15, msg)?;
            self.session.decrypt(&Mechanism::RsaPkcs, h, &cipher).map_err(failed)?
        } else {
            return Err(self.none_allowed(&[oaep, v15]));
        };
        let plain = Zeroizing::new(plain);
        if !pop::ct_eq(msg, &plain) {
            return Err(KmError::Conflict(Reason::check(
                Check::PopDecrypt,
                format!(
                    "proof of possession failed: the private key did not decrypt for the public key {}",
                    id::sri(spki)
                ),
            )));
        }
        Ok(())
    }

    /// `pop-unwrap`: the host wraps a fresh secret to the public key with RSA-OAEP. The token
    /// unwraps it into a non-extractable session key and computes the MAC of the challenge with
    /// it. The two MACs are equal only if the token's private key is the one that `spki` names.
    /// No plaintext leaves the token, so a transport key can prove possession without
    /// `CKA_DECRYPT`. OAEP uses the first hash in [`OAEP`] that the token does not refuse.
    fn prove_unwrap(&self, h: ObjectHandle, spki: &[u8], msg: &[u8]) -> Result<()> {
        if !self.proof_permits(h)?(MechanismType::RSA_PKCS_OAEP) {
            return Err(self.none_allowed(&[MechanismType::RSA_PKCS_OAEP]));
        }
        let template = self.proof_secret(Binding::PopUnwrap, true)?;
        let failed = self.proof_failed(Check::PopUnwrap, "C_UnwrapKey", "unwrap", "CKA_UNWRAP");
        // As for a derivation, a module that stores session keys as rows in its store unwraps
        // only in a read-write session. `C_UnwrapKey` is a single call, so a refused hash leaves
        // no active operation that would affect the next try.
        let mut rw: Option<Session> = None;
        // Try each hash in turn, and start again from the first hash once a read-write session
        // is open. The refusal of the last hash is the result of the proof.
        let mut next = 0;
        let (key, ch) = loop {
            let Some((padding, params)) = OAEP.get(next).and_then(|p| Some((*p, oaep_params(*p)?.0))) else {
                return Err(KmError::Unavailable(format!("token '{}': no OAEP hash to unwrap with", self.name).into()));
            };
            let ch = pop::unwrap_challenge(spki, msg, padding)?;
            let session = rw.as_ref().unwrap_or(&self.session);
            match session.unwrap_key(&Mechanism::RsaPkcsOaep(params), h, &ch.wrapped, &template) {
                Ok(k) => break (k, ch),
                Err(CkError::Pkcs11(RvError::SessionReadOnly, _)) if rw.is_none() => {
                    rw = Some(self.extra_session(Access::Write)?);
                    next = 0;
                }
                Err(e) if next + 1 < OAEP.len() && oaep_hash_refused(&e, Function::UnwrapKey) => next += 1,
                Err(e) => return Err(failed(e)),
            }
        };
        let session = rw.as_ref().unwrap_or(&self.session);
        let key = SessionObject::new(session, key);
        let tag = session.sign(&Mechanism::Sha256Hmac, key.handle(), msg);
        drop(key);
        let tag = tag.map_err(|e| {
            KmError::Unavailable(format!("C_Sign (unwrap proof of possession) on token '{}': {e}", self.name).into())
                .with_rv(rv_of(&e))
        })?;
        if !pop::ct_eq(&ch.mac, &tag) {
            return Err(KmError::Conflict(Reason::check(
                Check::PopUnwrap,
                format!(
                    "proof of possession failed: the private key did not unwrap for the public key {}",
                    id::sri(spki)
                ),
            )));
        }
        Ok(())
    }

    /// Returns a function that says whether the private key's own `CKA_ALLOWED_MECHANISMS` allows
    /// a proof to use a mechanism. The list narrows the choice only when it can be read. When the
    /// attribute is absent or the module refuses to read it, every mechanism is allowed. A proof
    /// records only its binding and never the mechanism, so a choice that differs between runs
    /// changes nothing that the lock records.
    fn proof_permits(&self, h: ObjectHandle) -> Result<impl Fn(MechanismType) -> bool> {
        let allowed = self.allowed_if_readable(h)?;
        Ok(move |m| permitted(allowed.as_deref(), m))
    }

    /// Returns the refusal of a proof because the key's `CKA_ALLOWED_MECHANISMS` allows none of
    /// `ms`.
    fn none_allowed(&self, ms: &[MechanismType]) -> KmError {
        KmError::Unsupported(
            format!(
                "token '{}': the key's CKA_ALLOWED_MECHANISMS allows none of {} for a proof of possession",
                self.name,
                ms.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
            )
            .into(),
        )
    }

    /// Returns what this token offers a proof of possession ([`proof_refusal`]): its usable
    /// mechanisms, and whether it unwraps at all (the `[migration] unwraps` row of its profile).
    pub fn proof_side(&self) -> ProofSide<'_> {
        let profile = self.profiles.module.as_ref();
        ProofSide {
            token: &self.name,
            profile: profile.map(|p| p.profile.as_str()),
            has: Box::new(|m| self.has(m)),
            unwraps: profile.and_then(Profile::unwraps) != Some(false),
        }
    }

    /// Checks whether this token can give a proof of possession by `binding` of a private key of
    /// `object` ([`proof_refusal`]). The check runs before anything is generated or proven.
    ///
    /// # Errors
    ///
    /// `Unsupported` (exit 15), with the provider's hint, when the token cannot give the proof.
    /// `Unsupported` for a key type for which no proof is defined.
    pub fn check_proof(&self, object: Object<'_>, binding: Binding) -> Result<()> {
        match proof_refusal(object, binding, &self.proof_side())? {
            Some(why) => Err(self.unsupported_for(Topic::Mechanism, why)),
            None => Ok(()),
        }
    }

    /// Returns the function that maps a failure of the proof's module call `call` to an error.
    /// When the token refuses to `op` with the key, the error is `Unsupported`, and the message
    /// says that the spec needs `attr` or the opt-out. When the token finds the challenge invalid,
    /// the challenge was made for a key other than the one that the token holds, so the error is
    /// a `Conflict`; the host encrypted or wrapped the challenge to the public key that the
    /// identity names. Every other failure is `Unavailable`.
    fn proof_failed(
        &self,
        check: Check,
        call: &'static str,
        op: &'static str,
        attr: &'static str,
    ) -> impl Fn(CkError) -> KmError {
        move |e| {
            let rv = rv_of(&e);
            self.proof_failure(check, call, op, attr, e).with_rv(rv)
        }
    }

    /// The mapping of [`Self::proof_failed`], before the return value is attached.
    fn proof_failure(
        &self,
        check: Check,
        call: &'static str,
        op: &'static str,
        attr: &'static str,
        e: CkError,
    ) -> KmError {
        match e {
            CkError::Pkcs11(
                RvError::KeyFunctionNotPermitted
                | RvError::MechanismInvalid
                | RvError::KeyTypeInconsistent
                | RvError::FunctionNotSupported,
                _,
            ) => self.unsupported_for(Topic::Mechanism, format!(
                "token '{}' refused to {op} with the private key ({}: {e}); proving possession needs {attr}, or opt \
                 in with binding = \"token-asserted\"",
                self.name,
                rv_name(&e)
            )),
            CkError::Pkcs11(
                RvError::EncryptedDataInvalid
                | RvError::EncryptedDataLenRange
                | RvError::WrappedKeyInvalid
                | RvError::WrappedKeyLenRange,
                _,
            ) => KmError::Conflict(Reason::check(check, format!(
                    "proof of possession failed: the private key on token '{}' did not {op} what was made for its \
                 public key ({call}: {}: {e})",
                    self.name,
                    rv_name(&e)
                ))),
            e => KmError::Unavailable(
                format!("{call} (proof of possession) on token '{}': {}: {e}", self.name, rv_name(&e)).into(),
            ),
        }
    }

    /// Returns whether a `pop-ecdh` proof first derives into a sealed secret
    /// ([`Self::prove_ecdh`]). It uses [`crate::ops::ecdh_seals`], which a plan also calls without
    /// the token.
    pub(crate) fn ecdh_seals(&self) -> bool {
        let derive_sealed = self.profiles.module.as_ref().and_then(|p| p.answer(&Capability::DeriveSealed));
        crate::ops::ecdh_seals(derive_sealed, Some(self.has(MechanismType::SHA256_HMAC))) == Some(true)
    }

    /// Returns the template of the session secret that a proof makes on the token (`pop-ecdh`
    /// derives it, and `pop-unwrap` unwraps it), as the provider adjusts it. When `sealed` is
    /// true, the secret is sensitive, never extractable, and usable only for signing, so that the
    /// token computes the MAC with it. Otherwise, it is the readable secret of
    /// [`Self::prove_ecdh_extractable`].
    fn proof_secret(&self, binding: Binding, sealed: bool) -> Result<Vec<Attribute>> {
        self.session_template(SessionKey::ProofSecret { binding, sealed })
    }
}
