//! The wrap probes (docs/CAPROBE.md): key wrapping and unwrapping under the transport key, and
//! the check that the module also unwraps blobs that the host made.

use cakeys_pkcs11::token::SessionObject;
use cryptoki::mechanism::aead::GcmParams;

use super::{
    Attribute, Capability, Checked, CkError, Draft, KeyType, KmError, Kt, Locator, Made, Mechanism, OaepHash,
    ObjectClass, ObjectHandle, RsaPadding, RvError, Session, ckr, evidence, moves, pop, refused, secret_template,
    token,
};

/// Builds the unwrap template for an AES session key whose value is verified on the host via
/// `CKM_AES_ECB` / `same_aes`. Always sets `CKA_ENCRYPT = true` explicitly so modules that
/// default `CKA_ENCRYPT` to `false` (such as Kryoptic) can verify the unwrapped key.
fn verified_aes_unwrap_template(label: Option<&str>, extra: &[Attribute]) -> Vec<Attribute> {
    let mut template = Vec::with_capacity(4 + usize::from(label.is_some()) + extra.len());
    template.push(Attribute::Token(false));
    if let Some(label) = label {
        template.push(Attribute::Label(label.as_bytes().to_vec()));
    }
    template.push(Attribute::Class(ObjectClass::SECRET_KEY));
    template.push(Attribute::KeyType(KeyType::AES));
    template.push(Attribute::Encrypt(true));
    template.extend_from_slice(extra);
    template
}

/// Unwraps a scratch AES token key under `unwraps` with `mech`, returning its handle and scratch
/// label.
fn unwrap_aes(
    made: &mut Made,
    mech: &Mechanism,
    unwraps: ObjectHandle,
    wrapped: &[u8],
) -> std::result::Result<(ObjectHandle, String), CkError> {
    let (label, id) = made.scratch.next_label_id();
    let template = [
        Attribute::Token(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(id.as_bytes().to_vec()),
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
    ];
    let h = made.session.unwrap_key(mech, unwraps, wrapped, &template)?;
    made.scratch.track(&[h], &label, Some(&id));
    Ok((h, label))
}

/// Finds the OAEP hashes that the module actually implements, and probes the unwrap-template
/// rule. For each hash, the probe wraps the new AES key under the public half of the new RSA
/// transport key and unwraps it again with the private half, and only a complete round trip
/// counts. The module must also unwrap a blob that the host made with the same hash
/// ([`host_blob`]). The unwrap-template rule is whether the module accepts an unwrap template
/// that carries `CKA_VALUE_LEN`, which `SoftHSM` refuses with `CKR_ATTRIBUTE_READ_ONLY`.
pub(super) fn probe_wrapping(
    made: &mut Made,
    profile: &mut Draft,
    transport: (ObjectHandle, ObjectHandle),
    aes: ObjectHandle,
) {
    let session = made.session;
    let (wraps, unwraps) = transport;
    // Each parameter set uses MGF1 with the same hash, as a transport wrap does (`OaepHash`).
    let oaep_of = |hash| {
        let (params, name) = token::oaep_of(hash);
        (Mechanism::RsaPkcsOaep(params), name)
    };
    let mut round_trips = Vec::new();
    // The row of each hash is written in this loop. It is a yes when the host's blob decodes, or
    // an unverified yes from the module's own round trip when the host's blob cannot decide. It
    // is a no for the module's refusal or for the host's finding, and any other failure writes no
    // row. The `--oaep` verdicts cite the evidence of each failure (`Effective::oaep`).
    let failed = |made: &mut Made, profile: &mut Draft, name: &str, why: String, rv: Option<u64>| {
        let cap = Capability::WrapOaep(name.to_owned());
        match rv {
            None => profile.wrong(cap, why),
            rv => profile.refused(&mut made.undetermined, cap, rv, why),
        }
    };
    for hash in OaepHash::ALL {
        let (mech, name) = oaep_of(hash);
        // Wrapping is encryption, so the public half wraps and the private half unwraps.
        let wrapped = match session.wrap_key(&mech, wraps, aes) {
            Ok(w) => w,
            Err(e) => {
                failed(made, profile, name, format!("wrapping fails: {}", ckr(&e)), token::rv_of(&e));
                continue;
            }
        };
        match unwrap_aes(made, &mech, unwraps, &wrapped) {
            Ok((h, _)) => {
                // Only the key that was wrapped counts as the key that came back. A module that
                // wraps and unwraps with another hash than the one asked for passes its own round
                // trip, so a blob that the host made with this hash must also decode.
                if same_key(session, aes, h) == Some(false) {
                    failed(made, profile, name, "unwraps its own blob to another key".into(), None);
                    continue;
                }
                let cap = Capability::WrapOaep(name.to_owned());
                match host_blob(made, &mech, wraps, unwraps, hash) {
                    HostBlob::Decodes(checked) => {
                        round_trips.push((name, hash));
                        profile.yes(cap, checked, None);
                    }
                    HostBlob::Refused(why, rv) => failed(made, profile, name, why, rv),
                    HostBlob::Untold(why) => {
                        made.undetermined.push(format!(
                            "wrap.rsa-oaep.{name} rests on the module's own round trip, not a host-made blob: {why}"
                        ));
                        round_trips.push((name, hash));
                        profile.yes(cap, Checked::unverified(), None);
                    }
                }
            }
            Err(e) => failed(made, profile, name, format!("wraps but does not unwrap: {}", ckr(&e)), token::rv_of(&e)),
        }
    }
    // An empty list means that the probe ran and no hash completed a round trip, which differs
    // from `None` (never probed).
    profile.wrap_oaep = Some(round_trips.iter().map(|(_, hash)| *hash).collect());
    // The unwrap-template rule is probed with the first hash that completed a round trip, and it
    // stays unprobed when there is none.
    if let Some((_, hash)) = round_trips.first().copied() {
        probe_unwrap_value_len(made, profile, transport, aes, hash);
    }
}

/// Probes whether the module accepts `CKA_VALUE_LEN` in an RSA-OAEP unwrap template, verifying
/// the unwrapped AES key on the host when possible.
fn probe_unwrap_value_len(
    made: &mut Made,
    profile: &mut Draft,
    (wraps, unwraps): (ObjectHandle, ObjectHandle),
    aes: ObjectHandle,
    hash: OaepHash,
) {
    let session = made.session;
    let (params, _) = token::oaep_of(hash);
    let mech = Mechanism::RsaPkcsOaep(params);
    let host_value = moves::AES_KEYS[2];
    let host_wrapped = made
        .tok
        .material_spki(wraps)
        .ok()
        .flatten()
        .and_then(|spki| pop::rsa_encrypt(&spki, RsaPadding::Oaep(hash), host_value).ok());
    let (wrapped, from_host) = match host_wrapped {
        Some(blob) => (blob, true),
        None => match session.wrap_key(&mech, wraps, aes) {
            Ok(wrapped) => (wrapped, false),
            // The key wrapped a moment ago, so this failure leaves the row unprobed, with a note
            // that says why.
            Err(e) => {
                profile.note("unwrap-template".into(), format!("CKA_VALUE_LEN: wrapping the key again: {}", ckr(&e)));
                return;
            }
        },
    };
    // The unwrapped key is a session key. SoftHSM refuses the template (CKR_ATTRIBUTE_READ_ONLY)
    // but keeps the token object that it started to create, without a label, so no cleanup can
    // find that object. A session object goes away with the session (caprobe's fault table).
    let (label, id) = made.scratch.next_label_id();
    let template = verified_aes_unwrap_template(
        Some(&label),
        &[Attribute::Id(id.as_bytes().to_vec()), Attribute::ValueLen(32.into())],
    );
    let with_len = session.unwrap_key(&mech, unwraps, &wrapped, &template);
    let cap = Capability::UnwrapTemplate("CKA_VALUE_LEN".into());
    match with_len {
        Ok(h) => {
            made.scratch.track(&[h], &label, Some(&id));
            let verified = if from_host {
                match Checked::verified(moves::same_aes(made, h, host_value)) {
                    Ok(checked) => Some(Ok(checked)),
                    Err(KmError::Conflict(_)) => Some(Err(())),
                    Err(_) => None,
                }
            } else {
                same_key_checked(session, aes, h)
            };
            match verified {
                Some(Ok(checked)) => profile.yes(cap, checked, None),
                Some(Err(())) => profile.wrong(cap, "unwraps with CKA_VALUE_LEN to another key".into()),
                None => profile.yes(cap, Checked::unverified(), None),
            }
        }
        Err(e @ CkError::Pkcs11(RvError::AttributeReadOnly, _)) => {
            profile.refused(
                &mut made.undetermined,
                cap,
                token::rv_of(&e),
                "CKR_ATTRIBUTE_READ_ONLY in an unwrap template".into(),
            );
        }
        // The module neither accepted the template nor gave the refusal that the rule names, so
        // the row stays unprobed.
        Err(e) => {
            profile.note("unwrap-template".into(), format!("CKA_VALUE_LEN: {}", ckr(&e)));
        }
    }
}

/// Tests each key wrap that the module advertises with a round trip: the AES key is wrapped and
/// unwrapped again, under a new AES key-encryption key (`CKM_AES_KEY_WRAP`,
/// `CKM_AES_KEY_WRAP_PAD`, and `CKM_AES_KEY_WRAP_KWP`) or under the RSA transport key
/// (`CKM_RSA_AES_KEY_WRAP`, with either OAEP hash). `CKM_AES_KEY_WRAP_KWP` and
/// `CKM_RSA_AES_KEY_WRAP` are tried only when this build has the `kwp` feature. A mechanism that
/// the module refuses as a mechanism (`CKR_MECHANISM_INVALID`, `CKR_FUNCTION_NOT_SUPPORTED`)
/// becomes a `subtract` row: AWS `CloudHSM` lists `CKM_AES_KEY_WRAP` and `CKM_AES_KEY_WRAP_PAD`
/// with `CKF_WRAP | CKF_UNWRAP` and refuses both \[run\]. Any other refusal becomes a note and
/// never a subtraction, because the probe's template or key may have caused it, not the
/// mechanism.
pub(super) fn probe_key_wraps(
    made: &mut Made,
    profile: &mut Draft,
    transport: (ObjectHandle, ObjectHandle),
    aes: ObjectHandle,
) {
    let session = made.session;
    let kek = wrapping_kek(made);
    // For each wrap: its name, its variants (one for each OAEP hash for CKM_RSA_AES_KEY_WRAP),
    // its wrapping key and its unwrapping key.
    let mut wraps: Vec<(&str, Vec<KeyWrap>, ObjectHandle, ObjectHandle)> = Vec::new();
    if let Some(kek) = kek {
        wraps.push(("CKM_AES_KEY_WRAP", vec![KeyWrap::Aes(Mechanism::AesKeyWrap)], kek, kek));
        wraps.push(("CKM_AES_KEY_WRAP_PAD", vec![KeyWrap::Aes(Mechanism::AesKeyWrapPad)], kek, kek));
        if let Some((kwp, _)) = cakeys_pkcs11::binding::aes_key_wrap_kwp() {
            wraps.push(("CKM_AES_KEY_WRAP_KWP", vec![KeyWrap::Aes(kwp)], kek, kek));
        }
        wraps.push(("CKM_AES_CBC_PAD", vec![KeyWrap::Aes(Mechanism::AesCbcPad([7; 16]))], kek, kek));
    }
    if cakeys_pkcs11::binding::HAS_KWP {
        let hashes = OaepHash::ALL.map(KeyWrap::RsaAes);
        wraps.push(("CKM_RSA_AES_KEY_WRAP", hashes.into(), transport.0, transport.1));
    }
    let advertised = made.tok.advertised();
    for (name, variants, wraps_with, unwraps_with) in wraps {
        if !advertised.iter().any(|a| a == name)
            || (CIPHERS.contains(&name) && !flags_wrap(&profile.out.mechanism_info, name))
        {
            continue;
        }
        let mut refusals = Vec::new();
        let (mut round_trip, mut verified, mut wrong_key) = (false, false, false);
        for variant in variants {
            let oaep;
            let mech = match variant {
                KeyWrap::Aes(m) => m,
                KeyWrap::RsaAes(hash) => {
                    oaep = token::oaep_of(hash).0;
                    match cakeys_pkcs11::binding::rsa_aes_key_wrap(&oaep) {
                        Some(m) => m,
                        None => continue,
                    }
                }
            };
            let mech = &mech;
            let wrapped = match session.wrap_key(mech, wraps_with, aes) {
                Ok(w) => w,
                Err(e) => {
                    refusals.push(("C_WrapKey", e));
                    continue;
                }
            };
            match unwrap_aes(made, mech, unwraps_with, &wrapped) {
                Ok((h, _)) => {
                    // The unwrapped key must be the key that was wrapped, not any key.
                    match same_key(session, aes, h) {
                        Some(true) => {
                            round_trip = true;
                            verified = true;
                        }
                        Some(false) => wrong_key = true,
                        None => {
                            made.undetermined.push(format!(
                                "{name}: the unwrapped key is not compared with the one wrapped (no CKM_AES_ECB \
                                 check value of both)"
                            ));
                            round_trip = true;
                        }
                    }
                }
                Err(e) => refusals.push(("C_UnwrapKey", e)),
            }
        }
        if round_trip {
            made.ops.worked.insert(name.to_owned());
            if !verified {
                profile.unchecked.insert(name.to_owned());
            }
            continue;
        }
        if wrong_key {
            if !CIPHERS.contains(&name) {
                profile.out.subtract.mechanisms.insert(name.to_owned());
            }
            profile.note(name.to_owned(), "wraps, but unwraps its own blob to another key".into());
            continue;
        }
        let refused_as_such = refusals
            .iter()
            .any(|(_, e)| matches!(e, CkError::Pkcs11(RvError::MechanismInvalid | RvError::FunctionNotSupported, _)));
        let what: Vec<String> = refusals.iter().map(|(f, e)| format!("{f}: {}", ckr(e))).collect();
        if CIPHERS.contains(&name) {
            // A cipher that does not wrap may still encrypt: its crypt rows say whether.
            profile.note(format!("wrap.{name}"), format!("flagged to wrap, but no round trip: {}", what.join("; ")));
        } else if refused_as_such {
            profile.out.subtract.mechanisms.insert(name.to_owned());
            profile.note(name.to_owned(), format!("advertised but refused: {}", what.join("; ")));
        } else {
            profile.note(name.to_owned(), format!("no round trip, not a mechanism refusal: {}", what.join("; ")));
        }
    }
    if let Some(kek) = kek
        && advertised.iter().any(|a| a == "CKM_AES_GCM")
        && flags_wrap(&profile.out.mechanism_info, "CKM_AES_GCM")
    {
        probe_gcm_wrap(made, profile, kek, aes);
    }
}

/// The ciphers that the AES wraps try as wraps (cakeys' wrap-rebind falls back to them,
/// `cakeys_pkcs11::token::REBIND_WRAPS`). Each also encrypts, so a module that lists one and
/// does not wrap with it gets a note, never a subtraction, and only a mechanism that the
/// module flags with `CKF_WRAP` and `CKF_UNWRAP` is tried.
const CIPHERS: [&str; 2] = ["CKM_AES_GCM", "CKM_AES_CBC_PAD"];

/// Returns whether `C_GetMechanismInfo` flags `name` to wrap and to unwrap. A mechanism that the
/// module does not describe counts as flagged, as cakeys counts it.
fn flags_wrap(infos: &std::collections::BTreeMap<String, cakeys_profile::MechanismInfo>, name: &str) -> bool {
    infos.get(name).is_none_or(|i| ["wrap", "unwrap"].iter().all(|f| i.flags.iter().any(|g| g == f)))
}

/// The IV that the GCM probes hand the module first, which a module that makes its own IV
/// overwrites.
pub(super) const GCM_PROBE_IV: [u8; 12] = [0xA5; 12];

/// The outcome of a `CKM_AES_GCM` wrap or encrypt attempt that distinguishes caller-supplied IVs
/// from HSM-generated IVs written into `pIv`.
#[derive(Debug)]
pub(super) struct GcmAttempt<T> {
    pub(super) out: T,
    /// The IV left in `pIv` after the call (either the caller's or the module's own).
    pub(super) iv: [u8; 12],
    /// True when the patterned IV was refused and the probe succeeded with a zeroed `pIv`.
    pub(super) used_zero: bool,
    /// Human-readable description of where the IV came from, for the profile note.
    pub(super) source: String,
}

/// Runs a `CKM_AES_GCM` operation (`C_WrapKey` or `C_Encrypt`) first with [`GCM_PROBE_IV`] and,
/// if that is refused, again with a zeroed 12-byte `pIv`. Returns the output, the IV left in
/// `pIv`, whether zeros were required, and a description of where the IV came from.
pub(super) fn try_gcm_iv<T>(
    mut op: impl FnMut(&mut [u8; 12]) -> std::result::Result<T, CkError>,
) -> std::result::Result<GcmAttempt<T>, (CkError, CkError)> {
    let mut iv = GCM_PROBE_IV;
    match op(&mut iv) {
        Ok(out) if iv == GCM_PROBE_IV => {
            Ok(GcmAttempt { out, iv, used_zero: false, source: "the module takes the caller's IV".to_owned() })
        }
        Ok(out) => {
            Ok(GcmAttempt { out, iv, used_zero: false, source: "the module writes its own IV into pIv".to_owned() })
        }
        Err(patterned) => {
            iv = [0; 12];
            match op(&mut iv) {
                Ok(out) if iv == [0; 12] => Ok(GcmAttempt {
                    out,
                    iv,
                    used_zero: true,
                    source: format!("the module takes only a zero IV (another: {})", ckr(&patterned)),
                }),
                Ok(out) => Ok(GcmAttempt {
                    out,
                    iv,
                    used_zero: true,
                    source: format!("the module writes its own IV into a zeroed pIv (another: {})", ckr(&patterned)),
                }),
                Err(zeroed) => Err((patterned, zeroed)),
            }
        }
    }
}

/// Wraps the AES key `aes` under `kek` with `CKM_AES_GCM` and unwraps it again with the IV that
/// the wrap left in `pIv`. The note `wrap.CKM_AES_GCM` says whether the round trip gave the same
/// key, and where the IV came from: the module takes the caller's IV (software tokens), or it
/// writes the IV that it generates into `pIv` (FIPS-mode HSMs). Some HSMs that make their own IV
/// refuse a `pIv` that is not zeros, so when the patterned IV is refused, the probe tries again
/// with zeros, as wrap-rebind passes them; a zero IV that comes back changed is the module's own.
/// cakeys' wrap-rebind works with either, because it unwraps with whatever the wrap left there.
fn probe_gcm_wrap(made: &mut Made, profile: &mut Draft, kek: ObjectHandle, aes: ObjectHandle) {
    let session = made.session;
    let key = "wrap.CKM_AES_GCM".to_owned();
    let attempt = match try_gcm_iv(|iv| match GcmParams::new(iv, &[], 128.into()) {
        Ok(gcm) => session.wrap_key(&Mechanism::AesGcm(gcm), kek, aes),
        Err(e) => Err(e),
    }) {
        Ok(a) => a,
        Err((patterned, zeroed)) => {
            profile.note(
                key,
                format!("flagged to wrap, but C_WrapKey: {}; with a zero IV: {}", ckr(&patterned), ckr(&zeroed)),
            );
            return;
        }
    };
    let mut iv = attempt.iv;
    let unwrapped = match GcmParams::new(&mut iv, &[], 128.into()) {
        Ok(gcm) => unwrap_aes(made, &Mechanism::AesGcm(gcm), kek, &attempt.out),
        Err(e) => Err(e),
    };
    let source = attempt.source;
    let said = match unwrapped {
        Ok((h, _)) => match same_key(session, aes, h) {
            Some(true) => format!("round trip; {source}"),
            Some(false) => format!("wraps, but unwraps its own blob to another key; {source}"),
            None => format!("round trip, the keys not compared (no CKM_AES_ECB check value); {source}"),
        },
        Err(e) => format!("wraps ({source}), but C_UnwrapKey: {}", ckr(&e)),
    };
    profile.note(key, said);
}

/// Generates a scratch AES-256 key that wraps and unwraps, for the AES wraps of
/// [`probe_key_wraps`]. Returns `None`, and adds a line to the undetermined list, when the token
/// does not make one.
fn wrapping_kek(made: &mut Made) -> Option<ObjectHandle> {
    let (label, id) = made.scratch.next_label_id();
    let template = vec![
        Attribute::Token(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(id.as_bytes().to_vec()),
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::ValueLen(32.into()),
        Attribute::Wrap(true),
        Attribute::Unwrap(true),
    ];
    let locator = Locator::Both { label: label.clone(), id: id.clone() };
    let kek = secret_template(made.tok, Kt::Aes, &locator, template)
        .map_err(|e| refused(made.tok, &e))
        .and_then(|t| made.session.generate_key(&Mechanism::AesKeyGen, &t).map_err(|e| ckr(&e)));
    match kek {
        Ok(h) => {
            made.scratch.track(&[h], &label, Some(&id));
            Some(h)
        }
        Err(e) => {
            made.undetermined.push(format!("no AES key wrap probes: a wrapping AES key: {e}"));
            None
        }
    }
}

/// Returns whether the AES keys `a` and `b` on the token are the same key, by comparing their
/// check values (`CKM_AES_ECB` of a zero block). Returns `None` when a check value cannot be
/// computed: the module has no ECB, or a key may not encrypt.
fn same_key(session: &Session, a: ObjectHandle, b: ObjectHandle) -> Option<bool> {
    same_key_checked(session, a, b).map(|r| r.is_ok())
}

/// Like [`same_key`], returning a host [`Checked`] when the two check values match.
fn same_key_checked(session: &Session, a: ObjectHandle, b: ObjectHandle) -> Option<std::result::Result<Checked, ()>> {
    let kcv = |h| session.encrypt(&Mechanism::AesEcb, h, &[0; 16]).ok();
    Some(Checked::same(&kcv(a)?, &kcv(b)?).ok_or(()))
}

/// What a blob that the host made shows about the module's RSA-OAEP with one hash
/// ([`host_blob`]).
enum HostBlob {
    /// The blob unwrapped to the key that the host wrapped, as the host checked.
    Decodes(Checked),
    /// The blob did not unwrap to that key, so the module does not decode OAEP with this hash,
    /// whatever its own round trip showed. The values are the reason and the return value of the
    /// module's refusal, which is `None` when the host found another key.
    Refused(String, Option<u64>),
    /// The probe could not decide, and the value says why.
    Untold(String),
}

/// The host encrypts a known AES key ([`moves::AES_KEYS`]) to the transport key `public` with
/// RSA-OAEP and `hash`, and the token must unwrap the blob with `mech` and `unwraps` to that key (a
/// module that used another hash than the one asked for passed its own round trip). The function
/// destroys the unwrapped session key afterwards.
fn host_blob(made: &Made, mech: &Mechanism, public: ObjectHandle, unwraps: ObjectHandle, hash: OaepHash) -> HostBlob {
    let value = moves::AES_KEYS[2];
    let spki = match made.tok.material_spki(public) {
        Ok(Some(spki)) => spki,
        Ok(None) => return HostBlob::Untold("the transport key's public half carries no material".into()),
        Err(e) => return HostBlob::Untold(evidence(made.tok, &e)),
    };
    let blob = match pop::rsa_encrypt(&spki, RsaPadding::Oaep(hash), value) {
        Ok(blob) => blob,
        Err(e) => return HostBlob::Untold(evidence(made.tok, &e)),
    };
    let template = verified_aes_unwrap_template(None, &[]);
    // The module's own blob unwrapped a moment ago, so a refusal of this blob is caused by the
    // blob (modules report it as CKR_ENCRYPTED_DATA_INVALID, CKR_WRAPPED_KEY_INVALID or
    // CKR_GENERAL_ERROR). The exception is a refusal of the template, because this template
    // differs from the template of the round trip.
    let h = match made.session.unwrap_key(mech, unwraps, &blob, &template) {
        Ok(h) => SessionObject::new(made.session, h),
        Err(
            e @ CkError::Pkcs11(
                RvError::TemplateIncomplete
                | RvError::TemplateInconsistent
                | RvError::AttributeTypeInvalid
                | RvError::AttributeValueInvalid
                | RvError::AttributeReadOnly,
                _,
            ),
        ) => return HostBlob::Untold(format!("unwrapping a host-made blob, its template: {}", ckr(&e))),
        Err(e) => {
            let why = format!("unwraps its own blob but not one the host made: {}", ckr(&e));
            return HostBlob::Refused(why, token::rv_of(&e));
        }
    };
    match Checked::verified(moves::same_aes(made, h.handle(), value)) {
        Ok(checked) => HostBlob::Decodes(checked),
        Err(KmError::Conflict(_)) => HostBlob::Refused("unwraps a host-made blob to another key".into(), None),
        Err(e) => HostBlob::Untold(evidence(made.tok, &e)),
    }
}

/// One key wrap that [`probe_key_wraps`] tries: an AES key wrap, or `CKM_RSA_AES_KEY_WRAP` with
/// RSA-OAEP of the given hash and MGF1 with the same hash.
enum KeyWrap {
    Aes(Mechanism<'static>),
    RsaAes(OaepHash),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every AES unwrap template whose unwrapped handle is verified on the host must explicitly
    /// set `CKA_ENCRYPT = true` (and `CKA_TOKEN = false`, `CKA_CLASS = CKO_SECRET_KEY`,
    /// `CKA_KEY_TYPE = CKK_AES`), because strict modules default `CKA_ENCRYPT` to `false`.
    #[test]
    fn verified_aes_unwrap_templates_set_encrypt_explicitly() {
        for (label, extra) in [(None, &[][..]), (Some("lbl"), &[Attribute::ValueLen(32.into())][..])] {
            let attrs = verified_aes_unwrap_template(label, extra);
            assert!(attrs.iter().any(|a| matches!(a, Attribute::Token(false))), "{attrs:?}");
            assert!(attrs.iter().any(|a| matches!(a, Attribute::Class(ObjectClass::SECRET_KEY))), "{attrs:?}");
            assert!(attrs.iter().any(|a| matches!(a, Attribute::KeyType(KeyType::AES))), "{attrs:?}");
            assert!(attrs.iter().any(|a| matches!(a, Attribute::Encrypt(true))), "{attrs:?}");
            if let Some(l) = label {
                assert!(attrs.iter().any(|a| matches!(a, Attribute::Label(v) if v == l.as_bytes())), "{attrs:?}");
            }
        }
    }

    /// `try_gcm_iv` classifies all five outcomes: caller IV accepted unchanged, caller IV
    /// overwritten by the module, patterned IV refused and zero IV accepted unchanged, patterned
    /// IV refused and zeroed buffer filled by the module, and both refused.
    #[test]
    fn try_gcm_iv_classifies_caller_and_module_iv_behaviors() {
        use cryptoki::context::Function;
        let param_bad = || CkError::Pkcs11(RvError::MechanismParamInvalid, Function::EncryptInit);
        let mech_bad = || CkError::Pkcs11(RvError::MechanismInvalid, Function::EncryptInit);

        let a = try_gcm_iv(|iv| {
            assert_eq!(*iv, GCM_PROBE_IV);
            Ok(1u8)
        })
        .unwrap();
        assert_eq!((a.out, a.iv, a.used_zero), (1, GCM_PROBE_IV, false));
        assert_eq!(a.source, "the module takes the caller's IV");

        let a = try_gcm_iv(|iv| {
            *iv = [0x11; 12];
            Ok(2u8)
        })
        .unwrap();
        assert_eq!((a.out, a.iv, a.used_zero), (2, [0x11; 12], false));
        assert_eq!(a.source, "the module writes its own IV into pIv");

        let a = try_gcm_iv(|iv| if *iv == [0; 12] { Ok(3u8) } else { Err(param_bad()) }).unwrap();
        assert_eq!((a.out, a.iv, a.used_zero), (3, [0; 12], true));
        assert_eq!(a.source, "the module takes only a zero IV (another: CKR_MECHANISM_PARAM_INVALID)");

        let a = try_gcm_iv(|iv| {
            if *iv != [0; 12] {
                return Err(param_bad());
            }
            *iv = [0x22; 12];
            Ok(4u8)
        })
        .unwrap();
        assert_eq!((a.out, a.iv, a.used_zero), (4, [0x22; 12], true));
        assert_eq!(a.source, "the module writes its own IV into a zeroed pIv (another: CKR_MECHANISM_PARAM_INVALID)");

        let (p, z) = try_gcm_iv::<u8>(|_| Err(mech_bad())).unwrap_err();
        assert_eq!((ckr(&p), ckr(&z)), ("CKR_MECHANISM_INVALID".into(), "CKR_MECHANISM_INVALID".into()));
    }
}
