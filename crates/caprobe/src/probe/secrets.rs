//! The secret-key operation probes: the commitments that cakeys computes (`commit.*`), the
//! symmetric modes (`crypt.*`) and the key derivations (`derive.CKM_*.*`). Each probe writes a row,
//! yes or no, for each key type that it tried. A mechanism that the module does not list is not
//! tried, so it is left to the `[untested]` table.

use super::wraps::try_gcm_iv;
use super::{Checked, Draft, Made, ck_said, ckr, evidence, read_value, refused, spec, worst};
use cakeys_core::config::{Object, ObjectCfg};
use cakeys_core::id::{BlockCipher, Commit, HmacHash};
use cakeys_core::types::{KeyType as Kt, ObjectClass as Class};
use cakeys_core::{KmError, Msg, Result};
use cakeys_pkcs11::ops::host_commit;
use cakeys_pkcs11::templates::commit_usage;
use cakeys_pkcs11::token::{self, SessionObject};
use cakeys_profile::{Capability, KeyKind};
use cryptoki::error::RvError;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::aes_ctr::AesCtrParams;
use cryptoki::mechanism::ekdf::AesCbcDeriveParams;
use cryptoki::mechanism::hkdf::{HkdfParams, HkdfSalt};
use cryptoki::mechanism::misc::{ExtractParams, KeyDerivationStringData};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeSet;

/// The label every commitment probe computes over.
const COMMIT_LABEL: &str = "cakeys probe: commitment";

/// Returns the commitments that each secret key type offers, as the verbs compute them
/// (`Commit`): an HMAC with each hash for a generic secret (the verbs use SHA-256, and the other
/// hashes measure the mechanisms) and its `kdf-hkdf`, an HMAC with its own hash for each hash-bound
/// HMAC key type, four commitments for AES, and the check values (by encryption and by decryption)
/// for Triple DES.
fn commit_plan() -> Vec<(Kt, Vec<Commit>)> {
    let hashes = [HmacHash::Sha1, HmacHash::Sha224, HmacHash::Sha256, HmacHash::Sha384, HmacHash::Sha512];
    let generic = hashes.map(Commit::Hmac).into_iter().chain([Commit::KdfHkdf]).collect();
    let mut plan = vec![(Kt::GenericSecret, generic)];
    for (kt, hash) in [
        (Kt::Sha1Hmac, HmacHash::Sha1),
        (Kt::Sha224Hmac, HmacHash::Sha224),
        (Kt::Sha256Hmac, HmacHash::Sha256),
        (Kt::Sha384Hmac, HmacHash::Sha384),
        (Kt::Sha512Hmac, HmacHash::Sha512),
    ] {
        plan.push((kt, vec![Commit::Hmac(hash)]));
    }
    plan.push((
        Kt::Aes,
        vec![Commit::Cmac, Commit::KcvEcb(BlockCipher::Aes), Commit::KcvEcbDecrypt(BlockCipher::Aes), Commit::Kw],
    ));
    plan.push((Kt::Des3, vec![Commit::KcvEcb(BlockCipher::Des3), Commit::KcvEcbDecrypt(BlockCipher::Des3)]));
    plan
}

/// Returns the key lengths, in bytes, at which a commitment is tried: the three lengths that AES
/// defines, the fixed 24 bytes of Triple DES, and three lengths across the free range of the
/// other types. The probe uses only the lengths that the module generated.
fn commit_lengths(kt: Kt) -> &'static [u32] {
    match kt {
        Kt::Aes => &[16, 24, 32],
        Kt::Des3 => &[24],
        _ => &[16, 32, 64],
    }
}

/// Returns the object configuration of a secret key of the type `kt` with `bytes` bytes, as
/// keys.toml would declare it. Triple DES gets no `valueLen`, because its type fixes its length.
pub(super) fn secret_object(kt: Kt, bytes: u32) -> ObjectCfg {
    ObjectCfg { value_len: (kt != Kt::Des3).then(|| bytes.into()), ..ObjectCfg::new(Class::SecretKey, Some(kt)) }
}

/// Returns the lengths of `kt` that the module generated, as the secret-key generation probes
/// recorded them.
fn generated(profile: &Draft, kt: Kt) -> BTreeSet<u32> {
    profile.generate.get(&KeyKind::from(kt.name())).map(|r| r.can_bytes.clone()).unwrap_or_default()
}

/// Writes the row of a refusal as [`Draft::refused`] classifies it. The module's `CKR_*` value is
/// the module's answer, a no, and any other failure says nothing about the module.
fn refusal_row(made: &mut Made, profile: &mut Draft, cap: Capability, e: &cakeys_core::KmError, what: &str) {
    profile.refused(&mut made.undetermined, cap, e.rv(), format!("{what}: {}", evidence(made.tok, e)));
}

/// Writes the `commit.<kind>.<key type>.<bytes>` rows. For each commitment that the module lists,
/// the probe makes a key with the usage that the commitment needs and computes the commitment
/// twice with the verbs' own `Token::commit`, because a constant or random answer is not a
/// commitment. At the first length, it also computes the commitment on a second key, because
/// another key must give another value.
pub(super) fn probe_commits(made: &mut Made, profile: &mut Draft) -> Result<()> {
    for (kt, commits) in commit_plan() {
        let lengths = generated(profile, kt);
        for c in commits {
            if !made.tok.lists(token::commit_mechanism(c)) {
                continue;
            }
            let mut distinct = true;
            for &bytes in commit_lengths(kt).iter().filter(|b| lengths.contains(b)) {
                commit_row(made, profile, kt, c, bytes, distinct)?;
                distinct = false;
            }
        }
    }
    // There is no `CKM_DES3_CMAC` probe. cryptoki has no `MechanismType` for the value 0x138, so
    // it can neither call the mechanism nor keep it in the module's list (docs/OPEN.md).
    Ok(())
}

fn commit_row(made: &mut Made, profile: &mut Draft, kt: Kt, c: Commit, bytes: u32, distinct: bool) -> Result<()> {
    let cap = Capability::Commit { kind: c.profile_kind().to_owned(), key_type: KeyKind::from(kt.name()), bytes };
    let object = secret_object(kt, bytes);
    let usage = spec(&[c.usage()], &[]);
    let key = match made.create_secret(&object, &usage)? {
        Ok(h) => h,
        Err(e) => {
            refusal_row(made, profile, cap, &e, &format!("a key with {} is refused", c.usage()));
            return Ok(());
        }
    };
    let first = match made.tok.commit(key, &object, c, COMMIT_LABEL) {
        Ok(v) => v,
        Err(e) => {
            refusal_row(made, profile, cap, &e, "the commitment");
            return Ok(());
        }
    };
    let again = match made.tok.commit(key, &object, c, COMMIT_LABEL) {
        Ok(v) => v,
        Err(e) => {
            refusal_row(made, profile, cap, &e, "the commitment, again");
            return Ok(());
        }
    };
    if again != first {
        profile.wrong(cap, "the same key does not give the same commitment twice".into());
        return Ok(());
    }
    if distinct {
        let other = match made.create_secret(&object, &usage)? {
            Ok(h) => h,
            Err(e) => {
                made.undetermined.push(format!("no distinctness check of {cap}: {}", refused(made.tok, &e)));
                commit_yes(made, profile, cap, &object, c, bytes);
                return Ok(());
            }
        };
        match made.tok.commit(other, &object, c, COMMIT_LABEL) {
            Ok(v) if v == first => {
                profile.wrong(cap, "another key gives the same commitment".into());
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                made.undetermined.push(format!("no distinctness check of {cap}: {}", refused(made.tok, &e)));
            }
        }
    }
    commit_yes(made, profile, cap, &object, c, bytes);
    Ok(())
}

/// Writes the row of a commitment that is stable on a generated key, after the host's own check:
/// the module computes the commitment of a key whose value the host chose, and the host computes
/// it again (`host_commit`). The row is the host's yes when the two agree, and the host's no when
/// they differ, because a lock that another token wrote would then not match this module's keys.
/// When the module does not take a key with a value, the yes rests on the module alone.
fn commit_yes(made: &mut Made, profile: &mut Draft, cap: Capability, object: &ObjectCfg, c: Commit, bytes: u32) {
    let value = super::moves::secret_value(bytes);
    let want = host_commit(c, &value, &c.input(COMMIT_LABEL, object));
    let imported = Object::parse(object)
        .and_then(|o| made.import_value(o, vec![commit_usage(c), Attribute::Sensitive(true)], &value))
        .and_then(|h| made.tok.commit(h, object, c, COMMIT_LABEL));
    match (imported, want) {
        (Ok(got), Some(want)) => match Checked::same(&got, &want) {
            Some(checked) => profile.yes(cap, checked, None),
            None => profile.wrong(cap, "a key imported from the host does not give the host's commitment".into()),
        },
        _ => profile.yes(cap, Checked::unverified(), None),
    }
}

/// Encrypts `plain` with `m` and decrypts the result. Succeeds when the plaintext comes back and
/// the ciphertext differs from the plaintext.
fn round_trip(s: &Session, key: ObjectHandle, m: &Mechanism, plain: &[u8]) -> std::result::Result<(), Msg> {
    let cipher = s.encrypt(m, key, plain).map_err(|e| ck_said("C_Encrypt", &e))?;
    if cipher == plain {
        return Err(Msg::from("the ciphertext is the plaintext"));
    }
    let back = s.decrypt(m, key, &cipher).map_err(|e| ck_said("C_Decrypt", &e))?;
    if back == plain { Ok(()) } else { Err(Msg::from("decrypting does not give the plaintext back")) }
}

/// Returns the non-GCM AES cipher modes shared by unbound and purpose-bound probes.
fn aes_modes<'a>(iv: [u8; 16]) -> Vec<(Variants<'a>, usize)> {
    let mut modes = vec![
        (fixed(Mechanism::AesCbc(iv), HostMode::AesCbc(iv)), 32),
        (fixed(Mechanism::AesCbcPad(iv), HostMode::AesCbcPad(iv)), 21),
    ];
    let ctr = ctr_variants(iv);
    if !ctr.is_empty() {
        modes.push((ctr, 21));
    }
    modes
}

/// Writes the `crypt.<mechanism>.<key type>.<bytes>` rows: AES CBC, CBC with padding, CTR and GCM
/// on a 32-byte key, and Triple DES CBC and CBC with padding, each as a round trip on the token.
/// A mode that the module refuses with a `CKR_*` value is a no, and a mode that the module does
/// not list is not tried. The host then checks each mode on a key whose value it chose
/// ([`crypt_row`], [`probe_gcm_crypt`]). For `CKM_AES_GCM`, the probe tries a patterned caller IV
/// first and falls back to a zeroed `pIv` for HSMs that generate their own IV, recording where the
/// IV came from in the `crypt.CKM_AES_GCM` note.
pub(super) fn probe_modes(made: &mut Made, profile: &mut Draft) -> Result<()> {
    let iv16 = random_iv16()?;
    let iv8 = [7u8; 8];
    let modes: Vec<(Kt, u32, Variants, usize)> = aes_modes(iv16)
        .into_iter()
        .map(|(variants, len)| (Kt::Aes, 32, variants, len))
        .chain([
            (Kt::Des3, 24, fixed(Mechanism::Des3Cbc(iv8), HostMode::Des3Cbc(iv8)), 16),
            (Kt::Des3, 24, fixed(Mechanism::Des3CbcPad(iv8), HostMode::Des3CbcPad(iv8)), 13),
        ])
        .collect();
    let plain: Vec<u8> = (0u8..64).collect();
    for kt in [Kt::Aes, Kt::Des3] {
        let Some(bytes) = modes.iter().find(|m| m.0 == kt).map(|m| m.1) else { continue };
        let wants_gcm = kt == Kt::Aes && made.tok.lists(MechanismType::AES_GCM);
        if !generated(profile, kt).contains(&bytes)
            || (!wants_gcm && !modes.iter().any(|m| m.0 == kt && made.tok.lists(m.2[0].0.mechanism_type())))
        {
            continue;
        }
        let object = secret_object(kt, bytes);
        let key = match made.create_secret(&object, &spec(&["CKA_ENCRYPT", "CKA_DECRYPT"], &[]))? {
            Ok(h) => h,
            Err(e) => {
                made.undetermined.push(format!(
                    "no crypt rows on {kt}: a key that encrypts and decrypts: {}",
                    refused(made.tok, &e)
                ));
                continue;
            }
        };
        // The host's check needs a key whose value the host knows. A module that does not take
        // one keeps its rows unverified.
        let value = super::moves::secret_value(bytes);
        let usage = vec![Attribute::Encrypt(true), Attribute::Decrypt(true), Attribute::Sensitive(true)];
        let known = Object::parse(&object).and_then(|o| made.import_value(o, usage, &value)).ok();
        let known_ref = known.map(|h| (h, value.as_slice()));
        for (_, _, variants, len) in modes.iter().filter(|m| m.0 == kt) {
            if !made.tok.lists(variants[0].0.mechanism_type()) {
                continue;
            }
            crypt_row(made, profile, (key, known_ref), &KeyKind::from(kt.name()), bytes, variants, &plain[..*len]);
        }
        if wants_gcm {
            probe_gcm_crypt(made, profile, (key, known_ref), bytes, &plain[..21]);
        }
    }
    Ok(())
}

/// The additional data of the GCM probe.
const GCM_AAD: &[u8] = &[1, 2, 3];

/// A mode with its parameters, as the host computes it again ([`host_encrypt`]).
#[derive(Debug, Clone, Copy)]
enum HostMode {
    AesCbc([u8; 16]),
    AesCbcPad([u8; 16]),
    /// AES CTR with a counter of `bits` bits at the end of the block `iv`, big-endian.
    AesCtr {
        bits: u8,
        iv: [u8; 16],
    },
    /// AES GCM with a 128-bit tag, which follows the ciphertext as PKCS #11 returns it.
    AesGcm {
        iv: [u8; 12],
        aad: &'static [u8],
    },
    Des3Cbc([u8; 8]),
    Des3CbcPad([u8; 8]),
}

/// Encrypts `plain` under the key `key` in the mode `mode`, as a token returns the ciphertext.
/// Returns `None` when the key's length does not fit the mode, or when the host does not compute
/// the mode (a CTR counter other than 32 or 128 bits).
fn host_encrypt(mode: HostMode, key: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
    use cbc::cipher::block_padding::{NoPadding, Pkcs7};
    use cbc::cipher::{BlockModeEncrypt as _, KeyIvInit as _, StreamCipher as _};
    type AesCbc = cbc::Encryptor<aes::Aes256>;
    type DesCbc = cbc::Encryptor<des::TdesEde3>;
    Some(match mode {
        HostMode::AesCbc(iv) => AesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<NoPadding>(plain),
        HostMode::AesCbcPad(iv) => AesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<Pkcs7>(plain),
        HostMode::Des3Cbc(iv) => DesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<NoPadding>(plain),
        HostMode::Des3CbcPad(iv) => DesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<Pkcs7>(plain),
        HostMode::AesCtr { bits: 32, iv } => {
            let mut out = plain.to_vec();
            ctr::Ctr32BE::<aes::Aes256>::new_from_slices(key, &iv).ok()?.apply_keystream(&mut out);
            out
        }
        HostMode::AesCtr { bits: 128, iv } => {
            let mut out = plain.to_vec();
            ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, &iv).ok()?.apply_keystream(&mut out);
            out
        }
        HostMode::AesCtr { .. } => return None,
        HostMode::AesGcm { iv, aad } => {
            aes_gcm::Aes256Gcm::new_from_slice(key).ok()?.encrypt((&iv).into(), Payload { msg: plain, aad }).ok()?
        }
    })
}

/// One mechanism with the parameter choices to try, in order, each with the text that names the
/// choice (empty for a mechanism whose parameters are fixed) and the mode as the host computes it.
/// A module that answers `CKR_MECHANISM_PARAM_INVALID` to one choice may accept another, and that
/// refusal is about the call, not about the mechanism.
type Variants<'a> = Vec<(Mechanism<'a>, String, HostMode)>;

/// A mechanism with one fixed parameter choice.
fn fixed(m: Mechanism<'_>, host: HostMode) -> Variants<'_> {
    vec![(m, String::new(), host)]
}

/// Returns AES CTR with a 32-bit counter, and then with the whole block as the counter. Cloud KMS
/// accepts only the second, and a token that accepts both answers to the first.
fn ctr_variants<'a>(iv: [u8; 16]) -> Variants<'a> {
    [32u8, 128]
        .into_iter()
        .filter_map(|bits| {
            AesCtrParams::new(bits, iv)
                .ok()
                .map(|p| (Mechanism::AesCtr(p), format!("a {bits}-bit counter"), HostMode::AesCtr { bits, iv }))
        })
        .collect()
}

/// Checks the mode `m` (`host`, as the host computes it) on the key `h`, whose value `value` the
/// host chose: the module's ciphertext must be the host's, and the module must decrypt the host's
/// ciphertext to `plain`. Returns `Some(Ok)` when both hold, `Some(Err)` with the host's finding
/// when either differs, and `None` when the host does not compute the mode or the module fails a
/// call (which leaves the round trip's yes unverified).
fn host_crypt(
    s: &Session,
    (h, value): (ObjectHandle, &[u8]),
    m: &Mechanism,
    host: HostMode,
    plain: &[u8],
) -> Option<std::result::Result<Checked, String>> {
    let want = host_encrypt(host, value, plain)?;
    let got = s.encrypt(m, h, plain).ok()?;
    let back = s.decrypt(m, h, &want).ok()?;
    Some(match (Checked::same(&got, &want), back == plain) {
        (Some(checked), true) => Ok(checked),
        (None, _) => Err("a key imported from the host does not encrypt as the host does".into()),
        (Some(_), false) => Err("a key imported from the host does not decrypt what the host encrypted".into()),
    })
}

/// Writes one `crypt.*` row from a round trip on the generated `key` with the first of `variants`
/// that the module accepts. The row is a yes when the plaintext comes back. It is the host's yes
/// when the module also encrypts and decrypts as the host does on the imported key `known`
/// ([`host_crypt`]), and the host's no when it does not. Otherwise (no imported key, or a module
/// that fails that check's calls) the yes rests on the module alone. It is a no with the module's
/// `CKR_*` value when the module refuses every choice, and a no by the host's finding when what
/// came back is wrong. Only `CKR_MECHANISM_PARAM_INVALID` moves on to the next choice, and a yes
/// on a choice other than the first gets a note that names the choice that worked.
/// [`Draft::refused`] classifies any other failure.
fn crypt_row(
    made: &mut Made,
    profile: &mut Draft,
    (key, known): (ObjectHandle, Option<(ObjectHandle, &[u8])>),
    key_type: &KeyKind,
    bytes: u32,
    variants: &Variants<'_>,
    plain: &[u8],
) {
    let Some(mechanism) = variants.first().map(|v| v.0.mechanism_type().to_string()) else { return };
    let cap = Capability::Crypt { mechanism, key_type: key_type.clone(), bytes };
    for (i, (m, label, host)) in variants.iter().enumerate() {
        match round_trip(made.session, key, m, plain) {
            Ok(()) => {
                if i > 0 {
                    profile.note(
                        cap.to_string(),
                        format!("refused the first parameters tried (CKR_MECHANISM_PARAM_INVALID); works with {label}"),
                    );
                }
                match known.and_then(|k| host_crypt(made.session, k, m, *host, plain)) {
                    Some(Ok(checked)) => profile.yes(cap, checked, None),
                    Some(Err(why)) => profile.wrong(cap, why),
                    None => profile.yes(cap, Checked::unverified(), None),
                }
            }
            Err(e) if token::rv_is(e.rv(), RvError::MechanismParamInvalid) && i + 1 < variants.len() => continue,
            // The findings of `round_trip` itself carry no return value, and they are the host's
            // check.
            Err(e) if e.rv().is_none() => profile.wrong(cap, e.to_string()),
            Err(e) => profile.refused(&mut made.undetermined, cap, e.rv(), e.to_string()),
        }
        return;
    }
}

/// Probes `CKM_AES_GCM` encrypt/decrypt on `key` (and verifies against the host on `known`, if
/// available). Like `probe_gcm_wrap`, tries a patterned IV first and falls back to a zeroed `pIv`
/// for modules that generate their own IV, decrypts with whatever IV `C_Encrypt` left in `pIv`,
/// and records the IV source in the `crypt.CKM_AES_GCM` note.
fn probe_gcm_crypt(
    made: &mut Made,
    profile: &mut Draft,
    (key, known): (ObjectHandle, Option<(ObjectHandle, &[u8])>),
    bytes: u32,
    plain: &[u8],
) {
    let cap = Capability::Crypt { mechanism: MechanismType::AES_GCM.to_string(), key_type: KeyKind::Aes, bytes };
    let note_key = "crypt.CKM_AES_GCM".to_owned();
    let session = made.session;
    let attempt = match try_gcm_iv(|iv| match GcmParams::new(iv, GCM_AAD, 128.into()) {
        Ok(gcm) => session.encrypt(&Mechanism::AesGcm(gcm), key, plain),
        Err(e) => Err(e),
    }) {
        Ok(a) => a,
        Err((patterned, zeroed)) => {
            let rv = worst(&[token::rv_of(&patterned), token::rv_of(&zeroed)]);
            let (p_name, z_name) = (ckr(&patterned), ckr(&zeroed));
            let why = if p_name == z_name {
                format!("C_Encrypt: {p_name}")
            } else {
                format!("C_Encrypt: {p_name}; with a zero IV: {z_name}")
            };
            profile.refused(&mut made.undetermined, cap, rv, why);
            return;
        }
    };
    if attempt.out == plain {
        profile.note(note_key, format!("encrypts to plaintext; {}", attempt.source));
        profile.wrong(cap, "the ciphertext is the plaintext".into());
        return;
    }
    let mut dec_iv = attempt.iv;
    let decrypted = match GcmParams::new(&mut dec_iv, GCM_AAD, 128.into()) {
        Ok(gcm) => session.decrypt(&Mechanism::AesGcm(gcm), key, &attempt.out),
        Err(e) => Err(e),
    };
    match decrypted {
        Ok(back) if back == plain => {
            profile.note(note_key, attempt.source);
            match known.and_then(|k| host_gcm(session, k, attempt.used_zero, plain)) {
                Some(Ok(checked)) => profile.yes(cap, checked, None),
                Some(Err(why)) => profile.wrong(cap, why),
                None => profile.yes(cap, Checked::unverified(), None),
            }
        }
        Ok(_) => {
            profile.note(
                note_key,
                format!("encrypts ({}), but decrypting does not give the plaintext back", attempt.source),
            );
            profile.wrong(cap, "decrypting does not give the plaintext back".into());
        }
        Err(e) => {
            profile.note(note_key, format!("encrypts ({}), but C_Decrypt: {}", attempt.source, ckr(&e)));
            profile.refused(&mut made.undetermined, cap, token::rv_of(&e), format!("C_Decrypt: {}", ckr(&e)));
        }
    }
}

/// Generates a fresh 16-byte random IV from the OS RNG.
fn random_iv16() -> Result<[u8; 16]> {
    let err = |e| KmError::Unavailable(format!("OS random number generator: {e}").into());
    let hi = getrandom::u64().map_err(err)?.to_ne_bytes();
    let lo = getrandom::u64().map_err(err)?.to_ne_bytes();
    Ok([hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7], lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7]])
}

/// Generates a fresh 12-byte random GCM IV from the OS RNG.
fn random_gcm_iv() -> Option<[u8; 12]> {
    let hi = getrandom::u64().ok()?.to_ne_bytes();
    let lo = getrandom::u32().ok()?.to_ne_bytes();
    Some([hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7], lo[0], lo[1], lo[2], lo[3]])
}

/// Checks `CKM_AES_GCM` against the host on the imported key `h` with known value `value`:
/// encrypts on the token using the IV form that worked (`used_zero`), computes the expected
/// ciphertext + tag on the host with the IV left in `pIv`, and checks that the token decrypts a
/// host-encrypted ciphertext under a fresh random IV.
fn host_gcm(
    s: &Session,
    (h, value): (ObjectHandle, &[u8]),
    used_zero: bool,
    plain: &[u8],
) -> Option<std::result::Result<Checked, String>> {
    let mut enc_iv = random_gcm_iv()?;
    if used_zero {
        enc_iv.fill(0);
    }
    let got = {
        let gcm = GcmParams::new(&mut enc_iv, GCM_AAD, 128.into()).ok()?;
        s.encrypt(&Mechanism::AesGcm(gcm), h, plain).ok()?
    };
    let want = host_encrypt(HostMode::AesGcm { iv: enc_iv, aad: GCM_AAD }, value, plain)?;
    let mut dec_iv = random_gcm_iv()?;
    let host_ct = host_encrypt(HostMode::AesGcm { iv: dec_iv, aad: GCM_AAD }, value, plain)?;
    let back = {
        let gcm = GcmParams::new(&mut dec_iv, GCM_AAD, 128.into()).ok()?;
        s.decrypt(&Mechanism::AesGcm(gcm), h, &host_ct).ok()?
    };
    Some(match (Checked::same(&got, &want), back == plain) {
        (Some(checked), true) => Ok(checked),
        (None, _) => Err("a key imported from the host does not encrypt as the host does".into()),
        (Some(_), false) => Err("a key imported from the host does not decrypt what the host encrypted".into()),
    })
}

/// Probes the modes of a bound AES key (the key of a purpose-bound module, such as kmsp11). The
/// function runs the same round trip as the unbound probe, on the key that the module generated
/// for the binding, for each of CBC, CBC with padding, CTR and GCM that the binding serves.
/// `bytes` is the key's length.
pub(super) fn probe_bound_aes(
    made: &mut Made,
    profile: &mut Draft,
    serves: &[MechanismType],
    bytes: u32,
    key: ObjectHandle,
) {
    let modes = aes_modes([7u8; 16]);
    let plain: Vec<u8> = (0u8..64).collect();
    for (variants, len) in &modes {
        let mt = variants[0].0.mechanism_type();
        if serves.contains(&mt) && made.tok.lists(mt) {
            crypt_row(made, profile, (key, None), &KeyKind::Aes, bytes, variants, &plain[..*len]);
        }
    }
    if serves.contains(&MechanismType::AES_GCM) && made.tok.lists(MechanismType::AES_GCM) {
        probe_gcm_crypt(made, profile, (key, None), bytes, &plain[..21]);
    }
}

/// Creates a readable base key (not sensitive, and extractable) with the known value `value`, as
/// the input of the derivations.
fn base_key<'a>(s: &'a Session, key_type: KeyType, value: &[u8]) -> std::result::Result<SessionObject<'a>, Msg> {
    let mut template = vec![
        Attribute::Token(false),
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(key_type),
        Attribute::Value(value.to_vec()),
        Attribute::Derive(true),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
    ];
    // Only a block cipher's key encrypts, and an HKDF key refuses `CKA_ENCRYPT`.
    if key_type == KeyType::AES {
        template.push(Attribute::Encrypt(true));
    }
    s.create_object(&template)
        .map(|h| SessionObject::new(s, h))
        .map_err(|e| ck_said("C_CreateObject of the base key", &e))
}

/// Derives with `m` from `base` into a readable generic secret (of `len` bytes, if `len` is
/// given), and returns the derived value.
pub(super) fn derived_value(
    s: &Session,
    m: &Mechanism,
    base: ObjectHandle,
    len: Option<u64>,
) -> std::result::Result<Vec<u8>, Msg> {
    let mut template = vec![
        Attribute::Token(false),
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
    ];
    if let Some(n) = len {
        template.push(Attribute::ValueLen(n.into()));
    }
    let h = SessionObject::new(s, s.derive_key(m, base, &template).map_err(|e| ck_said("C_DeriveKey", &e))?);
    match read_value(s, h.handle()) {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err(Msg::from("the derived key has no CKA_VALUE")),
        Err(e) => Err(ck_said("reading the derived CKA_VALUE", &e)),
    }
}

/// One derivation to try: the mechanism, the base key, the length to ask for, the value that the
/// host expects, and the key type that the row names.
struct Derivation<'a> {
    mechanism: Mechanism<'a>,
    base: ObjectHandle,
    /// The length to ask for the derived key, where the mechanism does not decide the length.
    len: Option<u64>,
    /// What the host computes the derived value to be.
    expected: Vec<u8>,
    key_type: KeyKind,
}

/// Writes the `derive.<mechanism>.<key type>` rows: HKDF, concatenation (base and data, data and
/// base, base and key), XOR with data, extraction of bits, and AES-CBC-encrypt-data. Each
/// derivation goes into a readable secret, and the host computes the expected value on its own
/// and compares the two. A module that derives another value gets a no, as does a module that
/// refuses.
pub(super) fn probe_kdfs(made: &mut Made, profile: &mut Draft) {
    let s = made.session;
    let lists_any = |mechs: &[MechanismType]| mechs.iter().any(|&m| made.tok.lists(m));
    let need_generic = lists_any(&[
        MechanismType::CONCATENATE_BASE_AND_DATA,
        MechanismType::CONCATENATE_DATA_AND_BASE,
        MechanismType::XOR_BASE_AND_DATA,
        MechanismType::EXTRACT_KEY_FROM_KEY,
        MechanismType::CONCATENATE_BASE_AND_KEY,
        MechanismType::HKDF_DERIVE,
    ]);
    let need_second = made.tok.lists(MechanismType::CONCATENATE_BASE_AND_KEY);
    let need_aes = made.tok.lists(MechanismType::AES_CBC_ENCRYPT_DATA);
    let need_hkdf = made.tok.lists(MechanismType::HKDF_DERIVE);
    let base_v = super::moves::secret_value(32);
    let other_v = super::moves::secret_value(16).iter().map(|b| b ^ 0x55).collect::<Vec<u8>>();
    let data = [0xa5u8; 16];
    let (salt, info) = ([0x0bu8; 13], [0xf0u8; 10]);
    let mut keys = Vec::new();
    let mut made_key = |kt: KeyType, v: &[u8]| match base_key(s, kt, v) {
        Ok(obj) => {
            let h = obj.handle();
            keys.push(obj);
            Some(h)
        }
        Err(e) => {
            made.undetermined.push(format!("no derive rows on {kt}: {e}"));
            None
        }
    };
    let generic = need_generic.then(|| made_key(KeyType::GENERIC_SECRET, &base_v)).flatten();
    let second = need_second.then(|| made_key(KeyType::GENERIC_SECRET, &other_v)).flatten();
    let aes = need_aes.then(|| made_key(KeyType::AES, &base_v)).flatten();
    let generic_kind = KeyKind::from("CKK_GENERIC_SECRET");
    let hkdf_base = if need_hkdf {
        generic
            .map(|h| (h, generic_kind.clone()))
            .or_else(|| made_key(KeyType::HKDF, &base_v).map(|h| (h, KeyKind::from("CKK_HKDF"))))
    } else {
        None
    };
    let mut tries: Vec<Derivation> = Vec::new();
    if let Some(base) = generic {
        push_generic_kdfs(&mut tries, base, second, &base_v, &other_v, &data, &generic_kind);
    }
    if let Some((base, key_type)) = hkdf_base {
        let mut okm = vec![0u8; 32];
        if Hkdf::<Sha256>::new(Some(&salt), &base_v).expand(&info, &mut okm).is_ok() {
            tries.push(Derivation {
                mechanism: Mechanism::HkdfDerive(HkdfParams::new(
                    MechanismType::SHA256,
                    Some(HkdfSalt::Data(&salt)),
                    Some(&info),
                )),
                base,
                len: Some(32),
                expected: okm,
                key_type,
            });
        }
    }
    let cbc_data = [data, data].concat();
    if let Some(base) = aes
        && let Some(expected) = host_encrypt(HostMode::AesCbc([3u8; 16]), &base_v, &cbc_data)
    {
        tries.push(Derivation {
            mechanism: Mechanism::AesCbcEncryptData(AesCbcDeriveParams::new([3u8; 16], &cbc_data)),
            base,
            len: Some(32),
            expected,
            key_type: KeyKind::Aes,
        });
    }
    run_derivations(made, profile, &tries);
    drop(keys);
}

fn push_generic_kdfs<'a>(
    tries: &mut Vec<Derivation<'a>>,
    base: ObjectHandle,
    second: Option<ObjectHandle>,
    base_v: &[u8],
    other_v: &[u8],
    data: &'a [u8; 16],
    key_type: &KeyKind,
) {
    tries.push(Derivation {
        mechanism: Mechanism::ConcatenateBaseAndData(KeyDerivationStringData::new(data)),
        base,
        len: None,
        expected: [base_v, data].concat(),
        key_type: key_type.clone(),
    });
    tries.push(Derivation {
        mechanism: Mechanism::ConcatenateDataAndBase(KeyDerivationStringData::new(data)),
        base,
        len: None,
        expected: [data, base_v].concat(),
        key_type: key_type.clone(),
    });
    tries.push(Derivation {
        mechanism: Mechanism::XorBaseAndData(KeyDerivationStringData::new(data)),
        base,
        len: None,
        expected: base_v.iter().zip(data).map(|(a, b)| a ^ b).collect(),
        key_type: key_type.clone(),
    });
    tries.push(Derivation {
        mechanism: Mechanism::ExtractKeyFromKey(ExtractParams::new(8)),
        base,
        len: Some(16),
        expected: base_v[1..17].to_vec(),
        key_type: key_type.clone(),
    });
    if let Some(second) = second {
        tries.push(Derivation {
            mechanism: Mechanism::ConcatenateBaseAndKey(second),
            base,
            len: None,
            expected: [base_v, other_v].concat(),
            key_type: key_type.clone(),
        });
    }
}

/// Tries each derivation that the module lists. Its row is yes when the derived value equals the
/// value that the host computed.
fn run_derivations(made: &mut Made, profile: &mut Draft, tries: &[Derivation]) {
    for d in tries {
        let mt = d.mechanism.mechanism_type();
        if !made.tok.lists(mt) {
            continue;
        }
        let cap = Capability::Kdf { mechanism: mt.to_string(), key_type: d.key_type.clone() };
        match derived_value(made.session, &d.mechanism, d.base, d.len) {
            Ok(v) => match Checked::same(&v, &d.expected) {
                Some(checked) => profile.yes(cap, checked, None),
                None => profile.wrong(cap, format!("it derives {} bytes that are not what the host computes", v.len())),
            },
            Err(e) => profile.refused(&mut made.undetermined, cap, e.rv(), e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host computes each mode as NIST SP 800-38A gives it for AES-256 (F.2.5 for CBC, F.5.5
    /// for CTR, whose first block does not carry into the upper counter bits, so both counter
    /// widths agree), pads CBC as PKCS #7, and puts GCM's 16-byte tag after the ciphertext.
    #[test]
    fn the_host_encrypts_as_sp_800_38a() {
        let hex = |s: &str| cakeys_core::hex::decode(s).unwrap();
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let plain = hex("6bc1bee22e409f96e93d7e117393172a");
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let cbc = host_encrypt(HostMode::AesCbc(iv), &key, &plain).unwrap();
        assert_eq!(cakeys_core::hex::encode(&cbc), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let counter: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
        for bits in [32, 128] {
            let ctr = host_encrypt(HostMode::AesCtr { bits, iv: counter }, &key, &plain).unwrap();
            assert_eq!(cakeys_core::hex::encode(&ctr), "601ec313775789a5b7a7f504bbf3d228", "{bits}");
        }
        assert_eq!(host_encrypt(HostMode::AesCtr { bits: 64, iv: counter }, &key, &plain), None);
        let padded = host_encrypt(HostMode::AesCbcPad(iv), &key, &plain).unwrap();
        assert_eq!((padded.len(), &padded[..16]), (32, cbc.as_slice()));
        let gcm = host_encrypt(HostMode::AesGcm { iv: [9; 12], aad: GCM_AAD }, &key, &plain[..5]).unwrap();
        assert_eq!(gcm.len(), 5 + 16);
        assert_eq!(host_encrypt(HostMode::Des3Cbc([7; 8]), &key, &plain), None, "a 32-byte key is no DES3 key");
        assert_eq!(host_encrypt(HostMode::Des3CbcPad([7; 8]), &key[..24], &plain).map(|c| c.len()), Some(24));
    }

    #[test]
    fn random_ivs_are_fresh_and_nonzero() {
        let a = random_gcm_iv().unwrap();
        let b = random_gcm_iv().unwrap();
        assert_ne!(a, [0u8; 12]);
        assert_ne!(a, b);
        let c = random_iv16().unwrap();
        let d = random_iv16().unwrap();
        assert_ne!(c, [0u8; 16]);
        assert_ne!(c, d);
    }
}
