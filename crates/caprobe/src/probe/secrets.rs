//! The secret-key operation probes: the commitments that cakeys computes (`commit.*`), the
//! symmetric modes (`crypt.*`) and the key derivations (`derive.CKM_*.*`). Each probe writes a row,
//! yes or no, for each key type that it tried. A mechanism that the module does not list is not
//! tried, so it is left to the `[untested]` table.

use super::{Checked, Draft, Made, ck_said, evidence, refused, spec};
use cakeys_core::config::{Object, ObjectCfg};
use cakeys_core::id::{BlockCipher, Commit, HmacHash};
use cakeys_core::types::{KeyType as Kt, ObjectClass as Class};
use cakeys_core::{Msg, Result};
use cakeys_pkcs11::ops::host_commit;
use cakeys_pkcs11::templates::commit_usage;
use cakeys_pkcs11::token;
use cakeys_profile::{Capability, KeyKind};
use cryptoki::error::RvError;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::aes_ctr::AesCtrParams;
use cryptoki::mechanism::ekdf::AesCbcDeriveParams;
use cryptoki::mechanism::hkdf::{HkdfParams, HkdfSalt};
use cryptoki::mechanism::misc::{ExtractParams, KeyDerivationStringData};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use sha2::{Digest, Sha256};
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
        if made.tok.commit(other, &object, c, COMMIT_LABEL).ok().as_ref() == Some(&first) {
            profile.wrong(cap, "another key gives the same commitment".into());
            return Ok(());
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

/// Writes the `crypt.<mechanism>.<key type>.<bytes>` rows: AES CBC, CBC with padding, CTR and GCM
/// on a 32-byte key, and Triple DES CBC and CBC with padding, each as a round trip on the token.
/// A mode that the module refuses with a `CKR_*` value is a no, and a mode that the module does
/// not list is not tried. The host then checks each mode on a key whose value it chose
/// ([`crypt_row`]).
pub(super) fn probe_modes(made: &mut Made, profile: &mut Draft) -> Result<()> {
    let iv16 = [7u8; 16];
    let iv8 = [7u8; 8];
    let mut gcm_iv = [9u8; 12];
    let gcm_host = HostMode::AesGcm { iv: gcm_iv, aad: GCM_AAD };
    let mut modes: Vec<(Kt, u32, Variants, usize)> = vec![
        (Kt::Aes, 32, fixed(Mechanism::AesCbc(iv16), HostMode::AesCbc(iv16)), 32),
        (Kt::Aes, 32, fixed(Mechanism::AesCbcPad(iv16), HostMode::AesCbcPad(iv16)), 21),
        (Kt::Des3, 24, fixed(Mechanism::Des3Cbc(iv8), HostMode::Des3Cbc(iv8)), 16),
        (Kt::Des3, 24, fixed(Mechanism::Des3CbcPad(iv8), HostMode::Des3CbcPad(iv8)), 13),
    ];
    let ctr = ctr_variants(iv16);
    if !ctr.is_empty() {
        modes.push((Kt::Aes, 32, ctr, 21));
    }
    if let Ok(gcm) = GcmParams::new(&mut gcm_iv, GCM_AAD, 128.into()) {
        modes.push((Kt::Aes, 32, fixed(Mechanism::AesGcm(gcm), gcm_host), 21));
    }
    let plain: Vec<u8> = (0u8..64).collect();
    for kt in [Kt::Aes, Kt::Des3] {
        let Some(bytes) = modes.iter().find(|m| m.0 == kt).map(|m| m.1) else { continue };
        if !generated(profile, kt).contains(&bytes)
            || !modes.iter().any(|m| m.0 == kt && made.tok.lists(m.2[0].0.mechanism_type()))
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
        for (_, _, variants, len) in modes.iter().filter(|m| m.0 == kt) {
            if !made.tok.lists(variants[0].0.mechanism_type()) {
                continue;
            }
            let known = known.map(|h| (h, value.as_slice()));
            crypt_row(made, profile, (key, known), &KeyKind::from(kt.name()), bytes, variants, &plain[..*len]);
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
    let mut out = plain.to_vec();
    Some(match mode {
        HostMode::AesCbc(iv) => AesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<NoPadding>(plain),
        HostMode::AesCbcPad(iv) => AesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<Pkcs7>(plain),
        HostMode::Des3Cbc(iv) => DesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<NoPadding>(plain),
        HostMode::Des3CbcPad(iv) => DesCbc::new_from_slices(key, &iv).ok()?.encrypt_padded_vec::<Pkcs7>(plain),
        HostMode::AesCtr { bits: 32, iv } => {
            ctr::Ctr32BE::<aes::Aes256>::new_from_slices(key, &iv).ok()?.apply_keystream(&mut out);
            out
        }
        HostMode::AesCtr { bits: 128, iv } => {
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

/// Probes the modes of a bound AES key (the key of a purpose-bound module, such as kmsp11). The
/// function runs the same round trip as the unbound probe, on the key that the module generated
/// for the binding, for each of CBC, CBC with padding and CTR that the binding serves. `bytes` is
/// the key's length.
pub(super) fn probe_bound_aes(
    made: &mut Made,
    profile: &mut Draft,
    serves: &[MechanismType],
    bytes: u32,
    key: ObjectHandle,
) {
    let iv = [7u8; 16];
    let mut modes: Vec<(Variants, usize)> = vec![
        (fixed(Mechanism::AesCbc(iv), HostMode::AesCbc(iv)), 32),
        (fixed(Mechanism::AesCbcPad(iv), HostMode::AesCbcPad(iv)), 21),
    ];
    let ctr = ctr_variants(iv);
    if !ctr.is_empty() {
        modes.push((ctr, 21));
    }
    let plain: Vec<u8> = (0u8..64).collect();
    for (variants, len) in &modes {
        let mt = variants[0].0.mechanism_type();
        if serves.contains(&mt) && made.tok.lists(mt) {
            crypt_row(made, profile, (key, None), &KeyKind::Aes, bytes, variants, &plain[..*len]);
        }
    }
}

/// Returns a fixed value of `n` bytes, from which the derivations' base keys are made.
fn base_value(n: u8) -> Vec<u8> {
    (0..n).map(|i| i.wrapping_mul(29).wrapping_add(7)).collect()
}

/// Creates a readable base key (not sensitive, and extractable) with the known value `value`, as
/// the input of the derivations.
fn base_key(s: &Session, key_type: KeyType, value: &[u8]) -> std::result::Result<ObjectHandle, Msg> {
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
    s.create_object(&template).map_err(|e| ck_said("C_CreateObject of the base key", &e))
}

/// Derives with `m` from `base` into a readable generic secret (of `len` bytes, if `len` is
/// given), and returns the derived value.
fn derived_value(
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
    let h = s.derive_key(m, base, &template).map_err(|e| ck_said("C_DeriveKey", &e))?;
    let value = s.get_attributes(h, &[AttributeType::Value]);
    let _ = s.destroy_object(h);
    match value.map(|v| v.into_iter().next()) {
        Ok(Some(Attribute::Value(v))) => Ok(v),
        Ok(_) => Err(Msg::from("the derived key has no CKA_VALUE")),
        Err(e) => Err(ck_said("reading the derived CKA_VALUE", &e)),
    }
}

/// Computes HMAC-SHA-256 on the host from the SHA-256 hash alone. HKDF needs no other primitive
/// here.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| block.iter().map(|x| x ^ b).collect::<Vec<u8>>();
    let inner = Sha256::digest([pad(0x36).as_slice(), msg].concat());
    Sha256::digest([pad(0x5c).as_slice(), inner.as_slice()].concat()).to_vec()
}

/// AES-256 in CBC mode on the host, over whole blocks, from the block cipher alone.
fn aes256_cbc(key: &[u8], iv: [u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockCipherEncrypt as _, KeyInit as _};
    let cipher = aes::Aes256::new_from_slice(key).ok()?;
    let mut prev = iv;
    let mut out = Vec::new();
    for chunk in data.as_chunks::<16>().0 {
        let mut block = aes::Block::default();
        for (i, b) in block.iter_mut().enumerate() {
            *b = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(&block);
        out.extend_from_slice(&block);
    }
    Some(out)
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
    let base_v = base_value(32);
    let other_v = base_value(16).iter().map(|b| b ^ 0x55).collect::<Vec<u8>>();
    let data = [0xa5u8; 16];
    let (salt, info) = ([0x0bu8; 13], [0xf0u8; 10]);
    let mut keys = Vec::new();
    let mut made_key = |kt: KeyType, v: &[u8], keys: &mut Vec<ObjectHandle>| match base_key(s, kt, v) {
        Ok(h) => {
            keys.push(h);
            Some(h)
        }
        Err(e) => {
            made.undetermined.push(format!("no derive rows on {kt}: {e}"));
            None
        }
    };
    let generic = made_key(KeyType::GENERIC_SECRET, &base_v, &mut keys);
    let second = made_key(KeyType::GENERIC_SECRET, &other_v, &mut keys);
    let aes = made_key(KeyType::AES, &base_v, &mut keys);
    let hkdf_base = made_key(KeyType::HKDF, &base_v, &mut keys).or(generic);
    let generic_kind = KeyKind::from("CKK_GENERIC_SECRET");
    let mut tries: Vec<Derivation> = Vec::new();
    if let Some(base) = generic {
        tries.push(Derivation {
            mechanism: Mechanism::ConcatenateBaseAndData(KeyDerivationStringData::new(&data)),
            base,
            len: None,
            expected: [base_v.as_slice(), &data].concat(),
            key_type: generic_kind.clone(),
        });
        tries.push(Derivation {
            mechanism: Mechanism::ConcatenateDataAndBase(KeyDerivationStringData::new(&data)),
            base,
            len: None,
            expected: [data.as_slice(), &base_v].concat(),
            key_type: generic_kind.clone(),
        });
        tries.push(Derivation {
            mechanism: Mechanism::XorBaseAndData(KeyDerivationStringData::new(&data)),
            base,
            len: None,
            expected: base_v.iter().zip(data.iter().cycle()).map(|(a, b)| a ^ b).take(data.len()).collect(),
            key_type: generic_kind.clone(),
        });
        tries.push(Derivation {
            mechanism: Mechanism::ExtractKeyFromKey(ExtractParams::new(8)),
            base,
            len: Some(16),
            expected: base_v[1..17].to_vec(),
            key_type: generic_kind.clone(),
        });
        if let Some(second) = second {
            tries.push(Derivation {
                mechanism: Mechanism::ConcatenateBaseAndKey(second),
                base,
                len: None,
                expected: [base_v.as_slice(), &other_v].concat(),
                key_type: generic_kind.clone(),
            });
        }
    }
    if let Some(base) = hkdf_base {
        let prk = hmac_sha256(&salt, &base_v);
        let okm = hmac_sha256(&prk, &[info.as_slice(), &[1]].concat());
        tries.push(Derivation {
            mechanism: Mechanism::HkdfDerive(HkdfParams::new(
                MechanismType::SHA256,
                Some(HkdfSalt::Data(&salt)),
                Some(&info),
            )),
            base,
            len: Some(32),
            expected: okm,
            key_type: generic_kind.clone(),
        });
    }
    let cbc_data = [data, data].concat();
    if let Some(base) = aes
        && let Some(expected) = aes256_cbc(&base_v, [3u8; 16], &cbc_data)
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
    for h in keys {
        let _ = s.destroy_object(h);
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

    /// The host's HMAC-SHA-256, from which the HKDF row's expected value comes, agrees with RFC
    /// 4231 and with an independent HMAC (Python's `hmac`) at the block size and around it. A key
    /// of exactly 64 bytes is used as it is, and only a longer key is hashed first.
    #[test]
    fn the_host_hmac_hashes_only_a_key_longer_than_a_block() {
        let rfc4231_6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        for (key, msg, want) in [
            (vec![0xaa; 131], &rfc4231_6[..], "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            ((0..64).collect(), b"cakeys", "08605e242c3766bb86607d25de7104ad709fe442c4c9c4cd7db21abb90f047e8"),
            ((0..65).collect(), b"cakeys", "69b63287e3f17f83876dd4438ea3e16fb3acf32259570c29a072c065fa4e191c"),
        ] {
            assert_eq!(cakeys_core::hex::encode(&hmac_sha256(&key, msg)), want, "a {}-byte key", key.len());
        }
    }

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
}
