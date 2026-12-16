//! The profile compiler (docs/CAPROBE.md). The read-only probes record what a module reports
//! through PKCS#11. The write probes establish what the module actually does, and they run only
//! on a token that keys.toml marks `scratch`, or in the one slot that keys.toml names with
//! `scratchId`. The output is a profile in the committed format, which can be compared with what
//! a shipped profile claims (`crate::diff`). That comparison is the conformance check,
//! and the comparison of a probe of a new module build with the old profile is the drift check.
//!
//! A probe records observations and never explanations (a firm rule of the analysis). A failure
//! becomes a `cannot` row or a `subtract` row whose note holds the failed `C_*` call. What the
//! probe cannot reach is listed in [`Probed::undetermined`] and never guessed.
//!
//! When the probe does what a verb does, it uses the provider's templates (`Provider::template`):
//! it generates keys through `Token::create`, and [`moves`] runs the imports, the creations and
//! the sealed round trips. The templates that this file builds itself vary the request to the
//! module in order to measure the module (a bare key pair, a derive without a default, the keys
//! of a wrap probe), and the probe sends them without the provider's adjustment.

use cakeys_core::config::{Binding, CkaId, Locator, Object, ObjectCfg, TokenCfg};
use cakeys_core::id::Curve;
use cakeys_core::migrate::OaepHash;
use cakeys_core::pop::{self, RsaPadding};
use cakeys_core::sig::{self, Encoding, HashAlg};
use cakeys_core::types::{KeyType as Kt, ObjectClass as Class};
use cakeys_core::{KmError, Msg, Result};
use cakeys_pkcs11::token::{self, Token, derive_any, show, unpadded};
use cakeys_pkcs11::{BoundKey, Declared, Half, Template, keygen_mechanism};
use cakeys_profile::{Capability, GenerateRow, KeyKind, MatchInfo, Mode, On, Profile};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::elliptic_curve::{EcKdf, Ecdh1DeriveParams};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet};

mod asymmetric;
mod bound;
mod checked;
mod draft;
mod extras;
mod made;
mod moves;
mod pq_host;
mod scratch;
mod secrets;
#[cfg(test)]
mod tests;
mod wraps;

pub(crate) use draft::Draft;
use draft::{Refusal, worst};
use made::{Created, MSG, Made, Ops, evidence, refused, spec};
#[cfg(test)]
use made::{evidence_text, without_hint};

pub(crate) use asymmetric::RSA_SIZES;
use asymmetric::{montgomery, operate, probe_curves, probe_rsa};
use bound::probe_bound;
use checked::Checked;
use scratch::{Scratch, write_probes};
use wraps::{probe_key_wraps, probe_wrapping};

/// Returns the name of a generated profile when neither `--name` nor `--diff` gives one:
/// `<provider>/<version>`, with the version cleaned by [`unpadded`] in the same way as the match
/// key's version.
fn default_name(provider: &str, version: &str) -> String {
    format!("{provider}/{}", unpadded(version))
}

/// Returns the `CKR_*` name of a failure, for notes. cryptoki's `Display` prints the
/// specification's prose, which changes with the binding and would make a regenerated profile
/// differ when the module's behavior did not change. The function uses the verbs' own naming
/// (`token::rv_name`), so a note and a refusal spell the name in the same way.
fn ckr(e: &CkError) -> String {
    token::rv_name(e)
}

/// Converts a failed module call into an operation's outcome: a message with the `CKR_*` name
/// ([`ckr`]), and the return value, which code matches on.
fn ck_refusal(e: &CkError) -> Msg {
    Msg::from(ckr(e)).with_rv(token::rv_of(e))
}

/// Like [`ck_refusal`], but the message starts with `what`, the step that failed.
fn ck_said(what: &str, e: &CkError) -> Msg {
    Msg::from(format!("{what}: {}", ckr(e))).with_rv(token::rv_of(e))
}

/// Returns whether `e` is a failed SO login (`Token::as_so`). Such a failure stops the probe and
/// never becomes a row.
fn so_login(e: &KmError) -> bool {
    matches!(e, KmError::Unavailable(m) if m.contains(token::SO_LOGIN))
}

/// What a probe found: the generated profile, and what it could not decide.
pub(crate) struct Probed {
    /// The observed capability profile of the module on this token's hardware, in the
    /// committed format. The probe measures the module and the hardware together, because
    /// PKCS#11 does not show whether the module or the hardware refused. Separating the two is a
    /// manual step.
    pub profile: Profile,
    /// The reasons why rows that the probe wanted to write are missing: facts that the probe
    /// does not reach yet, or that it could not reach on this token.
    pub undetermined: Vec<String>,
}

/// Where the write probes put what they generate.
enum Target {
    /// Objects under `cakeys-probe-NN` labels on a token that keys.toml marks `scratch`. Every
    /// run destroys what it made, and the leftover check records whether `C_DestroyObject`
    /// really removed the objects.
    Labels,
    /// The one slot that `scratchId` names, on a token whose module generates keys only as
    /// Security Officer, into device slots that it selects by `CKA_ID` (ykcs11). Each generation
    /// replaces the slot's key in an SO session. The probe destroys nothing, because PIV cannot
    /// erase a key, so the last key generated stays in the slot.
    Slot(CkaId),
}

/// Probes `tok`. The read-only probes always run. When `write` is set, the write probes also run
/// (generating, operating, wrapping, unwrapping and deleting), with RSA sizes up to `write`
/// bits. The write probes run only on a token that keys.toml marks `scratch` or, for a module
/// that creates keys only as SO into device slots, in the one slot that `scratchId` names.
/// Anywhere else the probe refuses them with exit 17, and it never skips them silently.
///
/// # Errors
///
/// Returns `Validation` (exit 17) when `write` is set and the token is not marked scratch, or
/// has no PIN, or its provider creates keys only as Security Officer and no `scratchId` (with an
/// admin credential) names a slot that is empty or holds the probe's own mark certificate
/// ([`check_slot`]). The scratch guard is the only condition that the probe refuses instead of
/// recording. Returns `Unavailable` when an SO login fails.
pub(crate) fn probe(tok: &Token, cfg: &TokenCfg, write: Option<u32>) -> Result<Probed> {
    let advertised = tok.advertised();
    let profile = Profile {
        // The profile records every match key: the module and the hardware that it ran on. It
        // records no serial number, because the serial number changes each time the token is
        // initialized again, and a regenerated profile must be identical.
        r#match: MatchInfo {
            manufacturer: Some(unpadded(&tok.module.manufacturer)),
            // A module that reports the version 0.0 hides its version (kryoptic [run]). The
            // firmware version is then the only evidence of the version.
            module_version: {
                let version = unpadded(&tok.module.version);
                (version != "0.0").then_some(version)
            },
            model: Some(unpadded(&tok.token.model)),
            firmware: Some(unpadded(&tok.token.firmware)),
        },
        advertise: advertised.clone(),
        ..Profile::new(default_name(tok.provider.name(), &tok.module.version), Mode::Observed)
    };
    let mut profile = Draft::new(profile);
    profile.note("cryptoki".into(), format!("the module reports Cryptoki {}", tok.module.cryptoki));
    // A mechanism that the module lists more than once (libkmsp11 1.9 lists
    // CKM_RSA_PKCS_KEY_PAIR_GEN 24 times [run]) is advertised once, and the repetition becomes a
    // note.
    let mut counts = BTreeMap::<&str, usize>::new();
    for m in &advertised {
        *counts.entry(m.as_str()).or_default() += 1;
    }
    let repeated: Vec<String> = counts.iter().filter(|(_, n)| **n > 1).map(|(m, n)| format!("{m} {n} times")).collect();
    if !repeated.is_empty() {
        profile.note("mechanism-list".into(), format!("C_GetMechanismList repeats {}", repeated.join(", ")));
        let mut seen = BTreeSet::new();
        profile.out.advertise.retain(|m| seen.insert(m.clone()));
    }
    // What the module and the token report about themselves is recorded as a claim and never
    // compared with anything.
    extras::record_claims(tok, &mut profile);
    // The RSA key sizes that the module reports come from a read-only query. They are a claim
    // that the write probes then test.
    if let Some((min, max)) = tok.rsa_bits {
        let row = profile.generate.entry(KeyKind::Rsa).or_default();
        row.min_bits = u32::try_from(min).ok();
        row.max_bits = u32::try_from(max).ok();
    }
    let mut undetermined = Vec::new();
    let Some(rsa_max_bits) = write else {
        undetermined.push(
            "read-only probes only: pass --write-probes against a token marked scratch in keys.toml to \
             generate, operate, wrap and delete"
                .into(),
        );
        return Ok(Probed { profile: profile.finish(), undetermined });
    };
    let target = target(tok, cfg)?;
    if !tok.logged_in {
        // Without a user login every token-object generation fails with
        // CKR_USER_NOT_LOGGED_IN, which the probes would record as the module's refusals.
        return Err(KmError::Validation(
            format!("token '{}' has no PIN configured: the write probes need a user session", tok.name).into(),
        ));
    }
    if let Target::Slot(id) = &target {
        check_slot(tok, id.as_bytes())?;
    }
    let mut made = Made {
        tok,
        session: tok.raw(),
        scratch: Scratch { target, handles: Vec::new(), labels: Vec::new(), n: 0 },
        ops: Ops::default(),
        undetermined,
        template_notes: BTreeMap::new(),
        bound_keys: tok.provider.bound_keys(),
        bound: None,
        rsa_sizes: RSA_SIZES.iter().copied().filter(|b| *b <= rsa_max_bits).collect(),
    };
    write_probes(&mut made, &mut profile)?;
    profile.out.notes.append(&mut made.template_notes);
    Ok(Probed { profile: profile.finish(), undetermined: made.undetermined })
}

/// The scratch guard. Returns where the write probes may write on this token, or an error that
/// says why they may write nowhere.
fn target(tok: &Token, cfg: &TokenCfg) -> Result<Target> {
    if tok.provider.manages_as_so() {
        let Some(id) = &cfg.probe.scratch_id else {
            return Err(KmError::Validation(
                format!(
                    "token '{}': its provider creates keys only in a Security Officer session, into \
                 device slots that may hold real keys: name the one slot the write probes may \
                 overwrite with tokens.{}.probe.scratchId (a hex CKA_ID); `scratch` cannot mark the \
                 whole device",
                    tok.name, tok.name
                )
                .into(),
            ));
        };
        if !token::has_admin(cfg) {
            return Err(KmError::Validation(
                format!(
                    "token '{}': the write probes generate as Security Officer: set tokens.{}.soCredentialFile \
                 or soCredentialEnv",
                    tok.name, tok.name
                )
                .into(),
            ));
        }
        return Ok(Target::Slot(id.clone()));
    }
    if cfg.probe.scratch_id.is_some() {
        return Err(KmError::Validation(
            format!(
                "token '{}': probe.scratchId names a slot for providers that create only as Security Officer \
             into device slots; provider {} creates as the user: mark the token probe.scratch = true",
                tok.name,
                tok.provider.name()
            )
            .into(),
        ));
    }
    if !cfg.probe.scratch {
        return Err(KmError::Validation(
            format!(
                "token '{}' is not marked scratch in keys.toml: the write probes would create and \
             destroy objects on it (tokens.{}.probe.scratch = true)",
                tok.name, tok.name
            )
            .into(),
        ));
    }
    Ok(Target::Labels)
}

/// Refuses a scratch slot that the probe did not leave. An empty slot passes. A slot that holds
/// objects passes only when all of these conditions hold:
/// - it holds at least one of the probe's mark certificates ([`moves::slot_mark`]), which every
///   slot run writes at its end;
/// - every key in it is a key that a mark names or one of the probe's test keys (a module can
///   keep every key it was given under one `CKA_ID`);
/// - every other certificate in it is the probe's test certificate (`moves::CERTIFICATE`) or what
///   the module keeps beside any key (`Provider::scratch_companion`: ykcs11's attestation
///   certificate);
/// - if the probe cannot read the public key of some key in it, it can read the public key of at
///   least one other key in it.
///
/// `scratchId` is one hex string, and a typo must never make the probe overwrite a real key. A
/// module's own placeholder certificate is therefore not a mark, because every key that the
/// module generates has one, including a real key that `cakeys create` made. A mark issued for
/// another key than the one in the slot is not accepted either. A key that was put into a probed
/// slot without a certificate leaves the slot in that state.
fn check_slot(tok: &Token, id: &[u8]) -> Result<()> {
    let s = tok.raw();
    let find =
        |t: &[Attribute]| s.find_objects(t).map_err(|e| KmError::Unavailable(format!("C_FindObjects: {e}").into()));
    if find(&[Attribute::Id(id.to_vec())])?.is_empty() {
        return Ok(());
    }
    let mut certs = Vec::new();
    for h in find(&[Attribute::Class(ObjectClass::CERTIFICATE), Attribute::Id(id.to_vec())])? {
        // A certificate whose value cannot be read counts as neither the probe's mark nor a
        // companion, because its empty value is not a certificate. The probe never assumes that
        // an object that it cannot read is scratch.
        certs.push(read_value(s, h).ok().flatten().unwrap_or_default());
    }
    // The slot's keys, identified by their public keys. A key whose public key cannot be read
    // (for example, a private key whose module keeps the EC point only on the public key object)
    // is accepted when another key in the slot has a readable public key. When no key's public
    // key is readable, the slot is refused.
    let (mut keys, mut unread) = (Vec::new(), false);
    for class in [ObjectClass::PUBLIC_KEY, ObjectClass::PRIVATE_KEY] {
        for h in find(&[Attribute::Class(class), Attribute::Id(id.to_vec())])? {
            match tok.material_spki(h) {
                Ok(Some(spki)) => keys.push(spki),
                _ => unread = true,
            }
        }
    }
    let mark_of = |c: &Vec<u8>| cakeys_core::id::cert_spki(c).ok().filter(|k| moves::slot_mark(k).as_ref() == Some(c));
    let mut marks = Vec::new();
    let mut others = Vec::new();
    for c in &certs {
        if let Some(spki) = mark_of(c) {
            marks.push(spki);
        } else if c.as_slice() != moves::CERTIFICATE {
            others.push(c);
        }
    }
    // The other certificates that may be in the slot beside the mark: the device's companion
    // certificate, and the test certificate that the create probe writes (in a module that keeps
    // every certificate it was given under one `CKA_ID`).
    let tested = moves::test_keys();
    if !marks.is_empty()
        && others.into_iter().all(|c| tok.provider.scratch_companion(id, c))
        && keys.iter().all(|k| marks.contains(k) || tested.contains(k))
        && (!unread || !keys.is_empty())
    {
        return Ok(());
    }
    let shown = cakeys_core::hex::encode(id);
    Err(KmError::Validation(
        format!(
            "token '{}': probe.scratchId {shown} holds objects caprobe did not leave there (a slot it probed \
             holds its own certificate, CN=cakeys-probe, over the key beside it), so it may hold a real key: \
             refusing to overwrite it; empty the slot or name another",
            tok.name
        )
        .into(),
    ))
}

/// Reads `CKA_VALUE` from `h`. Returns `Ok(None)` when the module returns no `CKA_VALUE`
/// attribute, and `Err` when `C_GetAttributeValue` fails.
pub(super) fn read_value(s: &Session, h: ObjectHandle) -> std::result::Result<Option<Vec<u8>>, CkError> {
    Ok(match s.get_attributes(h, &[AttributeType::Value])?.into_iter().next() {
        Some(Attribute::Value(v)) => Some(v),
        _ => None,
    })
}

/// The AES key lengths, in bytes, at which the write probes generate keys: the three lengths that
/// AES defines (16, 24 and 32), and lengths that it does not define, which a module should
/// refuse. The gate answers only for a length that was tried, because AES has no valid length
/// between two lengths that generated.
pub(crate) const AES_SIZES: [u32; 6] = [8, 16, 24, 32, 48, 64];

/// The lengths, in bytes, at which the write probes generate a secret key whose length is free
/// (a generic secret or an HMAC key). The gate answers yes for a length between two lengths that
/// generated, so these lengths cover the range that a module may accept.
pub(crate) const SECRET_SIZES: [u32; 8] = [1, 16, 32, 64, 128, 256, 512, 1024];

/// Returns the lengths, in bytes, at which the write probes generate a secret key of the type
/// `kt`, each with the `valueLen` that the template carries. The `valueLen` is `None` for Triple
/// DES, because its type fixes the length at 24 bytes and PKCS#11 gives it no `CKA_VALUE_LEN`.
fn secret_sizes(kt: Kt) -> Vec<(Option<u32>, u32)> {
    match kt {
        Kt::Aes => AES_SIZES.iter().map(|n| (Some(*n), *n)).collect(),
        Kt::Des3 => kt.fixed_value_len().and_then(|n| u32::try_from(n).ok()).map(|n| (None, n)).into_iter().collect(),
        _ => SECRET_SIZES.iter().map(|n| (Some(*n), *n)).collect(),
    }
}

/// Generates every secret key type that cakeys manages, in the way that the verbs make one
/// (`Token::create`, with the mechanism that [`token::secret_key_gen`] names), at each length of
/// [`secret_sizes`]. Each length gets a `generate.<key type>.<bytes>` row, yes or no. When a
/// module generates no length at all, the mechanism is advertised but broken, and it gets a
/// `subtract` row. A mechanism that the module does not list is not tried. Returns the first
/// 32-byte AES key, which the wrap probes use as the key to wrap.
fn probe_secrets(made: &mut Made, profile: &mut Draft) -> Result<Option<ObjectHandle>> {
    let mut aes = None;
    // The keys are extractable, because the wrap probes need the AES key to be extractable.
    let usage = spec(&["CKA_EXTRACTABLE"], &[]);
    for kt in Kt::ALL.iter().copied().filter(|k| !k.is_asymmetric()) {
        let kind = KeyKind::from(kt.name());
        let mech = token::secret_key_gen(kt).mechanism_type();
        if !made.tok.lists(mech) {
            continue;
        }
        let mut row = profile.generate.remove(&kind).unwrap_or_default();
        let mut first_refusal = None;
        for (value_len, bytes) in secret_sizes(kt) {
            let object =
                ObjectCfg { value_len: value_len.map(Into::into), ..ObjectCfg::new(Class::SecretKey, Some(kt)) };
            match made.create_secret(&object, &usage)? {
                Ok(h) => {
                    row.can_bytes.insert(bytes);
                    if kt == Kt::Aes && bytes == 32 && aes.is_none() {
                        aes = Some(h);
                    }
                }
                Err(e) if e.rv().is_some() => {
                    let said = refused(made.tok, &e);
                    if Refusal::of(e.rv()) == Refusal::Module {
                        first_refusal.get_or_insert_with(|| said.clone());
                    }
                    let why = format!("valueLen = {bytes}: {said}");
                    profile.generation_refused(
                        &mut made.undetermined,
                        &mut row,
                        (&kind, On::Bytes(bytes)),
                        e.rv(),
                        why,
                    );
                }
                // The probe could not ask the module: the provider or this build refused.
                Err(e) => made
                    .undetermined
                    .push(format!("no generate.{kt}.{bytes} row: its template: {}", evidence(made.tok, &e))),
            }
        }
        if row.can_bytes.is_empty()
            && let Some(why) = first_refusal
        {
            profile.out.subtract.mechanisms.insert(mech.to_string());
            profile.note(mech.to_string(), format!("advertised but generation fails: {why}"));
        }
        profile.generate.insert(kind, row);
    }
    Ok(aes)
}

/// Returns `template`, the probe's template for generating a 32-byte secret key of the type
/// `key_type` under `label`, as the provider adjusts a generation template
/// (`Provider::template`). The key is declared as keys.toml would declare such a key, so the probe
/// measures what the verbs would send.
///
/// # Errors
///
/// Returns the provider's refusal.
fn secret_template(tok: &Token, key_type: Kt, label: &str, template: Vec<Attribute>) -> Result<Vec<Attribute>> {
    let object = ObjectCfg { value_len: Some(32u32.into()), ..ObjectCfg::new(Class::SecretKey, Some(key_type)) };
    let locator = Locator::Label(label.to_owned());
    let declared = Declared { object: Object::parse(&object)?, spec: &spec(&[], &[]), locator: &locator };
    tok.provider.adjusted(&Template::Generate(declared, Half::Key), template)
}

/// The options of the `probe` verb beyond the probing itself.
pub(crate) struct Request<'a> {
    /// Also run the write probes ([`probe`]).
    pub write: bool,
    /// The name of the generated profile. The default is the name of `claimed`, or else
    /// `<provider>/<version>`.
    pub name: Option<&'a str>,
    /// The committed profile that the result is compared with, if any.
    pub claimed: Option<&'a Profile>,
    /// Whether the result is written to a file or compared with `claimed`, and not only printed.
    pub kept: bool,
    /// The largest size in [`RSA_SIZES`] that the write probes generate.
    pub rsa_max_bits: u32,
}

/// Returns what this build lacks to write or to compare a profile, each item with the reason. The
/// probe writes what it observes, so each missing item changes rows and not only messages:
/// - a cryptoki without the Nix patches drops from the result of `C_GetMechanismList` every
///   standard mechanism that it cannot name, so the advertised list is too short (kryoptic's
///   `CKM_AES_KEY_WRAP_KWP` \[run\]);
/// - a build without the `kwp` feature does not probe the key wraps that only the patched binding
///   names.
///
/// A failure's `CK_RV` is not in this list, because every build carries it.
fn build_lacks(patched: bool, kwp: bool) -> Vec<&'static str> {
    let mut lacks = Vec::new();
    if !patched {
        lacks.push("its cryptoki lacks the Nix patches and drops the mechanisms it cannot name");
    }
    if !kwp {
        lacks.push("it is built without `kwp`, so the RFC 5649 and RSA-AES key wraps go unprobed");
    }
    lacks
}

/// Runs the `probe` verb: probes `tok` and names the result. The function adds a note for each
/// item that the probe could not decide.
///
/// A regeneration is the compare-and-write flow, so the generated profile takes the name of the
/// claimed profile. A module that hides its version (kryoptic reports 0.0) therefore still
/// regenerates its committed profile, whose name the repository chose (docs/CAPROBE.md D9).
///
/// # Errors
///
/// Returns `Validation` (exit 17) when the result would be kept but this build lacks a patch or a
/// feature that [`build_lacks`] names. Also returns the errors of [`probe`].
pub(crate) fn generate(
    tok: &Token,
    cfg: &TokenCfg,
    req: &Request,
    notes: &mut cakeys_pkcs11::ops::Notes,
) -> Result<Profile> {
    let lacks = build_lacks(cakeys_pkcs11::binding::patched(), cakeys_pkcs11::binding::HAS_KWP);
    if !lacks.is_empty() {
        if req.kept {
            return Err(KmError::Validation(
                format!(
                    "this build cannot write or diff a profile: {}; probe with the Nix-built caprobe \
                     (the `patched-cryptoki` feature)",
                    lacks.join("; ")
                )
                .into(),
            ));
        }
        for why in lacks {
            notes.note(format_args!("probe: {why}: the rows may not be what the module does"));
        }
    }
    let mut probed = probe(tok, cfg, req.write.then_some(req.rsa_max_bits))?;
    for why in &probed.undetermined {
        notes.note(format_args!("probe: {why}"));
    }
    if let Some(n) = req.name {
        n.clone_into(&mut probed.profile.profile);
    } else if let Some(claimed) = req.claimed {
        probed.profile.profile.clone_from(&claimed.profile);
    }
    Ok(probed.profile)
}

/// Returns the rows in which a generated profile differs from the committed profile `claimed`.
/// An empty result means that the module conforms. A read-only probe observes only the match
/// keys, the advertised mechanisms and the reported key sizes, so only those are compared.
#[must_use]
pub(crate) fn drift(generated: &Profile, claimed: &Profile, write: bool) -> Vec<String> {
    if write { crate::diff::diff(generated, claimed) } else { crate::diff::read_only(generated, claimed) }
}

/// Copies into the generated `profile` what the probe does not generate, from the file that
/// `profile` is about to replace. `existing` is that file's content, and `shown` is its name in
/// messages. The function keeps the file's `[migration]` section and `move.*` claims (evidence
/// from docs/CAMIGRATE.md, which a probe cannot observe) and its `[manual]` findings (made by
/// hand, each with its evidence). It keeps them only from the same profile: the file must hold
/// the family that was just probed, and the name that was just generated unless `renamed` is
/// true (`--name` was given).
///
/// # Errors
///
/// Returns `Validation` (exit 17) for a file that does not parse, because regenerating it would
/// silently drop those sections. Returns it for any existing file when the probe was read-only,
/// because the result would drop every write-probe row. Returns it for a file that holds another
/// family's profile, or another profile of this family when `renamed` is false, because the
/// file's claims are not this module's (a wrong `--out`).
pub(crate) fn keep_claims(
    profile: &mut Profile,
    existing: &str,
    shown: &str,
    write: bool,
    renamed: bool,
) -> Result<()> {
    if !write {
        return Err(KmError::Validation(
            format!(
                "{shown}: a read-only probe would overwrite its generate, wrap and unwrap rows; pass --write-probes"
            )
            .into(),
        ));
    }
    let old = Profile::from_toml(existing)
        .map_err(|e| KmError::Validation(format!("{shown}: not a profile, refusing to overwrite: {e}").into()))?;
    let (was, now) = (&old.profile, &profile.profile);
    if old.family() != profile.family() {
        return Err(KmError::Validation(
            format!("{shown} holds '{was}', not a profile of the probed '{now}': its claims are another module's")
                .into(),
        ));
    }
    if was != now && !renamed {
        return Err(KmError::Validation(
            format!("{shown} holds '{was}', the probe generated '{now}': pass --name to say which it is").into(),
        ));
    }
    profile.migration = old.migration;
    profile.manual = old.manual;
    profile.read_write_reads = old.read_write_reads;
    profile.capabilities.extend(old.capabilities.into_iter().filter(|(c, _)| !c.probed()));
    Ok(())
}
