//! The parts of export and import that read the tokens and the lock (docs/CAMIGRATE.md): the
//! capabilities of each side, the objects that a source holds, and the transport key. The
//! decisions themselves are made in [`crate::plan`]. The capabilities of each side come from the
//! token's resolved capability profiles (docs/CAPROBE.md phase 2) when a profile is committed for
//! its provider. Otherwise, they are the capabilities of a spec-compliant module
//! (`Side::pkcs11`).

use crate::plan::{Allow, FileFormat, Material, Plan, To, plan};
use crate::side::{Accept, PlaintextImport, Probed, ProbedWays, Side};
use crate::transport::Transport;
use crate::trust::{self, BoundTransport, CheckedTransport};
use cakeys_core::config::{Config, Lock, Observation, TokenCfg, TokenObservation};
use cakeys_core::migrate::{Method, OaepHash};
use cakeys_core::types::{KeyType, ObjectClass};
use cakeys_core::{Check, KmError, Reason, Result};
use cakeys_pkcs11::ops::{self, Notes, Target};
use cakeys_pkcs11::resolution::{self, Resolved, moduleless_info};
use cakeys_pkcs11::{Registry, Token};
use cakeys_profile::{By, Capability, KeyKind, Move, On, PlaintextKind, Profile, Way};
use std::collections::BTreeSet;
use std::str::FromStr;

/// Returns a token's capabilities, taken from the open token. They are the token's resolved
/// capability profile, applied to its usable mechanisms, with the subtractions of the layers
/// included. When no module profile is committed for the token, they are the capabilities of a
/// spec-compliant module (`Side::pkcs11`).
///
/// # Errors
///
/// `Validation` (17) when the migration rows of a committed profile name something that the
/// baseline does not know. Such a row is a bug in the committed profile, and the error names the
/// profile.
pub(crate) fn side(tok: &Token) -> Result<Side> {
    match &tok.profiles.module {
        Some(p) => side_of(p, &tok.profiles, &tok.name, tok.provider.name(), &tok.mechanism_names()),
        None => Ok(Side::pkcs11(&tok.name, tok.provider.name(), tok.mechanism_names())),
    }
}

/// Returns a token's capabilities from the lock alone, for a token that this host cannot open. They
/// come from the token's observation in the lock: its provider, its mechanisms, and the profiles
/// that resolve from the module and the token that the observation recorded. Returns `None` when
/// the observation records no provider, no module or no token, or a provider that this build does
/// not link.
#[must_use]
pub(crate) fn side_from_lock(
    token: &str,
    observed: &Observation,
    registry: &Registry,
    notes: &mut Notes,
) -> Option<Result<Side>> {
    let provider = observed.provider.clone()?;
    // The lock records the module and the token that the observation ran against. Resolve the
    // profiles for exactly that module and token (including the forwarder and the binding
    // layer), as opening the token would.
    let (module, token_info) = (observed.module.as_ref()?, observed.token.as_ref()?);
    let cfg = TokenCfg { provider: Some(provider.clone()), ..lockless_token_cfg() };
    let mut resolved = match resolved(token, resolution::resolve(&cfg, module, Some(token_info), &provider)) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    // The answers that this token recorded take precedence over the profile of its kind.
    resolved.with_answers(token, observed);
    warn_hidden(token, &resolved, notes);
    if resolved.module.is_none() {
        let name = match registry.named(&provider) {
            Ok(p) => p?.name(),
            Err(e) => return Some(Err(e)),
        };
        return Some(Ok(Side::pkcs11(token, name, observed.mechanisms.iter().cloned())));
    }
    Some(side_of(resolved.module.as_ref()?, &resolved, token, &provider, &observed.mechanisms))
}

/// Maps a failed resolution of `token`'s profiles to `Validation` (17), as opening a token maps
/// it. The failure is never treated as "no provider", because that would blame the lock or the
/// build instead.
fn resolved(token: &str, r: std::result::Result<Resolved, String>) -> Result<Resolved> {
    r.map_err(|e| KmError::Validation(format!("resolving the profiles of '{token}': {e}").into()))
}

/// Warns that a token is planned as a spec-compliant module. This happens to a token behind a
/// passthrough that hides its module (a `requires-provider` layer), until keys.toml names the
/// provider of that module.
fn warn_hidden(token: &str, resolved: &Resolved, notes: &mut Notes) {
    if let Some(why) = &resolved.hidden {
        notes.warn(format_args!(
            "'{token}' is planned as a spec-compliant module: {why}; set `provider` in [tokens.{token}]"
        ));
    }
}

/// Returns a target's capabilities from its transport file: its provider's profile, applied to
/// the mechanisms that the file lists. Returns `None` for a provider that this build does not
/// link.
#[must_use]
pub(crate) fn side_from_transport(t: &Transport, registry: &Registry) -> Option<Result<Side>> {
    let resolved =
        match resolved(&t.token, resolution::resolve(&lockless_token_cfg(), &moduleless_info(), None, &t.provider)) {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        };
    match resolved.module {
        Some(ref p) => Some(side_of(p, &resolved, &t.token, &t.provider, &t.mechanisms)),
        None => registry
            .named(&t.provider)
            .transpose()
            .map(|p| p.map(|p| Side::pkcs11(&t.token, p.name(), t.mechanisms.iter().cloned()))),
    }
}

/// Returns the attributes that `sealed::import` drops from a target's unwrap template, as the
/// module profile lists them (docs/CAMIGRATE.md D6). For `SoftHSM`, this is `CKA_VALUE_LEN`.
/// [`side_of`] uses it for a [`Side`] too.
#[must_use]
pub(crate) fn refusals_of(module: Option<&Profile>) -> Vec<String> {
    let mut out: Vec<String> = module.iter().flat_map(|p| p.unwrap_refuse().into_iter().flatten()).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Builds a [`Side`] from a module profile and a resolved stack. It starts from a spec-compliant
/// module, applies the profile's migration rows and its wrap hashes, and removes the mechanisms
/// and the key types that the layers subtract.
///
/// # Errors
///
/// `Validation` (17) when a row names a class, a key type, a curve or a hash that the baseline
/// does not know. The error names the profile and the row.
fn side_of(module: &Profile, stack: &Resolved, token: &str, provider: &str, mechanisms: &[String]) -> Result<Side> {
    let who = |what: &str| KmError::Validation(format!("module profile {}: {what}", module.profile).into());
    let mut side = Side::pkcs11(token, provider, mechanisms.iter().cloned());
    // Remove what the stack subtracts: the mechanisms that the module advertises but that are
    // broken, and the mechanisms that each layer drops.
    side.mechanisms.retain(|m| !stack.subtracted_mechanisms().contains(m.as_str()));
    let m = module.migration.as_ref();
    for (way, field) in [
        (Move::Export, &mut side.exports),
        (Move::Unwrap, &mut side.unwraps),
        (Move::SecretUnwrap, &mut side.secret_unwraps),
        (Move::TrustedWrap, &mut side.trusted_wrap),
    ] {
        if let Some(answer) = module.moves(way) {
            *field = answer;
        }
    }
    // When the profile never probed the OAEP hashes, the spec-compliant default stays. When the
    // profile probed them and found none, the side has no OAEP method.
    if let Some(oaep) = &module.wrap_oaep() {
        side.oaep = oaep.iter().map(|h| oaep_hash(h).map_err(|e| who(&e))).collect::<Result<_>>()?;
    }
    if let Some(rows) = m.map(|m| &m.public_accepts).filter(|r| !r.is_empty()) {
        side.public_import =
            rows.iter().filter_map(|r| accept_of(r, stack).map_err(|e| who(&e)).transpose()).collect::<Result<_>>()?;
    }
    if let Some(rows) = m.map(|m| &m.refuses) {
        side.refuses =
            rows.iter().filter_map(|r| accept_of(r, stack).map_err(|e| who(&e)).transpose()).collect::<Result<_>>()?;
    }
    if let Some(kind) = m.and_then(|m| m.plaintext_import) {
        let rows: &[cakeys_profile::AcceptRow] = m.map(|m| m.plaintext_accepts.as_slice()).unwrap_or_default();
        let accepts: Vec<Accept> =
            rows.iter().filter_map(|r| accept_of(r, stack).map_err(|e| who(&e)).transpose()).collect::<Result<_>>()?;
        side.plaintext_import = Some(match kind {
            PlaintextKind::CreateObject => PlaintextImport::CreateObject,
            PlaintextKind::Tpm2Ptool => PlaintextImport::Tpm2Ptool(accepts),
            PlaintextKind::PivImport => PlaintextImport::PivImport(accepts),
        });
    }
    side.probed = probed_of(module, stack, &side.mechanisms);
    side.derive_sealed = module.answer(&Capability::DeriveSealed);
    side.unwrap_refuse = refusals_of(Some(module));
    side.public_keys = cakeys_pkcs11::token::accepts_public_keys(Some(module));
    Ok(side)
}

/// Asks the providers of a move's two sides, before anything runs, whether they refuse a template
/// that the run will send (`Provider::template`). It asks the source first ([`source_refusal`]),
/// and then the target ([`target_refusal`]). It returns `Err` with the first refusal. It returns
/// `Ok(Some(note))` when the plan cannot build what the run will send, so that only the run can
/// ask.
pub(crate) fn template_refusal(
    dst: &Target,
    method: &Method,
    exposure: cakeys_core::migrate::Exposure,
    source: &Side,
    target: &Side,
    registry: &Registry,
) -> std::result::Result<Option<String>, String> {
    source_refusal(method, exposure, source, registry)?;
    target_refusal(dst, method, target, registry)
}

/// Asks the provider of `side` whether it accepts the template `t` for the request `req`. A side
/// whose provider the registry does not name accepts every template.
fn ask(
    side: &Side,
    registry: &Registry,
    req: &cakeys_pkcs11::Template<'_>,
    t: Vec<cryptoki::object::Attribute>,
) -> std::result::Result<(), String> {
    match registry.named(&side.provider).map_err(|e| e.to_string())? {
        Some(p) => {
            p.adjusted(req, t).map(drop).map_err(|e| format!("provider '{}' on '{}': {e}", p.name(), side.token))
        }
        None => Ok(()),
    }
}

/// The source's part of [`template_refusal`]. It is also everything that a plan asks when nothing
/// is created on a token here (for a transport file or a key file). It asks about the session keys
/// that the export creates, under the same conditions as the export ([`shares_kek`],
/// [`side_rfc5649`]). For a key that the source hands to the host (for a target or for a file),
/// that is the host's KEK. For a sealed key, that is the transport key and, when the export uses
/// one, the shared KEK.
///
/// [`shares_kek`]: crate::sealed::shares_kek
/// [`side_rfc5649`]: crate::sealed::side_rfc5649
pub(crate) fn source_refusal(
    method: &Method,
    exposure: cakeys_core::migrate::Exposure,
    source: &Side,
    registry: &Registry,
) -> std::result::Result<(), String> {
    use crate::sealed::{shares_kek, side_rfc5649};
    use cakeys_pkcs11::templates::session;
    use cakeys_pkcs11::{SessionKey, Template};
    let session_key = |key| ask(source, registry, &Template::Session(key), session(key).into());
    match method {
        Method::HostPkcs8
        | Method::HostRaw
        | Method::PivImport
        | Method::Tpm2Ptool
        | Method::Pkcs8Pbes2
        | Method::Pkcs12 => session_key(SessionKey::HostKek),
        Method::RsaOaep(_) | Method::RsaOaepAesKwp(_) => {
            session_key(SessionKey::TransportKey)?;
            if shares_kek(method, exposure, side_rfc5649(source), source.has("CKM_AES_KEY_GEN")) {
                session_key(SessionKey::ExportKek)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The target's part of [`template_refusal`]. An import's dry run also asks it of the open target.
/// It asks about the object that `method` creates under `dst` (a key, by `C_CreateObject` or
/// `C_UnwrapKey`, or a public object), about the public half of an imported private key when the
/// target creates one, about the KEK that a composed unwrap creates on the target
/// ([`side_rfc5649`]), and about the session keys of the proof and of the commitments that the
/// record of the object creates. The templates leave out a public object's value and a public
/// key's material, because those are not read yet.
///
/// [`side_rfc5649`]: crate::sealed::side_rfc5649
pub(crate) fn target_refusal(
    dst: &Target,
    method: &Method,
    target: &Side,
    registry: &Registry,
) -> std::result::Result<Option<String>, String> {
    use crate::sealed::{side_rfc5649, unwrap_declared};
    use cakeys_pkcs11::templates::{import_key, known_policy, object, public_half, session};
    use cakeys_pkcs11::{Declared, SessionKey, Template, Via};
    let ask = |req: Template<'_>, t: Result<Vec<cryptoki::object::Attribute>>| {
        ask(target, registry, &req, t.map_err(|e| format!("{dst}: {e}"))?)
    };
    let known = |attrs| known_policy(attrs).map_err(|e| format!("{dst}: {e}"));
    let unknown = Some(format!(
        "{dst}: a mechanism its spec allows is none the profiles name, so the providers are asked about its \
         templates only when it moves"
    ));
    let on = Declared::from(dst);
    let private = dst.object.class() == ObjectClass::PrivateKey;
    let key = private || dst.object.class() == ObjectClass::SecretKey;
    let (Some(policy), Some(public_policy)) = (known(&dst.spec.attributes)?, known(&dst.spec.public_attributes)?)
    else {
        return Ok(unknown);
    };
    match method {
        Method::RsaOaep(_) | Method::RsaOaepAesKwp(_) => {
            let Some(unwrapped) = known(&unwrap_declared(&dst.spec.attributes, &target.unwrap_refuse))? else {
                return Ok(unknown);
            };
            ask(Template::Import(on, Via::Unwrap), import_key(on, unwrapped))?;
            if matches!(method, Method::RsaOaepAesKwp(_)) && side_rfc5649(target) {
                ask(Template::Session(SessionKey::ImportKek), Ok(session(SessionKey::ImportKek).into()))?;
            }
            if private {
                ask(Template::PublicHalf(on), public_half(on, public_policy, None))?;
            }
        }
        // `tpm2_ptool` imports outside PKCS#11, and a vendor method belongs to its provider, so
        // no template is asked about.
        Method::Tpm2Ptool | Method::Vendor { .. } => {}
        // A host method, from a token or from a file: a private or secret key is created by
        // `C_CreateObject`. Any other object, such as a private data object from its file, is
        // created as a public object is.
        method if key && *method != Method::Public => {
            ask(Template::Import(on, Via::CreateObject), import_key(on, policy))?;
            if private && target.public_keys {
                ask(Template::PublicHalf(on), public_half(on, public_policy, None))?;
            }
        }
        _ => ask(Template::Object(on), object(on, policy, None))?,
    }
    // Ask about the session keys that the target's `lock` creates once the object is there: the
    // keys of its proof and of its commitments.
    let mode = ops::plan_mode(dst).map_err(|e| format!("{dst}: {e}"))?;
    let has = |m: cryptoki::mechanism::MechanismType| Some(target.has(&m.to_string()));
    let seals = ops::ecdh_seals(target.derive_sealed, Some(target.has("CKM_SHA256_HMAC")));
    for t in ops::session_templates(dst, mode, &has, seals).map_err(|e| format!("{dst}: {e}"))? {
        ask(Template::Session(t.key()), Ok(t.into()))?;
    }
    Ok(None)
}

/// Returns the probed rows of `module` (docs/CAPROBE.md, "What the probe measures"), grouped by
/// way, each with the objects that it covers. A row of a key type that a layer subtracts answers
/// no, because the binding cannot name that key type. A yes by a mechanism (`via`) that the stack
/// no longer offers is left out. `usable` holds the mechanisms that remain; for example, p11-kit
/// hides `SoftHSM`'s RFC 5649 key wraps. A row that names a key type, a class or a curve that this
/// build does not know is also left out. A row that is left out is unknown, so the claims and the
/// mechanisms decide.
fn probed_of(module: &Profile, stack: &Resolved, usable: &BTreeSet<String>) -> ProbedWays {
    let subtracted = stack.subtracted_key_types();
    let mut ways = ProbedWays::default();
    // A capability that the probe could not decide answers as an unknown no. It is never left out,
    // because the claims would then decide it. Such a capability is an `[untested]` entry keyed by
    // the capability.
    let undecided: Vec<(Capability, Option<&cakeys_profile::Row>)> =
        module.untested.capabilities.keys().map(|c| (c.clone(), None)).collect();
    let entries = module.capabilities.iter().map(|(c, r)| (c.clone(), Some(r))).chain(undecided);
    for (c, row) in entries {
        let c = &c;
        let (rows, class, key) = match c {
            Capability::Import { key_type, on } => (&mut ways.import, None, Some((key_type, on))),
            Capability::Create { class, key } => {
                (&mut ways.create, Some(class.as_str()), key.as_ref().map(|(k, o)| (k, o)))
            }
            Capability::Export { way: Way::Host, key_type, on } => (&mut ways.export_host, None, Some((key_type, on))),
            Capability::Export { way: Way::Sealed, key_type, on } => {
                (&mut ways.export_sealed, None, Some((key_type, on)))
            }
            Capability::Unwrap { key_type, on } => (&mut ways.unwrap, None, Some((key_type, on))),
            _ => continue,
        };
        let Some((covers, gone)) = covers_of(class, key, &subtracted) else { continue };
        let unknown = module.unknown(c);
        let yes = row.is_some_and(|r| r.answer.yes()) && unknown.is_none();
        let via = row.and_then(|r| r.via.clone());
        let hidden = via.as_ref().is_some_and(|v| v.starts_with("CKM_") && !usable.contains(v));
        if yes && hidden {
            continue;
        }
        let unverified = row.is_some_and(|r| r.by == Some(By::Unverified));
        rows.push(Probed { covers, yes: yes && !gone, via, unknown, unverified });
    }
    ways
}

/// Returns what a probed row covers, and whether a layer subtracts the row's key type. The row
/// covers its class, narrowed to its key type and to its curve, RSA size or length. When the row
/// names no class, the class follows from the key type: a private key for EC, Edwards and RSA,
/// and a secret key otherwise.
fn covers_of(class: Option<&str>, key: Option<(&KeyKind, &On)>, subtracted: &BTreeSet<&str>) -> Option<(Accept, bool)> {
    let Some((key_type, on)) = key else {
        return Some((Accept::class(ObjectClass::from_str(class?).ok()?), false));
    };
    let kt = KeyType::from_str(key_type.name()).ok()?;
    let class = match class {
        Some(c) => ObjectClass::from_str(c).ok()?,
        None if matches!(kt, KeyType::Ec | KeyType::EcEdwards | KeyType::Rsa) => ObjectClass::PrivateKey,
        None => ObjectClass::SecretKey,
    };
    let base = Accept::key(class, &[kt]);
    let covers = match on {
        On::Item(curve) => {
            Accept { curves: vec![cakeys_profile::baseline::CURVES.iter().copied().find(|c| c == curve)?], ..base }
        }
        On::Bits(bits) => Accept { modulus_bits: Some((*bits, *bits)), ..base },
        On::Bytes(n) => Accept { value_len: Some(u64::from(*n)), ..base },
    };
    Some((covers, subtracted.contains(key_type.name())))
}

/// Converts one migration accept row to the planner's [`Accept`]. Returns [`None`] when a layer
/// subtracts every key type that the row names. The binding cannot name those key types, so they
/// are not imported through it either.
fn accept_of(row: &cakeys_profile::AcceptRow, stack: &Resolved) -> std::result::Result<Option<Accept>, String> {
    let class = ObjectClass::from_str(&row.class).map_err(|e| format!("{}: {e}", row.class))?;
    let key_types: std::result::Result<Vec<KeyType>, String> = row
        .key_types
        .iter()
        .filter(|k| !stack.subtracted_key_types().contains(k.as_str()))
        .map(|k| KeyType::from_str(k).map_err(|e| format!("{k}: {e}")))
        .collect();
    let key_types = key_types?;
    if !row.key_types.is_empty() && key_types.is_empty() {
        return Ok(None);
    }
    let curves: std::result::Result<Vec<&'static str>, String> = row
        .curves
        .iter()
        .map(|c| {
            cakeys_profile::baseline::CURVES
                .iter()
                .copied()
                .find(|known| known.eq(&c.as_str()))
                .ok_or_else(|| format!("unknown curve: {c}"))
        })
        .collect();
    Ok(Some(Accept {
        class,
        key_types,
        curves: curves?,
        modulus_bits: match (row.min_bits, row.max_bits) {
            (Some(lo), Some(hi)) => Some((lo, hi)),
            (None, Some(hi)) => Some((0, hi)),
            (Some(lo), None) => Some((lo, u32::MAX)),
            (None, None) => None,
        },
        value_len: None,
    }))
}

/// Converts the name `SHA-1` or `SHA-256` to an [`OaepHash`].
fn oaep_hash(name: &str) -> std::result::Result<OaepHash, String> {
    match name {
        "SHA-1" => Ok(OaepHash::Sha1),
        "SHA-256" => Ok(OaepHash::Sha256),
        other => Err(format!("unknown OAEP hash: {other}")),
    }
}

/// Returns a minimal token configuration for resolving profiles from records. It sets nothing
/// beyond an empty label, and the caller supplies the provider.
fn lockless_token_cfg() -> TokenCfg {
    TokenCfg::labelled(String::new())
}

/// Returns the objects realised on `token` (only those in `objects`, when it is not empty), with
/// what the planner needs from the lock: the object's type, and the policy and the immutable
/// attributes that one realisation records.
///
/// # Errors
///
/// `PreconditionFailed` (14) when an object in `objects` has no realisation on `token`, when the
/// lock records no type for an object, or when the lock records no realisation on `token` at
/// all. The plan is made from what the lock pins, so an object must be locked first.
pub(crate) fn materials<'a>(lock: &'a Lock, token: &str, objects: &[&str]) -> Result<Vec<Material<'a>>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for by_token in lock.realisations.values() {
        let Some(r) = by_token.get(token) else { continue };
        if !(objects.is_empty() || objects.contains(&r.object.as_str())) || !seen.insert(r.object.as_str()) {
            continue;
        }
        let ty = lock.objects.get(&r.object).and_then(|o| o.object_type.as_ref()).ok_or_else(|| {
            KmError::PreconditionFailed(Reason::check(
                Check::ImportLocked,
                format!("the lock records no type for object '{}'", r.object),
            ))
        })?;
        out.push(Material { object: &r.object, ty, policy: &r.policy, immutables: &r.immutables });
    }
    if let Some(o) = objects.iter().find(|o| !seen.contains(**o)) {
        return Err(KmError::PreconditionFailed(Reason::check(
            Check::LockRealised,
            format!("object '{o}' has no realisation on token '{token}' in the lock; lock it there first"),
        )));
    }
    if out.is_empty() {
        return Err(KmError::PreconditionFailed(Reason::check(
            Check::LockRealised,
            format!("the lock records no realisation on token '{token}': nothing to plan"),
        )));
    }
    Ok(out)
}

/// Where `export` or `migrate` sends the material. It is the one destination of the run, of its
/// plan and of its checks.
pub(crate) enum Dest<'a> {
    /// A token in keys.toml, for `migrate`.
    Token(&'a str),
    /// A bundle, for `export --to`. The plan is made against the token that it is for. The
    /// objects reach the token later, under the pair that the import selects.
    Bundle(&'a BundleFor<'a>),
    /// A key file, for `export --to-key-file`.
    File(FileFormat),
}

/// The token that a bundle is for, and where the export finds that token's transport key.
pub(crate) enum BundleFor<'a> {
    /// A token in keys.toml, sealed to its transport key as the lock binds it (`export --to`).
    Token(&'a str),
    /// A target that this host cannot reach, given by its transport file
    /// (`export --to-transport-file`), which was checked to belong to the token that the operator
    /// named for it (`--to`). The file is read once. The plan binds to that token's transport key
    /// as the lock pins it, which is the same key that the export seals to.
    Transport(CheckedTransport<'a>),
}

impl<'a> BundleFor<'a> {
    /// Returns the bundle's destination for `--to <to> --to-transport-file <path>`. It reads and
    /// parses the file once for the run, and it refuses the file unless the file belongs to `to`.
    ///
    /// # Errors
    ///
    /// `Io` for a file that cannot be read. `Validation` (17) for a file that does not parse or
    /// that belongs to another token.
    pub(crate) fn transport(path: &'a std::path::Path, to: &'a str) -> Result<BundleFor<'a>> {
        let text = std::fs::read_to_string(path).map_err(KmError::io(format_args!("reading {}", path.display())))?;
        Ok(BundleFor::Transport(Transport::parse(&text, path)?.check_target(path, to)?))
    }

    /// Returns the token that the operator named, for which the bundle is made.
    pub(crate) fn to(&self) -> &'a str {
        match self {
            BundleFor::Token(name) => name,
            BundleFor::Transport(file) => file.to(),
        }
    }

    /// Returns the transport key of [`Self::to`] as the lock binds it, through its transport file
    /// when there is one.
    ///
    /// # Errors
    ///
    /// The errors of [`BoundTransport::from_lock`] or [`BoundTransport::from_file`].
    pub(crate) fn bound(&self, cfg: &Config, lock: &Lock, spec: Option<&str>) -> Result<BoundTransport> {
        match self {
            BundleFor::Token(name) => BoundTransport::from_lock(cfg, lock, name, spec),
            BundleFor::Transport(file) => BoundTransport::from_file(file, cfg, lock, spec),
        }
    }
}

impl<'a> Dest<'a> {
    /// Returns the token that the operator named, against which the plan is made. This is the
    /// target of a move, or the token that a bundle is made for, directly or through its transport
    /// file. A key file has no such token.
    pub(crate) fn to(&self) -> Option<&'a str> {
        match self {
            Dest::Token(name) => Some(name),
            Dest::Bundle(bundle) => Some(bundle.to()),
            Dest::File(_) => None,
        }
    }

    /// Returns whether the destination is a bundle, for a token or for a transport file. Nothing
    /// reaches a token until the bundle is imported.
    pub(crate) fn bundle(&self) -> bool {
        matches!(self, Dest::Bundle(_))
    }

    /// The name that a plan shows for the destination: the token that [`Self::to`] names, or the
    /// file format of a key file.
    pub(crate) fn name(&self) -> String {
        match self {
            Dest::Token(name) => (*name).to_owned(),
            Dest::Bundle(bundle) => bundle.to().to_owned(),
            Dest::File(f) => format!("{f:?} file").to_lowercase(),
        }
    }
}

/// The request for a plan: what to move, from where, to where, and what is allowed.
pub(crate) struct Request<'a> {
    /// Only these objects. When the list is empty, every object realised on `from`.
    pub objects: &'a [&'a str],
    /// The source token.
    pub from: &'a str,
    pub dest: &'a Dest<'a>,
    /// Whether the `host` and `file` paths are allowed. They put plaintext in this process's
    /// memory (docs/CAMIGRATE.md D2).
    pub host_plaintext: bool,
    /// keys.toml, which names each target's transport key (`transportWith`).
    pub cfg: &'a Config,
    /// The spec of the target's transport key, which overrides the target's `transportWith`
    /// (`--transport-spec`, docs/CAMIGRATE.md D3).
    pub transport_spec: Option<&'a str>,
    /// Whether the source holds a copy of that transport key that its SO marked `CKA_TRUSTED`
    /// (docs/CAMIGRATE.md D2, `enforced`).
    pub trusted_transport: bool,
}

/// Where a side's capabilities came from, as a plan reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KnownFrom {
    /// The open token.
    Token,
    /// What the lock recorded of a token that did not open.
    Lock,
    /// A transport file.
    TransportFile,
    /// Nowhere, because a key file has no side.
    Nowhere,
}

impl KnownFrom {
    /// Returns the word that a plan prints.
    pub(crate) fn name(self) -> &'static str {
        match self {
            KnownFrom::Token => "token",
            KnownFrom::Lock => "lock",
            KnownFrom::TransportFile => "transport file",
            KnownFrom::Nowhere => "-",
        }
    }
}

/// The plans of one invocation (docs/CAMIGRATE.md D9).
pub(crate) struct Moves {
    /// The destination's name: the target token, or the file format.
    pub to: String,
    /// Where each side's capabilities came from.
    pub source_from: KnownFrom,
    pub target_from: KnownFrom,
    pub plans: Vec<Plan>,
    /// The source's capabilities, used to check the templates that its export will send.
    pub source: Side,
    /// The target's capabilities (`None` for a file), used to check what its `lock` will need.
    pub target: Option<Side>,
}

/// Which plans a run takes. This decides the run's verdict ([`Moves::verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Take {
    /// Every plan: for named objects, or for a `migrate`.
    Every,
    /// The plans that are ready, with the others left out: an export to a bundle without names.
    WhatCanGo,
    /// The one key that a key file holds.
    One,
}

impl Take {
    /// Returns what a run of `objects` to `dest` takes. An empty `objects` means every object
    /// realised on the source.
    pub(crate) fn of(objects: &[&str], dest: &Dest) -> Take {
        match dest {
            Dest::File(_) => Take::One,
            _ if objects.is_empty() && dest.bundle() => Take::WhatCanGo,
            _ => Take::Every,
        }
    }
}

impl Moves {
    /// Returns the run's verdict over its plans. The dry run and the real run use the same verdict
    /// (docs/CAMIGRATE.md D9). The verdict passes when every plan is ready ([`Take::Every`]), when
    /// at least one plan is ready and the others are left out ([`Take::WhatCanGo`]), or when the
    /// one plan is ready ([`Take::One`], [`Self::one`]).
    ///
    /// # Errors
    ///
    /// The refusal of the first blocked plan ([`Plan::refusal`]), or else `Unsupported` (15). The
    /// message gives the reason for each blocked plan, or says that nothing on `from` can move.
    /// `Validation` (17) for a key file when no key is planned.
    pub(crate) fn verdict(&self, take: Take, from: &str) -> Result<()> {
        match take {
            Take::One => self.one(from).map(drop),
            Take::WhatCanGo if self.plans.iter().any(Plan::is_ready) => Ok(()),
            // Each plan gives its own reason, in the plan's rows or in the export's warnings, so
            // this message does not repeat the reasons.
            Take::WhatCanGo => Err(self.refusal(format!("nothing on '{from}' can go into a bundle"))),
            Take::Every => self.cannot_move().map_or(Ok(()), Err),
        }
    }

    /// Returns the verdict of a key file ([`Take::One`]): the one plan, which is ready, and its
    /// method.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::verdict`]. `Unsupported` (15) when several plans are ready, which the
    /// plan's own rules block first.
    pub(crate) fn one(&self, from: &str) -> Result<(&Plan, &Method)> {
        match self.plans.as_slice() {
            [p @ Plan { status: crate::plan::Status::Ready { method, .. }, .. }] => Ok((p, method)),
            [] => Err(KmError::Validation(
                format!("a key file holds one key, and nothing on '{from}' is planned: name the one to export").into(),
            )),
            plans => Err(self.cannot_move().unwrap_or_else(|| {
                self.refusal(format!(
                    "a key file holds one key, and {} are planned: name the one to export",
                    plans.len()
                ))
            })),
        }
    }

    /// Returns the refusal of the run when a plan is blocked, and `None` when every plan is ready.
    /// The message includes each reason, because the real run prints no plan. Only `--dry-run`
    /// prints one.
    fn cannot_move(&self) -> Option<KmError> {
        let blocked: Vec<String> = self
            .plans
            .iter()
            .filter(|p| !p.is_ready())
            .map(|p| format!("{}: {}", p.object, p.reasons().join("; ")))
            .collect();
        (!blocked.is_empty()).then(|| {
            self.refusal(format!(
                "{} of {} objects cannot move as invoked ({})",
                blocked.len(),
                self.plans.len(),
                blocked.join(" | ")
            ))
        })
    }

    /// Returns `text` as the error of the first blocked plan's refusal ([`Plan::refusal`]). That is
    /// the error that the real run would end with when it reached the refusal. When no plan is
    /// blocked, it returns `Unsupported` (15).
    fn refusal(&self, text: String) -> KmError {
        match self.plans.iter().find(|p| !p.is_ready()) {
            Some(p) => p.refusal(text),
            None => KmError::Unsupported(text.into()),
        }
    }
}

/// Plans the move of each object as `req` asks, from what the lock pins. `source` is the source
/// token as the caller opened it, once per run. `open` opens a target token with the access that
/// the caller's run will use: read-only for a plan, and read-write for a `migrate` that writes
/// there. A side that does not open is planned from what the lock recorded for it. The source and
/// target tokens that opened are returned for the run to use.
///
/// # Errors
///
/// The refusals of [`materials`]. The open's error for a side that neither opens nor is recorded
/// in the lock. `Unsupported` (15) for a transport file of a provider that this build does not
/// link, and `Validation` (17) when the provider's profile does not map.
pub(crate) fn plan_moves(
    lock: &Lock,
    registry: &Registry,
    req: &Request,
    source: Result<Token>,
    open: &dyn Fn(&str, &mut Notes) -> Result<Token>,
    notes: &mut Notes,
) -> Result<(Moves, Option<Token>, Option<Token>)> {
    let materials = materials(lock, req.from, req.objects)?;
    let (source, source_from, source_token) = side_or_lock(req.from, source, lock, registry, notes)?;
    let allow = Allow { host_plaintext: req.host_plaintext, trusted_transport: req.trusted_transport };
    let mut target_token = None;
    // What the plan is made against: the target's capabilities, or a key file's format.
    let against = match req.dest {
        Dest::Token(name) | Dest::Bundle(BundleFor::Token(name)) => {
            let opened = open(name, notes);
            let (side, from, token) = side_or_lock(name, opened, lock, registry, notes)?;
            target_token = token;
            Against::Side(side, from)
        }
        Dest::Bundle(BundleFor::Transport(file)) => {
            let shown = file.path().display();
            // The plan uses what the transport file says about its target. The import on that
            // target checks it again.
            let t = file.unverified();
            let side = side_from_transport(t, registry)
                .ok_or_else(|| {
                    KmError::Unsupported(format!("{shown}: provider '{}' is not in this build", t.provider).into())
                })?
                .map_err(|e| KmError::Validation(format!("{shown}: {e}").into()))?;
            Against::Side(side, KnownFrom::TransportFile)
        }
        Dest::File(f) => Against::File(*f),
    };
    let to = match &against {
        Against::Side(side, _) => To::Token(side),
        Against::File(f) => To::File(*f),
    };
    let mut plans: Vec<Plan> = materials.iter().map(|m| plan(m, &source, &to, allow)).collect();
    let (target, target_from) = match against {
        Against::Side(side, from) => (Some(side), from),
        Against::File(_) => (None, KnownFrom::Nowhere),
    };
    // A sealed move needs the transport key that it wraps to. That key is the key that the lock
    // binds to the named target and that is realised there, or, when the key comes in a transport
    // file, the key that this lock pins. The lock is the authenticated channel for the key (D3;
    // `trust::BoundTransport`).
    let ready_sealed = |p: &Plan| matches!(p.ready(), Some((Method::RsaOaepAesKwp(_) | Method::RsaOaep(_), _)));
    let missing = match req.dest {
        Dest::Token(name) | Dest::Bundle(BundleFor::Token(name)) => {
            match trust::planned(BoundTransport::from_lock(req.cfg, lock, name, req.transport_spec))? {
                Err(why) => Some(why),
                // The target is not open here, so the export can seal only to the public key that
                // the lock recorded. When the lock records none, the sealed plans are blocked.
                Ok(bound) if target_from == KnownFrom::Lock && bound.spki().is_none() => {
                    Some(format!("'{name}' is not open, and {}", trust::reason(bound.no_public_key())))
                }
                Ok(_) => None,
            }
        }
        Dest::Bundle(BundleFor::Transport(file)) => {
            trust::planned(BoundTransport::from_file(file, req.cfg, lock, req.transport_spec))?.err()
        }
        Dest::File(_) => None,
    };
    if let Some(why) = missing {
        for p in plans.iter_mut().filter(|p| ready_sealed(p)) {
            p.block(why.clone());
        }
    }
    Ok((Moves { to: req.dest.name(), source_from, target_from, plans, source, target }, source_token, target_token))
}

/// What [`plan_moves`] plans against: the target's capabilities and where they came from, or the
/// format of a key file, which has no side.
#[expect(clippy::large_enum_variant, reason = "one value for each plan_moves call, which consumes it")]
enum Against {
    Side(Side, KnownFrom),
    File(FileFormat),
}

/// Returns a token's capabilities, from the token `opened` when it opened, or else from what the
/// lock recorded for the token. It also returns where the capabilities came from, and the token
/// when it opened. A passthrough with no provider named behind it is planned as a spec-compliant
/// module, with a warning.
fn side_or_lock(
    name: &str,
    opened: Result<Token>,
    lock: &Lock,
    registry: &Registry,
    notes: &mut Notes,
) -> Result<(Side, KnownFrom, Option<Token>)> {
    let e = match opened {
        Ok(tok) => {
            warn_hidden(name, &tok.profiles, notes);
            return Ok((side(&tok)?, KnownFrom::Token, Some(tok)));
        }
        Err(e) => e,
    };
    let observed = match lock.token_observation(name) {
        TokenObservation::One(o) => o,
        TokenObservation::None => return Err(e),
        TokenObservation::Several(groups) => {
            notes.note(format_args!(
                "capabilities of '{name}' cannot come from the lock: {}",
                TokenObservation::several(name, &groups)
            ));
            return Err(e);
        }
    };
    match side_from_lock(name, observed, registry, notes) {
        Some(side) => {
            notes.note(format_args!("capabilities of '{name}' come from the lock: the token did not open ({e})"));
            Ok((side?, KnownFrom::Lock, None))
        }
        None => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(migration: &str) -> Profile {
        Profile::from_toml(&format!("profile = \"m/1\"\nmode = \"observed\"\n{migration}")).unwrap()
    }

    /// Checks that a capability that the probe could not decide is unknown. Such a capability is a
    /// legacy no whose evidence is a device failure, or an `[untested]` entry that the device or
    /// cakeys left undecided. It is never read as the module's own no, and it is never skipped. The
    /// plan refuses it (15) and names the re-probe that is needed (docs/CAPROBE.md, "What the probe
    /// measures").
    #[test]
    fn an_undecided_row_refuses_naming_the_reprobe() {
        use cakeys_core::config::ObjectCfg;
        let p = profile(
            "[capabilities]\n\"unwrap.CKK_EC.secp256r1\" = { answer = \"no\", evidence = \"CKR_DEVICE_ERROR\" }\n\
             \"unwrap.CKK_RSA.2048\" = { answer = \"no\", by = \"module\", evidence = \"CKR_MECHANISM_INVALID\" }\n\
             [untested]\n\"export.sealed.CKK_EC.secp384r1\" = { why = \"device\", note = \"CKR_HOST_MEMORY\" }\n",
        );
        let ways = probed_of(&p, &Resolved::default(), &BTreeSet::new());
        let ec = |curve: &str| ObjectCfg {
            curve: Some(curve.to_owned()),
            ..ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Ec))
        };
        let rsa = ObjectCfg { modulus_bits: Some(2048), ..ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Rsa)) };
        let said = |r: Option<&Probed>| r.map(|r| (r.yes, r.said("unwrap.*")));
        let device = said(ProbedWays::of(&ways.unwrap, &ec("secp256r1")));
        assert!(
            device.as_ref().is_some_and(|(yes, why)| !yes && why.contains("re-probe it on the device")),
            "{device:?}"
        );
        let undecided = said(ProbedWays::of(&ways.export_sealed, &ec("secp384r1")));
        assert!(
            undecided.as_ref().is_some_and(|(yes, why)| !yes && why.contains("re-probe it on the device")),
            "{undecided:?}"
        );
        // A no that the module itself gave is reported as that row's no.
        assert_eq!(said(ProbedWays::of(&ways.unwrap, &rsa)), Some((false, "its unwrap.* row says no".to_owned())));
    }

    /// Checks that each probed row decides only for its own way, and only for the objects that it
    /// names: a row of an RSA size covers that size, and a row of a secret-key length covers that
    /// length. An object of another size or length has no row, so the claims decide it.
    #[test]
    fn a_probed_row_covers_its_way_and_its_size() {
        use cakeys_core::config::ObjectCfg;
        let p = profile(
            "[capabilities]\n\"import.CKK_AES.16\" = { answer = \"yes\", by = \"host\", via = \"create-object\" }\n\
             \"create.CKO_CERTIFICATE\" = { answer = \"no\", by = \"module\", evidence = \"CKR_TEMPLATE_INCONSISTENT\" }\n\
             \"export.host.CKK_RSA.2048\" = { answer = \"yes\", by = \"host\" }\n",
        );
        let ways = probed_of(&p, &Resolved::default(), &BTreeSet::new());
        let aes = |n| ObjectCfg { value_len: Some(n), ..ObjectCfg::new(ObjectClass::SecretKey, Some(KeyType::Aes)) };
        let rsa = |bits| ObjectCfg {
            modulus_bits: Some(bits),
            ..ObjectCfg::new(ObjectClass::PrivateKey, Some(KeyType::Rsa))
        };
        let cert = ObjectCfg::new(ObjectClass::Certificate, None);
        let yes = |rows: &[Probed], ty: &ObjectCfg| ProbedWays::of(rows, ty).map(|r| r.yes);
        assert_eq!(yes(&ways.import, &aes(16)), Some(true));
        assert_eq!(yes(&ways.import, &aes(32)), None);
        assert_eq!(yes(&ways.create, &cert), Some(false));
        assert_eq!(yes(&ways.export_host, &rsa(2048)), Some(true));
        assert_eq!(yes(&ways.export_host, &rsa(3072)), None);
        // No row decides for another way.
        assert_eq!(
            [yes(&ways.export_sealed, &rsa(2048)), yes(&ways.unwrap, &aes(16)), yes(&ways.import, &cert)],
            [None, None, None]
        );
    }

    /// Checks that a token behind p11-kit, whose observation in the lock records the provider of
    /// the module behind it, is planned from that module's profile without the warning of a hidden
    /// module: the recorded provider names that module, as `provider` in keys.toml does when the
    /// token opens.
    #[test]
    fn a_recorded_provider_names_the_module_behind_a_passthrough() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let observed: Observation = toml::from_str(
            "provider = \"softhsm\"\nmechanisms = [\"CKM_RSA_PKCS_OAEP\"]\n\
             [module]\npath = \"p11-kit-client.so\"\ndescription = \"p11-kit client\"\n\
             manufacturer = \"PKCS#11 Kit\"\nversion = \"0.26\"\ncryptoki = \"2.40\"\n\
             [token]\nmodel = \"SoftHSM v2\"\nserial = \"1\"\nfirmware = \"2.7\"\n",
        )
        .unwrap();
        let mut notes = Notes::default();
        let side = side_from_lock("p", &observed, &Registry::new(), &mut notes).unwrap().unwrap();
        assert_eq!(side.provider, "softhsm");
        assert!(!notes.lines().iter().any(|l| l.contains("spec-compliant module")), "{:?}", notes.lines());
    }

    /// Checks that a failed resolution is the token's own error (17), and that the error names the
    /// token and the reason. It is never read as "no provider", a provider that is not in this
    /// build.
    #[test]
    fn a_failed_resolution_is_invalid_not_absent() {
        let e = resolved("far", Err("two families claim one manufacturer".into())).unwrap_err();
        assert_eq!(e.exit_code(), 17);
        assert!(e.to_string().contains("'far'") && e.to_string().contains("two families"), "{e}");
        assert!(resolved("far", Ok(Resolved::default())).is_ok());
    }

    /// Checks that a module profile's migration rows become the planner's side: how plaintext is
    /// imported, the sizes of a row that is open at one end, and the removal of a row whose key
    /// types a layer subtracts.
    #[test]
    fn migration_rows_become_the_planners_side() {
        let stack = Resolved::default();
        let side = |p: &Profile, stack: &Resolved| side_of(p, stack, "t", "m", &[]);
        let piv = cakeys_profile::Set::embedded().unwrap().find("ykcs11/2.7").unwrap().clone();
        assert!(
            matches!(side(&piv, &stack).unwrap().plaintext_import, Some(PlaintextImport::PivImport(a)) if a.len() == 3)
        );
        let p = profile(
            "[migration]\nplaintext-import = \"create-object\"\n\
             [[migration.public-accepts]]\nclass = \"CKO_PUBLIC_KEY\"\nkey-types = [\"CKK_RSA\"]\nmax-bits = 4096\n\
             [[migration.public-accepts]]\nclass = \"CKO_PUBLIC_KEY\"\nkey-types = [\"CKK_RSA\"]\nmin-bits = 2048\n\
             [[migration.public-accepts]]\nclass = \"CKO_SECRET_KEY\"\nkey-types = [\"CKK_SHA384_HMAC\"]\n",
        );
        let got = side(&p, &stack).unwrap();
        assert_eq!(got.plaintext_import, Some(PlaintextImport::CreateObject));
        let bits: Vec<_> = got.public_import.iter().map(|a| a.modulus_bits).collect();
        assert_eq!(bits, [Some((0, 4096)), Some((2048, u32::MAX)), None]);
        // The unpatched binding layer cannot name the SHA-384 HMAC key type, so that row is
        // removed.
        let layer = cakeys_profile::Set::embedded().unwrap().find("cryptoki/0.12").unwrap().clone();
        let unpatched = Resolved { layers: vec![layer], ..Resolved::default() };
        assert_eq!(side(&p, &unpatched).unwrap().public_import.len(), 2);
    }

    /// Checks that a row that the baseline does not know is refused (17), and that the error names
    /// the profile. An OAEP hash that no probe tries (one from a newer cakeys) loads, and it offers
    /// no wrap. A row with no hash does not load.
    #[test]
    fn rows_the_baseline_does_not_know_are_refused() {
        let head = "profile = \"m/1\"\nmode = \"observed\"\n[capabilities]\n";
        let sha3 = Profile::from_toml(&format!("{head}\"wrap.rsa-oaep.SHA-3\" = {{ answer = \"yes\" }}\n")).unwrap();
        assert_eq!(sha3.wrap_oaep(), None);
        let none = Profile::from_toml(&format!("{head}\"wrap.rsa-oaep.\" = {{ answer = \"yes\" }}\n"));
        assert!(none.unwrap_err().contains("names no capability"));
        for (row, why) in [
            (
                "[[migration.public-accepts]]\nclass = \"CKO_PUBLIC_KEY\"\ncurves = [\"curve9\"]\n",
                "unknown curve: curve9",
            ),
            ("[[migration.public-accepts]]\nclass = \"CKO_NOPE\"\n", "CKO_NOPE"),
        ] {
            let e = side_of(&profile(row), &Resolved::default(), "t", "m", &[]).unwrap_err();
            assert!(matches!(&e, KmError::Validation(m) if m.contains("module profile m/1") && m.contains(why)), "{e}");
        }
    }

    /// A test provider that records the purpose of each template that it is asked about. It
    /// refuses each purpose that starts with the prefix in its second field.
    struct Asked(std::sync::Arc<std::sync::Mutex<Vec<String>>>, &'static str);

    impl cakeys_pkcs11::Provider for Asked {
        fn name(&self) -> &'static str {
            "asked"
        }
        fn matches(&self, _: &cakeys_core::config::ModuleInfo) -> bool {
            false
        }
        fn template(&self, req: &cakeys_pkcs11::Template<'_>, _: &mut cakeys_pkcs11::Attributes) -> Result<()> {
            use cakeys_pkcs11::Template as T;
            let asked = match req {
                T::Generate(_, half) => format!("generate {half:?}"),
                T::Import(_, via) => format!("import {via:?}"),
                T::PublicHalf(_) => "public half".into(),
                T::Object(_) => "object".into(),
                T::TrustedCopy => "trusted copy".into(),
                T::Session(key) => format!("{key:?}"),
            };
            let refused = asked.starts_with(self.1);
            self.0.lock().unwrap().push(asked);
            if refused { Err(KmError::Unsupported("asked refuses".into())) } else { Ok(()) }
        }
    }

    /// Checks that a move's plan asks the providers about the templates that its run sends, under
    /// the run's conditions: the source's session keys, and the target's object, public half, KEK
    /// and proof secret of the record. It also checks that a provider's refusal becomes the
    /// plan's refusal.
    #[test]
    fn a_plan_asks_the_providers_what_the_move_sends() {
        cakeys_profile::Set::activate_embedded().unwrap();
        let cfg = cakeys_core::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_DERIVE = true }\n\
             tokens.t = { locator = { CKA_LABEL = \"k\" }, origin = \"import\", binding = \"pop-ecdh\" }\n",
        );
        let dst = Target::new(&cfg, "s", "t").unwrap();
        let side = |mechs: &[&str]| Side::pkcs11("t", "asked", mechs.iter().map(|m| (*m).to_owned()));
        let ask = |method: Method, source: &Side, target: &Side, refuse: &'static str| {
            let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let registry = Registry::new().with(Asked(std::sync::Arc::clone(&asked), refuse));
            let out =
                template_refusal(&dst, &method, cakeys_core::migrate::Exposure::Sealed, source, target, &registry);
            let asked = asked.lock().unwrap().clone();
            (out, asked)
        };
        let kwp = ["CKM_AES_KEY_WRAP_PAD", "CKM_AES_KEY_GEN", "CKM_SHA256_HMAC"];
        let composed = Method::RsaOaepAesKwp(OaepHash::Sha256);
        let (out, asked) = ask(composed.clone(), &side(&kwp), &side(&kwp), "-");
        assert_eq!(out, Ok(None));
        assert_eq!(
            asked,
            [
                "TransportKey",
                "ExportKek",
                "import Unwrap",
                "ImportKek",
                "public half",
                "ProofSecret { binding: PopEcdh, sealed: true }"
            ]
        );
        // With no RFC 5649 on either side, no KEK is made, so the providers are not asked about
        // one. With no HMAC on the target, the proof derives into a readable secret
        // (`sealed: false`).
        let (_, asked) = ask(composed.clone(), &side(&[]), &side(&[]), "-");
        assert_eq!(
            asked,
            ["TransportKey", "import Unwrap", "public half", "ProofSecret { binding: PopEcdh, sealed: false }"]
        );
        // On the host path, the providers are asked about the source's KEK and the target's
        // import. PIV creates no public half.
        let piv = Side { public_keys: false, ..side(&kwp) };
        let (_, asked) = ask(Method::PivImport, &side(&kwp), &piv, "-");
        assert_eq!(asked, ["HostKek", "import CreateObject", "ProofSecret { binding: PopEcdh, sealed: true }"]);
        // `tpm2_ptool` and a vendor method create the key outside PKCS#11, so the target is asked
        // only about the record's session keys.
        let (_, asked) = ask(Method::Tpm2Ptool, &side(&kwp), &side(&kwp), "-");
        assert_eq!(asked, ["HostKek", "ProofSecret { binding: PopEcdh, sealed: true }"]);
        let vendor = Method::Vendor { provider: "asked".into(), name: "clone".into() };
        let (_, asked) = ask(vendor, &side(&kwp), &side(&kwp), "-");
        assert_eq!(asked, ["ProofSecret { binding: PopEcdh, sealed: true }"]);
        // A refusal blocks the plan, and the reason names the provider and the token.
        let (out, asked) = ask(composed, &side(&kwp), &side(&kwp), "import");
        let why = out.unwrap_err();
        assert!(why.contains("provider 'asked' on 't'") && why.contains("asked refuses"), "{why}");
        assert_eq!(asked.last().map(String::as_str), Some("import Unwrap"), "the first refusal ends it");
        // For a key file written on the host, only the source's KEK is asked about, and the
        // provider refuses it there.
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let registry = Registry::new().with(Asked(std::sync::Arc::clone(&asked), "HostKek"));
        let out = source_refusal(&Method::Pkcs12, cakeys_core::migrate::Exposure::File, &side(&kwp), &registry);
        assert!(out.is_err_and(|why| why.contains("asked refuses")));
        assert_eq!(*asked.lock().unwrap(), ["HostKek"]);
    }

    /// `refusals_of` collects the attributes a module profile refuses in an unwrap template and
    /// ignores attributes the profile accepts.
    #[test]
    fn refusals_of_collects_and_deduplicates_unwrap_refusals() {
        assert_eq!(refusals_of(None), Vec::<String>::new());
        let refused = Profile::from_toml(
            r#"
            profile = "test/1"
            mode = "observed"
            [capabilities."unwrap.template.CKA_VALUE_LEN"]
            answer = "no"
            "#,
        )
        .unwrap();
        assert_eq!(refusals_of(Some(&refused)), ["CKA_VALUE_LEN"]);
        let accepted = Profile::from_toml(
            r#"
            profile = "test/2"
            mode = "observed"
            [capabilities."unwrap.template.CKA_VALUE_LEN"]
            answer = "yes"
            "#,
        )
        .unwrap();
        assert_eq!(refusals_of(Some(&accepted)), Vec::<String>::new());
    }
}
