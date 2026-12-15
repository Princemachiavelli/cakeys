//! Stateful model-based test of the lock rules (`crates/core/src/reconcile.rs`: `reconcile`,
//! `compare`, `record`; `docs/LOCK.md`) over an abstract `keys.lock`.
//!
//! A pure-Rust reference model states what one realisation run does to the abstract lock, and
//! deterministic `proptest` traces (1,000 traces of 12 steps each, seeded so every build replays
//! the same sequences) drive both the reference model and the real `reconcile`. After every step:
//!
//! 1. The reference model's 7 safety invariants must hold.
//! 2. The lock that `reconcile` left, projected onto the model's lock, its verdict (the exit code
//!    or whether the lock changed), and the deciding rule must equal the model's.
//! 3. The lock must round-trip through `toml::to_string` and `parse_lock`.
//!
//! Across the run, every rule in [`MODEL_RULES`] (all 18 deciding outcomes) must be witnessed, and
//! [`every_lock_rule_is_modelled_or_left_out`] checks that every `lock.*` check in `Check::ALL` is
//! either in [`MODEL_RULES`] or explicitly listed in [`LEFT_OUT`].
//!
//! The `keys.toml` is fixed and small: tokens `t1` and `t2`; EC private keys `k` (whose curve one
//! `keys.toml` edit changes) and `k2`; and AES key `aes`. Specs `s` (`k` on `t1` and `t2`), `s2`
//! (`k2` on `t1`), and `a` (`aes` on `t1` and `t2`). Material is a number (`1` or `2`): two IDs
//! are equal exactly when their scheme and material are.
//!
//! Left out, so neither modelled nor checked: imports (`facts.origin`, provenance); observations
//! and `observed` (warnings only); notes; pairs and `publicKey` (no certificate, public key, or
//! transport key in this `keys.toml`); locators and `publicOnly` (fixed per spec, so
//! `spec_unchanged` sees only the spec digest); commitment labels other than the default;
//! attestation on a secret key; and a spec pointed at another object (`compare` judges no
//! downgrade across objects; a unit test in `reconcile.rs` covers it). A lock entry outside this
//! file (a pair, a public key, a provenance, `publicOnly`, or a different label) fails the
//! projection.

mod common;

use cakeys_core::config::{
    AttestationRecord, AttrValue, Binding, Config, Immutables, Lock, Mode, ObjectCfg, parse_config_with, parse_lock,
};
use cakeys_core::id;
use cakeys_core::plan::Target;
use cakeys_core::reconcile::{LockWrite, Notes, Resolved, commitment_label, reconcile};
use cakeys_core::{Check, KmError};
use common::{empty_lock, facts};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The model's keys.toml. The test replaces `CURVE` with the curve of the object `k`.
const CONFIG: &str = r#"
[tokens.t1]
tokenLabel = "t1"

[tokens.t2]
tokenLabel = "t2"

[objects.k]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "CURVE"

[objects.k2]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "secp256r1"

[objects.aes]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32

[specs.s]
object = "k"
attributes = { CKA_SIGN = true }
tokens.t1 = { locator = { CKA_LABEL = "k" }, origin = "adopt" }
tokens.t2 = { locator = { CKA_LABEL = "k" }, origin = "adopt" }

[specs.s2]
object = "k2"
attributes = { CKA_SIGN = true }
tokens.t1 = { locator = { CKA_LABEL = "k2" }, origin = "adopt" }

[specs.a]
object = "aes"
attributes = { CKA_SIGN = true, CKA_ENCRYPT = true, CKA_DECRYPT = true, CKA_WRAP = true }
tokens.t1 = { locator = { CKA_LABEL = "aes" }, origin = "adopt" }
tokens.t2 = { locator = { CKA_LABEL = "aes" }, origin = "adopt" }
"#;

/// The curves that the object `k` can have in the model.
const CURVES: [&str; 2] = ["secp256r1", "secp384r1"];
/// The numbers with which the model names its materials, spec digests, attestation anchors and
/// attestation IDs: 1 and 2.
const NUMBERS: [i64; 2] = [1, 2];
/// The `(spec, token)` targets in the fixed `keys.toml`.
const TARGETS: [(&str, &str); 5] = [("s", "t1"), ("s", "t2"), ("s2", "t1"), ("a", "t1"), ("a", "t2")];
/// The commitment schemes an AES key can report (any non-empty subset).
const AES_SCHEMES: [&str; 4] = ["cmac", "kcv-ecb", "kcv-ecb-dec", "kw"];
/// The policy attributes that the model reports, in the order of their positions in `MPolicy`.
const POLICY: [&str; 2] = ["CKA_SIGN", "CKA_DECRYPT"];

/// Every rule that can decide a run of the model (18 total: 15 refusals plus the 3 success
/// outcomes). `reconcile_refines_the_lock_model` asserts that every rule here is witnessed at
/// least once, and `every_lock_rule_is_modelled_or_left_out` reconciles this list against
/// `Check::ALL` and `LEFT_OUT`.
const MODEL_RULES: [&str; 18] = [
    "type",
    "spec",
    "mode",
    "binding",
    "attestation-anchor",
    "attestation-id",
    "attestation-kept",
    "schemes-kept",
    "immutables",
    "attributes",
    "shared-scheme",
    "mismatch",
    "first-use",
    "realised",
    "one-name",
    "compared",
    "recorded",
    "unchanged",
];

/// The lock checks of the Rust code that the model does not have, each with the reason why the
/// model leaves it out. A replayed step that one of these checks refuses fails, because the model
/// never refuses with that check. `every_lock_rule_is_modelled_or_left_out` requires every lock
/// check to be either a rule of the model or listed here.
const LEFT_OUT: [(Check, &str); 3] = [
    (Check::LockImportIds, "the model leaves out imports: its runs have no `facts.origin`"),
    (
        Check::LockSameObject,
        "the model's keys.toml has no two specs of one object on one token under one locator, so no second spec \
         of the same token object is ever realised",
    ),
    (Check::LockSameKey, "the model's keys.toml has one key object, so no object names a key"),
];

// Abstract model types.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MWrite {
    Compare,
    Record,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MMode {
    Direct,
    Commitment,
    WrapRebind,
}

impl MMode {
    /// Strength, strongest 0 (`Mode::rank`).
    fn rank(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::Commitment => 1,
            Self::WrapRebind => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MBinding {
    Unbound,
    PopSign,
    PopEcdh,
    TokenAsserted,
}

impl MBinding {
    /// Strength, strongest 0 (`Binding::rank`).
    fn rank(self) -> u8 {
        match self {
            Self::TokenAsserted => 1,
            Self::Unbound | Self::PopSign | Self::PopEcdh => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    Unset,
    Yes,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MAttestation {
    Unattested,
    Attested { anchor: i64, id: i64 },
}

/// `Ok(changed)`, or the exit code of the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Ok(bool),
    Exit(i64),
}

impl Verdict {
    fn is_ok(self) -> bool {
        matches!(self, Self::Ok(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MImmutables {
    local: Flag,
    never_extractable: Flag,
    always_sensitive: Flag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MPolicy {
    sign: Flag,
    decrypt: Flag,
}

impl MPolicy {
    fn flags(self) -> [Flag; 2] {
        [self.sign, self.decrypt]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MObject {
    typ: String,
    ids: BTreeMap<String, i64>,
    labelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MRealisation {
    object: String,
    mode: MMode,
    binding: MBinding,
    schemes: BTreeSet<String>,
    attestation: MAttestation,
    policy: MPolicy,
    immutables: MImmutables,
    spec_digest: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MLock {
    objects: BTreeMap<String, MObject>,
    realisations: BTreeMap<String, BTreeMap<String, MRealisation>>,
}

impl MLock {
    fn realisation(&self, spec: &str, token: &str) -> Option<&MRealisation> {
        self.realisations.get(spec)?.get(token)
    }

    fn locked_ids(&self, object: &str) -> Option<&BTreeMap<String, i64>> {
        self.objects.get(object).map(|o| &o.ids)
    }
}

/// The values that the test compares after each step: the lock, the result, and the rule that
/// decided the result. Twelve rules exit with 14, so a comparison of the exit code alone would not
/// detect that a different rule refused the step.
#[derive(Debug, PartialEq, Eq)]
struct Compared {
    lock: MLock,
    verdict: Verdict,
    rule: &'static str,
}

/// What the token reports for one realisation (`Resolved`), and how the run writes.
#[derive(Debug, Clone)]
struct Input {
    spec: &'static str,
    token: &'static str,
    write: MWrite,
    /// `keys.toml`'s curve for `k`: another one is another object type.
    curve: &'static str,
    material: i64,
    schemes: BTreeSet<String>,
    mode: MMode,
    binding: MBinding,
    attestation: MAttestation,
    policy: MPolicy,
    immutables: MImmutables,
    digest: i64,
}

/// Which field of a target's last report may change in a trace step: one, all, or none.
#[derive(Debug, Clone, Copy)]
enum Change {
    All,
    None,
    Curve,
    Material,
    Schemes,
    Mode,
    Binding,
    Attestation,
    Policy,
    Immutables,
    SpecDigest,
}

/// One generated trace step before resolving against the target's previously seen [`Input`].
#[derive(Debug, Clone)]
struct RawStep {
    target_idx: usize,
    change: Change,
    write: MWrite,
    curve_idx: usize,
    material: i64,
    aes_scheme_mask: u8,
    aes_mode_wrap: bool,
    ec_binding_idx: usize,
    ec_attestation: MAttestation,
    policy: MPolicy,
    immutables: MImmutables,
    digest: i64,
}

// Reference model of `reconcile`, `compare`, and `record`.

fn object_of(spec: &str) -> &'static str {
    match spec {
        "s" => "k",
        "s2" => "k2",
        "a" => "aes",
        other => panic!("unknown model spec {other}"),
    }
}

fn is_secret(object: &str) -> bool {
    object == "aes"
}

fn type_of(object: &str, curve: &'static str) -> &'static str {
    match object {
        "k" => curve,
        "k2" => "secp256r1",
        "aes" => "aes",
        other => panic!("unknown model object {other}"),
    }
}

type Refusal = Option<(i64, &'static str)>;

fn refuse_if(cond: bool, code: i64, rule: &'static str) -> Refusal {
    cond.then_some((code, rule))
}

/// `Immutables::weakened_since`: a flag recorded true that is not true now.
fn weakened(was: MImmutables, now: MImmutables) -> bool {
    (was.local == Flag::Yes && now.local != Flag::Yes)
        || (was.never_extractable == Flag::Yes && now.never_extractable != Flag::Yes)
        || (was.always_sensitive == Flag::Yes && now.always_sensitive != Flag::Yes)
}

/// `no_downgrade`: what the realisation proved when locked it must still prove.
fn no_downgrade(p: &MRealisation, i: &Input) -> Refusal {
    if i.mode.rank() > p.mode.rank() {
        return Some((14, "mode"));
    }
    if p.binding != MBinding::Unbound && i.binding != MBinding::Unbound && i.binding.rank() > p.binding.rank() {
        return Some((14, "binding"));
    }
    if let MAttestation::Attested { anchor: was_anchor, id: was_id } = p.attestation {
        match i.attestation {
            MAttestation::Unattested => return Some((14, "attestation-kept")),
            MAttestation::Attested { anchor: now_anchor, id: now_id } => {
                if was_anchor != now_anchor {
                    return Some((14, "attestation-anchor"));
                }
                if was_id != now_id {
                    return Some((10, "attestation-id"));
                }
            }
        }
    }
    refuse_if(p.schemes.iter().any(|s| !i.schemes.contains(s)), 14, "schemes-kept")
        .or_else(|| refuse_if(weakened(p.immutables, i.immutables), 14, "immutables"))
}

/// `object_diff`: a policy attribute the lock recorded that reads otherwise (or not at all), or
/// other immutables.
fn object_changed(p: &MRealisation, i: &Input) -> bool {
    (p.policy.sign != Flag::Unset && i.policy.sign != p.policy.sign)
        || (p.policy.decrypt != Flag::Unset && i.policy.decrypt != p.policy.decrypt)
        || p.immutables != i.immutables
}

/// The rules against the realisation the lock records for this spec on this token.
fn against_realisation(p: &MRealisation, i: &Input) -> Refusal {
    let update = i.write == MWrite::Record;
    refuse_if(!update && p.spec_digest != i.digest, 14, "spec")
        .or_else(|| no_downgrade(p, i))
        .or_else(|| refuse_if(!update && object_changed(p, i), 14, "attributes"))
}

/// `compare_ids`: material links only through a shared scheme, never overrides a locked ID, and a
/// clean compare needs the realisation recorded.
fn compare_ids(l: &MLock, i: &Input) -> Refusal {
    let update = i.write == MWrite::Record;
    let locked = l.locked_ids(object_of(i.spec));
    let has_locked = locked.is_some_and(|ids| !ids.is_empty());
    let shared: Vec<&String> =
        i.schemes.iter().filter(|s| locked.is_some_and(|ids| ids.contains_key(s.as_str()))).collect();
    if has_locked && shared.is_empty() {
        Some((14, "shared-scheme"))
    } else if shared.iter().any(|s| locked.unwrap()[s.as_str()] != i.material) {
        Some((10, "mismatch"))
    } else if !update && shared.is_empty() {
        Some((18, "first-use"))
    } else if !update && l.realisation(i.spec, i.token).is_none() {
        Some((14, "realised"))
    } else {
        None
    }
}

/// `compare`, in the order that decides the exit code.
fn model_compare(l: &MLock, i: &Input) -> Refusal {
    let object = object_of(i.spec);
    let type_changed = l.objects.get(object).is_some_and(|o| o.typ != type_of(object, i.curve));
    refuse_if(type_changed, 14, "type")
        .or_else(|| l.realisation(i.spec, i.token).and_then(|p| against_realisation(p, i)))
        .or_else(|| compare_ids(l, i))
}

/// `record`'s refusal: the same material under a second name of the same class.
fn second_name(l: &MLock, i: &Input) -> Refusal {
    let object = object_of(i.spec);
    let other = l.objects.iter().any(|(o, entry)| {
        o != object
            && is_secret(o) == is_secret(object)
            && i.schemes.iter().any(|s| entry.ids.get(s) == Some(&i.material))
    });
    refuse_if(other, 14, "one-name")
}

/// `record`: fill the object's gaps (type, label, IDs; never an ID it has) and replace this
/// realisation.
fn recorded(l: &MLock, i: &Input) -> MLock {
    let object = object_of(i.spec);
    let mut next = l.clone();
    let entry = next.objects.entry(object.to_owned()).or_insert_with(|| MObject {
        typ: type_of(object, i.curve).to_owned(),
        ids: BTreeMap::new(),
        labelled: false,
    });
    for s in &i.schemes {
        entry.ids.entry(s.clone()).or_insert(i.material);
    }
    entry.labelled |= is_secret(object);
    let realisation = MRealisation {
        object: object.to_owned(),
        mode: i.mode,
        binding: i.binding,
        schemes: i.schemes.clone(),
        attestation: i.attestation,
        policy: i.policy,
        immutables: i.immutables,
        spec_digest: i.digest,
    };
    next.realisations.entry(i.spec.to_owned()).or_default().insert(i.token.to_owned(), realisation);
    next
}

/// `reconcile`: the lock after the run, its verdict, and the rule that decided it.
fn model_reconcile(l: &MLock, i: &Input) -> Compared {
    if let Some((code, rule)) = model_compare(l, i) {
        return Compared { lock: l.clone(), verdict: Verdict::Exit(code), rule };
    }
    if i.write == MWrite::Compare {
        return Compared { lock: l.clone(), verdict: Verdict::Ok(false), rule: "compared" };
    }
    if let Some((code, rule)) = second_name(l, i) {
        return Compared { lock: l.clone(), verdict: Verdict::Exit(code), rule };
    }
    let written = recorded(l, i);
    let changed = written != *l;
    Compared { lock: written, verdict: Verdict::Ok(changed), rule: if changed { "recorded" } else { "unchanged" } }
}

/// Checks all 7 lock safety invariants (`docs/LOCK.md`, `docs/DESIGN.md`) after one model step.
fn assert_invariants(before: &MLock, input: &Input, after: &Compared) {
    let lock = &after.lock;
    // 1. onlyAWriteWrites: a failed run, and any compare, leaves the lock as it was.
    if !after.verdict.is_ok() || input.write == MWrite::Compare {
        assert_eq!(lock, before, "onlyAWriteWrites violated on {input:?}");
    }
    // 2. neverOverwritten: no run overwrites a locked ID or type, or drops an object or a label.
    for (o, prev) in &before.objects {
        let cur = lock.objects.get(o).unwrap_or_else(|| panic!("neverOverwritten: dropped object {o}"));
        assert_eq!(cur.typ, prev.typ, "neverOverwritten: type changed for {o}");
        assert!(!prev.labelled || cur.labelled, "neverOverwritten: label dropped for {o}");
        for (s, id) in &prev.ids {
            assert_eq!(cur.ids.get(s), Some(id), "neverOverwritten: ID {o}/{s} changed");
        }
    }
    // 3. oneMaterialPerObject: an object's IDs are all of one material.
    for (o, entry) in &lock.objects {
        let first = entry.ids.values().next();
        assert!(entry.ids.values().all(|v| Some(v) == first), "oneMaterialPerObject: {o} has {:?}", entry.ids);
    }
    // 4. oneObjectPerMaterial: no two objects of a class share a scheme's ID.
    for (o, a) in &lock.objects {
        for (p, b) in &lock.objects {
            if o != p && is_secret(o) == is_secret(p) {
                for (s, v) in &a.ids {
                    assert_ne!(b.ids.get(s), Some(v), "oneObjectPerMaterial: {o} and {p} share {s}={v}");
                }
            }
        }
    }
    // 5. realisedSchemesAreLocked: every realisation's schemes are among its object's IDs.
    for (s, by_tok) in &lock.realisations {
        for (t, r) in by_tok {
            let entry = lock
                .objects
                .get(&r.object)
                .unwrap_or_else(|| panic!("realisedSchemesAreLocked: {s}/{t} missing object {}", r.object));
            assert!(
                r.schemes.iter().all(|sc| entry.ids.contains_key(sc)),
                "realisedSchemesAreLocked: {s}/{t} has unlocked scheme"
            );
        }
    }
    // 6. neverDowngraded: a successful run never lowers what a recorded realisation proved.
    if after.verdict.is_ok()
        && let Some(p) = before.realisation(input.spec, input.token)
    {
        let n = lock.realisation(input.spec, input.token).expect("realisation vanished after ok step");
        assert!(n.mode.rank() <= p.mode.rank(), "neverDowngraded: mode");
        assert!(n.binding.rank() <= p.binding.rank(), "neverDowngraded: binding");
        assert!(p.attestation == MAttestation::Unattested || n.attestation == p.attestation, "neverDowngraded: att");
        assert!(p.schemes.is_subset(&n.schemes), "neverDowngraded: schemes");
        assert!(!weakened(p.immutables, n.immutables), "neverDowngraded: immutables");
    }
    // 7. recordedComparesClean: what a write recorded compares clean, and writing it again
    //    changes nothing.
    if input.write == MWrite::Record && after.verdict.is_ok() {
        let compare_input = Input { write: MWrite::Compare, ..input.clone() };
        assert_eq!(
            model_reconcile(lock, &compare_input),
            Compared { lock: lock.clone(), verdict: Verdict::Ok(false), rule: "compared" },
            "recordedComparesClean (compare)"
        );
        assert_eq!(
            model_reconcile(lock, input),
            Compared { lock: lock.clone(), verdict: Verdict::Ok(false), rule: "unchanged" },
            "recordedComparesClean (idempotent record)"
        );
    }
}

/// Returns the model's rule for the refusal `e` of `reconcile`, derived from the check that the
/// error names. The rule is the lock check's name without its `lock.` prefix, `mismatch` for
/// `identity.material`, and `first-use` for a `FirstUse` error, which names no check. A refusal by
/// a check that the model leaves out, by a check that is not a lock check, or by no check returns
/// an error. So a refusal that the model does not have fails the step, instead of being counted as
/// one of the model's rules.
fn model_rule(e: &KmError) -> anyhow::Result<&'static str> {
    if let KmError::FirstUse { .. } = e {
        return Ok("first-use");
    }
    match e.check() {
        Some(Check::IdentityMaterial) => Ok("mismatch"),
        Some(c) if LEFT_OUT.iter().any(|(out, _)| *out == c) => {
            anyhow::bail!("{e}: the check {c}, which the model leaves out")
        }
        Some(c) => c.name().strip_prefix("lock.").ok_or_else(|| anyhow::anyhow!("{e}: the check {c} is no lock check")),
        None => anyhow::bail!("{e}: no check of the model"),
    }
}

// These functions convert the model's numbers to the digests that the Rust code uses, and back.

fn material_id(material: i64, scheme: &str) -> id::Sri {
    id::sri(format!("material {material}/{scheme}").as_bytes())
}

fn spec_digest(n: i64) -> id::Sri {
    id::sri(format!("spec {n}").as_bytes())
}

fn anchor(n: i64) -> id::Sri {
    id::sri(format!("anchor {n}").as_bytes())
}

fn attestation_id(n: i64) -> id::Sri {
    id::sri(format!("attestation {n}").as_bytes())
}

/// Returns the model number whose digest is `digest`.
fn number(digest: &id::Sri, of: impl Fn(i64) -> id::Sri, what: &str) -> anyhow::Result<i64> {
    NUMBERS.into_iter().find(|n| of(*n) == *digest).ok_or_else(|| anyhow::anyhow!("{what} {digest} is no model value"))
}

fn flag(v: Option<bool>) -> Flag {
    match v {
        None => Flag::Unset,
        Some(true) => Flag::Yes,
        Some(false) => Flag::No,
    }
}

fn unflag(f: Flag) -> Option<bool> {
    match f {
        Flag::Unset => None,
        Flag::Yes => Some(true),
        Flag::No => Some(false),
    }
}

/// A realisation as the lock writes it: the serialized fields of `LockRealisation`, because the
/// projection reads what a keys.lock file holds. Every field is named here, including the fields
/// that the model leaves out (the locator and the observations). So a field that is added to the
/// lock fails here until the model or this projection handles it, and the field is never ignored
/// without a decision.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(dead_code, reason = "the fields the model leaves out are named only to be refused when new")]
struct Written {
    object: String,
    spec_digest: id::Sri,
    mode: Mode,
    schemes: BTreeSet<String>,
    #[serde(default)]
    public_only: bool,
    #[serde(default)]
    binding: Option<Binding>,
    #[serde(default)]
    attestation: Option<AttestationRecord>,
    policy: BTreeMap<String, AttrValue>,
    #[serde(default)]
    immutables: Immutables,
    #[serde(default)]
    provenance: Option<serde_json::Value>,
    // These fields are outside the model.
    locator: serde_json::Value,
    #[serde(default)]
    observation: Option<String>,
    #[serde(default)]
    observed: Option<serde_json::Value>,
}

/// Fails when a lock or a lock object has a field that is not in `named`. `named` lists the
/// fields that the projection reads or that it leaves out with the model (`observations`). Any
/// other field is one for which no decision has been made.
fn only_named(what: &str, value: &impl serde::Serialize, named: &[&str]) -> anyhow::Result<()> {
    let value = serde_json::to_value(value)?;
    let unknown: Vec<&String> = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("{what} is no table"))?
        .keys()
        .filter(|k| !named.contains(&k.as_str()))
        .collect();
    anyhow::ensure!(unknown.is_empty(), "{what}: {unknown:?}, which the projection does not name");
    Ok(())
}

struct Mbt {
    /// The parsed keys.toml, keyed by the curve of the object `k`.
    configs: BTreeMap<&'static str, Config>,
    /// Every object type that the model names, with the name that the model uses for it.
    types: Vec<(String, ObjectCfg)>,
    lock: Lock,
    verdict: Verdict,
    rule: &'static str,
}

impl Default for Mbt {
    fn default() -> Self {
        let configs: BTreeMap<_, _> = CURVES
            .into_iter()
            .map(|c| (c, parse_config_with(&CONFIG.replace("CURVE", c), Path::new("keys.toml"), &|_| None).unwrap()))
            .collect();
        let mut types: Vec<(String, ObjectCfg)> =
            configs.iter().map(|(c, cfg)| ((*c).to_owned(), cfg.object("k").unwrap().cfg().clone())).collect();
        types.push(("aes".into(), configs["secp256r1"].object("aes").unwrap().cfg().clone()));
        Mbt { configs, types, lock: empty_lock(), verdict: Verdict::Ok(false), rule: "" }
    }
}

impl Mbt {
    fn realise(&mut self, i: &Input) -> anyhow::Result<()> {
        let cfg = self.configs.get(i.curve).ok_or_else(|| anyhow::anyhow!("no curve {}", i.curve))?;
        let t = Target::new(cfg, i.spec, i.token)?;
        let binding = match i.binding {
            MBinding::Unbound => None,
            MBinding::PopSign => Some(Binding::PopSign),
            MBinding::PopEcdh => Some(Binding::PopEcdh),
            MBinding::TokenAsserted => Some(Binding::TokenAsserted),
        };
        let attestation = match i.attestation {
            MAttestation::Unattested => None,
            MAttestation::Attested { anchor: a, id } => {
                Some(AttestationRecord { kind: "tpm-certify".into(), root: anchor(a), id: attestation_id(id) })
            }
        };
        let r = Resolved {
            object: t.object_name.into(),
            spec: t.spec_name.into(),
            token: t.token_name.into(),
            uri: format!("pkcs11:token={};object={}", t.token_name, t.object_name),
            mode: match i.mode {
                MMode::Direct => Mode::Direct,
                MMode::Commitment => Mode::Commitment,
                MMode::WrapRebind => Mode::WrapRebind,
            },
            public_only: false,
            spec_digest: spec_digest(i.digest),
            ids: i.schemes.iter().map(|s| (s.as_str().into(), material_id(i.material, s))).collect(),
            binding,
            assurance: cakeys_core::plan::assurance(
                t.object.class(),
                binding,
                attestation.as_ref().map(|a| a.kind.as_str()),
            ),
            policy: POLICY
                .into_iter()
                .zip(i.policy.flags())
                .filter_map(|(n, f)| Some((n.to_owned(), AttrValue::Bool(unflag(f)?))))
                .collect(),
            immutables: Immutables {
                local: unflag(i.immutables.local),
                never_extractable: unflag(i.immutables.never_extractable),
                always_sensitive: unflag(i.immutables.always_sensitive),
                key_gen_mechanism: None,
            },
            // The label with which the commitments are computed, as `ops` receives it.
            commitment_label: (t.object_name == "aes").then(|| commitment_label(&t, &self.lock)),
            attestation,
            public_key: None,
        };
        let write = match i.write {
            MWrite::Compare => LockWrite::Compare,
            MWrite::Record => LockWrite::Record,
        };
        (self.verdict, self.rule) = match reconcile(&t, &r, &mut self.lock, &facts(), write, &mut Notes::default()) {
            Ok(changed) => (
                Verdict::Ok(changed),
                match (write, changed) {
                    (LockWrite::Compare, _) => "compared",
                    (LockWrite::Record, true) => "recorded",
                    (LockWrite::Record, false) => "unchanged",
                },
            ),
            Err(e) => (Verdict::Exit(e.exit_code().into()), model_rule(&e)?),
        };
        // The lock that the run left must load, so that the lock's invariants hold after every
        // write.
        parse_lock(&toml::to_string(&self.lock)?, Path::new("keys.lock"))
            .map_err(|e| anyhow::anyhow!("the lock no longer loads: {e}"))?;
        Ok(())
    }

    /// Returns the model's name for an object type.
    fn type_name(&self, t: &ObjectCfg) -> anyhow::Result<String> {
        self.types
            .iter()
            .find(|(_, ty)| ty == t)
            .map(|(n, _)| n.clone())
            .ok_or_else(|| anyhow::anyhow!("object type {t} is no model type"))
    }

    /// Projects the real `Lock`, verdict, and deciding rule into the model's [`Compared`] type.
    fn project(&self) -> anyhow::Result<Compared> {
        only_named("the lock", &self.lock, &["version", "objects", "realisations", "observations"])?;
        let mut objects = BTreeMap::new();
        for (name, o) in &self.lock.objects {
            only_named(name, o, &["commitmentLabel", "type", "ids", "pairs", "publicKey"])?;
            anyhow::ensure!(o.pairs.is_empty() && o.public_key.is_none(), "object '{name}' has pairs or a public key");
            let labelled = match o.commitment_label.as_deref() {
                None => false,
                Some(id::DEFAULT_COMMITMENT_LABEL) => true,
                Some(other) => anyhow::bail!("object '{name}' has the commitment label {other:?}"),
            };
            let typ =
                self.type_name(o.object_type.as_ref().ok_or_else(|| anyhow::anyhow!("object '{name}' has no type"))?)?;
            let ids = o
                .ids
                .iter()
                .map(|(s, v)| Ok((s.name().to_owned(), number(v, |m| material_id(m, s.name()), "ID")?)))
                .collect::<anyhow::Result<_>>()?;
            objects.insert(name.clone(), MObject { typ, ids, labelled });
        }
        let mut realisations: BTreeMap<String, BTreeMap<String, MRealisation>> = BTreeMap::new();
        for (spec, by_token) in &self.lock.realisations {
            for (token, r) in by_token {
                let w: Written = serde_json::from_value(serde_json::to_value(r)?)?;
                anyhow::ensure!(
                    !w.public_only && w.provenance.is_none(),
                    "{spec} on {token}: publicOnly or provenance"
                );
                anyhow::ensure!(
                    w.policy.keys().all(|n| POLICY.contains(&n.as_str())),
                    "{spec} on {token}: policy {:?} beyond the model's",
                    w.policy.keys()
                );
                let [sign, decrypt] = POLICY.map(|n| match w.policy.get(n) {
                    None => Ok(Flag::Unset),
                    Some(AttrValue::Bool(b)) => Ok(flag(Some(*b))),
                    Some(AttrValue::Mechanisms(_)) => Err(anyhow::anyhow!("{spec} on {token}: {n} is no boolean")),
                });
                let policy = MPolicy { sign: sign?, decrypt: decrypt? };
                let attestation = match w.attestation {
                    None => MAttestation::Unattested,
                    Some(a) => MAttestation::Attested {
                        anchor: number(&a.root, anchor, "anchor")?,
                        id: number(&a.id, attestation_id, "attestation ID")?,
                    },
                };
                let realisation = MRealisation {
                    object: w.object,
                    mode: match w.mode {
                        Mode::Direct => MMode::Direct,
                        Mode::Commitment => MMode::Commitment,
                        Mode::WrapRebind => MMode::WrapRebind,
                    },
                    binding: match w.binding {
                        None => MBinding::Unbound,
                        Some(Binding::PopSign) => MBinding::PopSign,
                        Some(Binding::PopEcdh) => MBinding::PopEcdh,
                        Some(Binding::TokenAsserted) => MBinding::TokenAsserted,
                        Some(other) => anyhow::bail!("{spec} on {token}: binding {other} is no model binding"),
                    },
                    schemes: w.schemes,
                    attestation,
                    policy,
                    immutables: MImmutables {
                        local: flag(w.immutables.local),
                        never_extractable: flag(w.immutables.never_extractable),
                        always_sensitive: flag(w.immutables.always_sensitive),
                    },
                    spec_digest: number(&w.spec_digest, spec_digest, "spec digest")?,
                };
                realisations.entry(spec.clone()).or_default().insert(token.clone(), realisation);
            }
        }
        Ok(Compared { lock: MLock { objects, realisations }, verdict: self.verdict, rule: self.rule })
    }
}

// Proptest trace generator matching the single-field-drift / all / none action distribution.

fn flag_strategy() -> impl Strategy<Value = Flag> {
    prop_oneof![Just(Flag::Unset), Just(Flag::Yes), Just(Flag::No)]
}

fn attestation_strategy() -> impl Strategy<Value = MAttestation> {
    prop_oneof![
        Just(MAttestation::Unattested),
        (1_i64..=2, 1_i64..=2).prop_map(|(anchor, id)| MAttestation::Attested { anchor, id }),
    ]
}

fn change_strategy() -> impl Strategy<Value = Change> {
    prop_oneof![
        Just(Change::All),
        Just(Change::None),
        Just(Change::Curve),
        Just(Change::Material),
        Just(Change::Schemes),
        Just(Change::Mode),
        Just(Change::Binding),
        Just(Change::Attestation),
        Just(Change::Policy),
        Just(Change::Immutables),
        Just(Change::SpecDigest),
    ]
}

fn raw_step_strategy() -> impl Strategy<Value = RawStep> {
    (
        0..TARGETS.len(),
        change_strategy(),
        prop_oneof![Just(MWrite::Compare), Just(MWrite::Record)],
        0..CURVES.len(),
        1_i64..=2,
        1_u8..=15,
        any::<bool>(),
        0_usize..3,
        attestation_strategy(),
        (flag_strategy(), flag_strategy()).prop_map(|(sign, decrypt)| MPolicy { sign, decrypt }),
        (flag_strategy(), flag_strategy(), flag_strategy()).prop_map(|(local, never_extractable, always_sensitive)| {
            MImmutables { local, never_extractable, always_sensitive }
        }),
        1_i64..=2,
    )
        .prop_map(
            |(
                target_idx,
                change,
                write,
                curve_idx,
                material,
                aes_scheme_mask,
                aes_mode_wrap,
                ec_binding_idx,
                ec_attestation,
                policy,
                immutables,
                digest,
            )| RawStep {
                target_idx,
                change,
                write,
                curve_idx,
                material,
                aes_scheme_mask,
                aes_mode_wrap,
                ec_binding_idx,
                ec_attestation,
                policy,
                immutables,
                digest,
            },
        )
}

fn materialize_step(raw: &RawStep, last_seen: &BTreeMap<(&'static str, &'static str), Input>) -> Input {
    let (spec, token) = TARGETS[raw.target_idx];
    let object = object_of(spec);
    let secret = is_secret(object);
    let last = last_seen.get(&(spec, token));
    let free = |want: Change| {
        last.is_none()
            || matches!(raw.change, Change::All)
            || std::mem::discriminant(&raw.change) == std::mem::discriminant(&want)
    };
    let fresh_schemes = || -> BTreeSet<String> {
        if secret {
            AES_SCHEMES
                .iter()
                .enumerate()
                .filter(|(bit, _)| (raw.aes_scheme_mask & (1 << bit)) != 0)
                .map(|(_, s)| (*s).to_owned())
                .collect()
        } else {
            ["rfc7093m4".to_owned()].into()
        }
    };
    let fresh_mode =
        if secret { if raw.aes_mode_wrap { MMode::WrapRebind } else { MMode::Commitment } } else { MMode::Direct };
    let fresh_binding = if secret {
        MBinding::Unbound
    } else {
        [MBinding::PopSign, MBinding::PopEcdh, MBinding::TokenAsserted][raw.ec_binding_idx]
    };
    let fresh_attestation = if secret { MAttestation::Unattested } else { raw.ec_attestation };

    Input {
        spec,
        token,
        write: raw.write,
        curve: if free(Change::Curve) { CURVES[raw.curve_idx] } else { last.unwrap().curve },
        material: if free(Change::Material) { raw.material } else { last.unwrap().material },
        schemes: if free(Change::Schemes) { fresh_schemes() } else { last.unwrap().schemes.clone() },
        mode: if free(Change::Mode) { fresh_mode } else { last.unwrap().mode },
        binding: if free(Change::Binding) { fresh_binding } else { last.unwrap().binding },
        attestation: if free(Change::Attestation) { fresh_attestation } else { last.unwrap().attestation },
        policy: if free(Change::Policy) { raw.policy } else { last.unwrap().policy },
        immutables: if free(Change::Immutables) { raw.immutables } else { last.unwrap().immutables },
        digest: if free(Change::SpecDigest) { raw.digest } else { last.unwrap().digest },
    }
}

/// Replays 1,000 deterministic 12-step traces against both the pure-Rust reference model and the
/// real `reconcile`. The seed is fixed, so every build replays the same traces. After each step,
/// all 7 model invariants must hold, the projected lock / verdict / deciding rule from `reconcile`
/// must equal the model's, and the serialized lock must reload cleanly. Across the run, every rule
/// in [`MODEL_RULES`] must be reached.
#[test]
fn reconcile_refines_the_lock_model() {
    let seen = RefCell::new(BTreeSet::new());
    let trace_strategy = prop::collection::vec(raw_step_strategy(), 12);
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig { cases: 1000, failure_persistence: None, ..ProptestConfig::default() },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[1; 32]),
    );
    runner
        .run(&trace_strategy, |steps| {
            let mut mbt = Mbt::default();
            let mut model_lock = MLock::default();
            let mut last_seen = BTreeMap::new();
            for (step_idx, raw) in steps.iter().enumerate() {
                let input = materialize_step(raw, &last_seen);
                let expected = model_reconcile(&model_lock, &input);
                assert_invariants(&model_lock, &input, &expected);
                model_lock = expected.lock.clone();
                last_seen.insert((input.spec, input.token), input.clone());

                mbt.realise(&input).unwrap_or_else(|e| panic!("step {step_idx} ({input:?}): {e}"));
                let actual = mbt.project().unwrap_or_else(|e| panic!("step {step_idx} projection: {e}"));
                prop_assert_eq!(actual, expected, "step {} ({:?})", step_idx, input);
                seen.borrow_mut().insert(mbt.rule);
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(MODEL_RULES.len(), 18, "the modelled rules: {MODEL_RULES:?}");
    let seen = seen.borrow();
    let missed: Vec<&&str> = MODEL_RULES.iter().filter(|r| !seen.contains(*r)).collect();
    assert!(missed.is_empty(), "rules no replayed trace reaches: {missed:?}");
}

/// Every lock check of the Rust code (a `Check` whose name starts with `lock.`) is either a rule of
/// the model or listed in `LEFT_OUT` with its reason, and never both. Every rule with which the
/// model refuses is a lock check, `identity.material` or `FirstUse`. That every check that
/// `reconcile.rs` names is a lock check or `identity.material`, so that each refusal of `reconcile`
/// maps to the model through its check, is checks.source-lint's (`cargo xtask tidy`). A refusal
/// that the model leaves out fails the replay and is never counted as a modelled rule. For example,
/// when a second spec of one token object records the object with less than the first spec
/// established, the refusal names `lock.same-object`, although its message ends with the message
/// of the rule that it extends.
#[test]
fn every_lock_rule_is_modelled_or_left_out() {
    let modelled: BTreeSet<&str> = MODEL_RULES.into_iter().collect();
    let left_out: Vec<Check> = LEFT_OUT.iter().map(|(c, _)| *c).collect();
    let lock_checks: Vec<Check> = Check::ALL.iter().copied().filter(|c| c.name().starts_with("lock.")).collect();
    let mut wrong = Vec::new();
    for c in &lock_checks {
        let rule = c.name().trim_start_matches("lock.");
        match (modelled.contains(rule), left_out.contains(c)) {
            (true, false) | (false, true) => {}
            (false, false) => wrong.push(format!("{c} is no rule of lock_mbt and not in LEFT_OUT")),
            (true, true) => wrong.push(format!("{c} is a rule of lock_mbt and in LEFT_OUT")),
        }
    }
    for (c, why) in &LEFT_OUT {
        if !lock_checks.contains(c) || why.trim().is_empty() {
            wrong.push(format!("LEFT_OUT names {c}, which is no lock check or has no reason"));
        }
    }
    for rule in &modelled {
        let verdict = ["compared", "recorded", "unchanged", "mismatch", "first-use"].contains(rule);
        if !verdict && !lock_checks.iter().any(|c| c.name() == format!("lock.{rule}")) {
            wrong.push(format!("the model's rule {rule} is no lock check"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // The refusal of a weaker second spec of one token object: the spec s3 realises the same token
    // object as the spec s, under the same locator, and the lock records s with an attestation. So
    // s3 without an attestation is refused by `lock.same-object`, which the model leaves out, and
    // the replay fails.
    let mut mbt = Mbt::default();
    for (curve, cfg) in &mut mbt.configs {
        let text = CONFIG.replace("CURVE", curve)
            + "\n[specs.s3]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
               tokens.t1 = { locator = { CKA_LABEL = \"k\" }, origin = \"adopt\" }\n";
        *cfg = parse_config_with(&text, Path::new("keys.toml"), &|_| None).unwrap();
    }
    let realise = |mbt: &mut Mbt, spec: &'static str, attestation| {
        mbt.realise(&Input {
            spec,
            token: "t1",
            write: MWrite::Record,
            curve: CURVES[0],
            material: 1,
            schemes: ["rfc7093m4".to_owned()].into(),
            mode: MMode::Direct,
            binding: MBinding::PopSign,
            attestation,
            policy: MPolicy { sign: Flag::Unset, decrypt: Flag::Unset },
            immutables: MImmutables {
                local: Flag::Unset,
                never_extractable: Flag::Unset,
                always_sensitive: Flag::Unset,
            },
            digest: 1,
        })
    };
    realise(&mut mbt, "s", MAttestation::Attested { anchor: 1, id: 1 }).unwrap();
    let e = realise(&mut mbt, "s3", MAttestation::Unattested).expect_err("a refusal the model leaves out was mapped");
    assert!(e.to_string().contains(Check::LockSameObject.name()), "{e}");
}
