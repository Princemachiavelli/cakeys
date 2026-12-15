//! Working profile draft and refusal classification collected during a `caprobe` run.

use super::checked::Checked;
use cakeys_core::migrate::OaepHash;
use cakeys_pkcs11::token;
use cakeys_profile::capability::{DECRYPT_OAEP, UNWRAP_TEMPLATE};
use cakeys_profile::{Answer, By, Capability, GenerateRow, KeyKind, On, Profile, Row, Untested, Why};
use cryptoki::error::RvError;
use std::collections::{BTreeMap, BTreeSet};

/// What the probes record while they run: the profile, and the working rows that become the
/// profile's capabilities when the probes are done ([`Draft::finish`]). The probes reach the rest
/// of the profile through this struct.
pub(crate) struct Draft {
    /// The profile as far as the probes have measured it. The probes write their rows and notes
    /// here.
    pub(super) out: Profile,
    /// For each key type, the curves and sizes that generated or were refused, and the size
    /// range that the module reports.
    pub(super) generate: BTreeMap<KeyKind, GenerateRow>,
    /// The OAEP hashes, of the ones tried, with which a wrap completed a round trip. `None` means
    /// that this was not probed.
    pub(super) wrap_oaep: Option<Vec<OaepHash>>,
    /// The OAEP hashes, of the ones tried, with which the private key decrypted. `None` means
    /// that this was not probed.
    pub(super) decrypt_oaep: Option<Vec<String>>,
    /// The attributes, of the ones tried, that the module refused in an unwrap template. `None`
    /// means that this was not probed.
    pub(super) unwrap_refused: Option<Vec<String>>,
    /// The results of the ECDH probes.
    pub(super) derive: Derived,
    /// The evidence for each generation row that the module refused, with the return value of the
    /// refusal by name ([`rv_name`]).
    pub(super) evidence: BTreeMap<Capability, (Option<String>, String)>,
    /// The mechanisms that the operation probes tried. It is `None` for a read-only probe, which
    /// tries no mechanism and therefore records no `[untested]` table.
    pub(super) tried: Option<BTreeSet<String>>,
    /// Whether the probes wrote into one scratch slot (on a device that makes keys only as
    /// Security Officer). When they did, [`untested_why`] gives that restriction as the reason
    /// why a mechanism was not tried.
    pub(super) slot: bool,
    /// The capabilities that the probes tried and could not decide ([`Refusal`]). Each one
    /// becomes an `[untested]` entry, except that a `None` value (a busy session) produces no
    /// entry. None of them becomes a row unless another try answered yes.
    pub(super) undecided: BTreeMap<Capability, Option<Untested>>,
    /// The capabilities whose `yes` only the module reports, with no check by the host
    /// (`by = "unverified"`).
    pub(super) unverified: BTreeSet<Capability>,
    /// The capabilities whose `no` is the host's finding (`by = "host"`).
    pub(super) host_no: BTreeSet<Capability>,
    /// The listed mechanisms that worked only where the host could not check the result. They
    /// become `[untested]` entries and never a yes.
    pub(super) unchecked: BTreeSet<String>,
}

/// The class of a failed step, which decides what the failure says about the capability that
/// the step tested. Every site that writes a row from a failure uses this one classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The module refused with a `CKR_*` value of its own. The row is the module's no
    /// (`by = "module"`).
    Module,
    /// An earlier operation left the session busy (`CKR_OPERATION_ACTIVE`). The failure says
    /// nothing about this capability.
    Busy,
    /// The device, the token or the session failed (`DEVICE_FAILED_RV`). The failure is not an
    /// answer from the module.
    Device,
    /// cakeys or its provider refused before the module was asked (no `CKR_*` value).
    Cakeys,
}

impl Refusal {
    /// Returns the class of a failure that carries the return value `rv` (`KmError::rv`,
    /// `Msg::rv`, `token::rv_of`).
    pub(super) fn of(rv: Option<u64>) -> Refusal {
        match rv {
            None => Refusal::Cakeys,
            Some(_) if token::rv_is(rv, RvError::OperationActive) => Refusal::Busy,
            Some(v) if token::device_failed_rv(v) => Refusal::Device,
            Some(_) => Refusal::Module,
        }
    }
}

/// The results of the ECDH probes: whether ECDH derived into a sealed secret, and whether it
/// derived in a read-only session. A base key that derived while it reported
/// `CKA_DERIVE = false` becomes a note, because the provider corrects that attribute when cakeys
/// reads it.
#[derive(Default)]
pub(super) struct Derived {
    pub(super) sealed: Option<bool>,
    pub(super) read_only: Option<bool>,
}

impl Draft {
    pub(super) fn new(profile: Profile) -> Draft {
        Draft {
            out: profile,
            generate: BTreeMap::new(),
            wrap_oaep: None,
            decrypt_oaep: None,
            unwrap_refused: None,
            derive: Derived::default(),
            evidence: BTreeMap::new(),
            tried: None,
            slot: false,
            undecided: BTreeMap::new(),
            unverified: BTreeSet::new(),
            host_no: BTreeSet::new(),
            unchecked: BTreeSet::new(),
        }
    }

    /// Records that `c` worked, as `checked` showed.
    pub(super) fn yes(&mut self, c: Capability, checked: Checked, via: Option<String>) {
        self.out.set(c, Row { answer: Answer::Yes, by: Some(checked.by()), rv: None, evidence: None, via });
    }

    /// Records a no by the host's finding: the module answered, and the host found the answer
    /// wrong (another key or another value).
    pub(super) fn wrong(&mut self, c: Capability, why: String) {
        self.out.set(c, Row { answer: Answer::No, by: Some(By::Host), rv: None, evidence: Some(why), via: None });
    }

    /// Records that the input for `c` failed with the return value `rv`, and `evidence`
    /// describes the failure. The row is the module's no only when the module refused
    /// ([`Refusal::Module`]), and it records `rv` by name. A device failure, or a refusal before the module was asked, becomes
    /// an `[untested]` entry, and a busy session produces nothing. Every outcome except the
    /// module's no also adds a line to the run's `undetermined` list. A refusal answers only for
    /// the input that produced it: a site never passes the refusal of one capability for another
    /// capability.
    pub(super) fn refused(&mut self, undetermined: &mut Vec<String>, c: Capability, rv: Option<u64>, evidence: String) {
        match Refusal::of(rv) {
            Refusal::Module => {
                let row = Row {
                    answer: Answer::No,
                    by: Some(By::Module),
                    rv: rv_name(rv),
                    evidence: Some(evidence),
                    via: None,
                };
                self.out.set(c, row);
            }
            class => {
                undetermined.push(format!("no {c} row: {evidence}{}", undecided_why(class)));
                self.undecide(c, class, evidence);
            }
        }
    }

    /// Marks `c` so that the row that [`Self::finish`] writes for it from the fields is a no by
    /// the host's finding.
    pub(super) fn found_wrong(&mut self, c: Capability) {
        self.host_no.insert(c);
    }

    /// Records `c` as tried and undecided, with the failure class `class` (any class except the
    /// module's own refusal).
    pub(super) fn undecide(&mut self, c: Capability, class: Refusal, evidence: String) {
        let why = match class {
            Refusal::Device => Some(Why::Device),
            Refusal::Cakeys => Some(Why::Cakeys),
            Refusal::Busy | Refusal::Module => None,
        };
        let entry = why.map(|why| Untested { why, note: Some(evidence) });
        self.undecided.entry(c).or_insert(entry);
    }

    /// Records a generation of `key_type` at `on` that failed with `rv`. The module's own refusal
    /// becomes a `cannot` entry of `row`. Any other failure is handled as [`Self::refused`]
    /// describes, and it never becomes a `cannot` entry.
    pub(super) fn generation_refused(
        &mut self,
        undetermined: &mut Vec<String>,
        row: &mut GenerateRow,
        (key_type, on): (&KeyKind, On),
        rv: Option<u64>,
        evidence: String,
    ) {
        let c = Capability::Generate { key_type: key_type.clone(), on: on.clone() };
        match Refusal::of(rv) {
            Refusal::Module => {
                match &on {
                    On::Item(i) => row.cannot.insert(i.clone()),
                    On::Bits(b) if matches!(key_type, KeyKind::Rsa) => row.cannot_bits.insert(*b),
                    On::Bits(b) | On::Bytes(b) => row.cannot_bytes.insert(*b),
                };
                self.evidence.insert(c, (rv_name(rv), evidence));
            }
            class => {
                undetermined.push(format!("no {c} row: {evidence}{}", undecided_why(class)));
                self.undecide(c, class, evidence);
            }
        }
    }

    /// Records the note `text` under `key`, and replaces any note that is already there.
    pub(super) fn note(&mut self, key: String, text: String) {
        self.out.notes.insert(key, text);
    }

    /// Returns the profile with what the probes recorded as its rows: each OAEP hash tried, each
    /// template attribute tried, the ECDH answers, and each curve and size that generated or was
    /// refused.
    pub(super) fn finish(self) -> Profile {
        let mut p = self.out;
        // A yes is checked by the host unless the probe marked it as unverified. A no is the
        // module's own refusal unless the probe marked it as the host's finding. Any other
        // failure is in `undecided`, and the loop below writes no row for it.
        let (unverified, host_no) = (self.unverified, self.host_no);
        let mut set = |c: Capability, yes: bool| {
            let by = match (yes, unverified.contains(&c), host_no.contains(&c)) {
                (true, true, _) => By::Unverified,
                (true, false, _) | (false, _, true) => By::Host,
                (false, _, false) => By::Module,
            };
            p.set(c, Row { answer: Answer::of(yes), by: Some(by), rv: None, evidence: None, via: None });
        };
        // `wrap.rsa-oaep.*` rows are written where they are probed (`wraps::probe_wrapping`).
        if let Some(worked) = self.decrypt_oaep {
            for h in DECRYPT_OAEP {
                set(Capability::DecryptOaep(h.to_owned()), worked.iter().any(|w| w == h));
            }
        }
        if let Some(refused) = self.unwrap_refused {
            for a in UNWRAP_TEMPLATE {
                set(Capability::UnwrapTemplate(a.to_owned()), !refused.iter().any(|r| r == a));
            }
        }
        if let Some(b) = self.derive.sealed {
            set(Capability::DeriveSealed, b);
        }
        if let Some(b) = self.derive.read_only {
            set(Capability::DeriveReadOnly, b);
        }
        for (kt, row) in &self.generate {
            p.set_generation(kt.name(), row);
        }
        // A capability that was tried and not decided gets no row, unless another try answered
        // yes (for example, a size that generated under one binding). It gets an `[untested]`
        // entry that names the reason.
        for (c, entry) in self.undecided {
            if p.capabilities.get(&c).is_some_and(|r| r.answer.yes()) {
                continue;
            }
            p.capabilities.remove(&c);
            if let Some(entry) = entry {
                p.untested.capabilities.insert(c, entry);
            }
        }
        for (c, (rv, why)) in self.evidence {
            if let Some(row) = p.capabilities.get_mut(&c) {
                // A size that generated under another binding keeps its yes, which no refusal
                // names.
                if row.answer == Answer::No {
                    row.rv = rv;
                }
                row.evidence = Some(why);
            }
        }
        // A note that the probe made about a row that it wrote becomes that row's evidence.
        for (note, c) in [
            ("derive.sealed", Capability::DeriveSealed),
            ("derive.read-only", Capability::DeriveReadOnly),
            ("CKA_VALUE_LEN", Capability::UnwrapTemplate("CKA_VALUE_LEN".into())),
        ] {
            if let Some(row) = p.capabilities.get_mut(&c)
                && let Some(why) = p.notes.remove(note)
            {
                row.evidence = Some(why);
            }
        }
        if let Some(tried) = self.tried {
            let measured: BTreeSet<String> =
                p.capabilities.iter().flat_map(|(c, r)| c.mechanisms(r.via.as_deref())).collect();
            for m in &p.advertise {
                if tried.contains(m) || measured.contains(m) || p.subtract.mechanisms.contains(m) || p.add.contains(m) {
                    continue;
                }
                let (why, note) = untested_why(m, self.slot);
                p.untested.mechanisms.insert(m.clone(), Untested { why, note: Some(note.into()) });
            }
            // A mechanism that was tried and worked only where the host had no check is unknown,
            // and never a yes.
            for m in p.advertise.iter().filter(|m| self.unchecked.contains(*m) && !measured.contains(*m)) {
                let note = "signs, but the host has no verifier for its signatures: only the module says it works";
                p.untested.mechanisms.insert(m.clone(), Untested { why: Why::Unverified, note: Some(note.into()) });
            }
        }
        p
    }
}

/// Returns, of the return values of several failures, the one that classifies them together:
/// the first value that is not the module's own refusal, or else the first value. The result is
/// the module's no only when the module refused every way.
pub(super) fn worst(rvs: &[Option<u64>]) -> Option<u64> {
    rvs.iter().copied().find(|rv| Refusal::of(*rv) != Refusal::Module).or_else(|| rvs.first().copied()).flatten()
}

/// Returns the `CKR_*` name of the return value `rv`, which a row of the module's refusal records.
pub(super) fn rv_name(rv: Option<u64>) -> Option<String> {
    rv.map(token::rv_value_name)
}

/// Returns the text that the run's undetermined line adds for a failure of the class `class`.
pub(super) fn undecided_why(class: Refusal) -> &'static str {
    match class {
        Refusal::Device => " (the device failed: no answer of the module's)",
        Refusal::Cakeys => " (never asked of the module)",
        Refusal::Busy => " (an earlier operation left the session busy)",
        Refusal::Module => "",
    }
}

/// The mechanisms in the baseline that are only digests. The tools compute hashes on the host, so
/// they never ask a module to compute a digest (`spec-coverage/manual.toml`).
const DIGESTS: [&str; 18] = [
    "CKM_MD2",
    "CKM_MD5",
    "CKM_RIPEMD128",
    "CKM_RIPEMD160",
    "CKM_SHA_1",
    "CKM_SHA224",
    "CKM_SHA256",
    "CKM_SHA384",
    "CKM_SHA512",
    "CKM_SHA512_224",
    "CKM_SHA512_256",
    "CKM_SHA512_T",
    "CKM_SHA3_224",
    "CKM_SHA3_256",
    "CKM_SHA3_384",
    "CKM_SHA3_512",
    "CKM_SHAKE_128",
    "CKM_SHAKE_256",
];

/// Returns the reason why no probe tried an advertised mechanism, and the note text for that
/// reason.
pub(super) fn untested_why(mechanism: &str, slot: bool) -> (Why, &'static str) {
    if mechanism.starts_with("unknown ") {
        (Why::Vendor, "a vendor mechanism the baseline does not name: no known parameters or semantics to call it with")
    } else if DIGESTS.contains(&mechanism) {
        (Why::Scope, "the tools hash on the host, so a module's digest is never asked of it")
    } else if cakeys_pkcs11::binding::UNNAMED_MECHANISMS.contains(&mechanism) {
        (Why::Cryptoki, "the pinned cryptoki has no name or parameter type for it; see profiles/layers/cryptoki.toml")
    } else if slot {
        (
            Why::Hardware,
            "the probes write into one scratch slot of a device that makes keys only as Security Officer: no secret-key, wrap or derive probe runs there",
        )
    } else {
        (
            Why::Unprobed,
            "advertised, and its limits reported by C_GetMechanismInfo (see [mechanism-info]), but no probe exercised it on this token",
        )
    }
}
