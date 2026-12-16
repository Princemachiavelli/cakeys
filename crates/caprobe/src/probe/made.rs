//! Operation tracking (`Ops`), write-probe session wrapper (`Made`), and refusal evidence
//! formatting shared by `caprobe`'s probe submodules.

use super::draft::{Draft, Refusal};
use super::scratch::Scratch;
use super::{Target, ckr, so_login};
use cakeys_core::config::{AttrValue, Locator, Object, ObjectCfg, SpecCfg};
use cakeys_core::{KmError, Msg, Result};
use cakeys_pkcs11::BoundKey;
use cakeys_pkcs11::token::{self, Token, is_policy_default, show, template_refusal};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use std::collections::{BTreeMap, BTreeSet};

/// The message every operation probe signs, and the plaintext the decryption probes recover.
pub(super) const MSG: &[u8] = b"cakeys probe: operations";

/// What the operation probes saw for each mechanism (docs/CAPROBE.md D2: the profile records only
/// the differences from the module's list). An advertised mechanism that worked on some key is
/// usable, and its failures on other keys become a note. An advertised mechanism that failed on
/// every key that it was tried with becomes a `subtract` row (advertised but unusable). A mechanism
/// that the module does not list but runs becomes an `add` row. A mechanism that the module neither
/// lists nor runs needs no row, because the module's list already says that. A failure that
/// happened because an earlier operation was still active (tpm2-pkcs11 \[run\]) says nothing about
/// the mechanism, so it is undetermined.
#[derive(Default)]
pub(super) struct Ops {
    pub(super) worked: BTreeSet<String>,
    /// The signing mechanisms whose signature the host verified at least once.
    checked: BTreeSet<String>,
    /// The signing mechanisms that signed where the host has no verifier (`EdDSA` on an Ed448 key). An
    /// unlisted mechanism that is in this set and not in `checked` does not become an `add` row.
    unchecked: BTreeSet<String>,
    pub(super) failed: BTreeMap<String, Vec<String>>,
    /// The mechanisms that the probes tried although the module does not list them.
    pub(super) unlisted: BTreeSet<String>,
    /// The outcomes that decided nothing about the mechanism: failures with
    /// `CKR_OPERATION_ACTIVE`, and device failures.
    busy: Vec<String>,
    /// The mechanisms that only hit `CKR_OPERATION_ACTIVE` or a device failure, so `profile.tried`
    /// knows they were exercised and does not mislabel them as `unprobed`.
    pub(super) busy_mechs: BTreeSet<String>,
}

impl Ops {
    pub(super) fn record(&mut self, mech: MechanismType, on: &str, outcome: std::result::Result<(), Msg>) {
        match outcome {
            Ok(()) => {
                self.worked.insert(mech.to_string());
            }
            Err(e) if token::rv_is(e.rv(), RvError::OperationActive) => {
                self.busy_mechs.insert(mech.to_string());
                self.busy.push(format!("{mech} on {on}: an earlier operation left the session busy ({e})"));
            }
            // A device failure says nothing about the mechanism, so it never becomes a `subtract`
            // row.
            Err(e) if Refusal::of(e.rv()) == Refusal::Device => {
                self.busy_mechs.insert(mech.to_string());
                self.busy.push(format!("{mech} on {on}: the device failed ({e}): no answer of the module's"));
            }
            Err(e) => self.failed.entry(mech.to_string()).or_default().push(format!("{on}: {e}")),
        }
    }

    /// Like [`Self::record`], for a signature. `Ok(checked)` says whether the host verified the
    /// signature.
    pub(super) fn record_signed(&mut self, mech: MechanismType, on: &str, outcome: std::result::Result<bool, Msg>) {
        if let Ok(checked) = &outcome {
            let seen = if *checked { &mut self.checked } else { &mut self.unchecked };
            seen.insert(mech.to_string());
        }
        self.record(mech, on, outcome.map(|_| ()));
    }

    /// Writes the rows and the notes of what the probes saw, and returns the outcomes that could
    /// not be decided.
    pub(super) fn finish(self, profile: &mut Draft) -> Vec<String> {
        // A listed mechanism that signed only where the host could not check the signature is
        // not a yes.
        for mech in self.worked.iter().filter(|m| self.unchecked.contains(*m) && !self.checked.contains(*m)) {
            if !self.unlisted.contains(mech) {
                profile.unchecked.insert(mech.clone());
            }
        }
        for mech in self.worked.iter().filter(|m| self.unlisted.contains(*m)) {
            // A signature that the host could not verify does not show that the mechanism works.
            if self.unchecked.contains(mech) && !self.checked.contains(mech) {
                profile.note(
                    mech.clone(),
                    "not listed; signs, but the host cannot verify its signatures, so it is not added".into(),
                );
                continue;
            }
            profile.out.add.insert(mech.clone());
            profile.note(mech.clone(), "not listed; works".into());
        }
        for (mech, why) in self.failed {
            if self.unlisted.contains(&mech) {
                if self.worked.contains(&mech) {
                    let note = profile.out.notes.entry(mech).or_default();
                    note.push_str("; ");
                    note.push_str(&why.join("; "));
                }
                continue;
            }
            if !self.worked.contains(&mech) {
                profile.out.subtract.mechanisms.insert(mech.clone());
            }
            let why = why.join("; ");
            profile
                .out
                .notes
                .entry(mech)
                .and_modify(|n| {
                    n.push_str("; ");
                    n.push_str(&why);
                })
                .or_insert(why);
        }
        self.busy
    }
}

/// The state of the write probes: everything that the probes created, so that every run can clean
/// up after itself and the leftover check can record whether deletion really removes objects,
/// and also the operation outcomes and what could not be decided.
pub(super) struct Made<'a> {
    pub(super) tok: &'a Token,
    pub(super) session: &'a Session,
    /// What the write probes made, and where they may write.
    pub(super) scratch: Scratch,
    pub(super) ops: Ops,
    pub(super) undetermined: Vec<String>,
    /// The policy defaults that the module refused although it then made the object without them
    /// (`template.<half>.<attribute>`). These notes describe template errors, not something that
    /// the module cannot do.
    pub(super) template_notes: BTreeMap<String, String>,
    /// The keys that the module binds to one purpose each ([`Provider::bound_keys`]). It is empty
    /// for a module whose keys serve every purpose.
    ///
    /// [`Provider::bound_keys`]: cakeys_pkcs11::Provider::bound_keys
    pub(super) bound_keys: Vec<BoundKey>,
    /// The mechanisms that the key under test in the operation probes serves, when the module
    /// binds keys to mechanisms (Cloud KMS). The probes try no other mechanism on that key.
    pub(super) bound: Option<Vec<String>>,
    /// The RSA sizes to generate: the sizes in [`super::RSA_SIZES`] up to the largest size that the
    /// run requested.
    pub(super) rsa_sizes: Vec<u32>,
}

/// A generated key pair, `(public, private)`, or the module's refusal.
type Pair = std::result::Result<(ObjectHandle, ObjectHandle), CkError>;

/// The outcome of [`Made::create`], which calls `Token::create`.
pub(super) enum Created {
    /// The key pair `(public, private)` that was found under its locator, and the note that
    /// `create` returned.
    Made(ObjectHandle, ObjectHandle, Option<token::CreateNote>),
    /// The module answered the generation with a `CKR_*` value. It becomes a `cannot` row when
    /// it is the module's own refusal, and no row otherwise ([`Draft::generation_refused`]
    /// classifies it).
    Refused(KmError),
    /// The module reported that it generated the key pair, but the pair is not under its
    /// locator. That is neither a yes nor a no, so the probe writes no row and adds a note.
    Lost(KmError),
    /// The module was never asked, because cakeys or the provider refused first (no `CKR_*`
    /// value: for example, a template that the provider refuses, or a host encoding error). That
    /// says nothing about the module, so the probe writes no row and adds a note, as the caller of
    /// `create_secret` does.
    Undecided(KmError),
}

/// Returns a probe spec that sets `CKA_SENSITIVE` and the usage attributes that `private` and
/// `public` name to true.
pub(super) fn spec(private: &[&str], public: &[&str]) -> SpecCfg {
    let attrs = |names: &[&str]| names.iter().map(|n| ((*n).to_owned(), AttrValue::Bool(true))).collect();
    SpecCfg {
        object: "probe".into(),
        attributes: attrs(&[&["CKA_SENSITIVE"], private].concat()),
        public_attributes: attrs(public),
        migrate: cakeys_core::config::SpecMigrateCfg::default(),
        tokens: BTreeMap::new(),
    }
}

/// Returns the evidence text of a generation row for a refusal that `Token::create` reported: the
/// `CKR_*` name of the module call that failed, in the form that the probe has always used, or
/// else the error's message as [`evidence`] cleans it.
pub(super) fn refused(tok: &Token, e: &KmError) -> String {
    e.rv().map_or_else(|| evidence(tok, e), token::rv_value_name)
}

impl Made<'_> {
    pub(super) fn advertises(&self, m: MechanismType) -> bool {
        self.tok.lists(m) && self.bound.as_ref().is_none_or(|b| b.contains(&m.to_string()))
    }

    /// Returns whether the operation probes try `m` on the current key. They try any mechanism,
    /// whether or not the module lists it, because the module's list is a claim and not a limit.
    /// On a key that the module binds to some mechanisms (Cloud KMS), they try only those
    /// mechanisms.
    pub(super) fn tries(&self, m: MechanismType) -> bool {
        self.bound.as_ref().is_none_or(|b| b.contains(&m.to_string()))
    }

    /// Record what `m` did on `on`, and whether the module lists it.
    pub(super) fn record(&mut self, m: MechanismType, on: &str, outcome: std::result::Result<(), Msg>) {
        if !self.tok.lists(m) {
            self.ops.unlisted.insert(m.to_string());
        }
        self.ops.record(m, on, outcome);
    }

    /// Like [`Self::record`], for a signature. The outcome is the result of [`sign`], which says
    /// whether the host verified the signature.
    ///
    /// [`sign`]: super::asymmetric::sign
    pub(super) fn record_signed(&mut self, m: MechanismType, on: &str, outcome: std::result::Result<bool, Msg>) {
        if !self.tok.lists(m) {
            self.ops.unlisted.insert(m.to_string());
        }
        self.ops.record_signed(m, on, outcome);
    }

    /// Generates a key pair where the target says. The function completes the templates with a
    /// new probe label, or with the scratch slot's `CKA_ID` in a Security Officer session. The
    /// outer error is a failed SO login, which stops the probe. The inner error is the module's
    /// refusal, which is an observation.
    pub(super) fn pair(&mut self, mech: &Mechanism, public: &[Attribute], private: &[Attribute]) -> Result<Pair> {
        let session = self.session;
        let locator = match &self.scratch.target {
            Target::Labels => None,
            Target::Slot(id) => Some(Attribute::Id(id.as_bytes().to_vec())),
        };
        let Some(id) = locator else {
            let (label, run_id) = self.scratch.next_label_id();
            let tag = |t: &[Attribute]| {
                [
                    &[
                        Attribute::Token(true),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Id(run_id.as_bytes().to_vec()),
                    ][..],
                    t,
                ]
                .concat()
            };
            let mut made = session.generate_key_pair(mech, &tag(public), &tag(private));
            // A template refusal may be caused by one of the probe's own policy defaults and not
            // by the key (AWS CloudHSM refuses a public key that is not CKA_PRIVATE [run]). The
            // probe therefore tries again once without each default, so that the module's
            // default applies, and it records a note. When none of those tries succeeds, the
            // first refusal is the result.
            if let Err(e) = &made
                && template_refusal(e)
            {
                let halves = [("public", public), ("private", private)];
                'drop: for (i, (half, template)) in halves.iter().enumerate() {
                    for default in template.iter().filter(|a| is_policy_default(a)) {
                        let without: Vec<_> = template.iter().filter(|a| *a != default).cloned().collect();
                        let (pub_t, prv_t) = if i == 0 { (&without[..], private) } else { (public, &without[..]) };
                        if let Ok((public, private)) = session.generate_key_pair(mech, &tag(pub_t), &tag(prv_t)) {
                            let on = if i == 0 { public } else { private };
                            self.note_dropped(half, default, e, on);
                            made = Ok((public, private));
                            break 'drop;
                        }
                    }
                }
            }
            if let Ok((public, private)) = made {
                self.scratch.track(&[private, public], &label, Some(&run_id));
            }
            return Ok(made);
        };
        let tag = |t: &[Attribute]| [&[Attribute::Token(true), id.clone()][..], t].concat();
        self.tok.as_so("the write probe", || Ok(session.generate_key_pair(mech, &tag(public), &tag(private))))
    }

    /// Records a note, once for each attribute and half, for a policy default that the module
    /// refused although it then made the object without that default. The note holds the refusal
    /// and what the object reports instead. `half` is the half of the key pair whose template
    /// held the default, `public` or `private` (`C_GenerateKeyPair` takes a template for each
    /// half), and `made` is that half's object. `half` is also part of the note's name in the
    /// profile (`template.<half>.<attribute>`).
    fn note_dropped(&mut self, half: &str, default: &Attribute, refusal: &CkError, made: ObjectHandle) {
        let ty = default.attribute_type();
        let key = format!("template.{half}.{ty}");
        if self.template_notes.contains_key(&key) {
            return;
        }
        let read = match self.session.get_attributes(made, &[ty]).as_deref() {
            Ok([a]) => format!("reads {}", show(a)),
            Ok(_) => format!("reads no {ty}"),
            Err(e) => format!("{ty} unreadable: {}", ckr(e)),
        };
        self.template_notes.insert(
            key,
            format!("{} on a {half} object: {}; made without it, the object {read}", show(default), ckr(refusal)),
        );
    }

    /// Generates `object` where the target says, as `spec` declares it, through the verbs' own
    /// create operation (`Token::create`, which uses the provider's templates, and a Security
    /// Officer session where the module creates keys only as SO). Returns the key pair and the
    /// note of `create`, or the module's refusal as the inner error. The outer error is a failed
    /// SO login, which stops the probe.
    pub(super) fn create(&mut self, object: &ObjectCfg, spec: &SpecCfg) -> Result<Created> {
        // The probe does not ask the module for a type that cakeys cannot parse (a curve that no
        // crate encodes). That case is undecided, like any refusal without a `CKR_*` value.
        let object = match Object::parse(object) {
            Ok(o) => o,
            Err(e) => return Ok(Created::Undecided(e)),
        };
        let (loc, tracked) = match &self.scratch.target {
            Target::Labels => {
                let (label, id) = self.scratch.next_label_id();
                (Locator::Both { label: label.clone(), id: id.clone() }, Some((label, id)))
            }
            Target::Slot(id) => (Locator::Id(id.clone()), None),
        };
        let note = match self.tok.create(object, spec, &loc, None) {
            Ok(note) => note,
            Err(e) if so_login(&e) => return Err(e),
            Err(e) if e.rv().is_none() => return Ok(Created::Undecided(e)),
            Err(e) => return Ok(Created::Refused(e)),
        };
        // The module made the object, so its locator is tracked for the cleanup and the leftover
        // check from here on, whatever the lookups below find.
        if let Some((label, id)) = &tracked {
            self.scratch.track(&[], label, Some(id));
        }
        let one = |class| self.tok.find(class, &loc).map(|found| found.first().copied());
        let (public, private) = (one(ObjectClass::PUBLIC_KEY)?, one(ObjectClass::PRIVATE_KEY)?);
        if let Some((label, id)) = &tracked {
            self.scratch.track(&[public, private].into_iter().flatten().collect::<Vec<_>>(), label, Some(id));
        }
        Ok(match (public, private) {
            (Some(public), Some(private)) => Created::Made(public, private, note),
            _ => Created::Lost(KmError::NotFound("the pair it reported made is not under its locator".into())),
        })
    }

    /// Like [`Self::create`], for a secret key. The function generates `object` under a new probe
    /// label and run-scoped `CKA_ID` through the verbs' own create operation, and returns the key
    /// that it finds under that locator. The inner error is the module's refusal when it carries a
    /// `CKR_*` value ([`KmError::rv`]). An inner error without one means that the probe could not
    /// ask (a provider's refusal, or a cryptoki without the HMAC key types), which says nothing
    /// about the module. The outer error is a failed SO login, which stops the probe.
    pub(super) fn create_secret(
        &mut self,
        object: &ObjectCfg,
        spec: &SpecCfg,
    ) -> Result<std::result::Result<ObjectHandle, KmError>> {
        let object = match Object::parse(object) {
            Ok(o) => o,
            Err(e) => return Ok(Err(e)),
        };
        let (label, id) = self.scratch.next_label_id();
        let loc = Locator::Both { label: label.clone(), id: id.clone() };
        match self.tok.create(object, spec, &loc, None) {
            Ok(_) => {}
            Err(e) if so_login(&e) => return Err(e),
            Err(e) => return Ok(Err(e)),
        }
        // The module made the key, so its locator is tracked for the cleanup from here on,
        // whatever the lookup finds.
        self.scratch.track(&[], &label, Some(&id));
        let found = self.tok.find(ObjectClass::SECRET_KEY, &loc)?;
        Ok(match found.first().copied() {
            Some(h) => {
                self.scratch.track(&[h], &label, Some(&id));
                Ok(h)
            }
            None => Err(KmError::NotFound("the key it reported made is not under its locator".into())),
        })
    }

    /// Calls [`Self::create`] with the usage attributes that the operation probes need and, if
    /// that fails, with the bare spec, because a module may accept only the bare spec. Returns
    /// `Ok((created, usable))`, where `usable` is true when the module accepted the usage
    /// attributes.
    pub(super) fn create_for_use(
        &mut self,
        object: &ObjectCfg,
        usage: &SpecCfg,
        bare: &SpecCfg,
    ) -> Result<(Created, bool)> {
        match self.create(object, usage)? {
            Created::Refused(_) | Created::Undecided(_) => Ok((self.create(object, bare)?, false)),
            made => Ok((made, true)),
        }
    }

    /// Generates a key pair with the usage template that the operation probes need and, if that
    /// fails, with the bare template, because a module may accept only the bare template. Returns
    /// `Ok((pair, usable))`, where `usable` is true when the module accepted the usage template.
    pub(super) fn pair_for_use(
        &mut self,
        mech: &Mechanism,
        (public, private): (&[Attribute], &[Attribute]),
        (bare_public, bare_private): (&[Attribute], &[Attribute]),
    ) -> Result<(Pair, bool)> {
        match self.pair(mech, public, private)? {
            Ok(p) => Ok((Ok(p), true)),
            Err(_) => Ok((self.pair(mech, bare_public, bare_private)?, false)),
        }
    }
}

/// Returns a refusal as a row's evidence, in a form that is the same under any keys.toml and any
/// binding. The function removes the token's keys.toml name. It replaces the binding's prose for
/// a `C_*` failure, which changes with the binding, with the return value's `CKR_*` name when the
/// error carries one. It also removes a provider's hint, because the hint is advice to the user
/// of the verbs, and a reworded hint would change committed profiles.
pub(super) fn evidence(tok: &Token, e: &KmError) -> String {
    evidence_text(&tok.name, &e.to_string(), e.rv())
}

/// Returns `said` without the provider hint that the token crate appends
/// (` (hint for <provider>: ...)`, `Token::unsupported_for`). The function removes the hint up
/// to and including its closing parenthesis.
pub(super) fn without_hint(said: &str) -> String {
    let Some(start) = said.find(" (hint for ") else {
        return said.to_owned();
    };
    let mut depth = 0usize;
    let end = said[start + 1..].char_indices().find_map(|(i, c)| match c {
        '(' => {
            depth += 1;
            None
        }
        ')' if depth == 1 => Some(start + 1 + i + 1),
        ')' => {
            depth -= 1;
            None
        }
        _ => None,
    });
    end.map_or_else(|| said[..start].to_owned(), |end| format!("{}{}", &said[..start], &said[end..]))
}

/// Computes [`evidence`] for the message `said`, on the token that keys.toml names `token`, with
/// the return value `rv`. Only the token crate's own forms of the name (`token 'N'`) are
/// removed. A quoted word that happens to equal the name (an object named like the token) stays.
pub(super) fn evidence_text(token: &str, said: &str, rv: Option<u64>) -> String {
    let said = without_hint(said);
    let said = said
        .replace(&format!(" on token '{token}'"), "")
        .replace(&format!("token '{token}': "), "")
        .replace(&format!("token '{token}'"), "the token");
    // cryptoki's prose runs from its marker to the closing parenthesis of the parentheses that
    // contain it, if there are any. Parentheses inside the prose itself do not count.
    let Some((before, prose)) = said.split_once(": PKCS11 error:") else {
        return said;
    };
    // When the return value is known and the message does not name it yet, the text
    // `<what>: Function::X` becomes `<what>: CKR_Y: Function::X`, which is the form that the
    // token crate writes itself.
    let before = match rv.map(token::rv_value_name).filter(|name| !before.contains(name.as_str())) {
        Some(name) => match before.rsplit_once(": ").filter(|(_, f)| f.starts_with("Function::")) {
            Some((what, function)) => format!("{what}: {name}: {function}"),
            None => format!("{before}: {name}"),
        },
        None => before.to_owned(),
    };
    let before = before.as_str();
    let open = before.matches('(').count() > before.matches(')').count();
    let mut depth = 0usize;
    let close = prose.char_indices().find_map(|(i, c)| match c {
        '(' => {
            depth += 1;
            None
        }
        ')' if depth == 0 => Some(i),
        ')' => {
            depth -= 1;
            None
        }
        _ => None,
    });
    match close.filter(|_| open) {
        Some(i) => format!("{before}{}", &prose[i..]),
        None => before.to_owned(),
    }
}
