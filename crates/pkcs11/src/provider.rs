//! Module-specific behavior: repairs and operations ([`Provider`]). A provider crate overrides
//! only what its module gets wrong. Every fix-up must return exactly what a spec-compliant module
//! would return, so that identities stay portable across modules and versions.

use crate::Token;
use crate::token::{Access, SessionMode};
use cakeys_core::config::{Binding, Locator, ModuleInfo, Object, Options, SpecCfg};
use cakeys_core::{KmError, Result};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType};
use std::borrow::Cow;

mod types;
pub use types::{
    AttestCtx, AttestationCap, Attested, Attributes, BoundKey, Checked, Commitment, Create, Declared, Destroy,
    Generation, Half, ImportCtx, PlaintextKind, PlaintextVia, SessionKey, Template, Topic, Via, keygen_mechanism,
};

/// What one family of PKCS#11 modules needs beyond the standard. A provider can change behavior
/// at three kinds of extension point and nowhere else:
///
/// - *Repairs* change a module's answer into the answer that a spec-compliant module would give.
///   There is one repair for each attribute read that needs one ([`Self::ec_point`],
///   [`Self::key_type`], [`Self::policy_flag`]), and one for a mechanism ([`Self::stand_in`]).
/// - *Templates* change cakeys' own template for a call into a template that the module
///   accepts. There is one hook for every template that cakeys builds, and the hook's argument
///   names what the template is for ([`Self::template`]).
/// - *Operations* can be replaced completely by a provider. The default is plain PKCS#11 through
///   a public [`Token`] method that an override can wrap: [`Self::create`] and [`Self::destroy`].
///   Two more operations return the operation together with its kind, so that the two cannot
///   disagree: [`Self::plaintext_import`] (the provider's tool) and [`Self::attestation`] (its
///   computation).
///
/// The trait also says how to recognize the module, what its settings and advice are, and the
/// facts that a caller must know before it acts ([`Self::manages_as_so`], [`Self::session_mode`],
/// [`Self::generation`]).
/// Only the probe reads two hooks: [`Self::bound_keys`] lists what the probe generates on a
/// module whose keys are bound to one purpose, and [`Self::scratch_companion`] protects the
/// probe's scratch slot. A provider that seems to need a new hook overrides an operation in its
/// own crate instead.
///
/// The contract suite (crates/cli-common/tests/provider_contract.rs) defines what every provider
/// must satisfy, whatever its module. Each method is a `Hook` there, with the test that checks it
/// for every registered provider, and a method that is added here fails that suite until it has a
/// test.
///
/// The in-tree providers are crates of this workspace (`cakeys-ykcs11`, `cakeys-tpm2-pkcs11`,
/// `cakeys-kmsp11`, `cakeys-aws-cloudhsm`). A crate outside the workspace adds its own provider
/// to a [`Registry`](crate::Registry) (see the `custom-provider` example). A module with no
/// fix-ups needs no provider crate, because its capability profile names it ([`Data`]).
pub trait Provider: Send + Sync {
    /// The name for `provider = "<name>"` in keys.toml and in messages.
    fn name(&self) -> &'static str;

    /// Returns whether this provider recognizes the loaded module (from `C_GetInfo`), for
    /// auto-detection.
    fn matches(&self, module: &ModuleInfo) -> bool;

    /// Returns advice that is appended when the module cannot do what `about` names. Advice is
    /// given only where it applies, so a refused proof mechanism never carries advice about the
    /// generation of keys.
    fn hint(&self, about: Topic) -> Option<&'static str> {
        let _ = about;
        None
    }

    /// Checks the `[tokens.<t>.options]` of `token` when the token is opened. A provider with
    /// settings parses them (`cakeys_core::config::parse_options`, which refuses unknown names).
    /// The default takes no options, so it refuses any option (exit 17) instead of ignoring it
    /// without a message.
    ///
    /// # Errors
    ///
    /// `Validation` for any option on a provider that takes none. A provider with settings adds
    /// the errors of its own parsing.
    fn check_options(&self, token: &str, options: &Options) -> Result<()> {
        match options.keys().next() {
            None => Ok(()),
            Some(k) => Err(KmError::Validation(
                format!("tokens.{token}.options.{k}: provider {} takes no options", self.name()).into(),
            )),
        }
    }

    /// Returns whether the module creates and destroys token objects only in a Security Officer
    /// session (for ykcs11, with the PIV management key). In that case,
    /// `tokens.<t>.soCredentialFile` or `soCredentialEnv` is used for exactly those steps
    /// ([`Token::managing`]). In other places, the SO credential is refused, because an SO there
    /// cannot do what the user does. This is a fact and not an operation, and camigrate's imports
    /// and the probe's scratch guard also read it.
    fn manages_as_so(&self) -> bool {
        false
    }

    /// Chooses the session mode for an operation. The core rejects writes on write-protected
    /// tokens and refuses a read-write session there, regardless of this choice. The dry run of a
    /// write gets the mode that this method chooses for it, as every other operation does: by
    /// default the write's own, read-write, so that the dry run asks the token its questions in
    /// the session that the write would ask them in.
    fn session_mode(&self, access: Access, write_protected: bool) -> SessionMode {
        match access {
            Access::Read => SessionMode::ReadOnly,
            Access::Scratch if write_protected => SessionMode::ReadOnly,
            Access::Write | Access::DryWrite | Access::Scratch => SessionMode::ReadWrite,
        }
    }

    // ── Repairs ──────────────────────────────────────────────────────────────────────────

    // Each repair changes what the module reported for one attribute read into what a
    // spec-compliant module would report. The policy check, the identities and the lock all see
    // the result, so identities stay portable across modules and versions. The profile keeps the
    // raw observation. The defaults change nothing. There is one typed hook for each read, so
    // that no repair can answer for another.

    /// Returns `CKA_EC_POINT` in the standard encoding from the value `raw` that was read.
    /// tpm2-pkcs11 and AWS `CloudHSM` encode it in their own way.
    fn ec_point<'a>(&self, raw: &'a [u8]) -> Cow<'a, [u8]> {
        Cow::Borrowed(raw)
    }

    /// Returns the corrected `CKA_KEY_TYPE` for the value `reported`, given the object's
    /// `CKA_EC_PARAMS` when it has them. AWS `CloudHSM` reports an Ed25519 key as `CKK_EC`
    /// \[run\].
    fn key_type(&self, reported: KeyType, ec_params: Option<&[u8]>) -> KeyType {
        let _ = ec_params;
        reported
    }

    /// Returns the (attribute, private key type) pairs that [`Self::policy_flag`] repairs.
    /// [`Self::policy_flag`] is called for no other read, so a repair cannot widen a permission
    /// that it does not declare. The default repairs none.
    fn repairs(&self) -> &'static [(AttributeType, KeyType)] {
        &[]
    }

    /// Returns the corrected value of the boolean policy attribute `attr` (`CKA_SIGN`,
    /// `CKA_DERIVE`, and so on) of a private key of type `private_key_type`, for the value
    /// `reported`. It is called only for the pairs that [`Self::repairs`] declares, and the
    /// closure always reads that type. ykcs11's fixed table reports `CKA_DERIVE` as false on keys
    /// with which its `C_DeriveKey` derives (the profile keeps the raw observation,
    /// `derive.key-attribute`).
    fn policy_flag(&self, attr: AttributeType, reported: bool, private_key_type: &dyn Fn() -> Option<KeyType>) -> bool {
        let _ = (attr, private_key_type);
        reported
    }

    /// Returns the parameterless mechanism that this module runs in place of the standard
    /// mechanism `m`, which it does not list. AWS `CloudHSM` generates Ed25519 keys with
    /// `CKM_EC_KEY_PAIR_GEN` and signs with a vendor mechanism \[run\]. The substitute is used
    /// only when the module does not list `m` ([`Token::runnable`]), and it is relied on only when
    /// a profile's `add` row records that it works (`caprobe` measures what it covers,
    /// `stand_ins`). `None` means that there is no substitute.
    fn stand_in(&self, _m: &Mechanism) -> Option<Mechanism<'static>> {
        None
    }

    // ── Templates ────────────────────────────────────────────────────────────────────────

    /// Adjusts `attrs`, which is cakeys' template for the call that `req` names, into a template
    /// that this module accepts: for example, it sets a vendor attribute or removes a default
    /// that the module refuses. The security attributes ([`SECURITY`]: where the object lives,
    /// who can see it, whether it can leave, its locator, and what may change it) are checked
    /// when the hook returns. When the hook changed, added or removed one of them, the template is
    /// refused (exit 17), unless the change makes the template stricter.
    /// Every template that the verbs build for `C_GenerateKey(Pair)`, `C_CreateObject`,
    /// `C_UnwrapKey` and `C_DeriveKey` passes through this hook. The probe's generations,
    /// imports, creations and sealed round trips also call it with the same purposes, although
    /// the probe's own templates still differ in places. `C_FindObjects` search templates and the
    /// probe's measurement variations do not pass through it. Secret material (`CKA_VALUE`, or a
    /// private key's components) is never in `attrs`, because cakeys adds it afterwards. The hook
    /// runs before cakeys' own fallbacks, which then work on the result (dropping a public
    /// `CKA_PRIVATE = false` that the module refuses, naming a curve by name, and the policy
    /// defaults of `C_DeriveKey`). A module that generates only from its own template replaces
    /// the template completely instead ([`Self::generation`]). The default changes nothing.
    ///
    /// Each template is checked before anything is created. The session keys of the proof and of
    /// the commitments, which are used once the object exists, are checked by the capability
    /// check before the creation (`ops::check_import` for camigrate's imports). A plan also
    /// checks the templates without a token (`gate::check`, camigrate's `--dry-run`, and the plan
    /// of every move). It uses the same templates ([`crate::templates`]), except for a public
    /// object's value and a public key's material, which the plan has not read. So a refusal
    /// should depend on the request (`req`: the object, its spec and locator, and the purpose),
    /// and not on material. A refusal that does depend on material happens only at the run, but
    /// still before anything is created.
    ///
    /// # Errors
    ///
    /// The provider's refusal of the call, which is `Unsupported` (exit 15) for an object that the
    /// module cannot accept.
    fn template(&self, _req: &Template<'_>, _attrs: &mut Attributes) -> Result<()> {
        Ok(())
    }

    // ── Operations ───────────────────────────────────────────────────────────────────────

    /// Returns the module's own generation of `object`, as `spec` declares it under `loc`, which
    /// `binding` will prove (for private keys). The default returns `None`, which means that
    /// cakeys' own templates are used. This is the static half of [`Self::create`], and it is
    /// read before any token is opened (by the capability gate). A module that accepts only its
    /// own template (Google Cloud KMS) chooses that template here. It also refuses here, before
    /// anything is created, a key that cakeys could not identify or prove afterwards, because a
    /// key that it destroys again is not always gone (Cloud KMS keeps the label permanently).
    ///
    /// # Errors
    ///
    /// `Unsupported` (exit 15) for an object that the module cannot make as declared.
    /// `Validation` (exit 17) for a locator under which it cannot place a key.
    fn generation(
        &self,
        _object: Object<'_>,
        _spec: &SpecCfg,
        _loc: &Locator,
        _binding: Option<Binding>,
    ) -> Result<Option<Generation>> {
        Ok(None)
    }

    /// Checks whether a key may be made under `loc` on this module, whether it is generated or
    /// imported. A module that places keys into fixed slots by their locator (ykcs11's PIV
    /// slots) refuses a key that it cannot place. The check is static, so it runs before anything
    /// is created. The core code calls it, and an override never does. The static rules
    /// ([`crate::ops::static_rules`]) call it for every pair that a write puts on the token (the
    /// capability gate, `create`, and [`crate::ops::check_import`] for every import), and
    /// [`Token::create`] calls it before it calls [`Self::create`] (before this, only ykcs11's
    /// `create` override called it there). The default places a key anywhere.
    ///
    /// # Errors
    ///
    /// `Validation` (exit 17), which says why no key can be placed under the locator.
    fn placement(&self, _loc: &Locator) -> Result<()> {
        Ok(())
    }

    /// Checks whether this module removes an object of `class` under `loc` when asked. A module
    /// whose `C_DestroyObject` reports success but keeps the object refuses (exit 15), and the
    /// error says how the object can be removed (ykcs11 keeps a PIV slot's key). The check is
    /// static, so it runs before anything is destroyed and before any SO session. The core code
    /// calls it, and an override never does: `delete`'s plan calls it, and so does every destroy
    /// of the token ([`Token::destroy_handles`]). The default removes anything.
    ///
    /// # Errors
    ///
    /// `Unsupported` (exit 15), which says why the object would stay.
    fn deletion(&self, _class: cakeys_core::types::ObjectClass, _loc: &Locator) -> Result<()> {
        Ok(())
    }

    /// Creates the object of `req` on `tok`. Only [`Token::create`] can call this method. It
    /// first calls [`Self::placement`] and enters the SO session when [`Self::manages_as_so`]
    /// says that the module needs one. Then it passes a [`Checked`] request that no other crate
    /// can build, so an override can skip neither step. The default is [`Token::create_declared`],
    /// which uses the module's own template when [`Self::generation`] chooses one, and cakeys'
    /// templates otherwise.
    ///
    /// # Errors
    ///
    /// The same errors as [`Token::create_declared`], and the refusals of the override.
    fn create(&self, tok: &Token, req: &Checked<Create<'_>>) -> Result<Option<crate::token::CreateNote>> {
        tok.create_declared(req)
    }

    /// Destroys the handles of `req`, which the caller identified, on `tok`. The token's destroys
    /// call this method after [`Self::deletion`] allows them, in the SO session when
    /// [`Self::manages_as_so`] says that the module needs one, and with a [`Checked`] request. The
    /// default is [`Token::destroy_plain`], which calls `C_DestroyObject` on each handle. The
    /// count that it returns is only what the provider reports, so the objects that a delete
    /// destroyed are looked up again afterwards.
    ///
    /// # Errors
    ///
    /// The same errors as [`Token::destroy_plain`], and the refusals of the override.
    fn destroy(&self, tok: &Token, req: &Checked<Destroy<'_>>) -> Result<usize> {
        tok.destroy_plain(req)
    }

    /// Returns how plaintext keys get into this module ([`PlaintextVia`]). The default is
    /// `C_CreateObject` (as the SO when the provider manages objects as the SO). Otherwise, it is
    /// the provider's own tool, which comes together with the kind by which it is named, so that
    /// the two cannot disagree.
    fn plaintext_import(&self) -> PlaintextVia {
        PlaintextVia::CreateObject(PlaintextKind::CreateObject)
    }

    /// Returns the attestation commitment that this provider can compute (docs/DESIGN.md §3.7),
    /// if there is one: the scheme that it records, the object classes that it
    /// can attest, and the computation itself. The default is `None`, which means that this
    /// module exposes no attestation, so a spec that opts into one is refused (exit 15) before
    /// anything is created.
    fn attestation(&self) -> Option<AttestationCap> {
        None
    }

    // ── Read only by the probe ───────────────────────────────────────────────────────────

    /// Returns the keys that a module binds to one purpose when it creates them (Google Cloud
    /// KMS has one algorithm per key), each with the exact template from which it is generated.
    /// The write probe generates these keys instead of its own templates. The default is empty,
    /// for a module whose keys are general purpose.
    fn bound_keys(&self) -> Vec<BoundKey> {
        Vec::new()
    }

    /// Returns whether `cert` (DER), which was found under the probe's scratch `CKA_ID` (`id`,
    /// `tokens.<t>.probe.scratchId`) next to the probe's own certificate, is a certificate that
    /// the module keeps next to any key in a slot (for ykcs11, the device's attestation of the
    /// slot). Such a certificate says nothing about whose key is in the slot. Only the probe's
    /// certificate marks a slot as the probe's slot. A certificate that the module writes for
    /// every key that it generates is not a companion, because a real key has it too. The default
    /// recognizes no certificate.
    fn scratch_companion(&self, _id: &[u8], _cert: &[u8]) -> bool {
        false
    }
}

impl dyn Provider + '_ {
    /// Returns the standard mechanisms that [`Provider::stand_in`] covers. These are the
    /// mechanisms that cakeys runs through [`Token::runnable`], in the form in which it asks for
    /// them, for which the provider returns a substitute. `caprobe` probes them although the
    /// module does not list them.
    #[must_use]
    pub fn stand_ins(&self) -> Vec<MechanismType> {
        let asked = [
            Mechanism::EccKeyPairGen,
            Mechanism::EccEdwardsKeyPairGen,
            Mechanism::EccMontgomeryKeyPairGen,
            Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
        ];
        asked.iter().filter(|m| self.stand_in(m).is_some()).map(Mechanism::mechanism_type).collect()
    }

    /// Returns `e` with the provider's advice on `about` when `e` is an `Unsupported` refusal and
    /// the provider has advice ([`Provider::hint`]). Any other error is returned unchanged.
    #[must_use]
    pub fn hinted(&self, about: Topic, e: KmError) -> KmError {
        match (e, self.hint(about)) {
            (KmError::Unsupported(m), Some(h)) => {
                let text = format!("{m} (hint for {}: {h})", self.name());
                KmError::Unsupported(m.with_text(text))
            }
            (e, _) => e,
        }
    }

    /// Returns `template`, which is cakeys' template for `req`, as the provider adjusts it
    /// ([`Provider::template`]). The security attributes ([`SECURITY`]) must stay as cakeys
    /// built them, or be made stricter (before this check, a provider could make a sealed session
    /// key extractable, or move a key away from its locator, and no code read the template back).
    ///
    /// # Errors
    ///
    /// The provider's refusal. `Validation` (exit 17) when the provider changed, added or removed
    /// a security attribute in a way that does not make it stricter.
    pub fn adjusted(&self, req: &Template<'_>, template: Vec<Attribute>) -> Result<Vec<Attribute>> {
        let built = template.clone();
        let mut attrs = Attributes(template);
        self.template(req, &mut attrs)?;
        for (t, name, tightened) in SECURITY {
            let (before, after) = (built.iter().find(|a| a.attribute_type() == t), attrs.get(t));
            if before == after || tightened.is_some_and(|(made, v)| after == Some(&made(v))) {
                continue;
            }
            let show = |a: Option<&Attribute>| a.map_or_else(|| "absent".to_owned(), |a| format!("{a:?}"));
            return Err(KmError::Validation(
                format!(
                    "provider '{}' changed {name} in cakeys' template for {}, from {} to {}: a provider adjusts \
                     no security attribute but to tighten it",
                    self.name(),
                    req.purpose(),
                    show(before),
                    show(after)
                )
                .into(),
            ));
        }
        Ok(attrs.0)
    }

    /// Returns the session template `t` as the provider adjusts it (`adjusted`). The provider is
    /// asked about the session key for which the template was built, so that the two cannot
    /// disagree.
    ///
    /// # Errors
    ///
    /// The same errors as `adjusted`.
    pub fn adjusted_session(&self, t: crate::templates::SessionTemplate) -> Result<Vec<Attribute>> {
        self.adjusted(&Template::Session(t.key()), t.into())
    }
}

/// The value that makes a security attribute stricter ([`SECURITY`]), as the attribute's
/// constructor and the value. `None` when no change makes it stricter.
pub type Tightening = Option<(fn(bool) -> Attribute, bool)>;

/// The attributes that a provider's template hook may not change ([`Provider::template`]), each
/// with the value that makes it stricter, when such a value exists: a restriction set to true,
/// or a permission set to false. The other attributes (where the object lives, its locator, and
/// what may change, copy or destroy it) must stay as they were built.
pub const SECURITY: [(AttributeType, &str, Tightening); 11] = [
    (AttributeType::Token, "CKA_TOKEN", None),
    (AttributeType::Private, "CKA_PRIVATE", Some((Attribute::Private, true))),
    (AttributeType::Sensitive, "CKA_SENSITIVE", Some((Attribute::Sensitive, true))),
    (AttributeType::Extractable, "CKA_EXTRACTABLE", Some((Attribute::Extractable, false))),
    (AttributeType::WrapWithTrusted, "CKA_WRAP_WITH_TRUSTED", Some((Attribute::WrapWithTrusted, true))),
    (AttributeType::Trusted, "CKA_TRUSTED", Some((Attribute::Trusted, false))),
    (AttributeType::Id, "CKA_ID", None),
    (AttributeType::Label, "CKA_LABEL", None),
    (AttributeType::Modifiable, "CKA_MODIFIABLE", None),
    (AttributeType::Copyable, "CKA_COPYABLE", None),
    (AttributeType::Destroyable, "CKA_DESTROYABLE", None),
];

/// Plain PKCS#11, which is used when no registered provider recognizes the module.
pub struct Generic;

impl Provider for Generic {
    fn name(&self) -> &'static str {
        "generic"
    }

    fn matches(&self, _: &ModuleInfo) -> bool {
        true
    }
}

/// A provider for a module that needs no code of its own (docs/CAPROBE.md: no Rust code for a
/// module without fix-ups). It is recognized by the `[match] manufacturer` of its module
/// profiles, it is named by their family, and every hook has the default behavior. `softhsm` and
/// `kryoptic` are such providers (aws-cloudhsm has a crate of its own).
///
/// The profiles change one hook: `read-write-reads` makes every session read-write.
pub struct Data {
    family: &'static str,
    read_write_reads: bool,
}

impl Data {
    /// Returns the data provider of `family`, with the session policy its profiles declare.
    ///
    /// # Errors
    ///
    /// `Validation` when the family's profiles disagree on `read-write-reads`.
    pub(crate) fn of(set: &cakeys_profile::Set, family: &'static str) -> Result<Data> {
        let read_write_reads = set.family_read_write_reads(family).map_err(|e| KmError::Validation(e.into()))?;
        Ok(Data { family, read_write_reads })
    }
}

impl Provider for Data {
    fn name(&self) -> &'static str {
        self.family
    }

    fn session_mode(&self, access: Access, write_protected: bool) -> SessionMode {
        if self.read_write_reads { SessionMode::ReadWrite } else { Generic.session_mode(access, write_protected) }
    }

    /// This method is never called, because the registry detects data providers from the
    /// profiles and not one at a time.
    fn matches(&self, _: &ModuleInfo) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cakeys_core::plan::Target;

    /// A provider reads cakeys' template in order, and the template keeps one attribute of each
    /// type, so `set` replaces an attribute in place.
    #[test]
    fn attributes_hold_one_of_each_type() {
        struct Vendor;
        impl Provider for Vendor {
            fn name(&self) -> &'static str {
                "vendor"
            }
            fn matches(&self, _: &ModuleInfo) -> bool {
                false
            }
            // No security attribute ([`SECURITY`]) is changed: a vendor's own attribute, a use and
            // a subject.
            fn template(&self, _: &Template<'_>, attrs: &mut Attributes) -> Result<()> {
                let built: Vec<_> = attrs.iter().cloned().collect();
                assert_eq!(built, [Attribute::Token(false), Attribute::Wrap(true), Attribute::Unwrap(true)]);
                attrs.set(Attribute::Wrap(false));
                attrs.set(Attribute::Subject(b"v".to_vec()));
                assert_eq!(attrs.remove(AttributeType::Unwrap), Some(Attribute::Unwrap(true)));
                assert_eq!(attrs.remove(AttributeType::Unwrap), None);
                assert_eq!(attrs.get(AttributeType::Wrap), Some(&Attribute::Wrap(false)));
                Ok(())
            }
        }
        let p: &dyn Provider = &Vendor;
        let t = vec![Attribute::Token(false), Attribute::Wrap(true), Attribute::Unwrap(true)];
        let req = Template::Session(SessionKey::RebindKek);
        assert_eq!(
            p.adjusted(&req, t.clone()).unwrap(),
            [Attribute::Token(false), Attribute::Wrap(false), Attribute::Subject(b"v".to_vec())]
        );
        let generic: &dyn Provider = &Generic;
        assert_eq!(generic.adjusted(&req, t.clone()).unwrap(), t, "the default changes nothing");
    }

    /// A provider that sets `0` on every template that it is asked about.
    struct Sets(Attribute);

    impl Provider for Sets {
        fn name(&self) -> &'static str {
            "sets"
        }
        fn matches(&self, _: &ModuleInfo) -> bool {
            false
        }
        fn template(&self, _: &Template<'_>, attrs: &mut Attributes) -> Result<()> {
            attrs.set(self.0.clone());
            Ok(())
        }
    }

    /// A provider that removes `0` from every template that it is asked about.
    struct Removes(AttributeType);

    impl Provider for Removes {
        fn name(&self) -> &'static str {
            "removes"
        }
        fn matches(&self, _: &ModuleInfo) -> bool {
            false
        }
        fn template(&self, _: &Template<'_>, attrs: &mut Attributes) -> Result<()> {
            attrs.remove(self.0);
            Ok(())
        }
    }

    /// Returns every session template that cakeys builds (`templates::session`).
    fn session_keys() -> [SessionKey; 10] {
        let proof = |sealed| SessionKey::ProofSecret { binding: Binding::PopEcdh, sealed };
        [
            proof(true),
            proof(false),
            SessionKey::RebindKek,
            SessionKey::RebindCopy,
            SessionKey::KwInput,
            SessionKey::KdfOutput,
            SessionKey::HostKek,
            SessionKey::TransportKey,
            SessionKey::ExportKek,
            SessionKey::ImportKek,
        ]
    }

    /// Tests what a provider's template hook may do. On every session template, a security
    /// attribute that is set to a value that it does not have, or that is removed, is refused
    /// (exit 17) with its name, unless the change makes it stricter (a restriction set to true, or
    /// a permission set to false). The provider may change any other attribute. Each template
    /// keeps the security attributes with which it was built.
    #[test]
    fn a_provider_changes_no_security_attribute_but_to_tighten_it() {
        // The design's list is written out here, so that the test does not read the table that
        // it checks.
        let names = [
            (AttributeType::Token, "CKA_TOKEN"),
            (AttributeType::Private, "CKA_PRIVATE"),
            (AttributeType::Sensitive, "CKA_SENSITIVE"),
            (AttributeType::Extractable, "CKA_EXTRACTABLE"),
            (AttributeType::WrapWithTrusted, "CKA_WRAP_WITH_TRUSTED"),
            (AttributeType::Trusted, "CKA_TRUSTED"),
            (AttributeType::Id, "CKA_ID"),
            (AttributeType::Label, "CKA_LABEL"),
            (AttributeType::Modifiable, "CKA_MODIFIABLE"),
            (AttributeType::Copyable, "CKA_COPYABLE"),
            (AttributeType::Destroyable, "CKA_DESTROYABLE"),
        ];
        let name = |t: AttributeType| names.iter().find(|n| n.0 == t).map(|n| n.1);
        let loosened = [
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Sensitive(false),
            Attribute::Extractable(true),
            Attribute::WrapWithTrusted(false),
            Attribute::Trusted(true),
            Attribute::Id(b"x".to_vec()),
            Attribute::Label(b"x".to_vec()),
            Attribute::Modifiable(true),
            Attribute::Copyable(true),
            Attribute::Destroyable(false),
        ];
        let tightened = [
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::WrapWithTrusted(true),
            Attribute::Trusted(false),
        ];
        for key in session_keys() {
            let t: Vec<Attribute> = crate::templates::session(key).into();
            let req = Template::Session(key);
            let adjusted = |p: &dyn Provider| p.adjusted(&req, t.clone());
            for a in &loosened {
                let got = adjusted(&Sets(a.clone()));
                if t.contains(a) {
                    assert_eq!(got.unwrap(), t, "{key:?}: {a:?} is what it was built with");
                } else {
                    let e = got.unwrap_err();
                    assert_eq!(e.exit_code(), 17, "{key:?}: {a:?}: {e}");
                    assert!(e.to_string().contains(name(a.attribute_type()).unwrap()), "{e}");
                }
            }
            for a in &tightened {
                assert!(adjusted(&Sets(a.clone())).is_ok(), "{key:?}: tightening {a:?}");
            }
            for present in t.iter().map(Attribute::attribute_type) {
                let security = name(present).is_some();
                assert_eq!(adjusted(&Removes(present)).is_err(), security, "{key:?}: removing {present:?}");
            }
            assert!(adjusted(&Sets(Attribute::Subject(b"s".to_vec()))).is_ok(), "{key:?}: not a security attribute");
        }
    }

    /// The refusal of a changed security attribute names the template it was refused in: which
    /// half of which key, under which locator.
    #[test]
    fn a_refused_template_is_named_by_its_key_and_locator() {
        let cfg = cakeys_core::testing::config(
            "[tokens.t]\ntokenLabel = \"t\"\n\n\
             [objects.k]\nclass = \"CKO_PRIVATE_KEY\"\nkeyType = \"CKK_EC\"\ncurve = \"secp256r1\"\n\n\
             [specs.s]\nobject = \"k\"\nattributes = { CKA_SIGN = true }\n\
             tokens.t = { locator = { CKA_LABEL = \"the-key\" }, origin = \"create\" }\n",
        );
        let t = Target::new(&cfg, "s", "t").unwrap();
        let on = Declared::from(&t);
        let built = crate::templates::generation_key(on, vec![]).unwrap();
        let sets: &dyn Provider = &Sets(Attribute::Token(false));
        let e = sets.adjusted(&Template::Generate(on, Half::Key), built).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("the-key"), "{text}");
    }
}
