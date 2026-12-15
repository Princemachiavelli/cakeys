//! Context, template, and result types passed across [`super::Provider`] hooks.

#[cfg(doc)]
use super::Provider;
use crate::chain_time::ChainTime;
use cakeys_core::config::{Binding, Locator, Object, ObjectCfg, SpecCfg, TokenCfg};
use cakeys_core::id::Scheme;
use cakeys_core::plan::Target;
use cakeys_core::types::ObjectClass;
use cakeys_core::{KmError, Result};
pub use cakeys_profile::PlaintextKind;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, ObjectHandle};
use cryptoki::session::Session;

/// A key that is bound to one purpose when it is created ([`Provider::bound_keys`]).
pub struct BoundKey {
    /// The module's name for the binding (a Cloud KMS algorithm), for use in notes.
    pub name: String,
    /// The `CKA_LABEL`, which is also part of `template`.
    pub label: String,
    /// The PKCS#11 key type that the generation makes: `CKK_EC`, `CKK_RSA`, `CKK_AES`, and so on.
    pub kind: cakeys_profile::KeyKind,
    /// The key's curve name, or its size (in bits for RSA, as [`cakeys_profile::On::parse`]
    /// reads it).
    pub on: cakeys_profile::On,
    /// The generation mechanism, which takes no parameters.
    pub keygen: MechanismType,
    /// The complete template of the private or secret key. No public template is passed.
    pub template: Vec<Attribute>,
    /// The mechanisms that a key with this binding serves. No other mechanism is tried on it.
    pub mechanisms: Vec<MechanismType>,
}

/// A key that the module generates from its own template ([`Provider::generation`]). The module
/// runs `keygen`, which takes no parameters, with `template` alone, which is the template of the
/// private or secret key. A key pair passes no public template.
pub struct Generation {
    /// The generation mechanism, which takes no parameters.
    pub keygen: MechanismType,
    /// The complete template of the private or secret key.
    pub template: Vec<Attribute>,
}

/// Returns the parameterless generation mechanism that `keygen` names, and whether it makes a
/// key pair. A generation that the module chooses ([`Generation`], [`BoundKey`]) runs this
/// mechanism. Returns `None` for any other name.
#[must_use]
pub fn keygen_mechanism(keygen: MechanismType) -> Option<(Mechanism<'static>, bool)> {
    Some(match keygen {
        MechanismType::ECC_KEY_PAIR_GEN => (Mechanism::EccKeyPairGen, true),
        MechanismType::RSA_PKCS_KEY_PAIR_GEN => (Mechanism::RsaPkcsKeyPairGen, true),
        MechanismType::AES_KEY_GEN => (Mechanism::AesKeyGen, false),
        MechanismType::GENERIC_SECRET_KEY_GEN => (Mechanism::GenericSecretKeyGen, false),
        _ => return None,
    })
}

/// The subject of an `Unsupported` refusal ([`Provider::hint`], `Token::unsupported_for`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    /// The generation of a key on the token.
    Generate,
    /// The creation of an object from a value (`C_CreateObject`): an import, a copy, or a public
    /// object.
    Create,
    /// A mechanism that the operation needs and that the token does not offer or refuses.
    Mechanism,
}

/// The purpose of a template that cakeys builds ([`Provider::template`]).
pub enum Template<'a> {
    /// A key that is generated from cakeys' templates (`create`): one `half` of `on`.
    Generate(Declared<'a>, Half),
    /// A key that is imported (by camigrate, and by the probe's `import.*` rows): created from
    /// plaintext, or unwrapped from a bundle. For the unwrap, the attributes that the module's
    /// profile refuses in an unwrap template (`unwrap.refuse`) are already left out.
    Import(Declared<'a>, Via),
    /// The public key object that is made next to an imported private key, from its public
    /// key.
    PublicHalf(Declared<'a>),
    /// A certificate, a data object or a public key object that is created from its value.
    Object(Declared<'a>),
    /// The trusted copy of a transport key, which is made as the SO (`camigrate transport
    /// --trust-on`).
    TrustedCopy,
    /// A session object that cakeys makes for one step and destroys after that step.
    Session(SessionKey),
}

impl Template<'_> {
    /// Returns the purpose of the template, in the form in which a refusal names it.
    #[must_use]
    pub fn purpose(&self) -> String {
        match self {
            Template::Generate(on, half) => format!("generating {half:?} under {}", on.locator),
            Template::Import(on, via) => format!("importing ({via:?}) under {}", on.locator),
            Template::PublicHalf(on) => format!("the public half under {}", on.locator),
            Template::Object(on) => format!("the object under {}", on.locator),
            Template::TrustedCopy => "a transport key's trusted copy".to_owned(),
            Template::Session(key) => format!("the session key {key:?}"),
        }
    }
}

/// The object that a template makes: `object`, as `spec` declares it, under `locator`.
#[derive(Clone, Copy)]
pub struct Declared<'a> {
    /// The object, parsed.
    pub object: Object<'a>,
    /// The spec by which the object is made (the probe's own spec, for its scratch objects).
    pub spec: &'a SpecCfg,
    /// Where it goes on the token.
    pub locator: &'a Locator,
}

impl<'a> From<&Target<'a>> for Declared<'a> {
    fn from(t: &Target<'a>) -> Self {
        Declared { object: t.object, spec: t.spec, locator: &t.on_token.locator }
    }
}

/// The template of a generation that is meant ([`Template::Generate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Half {
    /// A key pair's public template.
    Public,
    /// The key itself: a key pair's private template, or a secret key's template.
    Key,
}

/// How a key is imported ([`Template::Import`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// `C_CreateObject` from the host's plaintext (`host`).
    CreateObject,
    /// `C_UnwrapKey` from a bundle or a transport (`sealed`).
    Unwrap,
}

/// A session object that cakeys makes for one step ([`Template::Session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKey {
    /// The secret that a proof of possession unwraps (`pop-unwrap`) or derives (`pop-ecdh`) and
    /// computes a MAC with, when `sealed` is true. When `sealed` is false, it is the readable
    /// secret that a `pop-ecdh` derives when the module refuses the sealed one.
    ProofSecret {
        /// The proof that uses the secret.
        binding: Binding,
        /// When true, the secret is sensitive and not extractable. Otherwise, it is readable.
        sealed: bool,
    },
    /// The AES key of wrap-rebind, which wraps the key under commitment to make its copy.
    RebindKek,
    /// The wrap-rebind copy of the key under commitment, which is unwrapped with the uses that
    /// its commitments need.
    RebindCopy,
    /// The `kw` commitment's fixed key, which the key under commitment wraps.
    KwInput,
    /// The `kdf-hkdf` commitment's key, which the token derives from the key under commitment and
    /// computes the MAC with: sealed.
    KdfOutput,
    /// The AES key that the host draws and creates on the token to take a key out (`host`
    /// export).
    HostKek,
    /// The transport public key of a sealed export, which is loaded on the source.
    TransportKey,
    /// The AES key of a sealed export, which is generated on the source and wrapped to the
    /// transport key.
    ExportKek,
    /// The AES key of a sealed import, which is unwrapped on the target with the transport key.
    ImportKek,
}

/// A template that a provider adjusts ([`Provider::template`]). It holds at most one attribute
/// of each type, as PKCS#11 requires of a template.
pub struct Attributes(pub(super) Vec<Attribute>);

impl Attributes {
    /// Returns the attribute of type `t`, if the template has one.
    #[must_use]
    pub fn get(&self, t: AttributeType) -> Option<&Attribute> {
        self.0.iter().find(|a| a.attribute_type() == t)
    }

    /// Sets `a`, and replaces the template's attribute of the same type when there is one.
    pub fn set(&mut self, a: Attribute) {
        match self.0.iter_mut().find(|b| b.attribute_type() == a.attribute_type()) {
            Some(b) => *b = a,
            None => self.0.push(a),
        }
    }

    /// Removes the attribute of type `t` and returns it.
    pub fn remove(&mut self, t: AttributeType) -> Option<Attribute> {
        let i = self.0.iter().position(|a| a.attribute_type() == t)?;
        Some(self.0.remove(i))
    }

    /// Returns the template's attributes, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Attribute> {
        self.0.iter()
    }
}

/// A request that the token checked before it calls the provider ([`Provider::create`],
/// [`Provider::destroy`]). Only this crate makes one, after the rules that the core code checks
/// first (where a key may go), and inside the session in which the module writes. So an override
/// that receives a `Checked` request was called through those steps. It dereferences to the
/// request that it holds.
pub struct Checked<T>(pub(super) T);

impl<T> Checked<T> {
    /// The request `req`, after the token has checked it.
    pub(crate) fn new(req: T) -> Checked<T> {
        Checked(req)
    }
}

impl<T> std::ops::Deref for Checked<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// What [`Provider::create`] makes: `object`, as `spec` declares it, under `locator`, which
/// `binding` will prove (for private keys).
pub struct Create<'a> {
    /// The object, parsed.
    pub object: Object<'a>,
    /// The spec by which the object is created.
    pub spec: &'a SpecCfg,
    /// Where it goes on the token.
    pub locator: &'a Locator,
    /// How a private key will be proven. A template that the module chooses must allow this
    /// proof.
    pub binding: Option<Binding>,
}

/// What [`Provider::destroy`] removes: exactly `handles`, as objects of the type `object` under
/// `locator`.
pub struct Destroy<'a> {
    /// The objects' type.
    pub object: &'a ObjectCfg,
    /// Where the objects are on the token.
    pub locator: &'a Locator,
    /// The objects that the caller identified. The list is never empty.
    pub handles: &'a [ObjectHandle],
}

/// What a provider can attest (docs/DESIGN.md §3.7), and how, as [`Provider::attestation`]
/// returns it.
#[derive(Debug, Clone, Copy)]
pub struct AttestationCap {
    /// The scheme that the commitment records. It is an attestation scheme
    /// (`Scheme::is_attestation`), and its kind in the lock record is
    /// `Scheme::attestation_kind`.
    pub scheme: Scheme,
    /// The object classes that the attestation covers.
    pub classes: &'static [ObjectClass],
    /// Whether the attestation covers a key that was imported onto the device, and not only a
    /// key that the device made. This is false for PIV, whose attestation covers only keys that
    /// were generated on the `YubiKey`. An import that such an attestation cannot cover is refused
    /// (exit 15) before the key is written, because the device may keep the key.
    pub imported: bool,
    /// Computes the attestation commitment for `ctx.key` on its token: the canonical scheme
    /// digest and the anchor against which it was verified. It is called only when the spec
    /// opted in and `classes` covers the key. A missing attestation is an error that names the
    /// reason (an imported key, or a session that could not attest), and it never passes. The
    /// error is `Unavailable` when the token has no attestation to give, and `Conflict` (exit 13)
    /// when the attestation names other material than `ctx.spki`.
    pub attest: fn(&AttestCtx<'_>) -> Result<Attested>,
}

/// How plaintext keys get into a module ([`Provider::plaintext_import`]). Each way comes with the
/// kind by which a profile's `plaintext-import` and an `import.*` row's `via` name it.
#[derive(Debug, Clone, Copy)]
pub enum PlaintextVia {
    /// `C_CreateObject` with the key's attributes: `create-object`, or `piv-import` (ykcs11, as
    /// the SO into a PIV slot).
    CreateObject(PlaintextKind),
    /// The provider's own tool, outside PKCS#11 (docs/CAMIGRATE.md `tpm2-ptool`: tpm2-pkcs11
    /// creates keys from values only through `tpm2_ptool import`). `ctx.key` is a private key's
    /// PKCS#8 `PrivateKeyInfo` or a secret key's value. The caller opens the token again
    /// afterwards to see the key. The tool returns `Unsupported` for a key type that it cannot
    /// accept, and otherwise whatever error the tool reports.
    Tool(PlaintextKind, fn(&ImportCtx<'_>) -> Result<()>),
}

impl PlaintextVia {
    /// Returns the kind by which this way is named.
    #[must_use]
    pub fn kind(self) -> PlaintextKind {
        match self {
            PlaintextVia::CreateObject(k) | PlaintextVia::Tool(k, _) => k,
        }
    }
}

/// What a [`PlaintextVia::Tool`] receives: the token as keys.toml describes it, the key's type
/// and locator, and the plaintext. It must never implement `Debug`, because `Debug` would print
/// the key and the PIN.
pub struct ImportCtx<'a> {
    /// The token, as keys.toml describes it.
    pub cfg: &'a TokenCfg,
    /// The token's name in keys.toml.
    pub token_name: &'a str,
    /// The user PIN, when the token has one.
    pub pin: Option<&'a str>,
    /// The key's type.
    pub object: &'a ObjectCfg,
    /// Where the key goes on the token.
    pub locator: &'a Locator,
    /// The plaintext key, as the source handed it over (PKCS#8 for a private key).
    pub key: &'a [u8],
}

/// Everything that an attestation may need beyond the PKCS#11 module. That is the session (to
/// find the certificate objects that a module exposes), the configuration (the TCTI and the store
/// of the native TPM path), the PIN (with which the TPM path unseals the token's wrapping key),
/// and the material SPKI that the attestation must name (`None` exactly for secret keys, which
/// have no SPKI).
///
/// `provision` is true only under `lock`. A provider that keeps device state with which it
/// attests (the TPM Attestation Key) may create that state then, and never on a read (`resolve`,
/// `check`).
pub struct AttestCtx<'a> {
    /// An open session on the token, for the objects that the module exposes (attestation
    /// certificates).
    pub session: &'a Session,
    /// The token, as keys.toml describes it (the TCTI and the store of the native TPM path).
    pub cfg: &'a TokenCfg,
    /// The module's version, as `C_GetInfo` reports it ("1.10").
    pub module_version: &'a str,
    /// Returns whether the module has a mechanism (whether `C_GetMechanismInfo` answers). A
    /// provider uses it to find the vendor mechanisms of its module (tpm2-pkcs11's
    /// `CKM_TPM2_*`). cryptoki 0.12.1 leaves these mechanisms out of the list that
    /// `C_GetMechanismList` returns, because it has no name for them. cryptoki's main branch
    /// keeps them (6cc2278), and this function works with either version.
    pub has_mechanism: &'a dyn Fn(MechanismType) -> bool,
    /// The token's name in keys.toml.
    pub token_name: &'a str,
    /// The key to attest.
    pub key: ObjectHandle,
    /// The key's type.
    pub object: &'a ObjectCfg,
    /// The material SPKI that the attestation must name. It is `None` exactly for secret keys.
    pub spki: Option<&'a [u8]>,
    /// The commitments of the key that this run computed through PKCS#11. For a secret key, the
    /// attestation must be bound to these commitments instead of an SPKI, because the device
    /// computes one of them with the object that it attests. The list is empty for any other
    /// class.
    pub commitments: &'a [Commitment],
    /// The user PIN, when the token has one (the TPM path unseals the token's wrapping key with
    /// it).
    pub pin: Option<&'a str>,
    /// True only under `lock`. Then the provider may create the device state with which it
    /// attests (the TPM Attestation Key). It never does so on a read.
    pub provision: bool,
    /// The time at which the attestation's certificates must be valid, and whether a fault in
    /// their dates refuses the attestation.
    pub chain_time: ChainTime,
}

/// One commitment of the key under attestation that the run computed
/// ([`AttestCtx::commitments`]): the input on which the token operated and the ID of its output,
/// as the lock records them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    /// The kind of commitment.
    pub commit: cakeys_core::id::Commit,
    /// The bytes on which the token operated (`Commit::input`, with the run's commitment label).
    pub input: Vec<u8>,
    /// The commitment's ID, which is the SRI digest of the token's output.
    pub id: cakeys_core::id::Sri,
}

impl AttestCtx<'_> {
    /// Returns the material SPKI, which is required for asymmetric classes. An attestation that
    /// could not be cross-checked against the key that `rfc7093m4` names would be provenance for
    /// unknown material.
    ///
    /// # Errors
    ///
    /// `Unsupported` when an asymmetric class has no SPKI to check against.
    pub fn required_spki(&self) -> Result<Option<&[u8]>> {
        match (self.object.class, self.spki) {
            (c, None) if c.is_asymmetric() => Err(KmError::Unsupported(
                format!("attesting a {} needs its material SPKI to cross-check against", self.object.class).into(),
            )),
            (_, spki) => Ok(spki),
        }
    }
}

/// A computed attestation commitment (docs/DESIGN.md §3.7): the scheme digest and the anchor
/// against which the attestation was verified. The lock records it as the realisation's
/// `attestation = { kind, root, id }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The attestation scheme.
    pub scheme: Scheme,
    /// The per-device attestation ID.
    pub id: cakeys_core::id::Sri,
    /// The SRI digest of the anchor against which the attestation was verified.
    pub root: cakeys_core::id::Sri,
    /// The reason why the chain would fail `check` although it was verified: its dates, under
    /// [`ChainTime::Warn`].
    pub warning: Option<String>,
    /// What the attestation does not establish although it was verified. Every run that computes
    /// the attestation prints it. An example is tpm2-pkcs11's `akLabel` signer, whose public area
    /// only the module reports.
    pub caveat: Option<String>,
}
