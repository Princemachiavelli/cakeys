//! The specs: how an object is realised on a token (`[specs.<name>]`), and the attributes,
//! origins and locators that a spec contains (docs/CONFIG.md).

use super::{BTreeMap, BTreeSet, Binding, Deserialize, Serialize};
use crate::known::{Known, Permission, Restriction, Why};

/// A spec's settings for camigrate (`[specs.<s>.migrate]`, docs/CAMIGRATE.md).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SpecMigrateCfg {
    /// The object never leaves the tokens on which this spec realises it. `camigrate` refuses to
    /// export or migrate it from those tokens (15), and an export or migrate without object names
    /// leaves it out without the warning that a key that cannot move gets. A token's transport
    /// key (`transportWith`) is kept on its tokens in the same way without this setting.
    #[serde(default)]
    pub no_export: bool,
}

/// A spec (`[specs.<name>]`): the policy with which one object is realised, and the tokens on
/// which it is realised.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecCfg {
    /// The object (`[objects.<name>]`) that this spec realises.
    pub object: String,
    /// The policy attributes of the object (`CKA_SIGN = true`, `CKA_ALLOWED_MECHANISMS = [...]`).
    /// They are part of the spec digest.
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
    /// The policy attributes of a private key's public key object (`CKA_VERIFY = true`, ...).
    /// They are set when the key is generated, and they are checked on the public object. They
    /// are part of the spec digest only when they are present.
    #[serde(default, rename = "publicAttributes")]
    pub public_attributes: BTreeMap<String, AttrValue>,
    /// The settings that only camigrate reads (`[specs.<s>.migrate]`). They are not part of the
    /// spec digest.
    #[serde(default)]
    pub migrate: SpecMigrateCfg,
    /// The tokens on which this spec realises the object, by token name.
    pub tokens: BTreeMap<String, SpecTokenCfg>,
}

impl SpecCfg {
    /// Returns a declared boolean attribute, where `None` means "not declared" (for a usage, or
    /// for a declaration to check). Code asks about a security attribute through
    /// [`Self::restricted`] and [`Self::permitted`], which decide how an undeclared attribute
    /// counts.
    #[must_use]
    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.attributes.get(name) {
            Some(AttrValue::Bool(b)) => Some(*b),
            _ => None,
        }
    }

    /// Returns a declared boolean attribute, or the fact that it is not declared.
    pub fn known(&self, name: &str) -> Known<bool> {
        Known::or(self.flag(name), Why::Undeclared)
    }

    /// Returns whether the spec leaves the restriction `r` in force. It does unless it declares
    /// the attribute `false`.
    #[must_use]
    pub fn restricted(&self, r: Restriction) -> bool {
        self.known(r.attr()).restricts()
    }

    /// Returns whether the spec grants the permission `p`. It does only if it declares the
    /// attribute `true`.
    #[must_use]
    pub fn permitted(&self, p: Permission) -> bool {
        self.known(p.attr()).permits()
    }

    /// Returns the declared `CKA_ALLOWED_MECHANISMS`, if any: the mechanisms that the key may be
    /// used with.
    #[must_use]
    pub fn allowed_mechanisms(&self) -> Option<&[String]> {
        match self.attributes.get(crate::attrs::ALLOWED_MECHANISMS) {
            Some(AttrValue::Mechanisms(m)) => Some(m),
            _ => None,
        }
    }
}

/// A policy attribute value: a boolean, or a set of `CKM_*` names (`CKA_ALLOWED_MECHANISMS`). The
/// set is kept sorted and without duplicates, so that the order in keys.toml never changes a
/// digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum AttrValue {
    /// A boolean attribute (`CKA_SIGN = true`).
    Bool(bool),
    /// A mechanism set (`CKA_ALLOWED_MECHANISMS`), sorted and without duplicates.
    Mechanisms(Vec<String>),
}

impl AttrValue {
    /// Returns a mechanism set from `names` in any order, sorted and with duplicates removed.
    pub fn mechanisms(names: impl IntoIterator<Item = String>) -> AttrValue {
        let set: BTreeSet<String> = names.into_iter().collect();
        AttrValue::Mechanisms(set.into_iter().collect())
    }
}

/// One token of a spec (`[specs.<s>.tokens.<t>]`): where the object is found on that token, and
/// how the token holds it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SpecTokenCfg {
    /// The `CKA_LABEL` and `CKA_ID` with which the object is found on this token.
    pub locator: Locator,
    /// How the object gets onto this token ([`KeyOrigin`]). It is required for a private or
    /// secret key (except a `publicOnly` adoption). Any other object is adopted unless it says
    /// `import` or `file`. Read it with [`Self::key_origin`].
    #[serde(default)]
    pub origin: Option<KeyOrigin>,
    /// Adopts a private key through its public key object only, so that no login is needed (for
    /// example, to avoid using PIV PIN retries). The identity is fully verified, but the presence
    /// and the policy of the private half are not. So this is an explicit opt-in for each token,
    /// and the lock records it.
    #[serde(default)]
    pub public_only: bool,
    /// `"token-asserted"`: do not prove possession of the private key. It is for keys that cannot
    /// sign anything that the host can verify. The lock records it, and `publicOnly` implies it.
    #[serde(default)]
    pub binding: Option<Binding>,
    /// Opts in to the attestation commitment (docs/DESIGN.md §3.7). The run computes the provider's
    /// attestation scheme for this key on this token (a `YubiKey` PIV attestation that is verified
    /// to the pinned Yubico root, or a native `TPM2_Certify` for tpm2-pkcs11) and requires it from
    /// then on. A realisation that no longer computes it is a scheme downgrade (exit 14). The
    /// attestation ID never replaces the portable ID. It is recorded only next to `rfc7093m4` (for
    /// keys) or a commitment scheme (for secret keys), because the portable ID is what verifies the
    /// same material when it is copied to another token, where no attestation can exist.
    #[serde(default)]
    pub attestation: bool,
}

impl SpecTokenCfg {
    /// Returns the object's origin on this token: the origin that keys.toml states, or otherwise
    /// `adopt`. The load allows the origin to be left out for every object except a private or
    /// secret key that is not a `publicOnly` adoption.
    #[must_use]
    pub fn key_origin(&self) -> KeyOrigin {
        self.origin.unwrap_or(KeyOrigin::Adopt)
    }
}

/// How an object gets onto a token (`tokens.<t>.origin`, docs/CONFIG.md): which verb, if any,
/// puts it there. It is not part of the spec digest, because, like the locator, it describes
/// where the object is and not what the object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyOrigin {
    /// `cakeys create` generates the object on this token. At most one pair of each object has
    /// this origin, and that pair decides where the material is created and with which policy.
    Create,
    /// camigrate brings the material to this token from another token. It is never generated on
    /// this token.
    Import,
    /// The object is already on this token, put there by a tool that cakeys does not run. No
    /// cakeys command writes it.
    Adopt,
    /// camigrate brings the object to this token from the file that the object's `migrate.file`
    /// names, where the material is created (docs/FILE.md). Several pairs may have this origin,
    /// and they all read that one file.
    File,
}

impl KeyOrigin {
    /// Returns the name that keys.toml uses.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            KeyOrigin::Create => "create",
            KeyOrigin::Import => "import",
            KeyOrigin::Adopt => "adopt",
            KeyOrigin::File => "file",
        }
    }
}

/// A `CKA_ID`: bytes, which keys.toml and the lock write as hex. Hex in upper or lower case reads,
/// and the lock writes lower case, so `0A` and `0a` name one object. An empty `CKA_ID` is the ID
/// of a real object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CkaId(Vec<u8>);

impl CkaId {
    /// Returns the `CKA_ID` of the bytes `id`.
    #[must_use]
    pub fn new(id: Vec<u8>) -> CkaId {
        CkaId(id)
    }

    /// The bytes of the `CKA_ID`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::str::FromStr for CkaId {
    type Err = String;

    /// Reads a `CKA_ID` from its hex, and refuses text that is not the hex of whole bytes.
    fn from_str(s: &str) -> std::result::Result<CkaId, String> {
        crate::hex::decode(s).map(CkaId).ok_or_else(|| format!("CKA_ID '{s}' is not hex"))
    }
}

/// Formats the `CKA_ID` as lower-case hex.
impl std::fmt::Display for CkaId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::hex::encode(&self.0))
    }
}

impl Serialize for CkaId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CkaId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<CkaId, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// The values, chosen by the user, that name the object on one token: its `CKA_LABEL`, its
/// `CKA_ID`, or both. keys.toml and the lock write it as `{ CKA_LABEL = "k", CKA_ID = "01" }`,
/// and a locator with neither does not read. On a file token (`directory`, docs/FILE.md "File
/// tokens") it names the object's file instead, `{ fromFile = "web.pem" }`, and never a label or an
/// ID. It is not part of the spec digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "LocatorFields", into = "LocatorFields")]
pub enum Locator {
    /// The object's `CKA_LABEL`.
    Label(String),
    /// The object's `CKA_ID`.
    Id(CkaId),
    /// Both.
    Both {
        /// The object's `CKA_LABEL`.
        label: String,
        /// The object's `CKA_ID`.
        id: CkaId,
    },
    /// The object's file on a file token, relative to the token's `directory`.
    File(String),
}

impl Locator {
    /// The object's `CKA_LABEL`, if the locator names one.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        match self {
            Locator::Label(label) | Locator::Both { label, .. } => Some(label),
            Locator::Id(_) | Locator::File(_) => None,
        }
    }

    /// The object's `CKA_ID`, if the locator names one.
    #[must_use]
    pub fn id(&self) -> Option<&CkaId> {
        match self {
            Locator::Id(id) | Locator::Both { id, .. } => Some(id),
            Locator::Label(_) | Locator::File(_) => None,
        }
    }

    /// The object's file, relative to its file token's `directory`, if the locator names one.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Locator::File(file) => Some(file),
            _ => None,
        }
    }
}

/// A locator as keys.toml and the lock write it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocatorFields {
    #[serde(rename = "CKA_LABEL", default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(rename = "CKA_ID", default, skip_serializing_if = "Option::is_none")]
    id: Option<CkaId>,
    #[serde(rename = "fromFile", default, skip_serializing_if = "Option::is_none")]
    file: Option<String>,
}

impl TryFrom<LocatorFields> for Locator {
    type Error = &'static str;

    fn try_from(f: LocatorFields) -> std::result::Result<Locator, &'static str> {
        match (f.label, f.id, f.file) {
            (Some(label), Some(id), None) => Ok(Locator::Both { label, id }),
            (Some(label), None, None) => Ok(Locator::Label(label)),
            (None, Some(id), None) => Ok(Locator::Id(id)),
            (None, None, Some(file)) => Ok(Locator::File(file)),
            (None, None, None) => Err("locator needs CKA_LABEL and/or CKA_ID, or fromFile on a file token"),
            (_, _, Some(_)) => Err("a locator names a file (fromFile) or a CKA_LABEL and/or CKA_ID, never both"),
        }
    }
}

impl From<Locator> for LocatorFields {
    fn from(l: Locator) -> LocatorFields {
        match l {
            Locator::Label(label) => LocatorFields { label: Some(label), id: None, file: None },
            Locator::Id(id) => LocatorFields { label: None, id: Some(id), file: None },
            Locator::Both { label, id } => LocatorFields { label: Some(label), id: Some(id), file: None },
            Locator::File(file) => LocatorFields { label: None, id: None, file: Some(file) },
        }
    }
}

/// A locator as keys.toml writes it: each of `CKA_LABEL` and `CKA_ID` is its value, or
/// `{ file = "<path>" }`, a file that holds the value (a value that a build produces, which Nix
/// names by its store path without reading it). The load resolves it to a [`Locator`], so the
/// lock and every run see the value only. On a file token, `fromFile` names the object's file, as in
/// [`Locator`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocatorSource {
    #[serde(rename = "CKA_LABEL", default)]
    label: Option<LocatorValue<String>>,
    #[serde(rename = "CKA_ID", default)]
    id: Option<LocatorValue<CkaId>>,
    #[serde(rename = "fromFile", default)]
    file: Option<String>,
}

/// One field of a [`LocatorSource`]: the value, or the path of the file that holds it.
#[derive(Debug, Clone)]
enum LocatorValue<T> {
    Value(T),
    File(String),
}

impl<'de, T> Deserialize<'de> for LocatorValue<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visit<T>(std::marker::PhantomData<T>);
        impl<'de, T> serde::de::Visitor<'de> for Visit<T>
        where
            T: std::str::FromStr,
            T::Err: std::fmt::Display,
        {
            type Value = LocatorValue<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string, or a table { file = \"<path>\" }")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> std::result::Result<Self::Value, E> {
                s.parse().map(LocatorValue::Value).map_err(E::custom)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> std::result::Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct FileRef {
                    file: String,
                }
                let FileRef { file } = FileRef::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(LocatorValue::File(file))
            }
        }
        deserializer.deserialize_any(Visit(std::marker::PhantomData))
    }
}

impl LocatorSource {
    /// Resolves the locator: a `{ file = ... }` field is the content of the file that
    /// `read(field, path)` returns, without one trailing newline, read as the literal would be.
    pub(crate) fn resolve(
        self,
        mut read: impl FnMut(&str, &str) -> crate::error::Result<String>,
    ) -> crate::error::Result<Locator> {
        fn value<T>(
            field: &str,
            v: Option<LocatorValue<T>>,
            read: &mut impl FnMut(&str, &str) -> crate::error::Result<String>,
        ) -> crate::error::Result<Option<T>>
        where
            T: std::str::FromStr,
            T::Err: std::fmt::Display,
        {
            match v {
                None => Ok(None),
                Some(LocatorValue::Value(v)) => Ok(Some(v)),
                Some(LocatorValue::File(path)) => {
                    let text = read(field, &path)?;
                    let text = text.strip_suffix('\n').unwrap_or(&text);
                    text.parse()
                        .map(Some)
                        .map_err(|e| crate::error::KmError::Validation(format!("{field} file {path}: {e}").into()))
                }
            }
        }
        let label = value("CKA_LABEL", self.label, &mut read)?;
        let id = value("CKA_ID", self.id, &mut read)?;
        Locator::try_from(LocatorFields { label, id, file: self.file })
            .map_err(|e| crate::error::KmError::Validation(e.into()))
    }
}
