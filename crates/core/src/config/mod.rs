//! The configuration file `keys.toml` (an input) and the lock file `keys.lock` (an input that runs
//! update in place).
//!
//! The keys that cakeys defines are camelCase, which suits Nix. PKCS#11 names (`CKA_*`, `CKO_*`,
//! `CKK_*`) are written exactly as PKCS#11 spells them.

use crate::error::{KmError, Result};
use crate::types::{KeyType, ObjectClass};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

mod address;
mod check;
mod default;
mod io;
mod lock;
mod object;
mod observe;
mod spec;
mod token;
pub(crate) use check::is_name;
use check::{
    check_file_pairs, check_named_keys, check_names, check_origins, check_scratch_slots, check_secret_files,
    check_token, check_transport_keys, check_value_len, env_ref,
};
pub use io::*;
pub use lock::*;
pub use object::*;
pub use observe::*;
pub use spec::*;
pub use token::*;

/// A parsed `keys.toml` (docs/CONFIG.md): the tokens, the objects, and the specs that realise
/// objects on tokens. Only the load ([`parse_config_with`]) makes one, and it checks every rule
/// that needs keys.toml alone. So every spec names an object that keys.toml defines and tokens
/// that it defines, and every object's type is parsed ([`Object`]). The default is the
/// configuration of an empty keys.toml.
#[derive(Debug, Default)]
pub struct Config {
    tokens: BTreeMap<String, TokenCfg>,
    objects: BTreeMap<String, Parsed>,
    object_migrate: BTreeMap<String, ObjectMigrateCfg>,
    named_keys: BTreeMap<String, NamedKeys>,
    specs: BTreeMap<String, SpecCfg>,
    profile_dirs: Vec<PathBuf>,
}

/// The key objects that an object names as carrying its public key (`privateKey`, `publicKey`).
#[derive(Debug)]
struct NamedKeys {
    private_key: Option<String>,
    public_key: Option<String>,
}

impl NamedKeys {
    /// Each named key with the class that its field names.
    fn iter(&self) -> impl Iterator<Item = (ObjectClass, &str)> {
        [(ObjectClass::PrivateKey, &self.private_key), (ObjectClass::PublicKey, &self.public_key)]
            .into_iter()
            .filter_map(|(class, key)| Some((class, key.as_deref()?)))
    }
}

/// An object of keys.toml: its form in the file and what it is.
#[derive(Debug)]
struct Parsed {
    cfg: ObjectCfg,
    kind: ObjectKind,
}

impl Config {
    /// The PKCS#11 tokens, by name (`[tokens.<name>]`).
    #[must_use]
    pub fn tokens(&self) -> &BTreeMap<String, TokenCfg> {
        &self.tokens
    }

    /// Returns the object named `name` (`[objects.<name>]`), if keys.toml defines one.
    #[must_use]
    pub fn object(&self, name: &str) -> Option<Object<'_>> {
        self.objects.get(name).map(|p| Object::of(&p.cfg, p.kind))
    }

    /// The objects, by name, in the order of their names.
    pub fn objects(&self) -> impl Iterator<Item = (&str, Object<'_>)> {
        self.objects.iter().map(|(n, p)| (n.as_str(), Object::of(&p.cfg, p.kind)))
    }

    /// The settings of an object that only camigrate reads (`[objects.<o>.migrate]`), by object
    /// name. They are kept apart from [`ObjectCfg`], which is the type that the lock pins, so that
    /// a path that differs between machines is never part of that type. An object without the
    /// table has no entry.
    #[must_use]
    pub fn object_migrate(&self) -> &BTreeMap<String, ObjectMigrateCfg> {
        &self.object_migrate
    }

    /// The key objects that `object` names as carrying its public key (`privateKey` and
    /// `publicKey` in its `[objects.<o>]` table: a certificate's keys, or a public key's private
    /// half), with the class each field names. Like the `migrate` table, they are kept apart from
    /// [`ObjectCfg`]: they relate two objects, and are no part of either's material.
    pub fn named_keys(&self, object: &str) -> impl Iterator<Item = (ObjectClass, &str)> {
        self.named_keys.get(object).into_iter().flat_map(NamedKeys::iter)
    }

    /// The objects whose `rfc7093m4` ID must be `object`'s: the keys that it names, and every
    /// object that names it. Two keys that one certificate names are held together through it.
    pub fn same_key_as<'a>(&'a self, object: &'a str) -> impl Iterator<Item = &'a str> {
        self.named_keys.iter().flat_map(move |(namer, keys)| {
            keys.iter().filter_map(move |(_, key)| {
                if namer == object {
                    Some(key)
                } else if key == object {
                    Some(namer.as_str())
                } else {
                    None
                }
            })
        })
    }

    /// The specs, by name (`[specs.<name>]`): an object's policy and the tokens on which it is
    /// realised.
    #[must_use]
    pub fn specs(&self) -> &BTreeMap<String, SpecCfg> {
        &self.specs
    }

    /// Directories of module profiles to load in addition to the profiles that this build
    /// embeds (docs/CAPROBE.md), with each `$NAME` reference resolved. They add a new vendor's
    /// profile, and with it the vendor's provider by family name, without a rebuild. They can only
    /// add profiles: a profile in them may not replace an embedded profile, a layer or the
    /// baseline.
    #[must_use]
    pub fn profile_dirs(&self) -> &[PathBuf] {
        &self.profile_dirs
    }

    /// Returns the object that `spec` realises, with its name.
    ///
    /// # Panics
    ///
    /// Never for a spec of this `Config`: the load refuses a spec whose object keys.toml does not
    /// define.
    #[must_use]
    pub(crate) fn object_of<'a>(&'a self, spec: &SpecCfg) -> (&'a str, Object<'a>) {
        let (name, p) = self.objects.get_key_value(&spec.object).expect("the load refuses a spec of an unknown object");
        (name, Object::of(&p.cfg, p.kind))
    }
}

/// keys.toml as written: the [`Config`] before each object's `migrate` table is separated from
/// its type, and before any rule is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    tokens: BTreeMap<String, TokenCfg>,
    #[serde(default)]
    objects: BTreeMap<String, ObjectEntry>,
    #[serde(default)]
    specs: BTreeMap<String, default::RawSpec<LocatorSource>>,
    #[serde(default, rename = "profileDirs")]
    profile_dirs: Vec<PathBuf>,
}

/// One `[objects.<name>]` table: the object's type (the fields of [`ObjectCfg`]) and its
/// `migrate` table. The fields are written out instead of flattened, because serde's `flatten`
/// would disable `deny_unknown_fields`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ObjectEntry {
    class: ObjectClass,
    #[serde(default)]
    key_type: Option<KeyType>,
    #[serde(default)]
    certificate_type: Option<String>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    value_len: Option<u64>,
    #[serde(default)]
    modulus_bits: Option<u64>,
    #[serde(default)]
    migrate: Option<ObjectMigrateCfg>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
}

impl std::fmt::Display for Encoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Encoding::Raw => "raw",
            Encoding::Hex => "hex",
            Encoding::Base64 => "base64",
        })
    }
}

/// Returns a secret file's path with its `$NAME` reference resolved, and refuses it when the path
/// is in the Nix store, which everyone can read ([`secret_in_store`]). This is the check that the
/// load could not make for a `$NAME` path.
fn secret_path(path: Option<&Path>, what: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<PathBuf>> {
    let Some(path) = path else { return Ok(None) };
    let path = PathBuf::from(env_ref(&path.to_string_lossy(), what, env)?);
    match secret_in_store(&what, &path) {
        Some(why) => Err(KmError::Validation(why.into())),
        None => Ok(Some(path)),
    }
}

/// Formats the object type as a TOML inline table, in the form that keys.toml uses.
impl std::fmt::Display for ObjectCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut fields = vec![format!("class = \"{}\"", self.class)];
        fields.extend(self.key_type.map(|k| format!("keyType = \"{k}\"")));
        fields.extend(self.certificate_type.as_ref().map(|c| format!("certificateType = {c:?}")));
        fields.extend(self.curve.as_ref().map(|c| format!("curve = {c:?}")));
        fields.extend(self.value_len.map(|n| format!("valueLen = {n}")));
        fields.extend(self.modulus_bits.map(|n| format!("modulusBits = {n}")));
        write!(f, "{{ {} }}", fields.join(", "))
    }
}

impl std::fmt::Display for AttrValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttrValue::Bool(b) => write!(f, "{b}"),
            AttrValue::Mechanisms(m) => write!(f, "[{}]", m.join(", ")),
        }
    }
}

impl std::fmt::Display for KeyOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Formats the locator as a TOML inline table, in the form that keys.toml uses:
/// `{ CKA_LABEL = "k", CKA_ID = "01" }`.
impl std::fmt::Display for Locator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut fields = Vec::new();
        if let Some(l) = self.label() {
            fields.push(format!("CKA_LABEL = {l:?}"));
        }
        if let Some(i) = self.id() {
            fields.push(format!("CKA_ID = \"{i}\""));
        }
        if let Some(file) = self.file() {
            fields.push(format!("fromFile = {file:?}"));
        }
        write!(f, "{{ {} }}", fields.join(", "))
    }
}

/// Reads and checks keys.toml. A `$NAME` path reference reads the process environment.
///
/// # Errors
///
/// Returns every error of [`load_config_with`]: `Io` if the file cannot be read, and `Validation`
/// for a schema violation, a malformed `$NAME` path reference (or an unset one that the load
/// resolves), an admin credential without a user PIN with which to log in again, or a spec that
/// refers to an unknown object.
pub fn load_config(path: &Path) -> Result<Config> {
    load_config_with(path, &|name| std::env::var(name).ok())
}

/// Works as [`load_config`], with `env` to look up the variables that `$NAME` path references
/// name.
///
/// # Errors
///
/// Returns `Io` if the file cannot be read. Returns `Validation` for a schema violation, a
/// malformed `$NAME` path reference (or an unset one that the load resolves), an admin credential
/// without a user PIN with which to log in again, or a spec that refers to an object or a token
/// that keys.toml does not define.
pub fn load_config_with(path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Config> {
    let text = std::fs::read_to_string(path).map_err(KmError::io(format_args!("reading {}", path.display())))?;
    parse_config_with(&text, path, env)
}

/// Parses the object `name` of keys.toml: its type, which the lock pins, and apart from it the
/// settings that only camigrate reads and the keys that it names.
fn parse_object(
    name: &str,
    o: ObjectEntry,
    path: &Path,
) -> Result<(Parsed, Option<ObjectMigrateCfg>, Option<NamedKeys>)> {
    let ObjectEntry {
        class,
        key_type,
        certificate_type,
        curve,
        value_len,
        modulus_bits,
        migrate,
        private_key,
        public_key,
    } = o;
    let mut cfg = ObjectCfg { class, key_type, certificate_type, curve, value_len, modulus_bits };
    cfg.canonicalize();
    let kind = cfg.kind().map_err(|e| e.prefixed(format_args!("{}: object '{name}'", path.display())))?;
    check_value_len(&cfg)
        .map_err(|e| KmError::Validation(format!("{}: object '{name}': {e}", path.display()).into()))?;
    let keys = (private_key.is_some() || public_key.is_some()).then_some(NamedKeys { private_key, public_key });
    Ok((Parsed { cfg, kind }, migrate, keys))
}

/// Reads each locator's `{ file = ... }` fields, so that the `tokenDefault` expansion, the lock
/// and every run see values only. The file's path may be `$NAME`, which resolves now, as
/// `profileDirs` does.
fn resolve_locators(
    specs: BTreeMap<String, default::RawSpec<LocatorSource>>,
    path: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<BTreeMap<String, default::RawSpec>> {
    specs
        .into_iter()
        .map(|(spec, s)| {
            let s = s.map_locators(|token, l| {
                let at = token.map_or_else(
                    || format!("spec '{spec}': tokenDefault"),
                    |t| format!("spec '{spec}' on token '{t}'"),
                );
                l.resolve(|field, file| {
                    let file = check::env_ref(file, &format!("{field} file"), env).map_err(|e| match e {
                        KmError::Unavailable(m) => KmError::Validation(m),
                        e => e,
                    })?;
                    std::fs::read_to_string(&file).map_err(KmError::io(format_args!("reading {field} file {file}")))
                })
                .map_err(|e| e.prefixed(format_args!("{}: {at}: locator", path.display())))
            })?;
            Ok((spec, s))
        })
        .collect::<Result<BTreeMap<_, _>>>()
}

/// Works as [`load_config_with`] on text that was already read. `path` is used only to name the
/// file in messages.
///
/// # Errors
///
/// Returns `Validation`, as [`load_config_with`] does.
pub fn parse_config_with(text: &str, path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Config> {
    let invalid = |e: &dyn std::fmt::Display| KmError::Validation(format!("{}: {e}", path.display()).into());
    // The error of a `$NAME` reference starts with the file's name, as every other load error
    // does. A reference that the load resolves belongs to keys.toml itself, so an unset variable
    // is invalid here (17).
    let env_ref = |value: &str, what: &str, env: &dyn Fn(&str) -> Option<String>| {
        env_ref(value, what, env).map_err(|e| {
            match e {
                KmError::Unavailable(m) => KmError::Validation(m),
                e => e,
            }
            .prefixed(path.display())
        })
    };
    let mut raw: RawConfig = toml::from_str(text).map_err(|e| invalid(&e))?;
    check_names(&raw).map_err(|e| invalid(&e))?;
    // These paths were TOML strings, so they are valid UTF-8, and `to_string_lossy` replaces no
    // characters.
    for dir in &mut raw.profile_dirs {
        *dir = PathBuf::from(env_ref(&dir.to_string_lossy(), "profileDirs", env)?);
    }
    // The type of every object is parsed, whether a spec uses the object or not.
    let mut objects = BTreeMap::new();
    let mut object_migrate = BTreeMap::new();
    let mut named_keys = BTreeMap::new();
    for (name, o) in raw.objects {
        let (parsed, migrate, keys) = parse_object(&name, o, path)?;
        if let Some(m) = migrate {
            object_migrate.insert(name.clone(), m);
        }
        if let Some(k) = keys {
            named_keys.insert(name.clone(), k);
        }
        objects.insert(name, parsed);
    }
    for (name, t) in &raw.tokens {
        // The module path resolves when the token is opened ([`TokenCfg::module_path`]), because
        // `--module` may replace it and a run never needs the module of another token. Only the
        // form of the reference is checked here. A file token's directory resolves when its files
        // are read ([`TokenCfg::directory_path`]).
        for (what, value) in [("module", &t.module), ("directory", &t.directory)] {
            if let Some(v) = value {
                env_ref(v, &format!("token '{name}': {what}"), &|_| Some(String::new()))?;
            }
        }
        // The files of the PIN and of the admin credential also resolve when they are used
        // ([`TokenCfg::pin_path`], [`TokenCfg::so_credential_path`]), so that a check that opens
        // no token (`validate`, or a Nix build sandbox) needs no PIN variable.
        for (what, file) in [("pinFile", &t.pin_file), ("soCredentialFile", &t.so_credential_file)] {
            if let Some(f) = file {
                env_ref(&f.to_string_lossy(), &format!("token '{name}': {what}"), &|_| Some(String::new()))?;
            }
        }
        check_token(t).map_err(|e| invalid(&format_args!("token '{name}': {e}")))?;
    }
    // An object's file resolves when camigrate reads it ([`Config::object_file`]). Only the form
    // of the reference is checked here, as for a module path.
    for (name, m) in &object_migrate {
        for (what, value) in [("file", &m.file), ("passphraseFile", &m.passphrase_file)] {
            if let Some(v) = value {
                env_ref(v, &format!("object '{name}': migrate.{what}"), &|_| Some(String::new()))?;
            }
        }
    }
    // The object to which a spec refers must exist, even when no token uses the spec, and so
    // must every token on which a spec realises it.
    for (spec, s) in &raw.specs {
        if !objects.contains_key(&s.object) {
            return Err(invalid(&format_args!("spec '{spec}' references unknown object '{}'", s.object)));
        }
        if let Some(token) = s.tokens.keys().find(|t| !raw.tokens.contains_key(*t)) {
            return Err(invalid(&format_args!("spec '{spec}' is realised on unknown token '{token}'")));
        }
    }
    for s in raw.specs.values_mut() {
        for v in s.attributes.values_mut().chain(s.public_attributes.values_mut()) {
            if let AttrValue::Mechanisms(m) = v {
                *v = AttrValue::mechanisms(std::mem::take(m));
            }
        }
    }
    let specs = resolve_locators(raw.specs, path, env)?;
    // Each spec's `tokenDefault` is expanded into its pairs before any rule runs, so the rules
    // check the pairs as if they had been written by hand. An error that names a pair the
    // expansion made says what made it.
    let has_file = |object: &str| object_migrate.get(object).is_some_and(|m| m.file.is_some());
    let default::Expanded { specs, notes } =
        default::expand(specs, &raw.tokens, &objects, &has_file).map_err(|e| invalid(&e))?;
    let invalid = |e: &dyn std::fmt::Display| invalid(&default::annotate(&notes, &e.to_string()));
    let cfg = Config { tokens: raw.tokens, objects, object_migrate, named_keys, specs, profile_dirs: raw.profile_dirs };
    check_named_keys(&cfg).map_err(|e| invalid(&e))?;
    check_secret_files(&cfg).map_err(|e| invalid(&e))?;
    check_origins(&cfg).map_err(|e| invalid(&e))?;
    check_file_pairs(&cfg).map_err(|e| invalid(&e))?;
    check_transport_keys(&cfg).map_err(|e| invalid(&e))?;
    check_scratch_slots(&cfg).map_err(|e| invalid(&e))?;
    // A configuration that loads must be usable. Every pair must pass the plan (`plan_mode`), so
    // that no verb meets a spec that loaded but is refused at every use.
    for (spec, s) in &cfg.specs {
        for token in s.tokens.keys() {
            crate::plan::Target::new(&cfg, spec, token).and_then(|t| crate::plan::plan_mode(&t)).map_err(
                |e| match e {
                    KmError::Validation(m) => invalid(&m),
                    other => other,
                },
            )?;
        }
    }
    Ok(cfg)
}

impl Config {
    /// Returns the file from which the material of `object` is created (`[objects.<o>.migrate]
    /// file`, docs/FILE.md), with its `$NAME` reference resolved by `env` at this call. Returns
    /// `None` when the object names no file. The path is resolved when it is used, as a module
    /// path is, so that hosts that only run checks can load keys.toml without the variable.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) for an unset `$NAME`. Returns `Validation` (17) for a secret
    /// file that resolves into `/nix/store` ([`Self::secret_material`], `secret_in_store`),
    /// because everyone can read the store.
    pub fn object_file(&self, object: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<PathBuf>> {
        let Some(file) = self.object_migrate.get(object).and_then(|m| m.file.as_deref()) else { return Ok(None) };
        let what = format!("object '{object}': migrate.file");
        let path = PathBuf::from(env_ref(file, &what, env)?);
        if self.secret_material(object)
            && let Some(why) = secret_in_store(&what, &path)
        {
            return Err(KmError::Validation(why.into()));
        }
        Ok(Some(path))
    }

    /// Returns the file that holds the passphrase of the encrypted key file of `object`
    /// (`migrate.passphraseFile`), with `$NAME` resolved by `env`. Returns `None` when the object
    /// names no such file.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) for an unset `$NAME`. Returns `Validation` (17) for a path that
    /// resolves into `/nix/store`, because a passphrase is a secret, whatever it decrypts.
    pub fn object_passphrase_file(
        &self,
        object: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Option<PathBuf>> {
        let Some(file) = self.object_migrate.get(object).and_then(|m| m.passphrase_file.as_deref()) else {
            return Ok(None);
        };
        let what = format!("object '{object}': migrate.passphraseFile");
        let path = PathBuf::from(env_ref(file, &what, env)?);
        if let Some(why) = secret_in_store(&what, &path) {
            return Err(KmError::Validation(why.into()));
        }
        Ok(Some(path))
    }

    /// Returns whether the material of `object` is secret at rest: a private or secret key, or a
    /// data object unless every spec of it declares `CKA_PRIVATE = false`. A data object without a
    /// declaration is private, and so is a data object that no spec names.
    #[must_use]
    pub fn secret_material(&self, object: &str) -> bool {
        match self.objects.get(object).map(|o| o.cfg.class) {
            Some(ObjectClass::PrivateKey | ObjectClass::SecretKey) => true,
            Some(ObjectClass::Data) => {
                let mut specs = self.specs.values().filter(|s| s.object == object).peekable();
                specs.peek().is_none() || specs.any(|s| s.restricted(crate::known::Restriction::Private))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A class or key type that cakeys does not manage is invalid when keys.toml loads (17), and
    /// not only when a run first asks a token for it.
    #[test]
    fn unknown_classes_and_key_types_are_invalid_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keys.toml");
        for object in ["class = \"CKO_OTP_KEY\"", "class = \"CKO_SECRET_KEY\"\nkeyType = \"CKK_DES2\""] {
            std::fs::write(&p, format!("[objects.o]\n{object}\n")).unwrap();
            let err = load_config(&p).unwrap_err();
            assert!(matches!(err, KmError::Validation(_)), "{err}");
        }
    }

    /// A data object's material is secret at rest unless every spec of it declares
    /// `CKA_PRIVATE = false`. A data object for which no spec declares the attribute is private,
    /// and so is a data object that any spec declares private.
    #[test]
    fn a_data_object_is_secret_unless_every_spec_says_public() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keys.toml");
        let object = |name: &str| format!("[objects.{name}]\nclass = \"CKO_DATA\"\n\n");
        let spec = |name: &str, object: &str, private: Option<bool>| {
            let attrs = private.map_or_else(String::new, |p| format!("attributes = {{ CKA_PRIVATE = {p} }}\n"));
            format!("[specs.{name}]\nobject = \"{object}\"\n{attrs}tokens = {{}}\n\n")
        };
        let text = [
            object("unsaid"),
            spec("unsaid", "unsaid", None),
            object("public"),
            spec("public", "public", Some(false)),
            object("mixed"),
            spec("mixed-public", "mixed", Some(false)),
            spec("mixed-unsaid", "mixed", None),
            object("private"),
            spec("private", "private", Some(true)),
            object("specless"),
        ]
        .concat();
        std::fs::write(&p, text).unwrap();
        let cfg = load_config(&p).unwrap();
        let secret: Vec<(&str, bool)> =
            ["unsaid", "public", "mixed", "private", "specless"].map(|o| (o, cfg.secret_material(o))).to_vec();
        let want = [("unsaid", true), ("public", false), ("mixed", true), ("private", true), ("specless", true)];
        assert_eq!(secret, want);
    }

    /// The load keeps every object by name, and each object's `migrate` table apart under the
    /// object's name. It resolves each `$NAME` in `profileDirs` and keeps the directories in
    /// their order.
    #[test]
    fn the_load_keeps_objects_migrate_tables_and_profile_dirs() {
        let text = "profileDirs = [\"/p\", \"$EXTRA\"]\n\n\
                    [objects.a]\nclass = \"CKO_DATA\"\nmigrate = { file = \"/a\" }\n\n\
                    [objects.b]\nclass = \"CKO_DATA\"\n";
        let env = |name: &str| (name == "EXTRA").then(|| "/extra".to_owned());
        let cfg = parse_config_with(text, Path::new("keys.toml"), &env).unwrap();
        assert_eq!(cfg.objects().map(|(name, _)| name).collect::<Vec<_>>(), ["a", "b"]);
        let migrate: Vec<(&str, Option<&str>)> =
            cfg.object_migrate().iter().map(|(o, m)| (o.as_str(), m.file.as_deref())).collect();
        assert_eq!(migrate, [("a", Some("/a"))]);
        assert_eq!(cfg.profile_dirs(), [PathBuf::from("/p"), PathBuf::from("/extra")]);
    }

    /// A locator reads from its table and is shown in the same form. Its `CKA_ID` reads from hex
    /// in either case, and is shown in lower case.
    #[test]
    fn a_locator_reads_and_shows_its_label_and_id() {
        let id: &[u8] = &[0x0a, 0x01];
        for (text, label, cka_id, shown) in [
            ("CKA_LABEL = \"k\"", Some("k"), None, "{ CKA_LABEL = \"k\" }"),
            ("CKA_ID = \"0A01\"", None, Some(id), "{ CKA_ID = \"0a01\" }"),
            ("CKA_LABEL = \"k\"\nCKA_ID = \"0a01\"", Some("k"), Some(id), "{ CKA_LABEL = \"k\", CKA_ID = \"0a01\" }"),
        ] {
            let l: Locator = toml::from_str(text).unwrap();
            assert_eq!((l.label(), l.id().map(CkaId::as_bytes)), (label, cka_id), "{text}");
            assert_eq!(l.to_string(), shown);
        }
    }

    /// A locator's `CKA_LABEL` and `CKA_ID` may each be `{ file = "<path>" }`: the load reads the
    /// file (one trailing newline dropped), with a `$NAME` path resolved, and the value is checked
    /// as the literal is. A missing file fails the load; the lock never sees the reference.
    #[test]
    fn a_locator_reads_its_label_and_id_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let (label, id) = (dir.path().join("label"), dir.path().join("id"));
        std::fs::write(&label, "from a build\n").unwrap();
        std::fs::write(&id, "0A01\n").unwrap();
        let load = |locator: &str| {
            let text = format!(
                "[tokens.t]\ntokenLabel = \"t\"\n\n[objects.o]\nclass = \"CKO_DATA\"\n\n\
                 [specs.s]\nobject = \"o\"\ntokens.t = {{ locator = {locator} }}\n"
            );
            let env = |name: &str| (name == "ID_FILE").then(|| id.display().to_string());
            parse_config_with(&text, Path::new("keys.toml"), &env).map(|c| c.specs()["s"].tokens["t"].locator.clone())
        };
        let l =
            load(&format!("{{ CKA_LABEL = {{ file = {:?} }}, CKA_ID = {{ file = \"$ID_FILE\" }} }}", label.display()))
                .unwrap();
        assert_eq!(l.to_string(), "{ CKA_LABEL = \"from a build\", CKA_ID = \"0a01\" }");
        let l = load(&format!("{{ CKA_LABEL = \"k\", CKA_ID = {{ file = {:?} }} }}", id.display())).unwrap();
        assert_eq!(l.to_string(), "{ CKA_LABEL = \"k\", CKA_ID = \"0a01\" }");

        std::fs::write(&id, "zz").unwrap();
        let err = load(&format!("{{ CKA_ID = {{ file = {:?} }} }}", id.display())).unwrap_err().to_string();
        assert!(err.contains("spec 's' on token 't': locator: CKA_ID file") && err.contains("not hex"), "{err}");
        let missing = dir.path().join("missing");
        let err = load(&format!("{{ CKA_ID = {{ file = {:?} }} }}", missing.display())).unwrap_err();
        assert!(matches!(err, KmError::Io(_)) && err.to_string().contains("reading CKA_ID file"), "{err}");
        for bad in ["{ CKA_ID = { file = \"$UNSET\" } }", "{ CKA_ID = { path = \"/x\" } }", "{ CKA_LABEL = 1 }", "{}"] {
            assert!(matches!(load(bad), Err(KmError::Validation(_))), "{bad}");
        }
        // A value of another type says which two forms a field takes.
        let err = load("{ CKA_LABEL = 1 }").unwrap_err().to_string();
        assert!(err.contains("a string, or a table { file = \"<path>\" }"), "{err}");

        // A tokenDefault's locator is read before the expansion: the placed pair holds the value.
        std::fs::write(&id, "0b\n").unwrap();
        let text = format!(
            "[tokens.t]\ntokenLabel = \"t\"\nplaceDefaults = true\n\n[objects.o]\nclass = \"CKO_DATA\"\n\n\
             [specs.s]\nobject = \"o\"\ntokenDefault = {{ locator = {{ CKA_ID = {{ file = {:?} }} }} }}\n",
            id.display()
        );
        let cfg = parse_config_with(&text, Path::new("keys.toml"), &|_| None).unwrap();
        assert_eq!(cfg.specs()["s"].tokens["t"].locator.to_string(), "{ CKA_ID = \"0b\" }");
    }
}
