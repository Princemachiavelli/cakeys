//! The token declarations: `[tokens.<name>]` in keys.toml, the settings for the probe and for
//! Nix, and the module options that each provider reads (docs/CONFIG.md).

use super::{Deserialize, KmError, PathBuf, Result, env_ref, secret_path};

/// One token (`[tokens.<name>]`): the module through which cakeys reaches it, its label and
/// credentials, and the settings that its provider needs. A token with a `directory` is a file
/// token instead (docs/FILE.md "File tokens"): its objects are files in that directory, and it
/// has no module, label or credential.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TokenCfg {
    /// Makes this a file token: the directory that holds its objects' files, a path or `$NAME`
    /// or `${NAME}`, which is read from the environment when a file is read
    /// (`TokenCfg::directory_path`). Each pair's locator names its file in it
    /// (`{ fromFile = "web.pem" }`). cakeys only reads these files, and never writes one.
    #[serde(default)]
    pub directory: Option<String>,
    /// For a file token: allows the files of private material, a private key or a data object
    /// that is not declared public, which cakeys then reads as plaintext on the host. It is the
    /// file token's counterpart of camigrate's `--allow-host-plaintext`, written into keys.toml
    /// so that a review sees it. Without it, such a pair is invalid (17).
    #[serde(default)]
    pub host_plaintext: bool,
    /// The PKCS#11 module: a path, or `$NAME` or `${NAME}`, which is read from the environment
    /// when the token is opened ([`TokenCfg::module_path`]). The path differs between machines,
    /// so it may be left out and given for each run with `--module <token>=<path>` (which is what
    /// `lib.cakeys.mkKeys`'s `modules.<token>` passes). That option replaces the value without expanding
    /// it. A file name without a directory is found by the dynamic loader's library search
    /// (`LD_LIBRARY_PATH`; on NixOS, nothing else). The lock records the file that was actually
    /// loaded and its hash, as provenance only.
    pub module: Option<String>,
    /// Environment variables that the module reads to find this token, with their literal values:
    /// `P11_KIT_SERVER_ADDRESS` (p11-kit's client), `SOFTHSM2_CONF`, `KRYOPTIC_CONF`,
    /// `TPM2_PKCS11_STORE`. cakeys sets them only while it loads and initializes the module for
    /// this token, so two tokens of one module can be at two locations, also in one run. They take
    /// the place of the process's own variables, and a variable that is not named here is
    /// inherited.
    #[serde(default)]
    pub module_environment: std::collections::BTreeMap<String, String>,
    /// The provider crate, or the module profile family, that handles the unusual behavior of
    /// this module. When it is unset, the run detects it from `C_GetInfo`. It names a family,
    /// never one profile ([`Self::module_profile`]).
    pub provider: Option<String>,
    /// One module profile by its full name (`aws-cloudhsm/5.18+hsm2m-non-fips`), for profiles that
    /// no match key can tell apart (PKCS#11 reports no FIPS mode, docs/CAPROBE.md D12). Its
    /// family is the provider when `provider` is unset. It is not one of the `profiles`, which
    /// are delta layers.
    #[serde(default)]
    pub module_profile: Option<String>,
    /// The delta capability layers to apply over the module profile (docs/CAPROBE.md), by name or
    /// by family: the hardware under the module (`swtpm`), or anything else between cakeys and
    /// the hardware. The layer for the cryptoki binding is always applied, and p11-kit is
    /// detected from the module itself. An unknown name is refused (17).
    #[serde(default)]
    pub profiles: Vec<String>,
    /// The label that the token reports (`CK_TOKEN_INFO.label`), which selects one of the module's
    /// tokens. Every token but a file token has one (17).
    #[serde(default)]
    pub token_label: String,
    /// The serial number that the token reports (`CK_TOKEN_INFO.serialNumber`), for when two of
    /// the module's tokens have the same label. With it, only the token with both values matches.
    #[serde(default)]
    pub token_serial: Option<String>,
    /// A file that holds the user PIN (`$NAME` reads the path from the environment when the PIN
    /// is read: [`Self::pin_path`]). Without this field and without `pinEnv`, the token is used
    /// without a login.
    pub pin_file: Option<PathBuf>,
    /// An environment variable that holds the user PIN. It takes precedence over `pinFile`.
    pub pin_env: Option<String>,
    /// The Security Officer credential, for modules that create and destroy objects only in an
    /// SO session. For ykcs11, it is the PIV management key in hex, or the PIN on a device whose
    /// management key is protected by the PIN. For other modules, it is the SO PIN (camigrate's
    /// `transport --trust-on`). `pinFile` and `pinEnv` remain the *user* credential. The
    /// credential is read just before such a step, and never by `resolve` or `check`. The user
    /// session is restored afterwards, so a user PIN is required. `soCredentialEnv` takes
    /// precedence if both are set, and `soCredentialFile` may be `$NAME`, like `pinFile`. A
    /// provider that does not need the credential refuses it.
    pub so_credential_file: Option<PathBuf>,
    /// An environment variable that holds the SO credential. It takes precedence over
    /// `soCredentialFile`.
    pub so_credential_env: Option<String>,
    /// The settings that only the token's provider understands, as `[tokens.<t>.options]`
    /// (tpm2-pkcs11: `tcti`, `tpm2Store`, `akHandle`). The provider checks them when the token is
    /// opened, and a provider that takes no options refuses any option (17).
    #[serde(default)]
    pub options: Options,
    /// Realises every spec that has a `tokenDefault` on this token, with that pair, unless the
    /// spec's own pair for this token says otherwise (docs/CONFIG.md, "Token defaults"). The load
    /// expands the pairs, so nothing after it reads this field.
    #[serde(default)]
    pub place_defaults: bool,
    /// Places the defaults as `placeDefaults` does, and makes this token the one on which the
    /// defaulted keys are created: a placed pair that states no origin of its own says `create`
    /// when its object can be created. At most one token says it (17).
    #[serde(default)]
    pub create_defaults: bool,
    /// The settings that only caprobe reads (`[tokens.<t>.probe]`).
    #[serde(default)]
    pub probe: ProbeCfg,
    /// The settings that only camigrate reads (`[tokens.<t>.migrate]`).
    #[serde(default)]
    pub migrate: TokenMigrateCfg,
    /// The settings that only the Nix library reads (`[tokens.<t>.nix]`).
    #[serde(default)]
    pub nix: NixCfg,
}

/// A token's settings for caprobe (`[tokens.<t>.probe]`, docs/CAPROBE.md).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProbeCfg {
    /// Marks the token as expendable. The write probes generate, wrap, unwrap and destroy objects,
    /// so `probe --write-probes` runs them only on such a token and is refused (17) on any other
    /// token.
    #[serde(default)]
    pub scratch: bool,
    /// The one `CKA_ID` (hex) into which the write probes may generate keys, on a token whose
    /// module creates objects only as the Security Officer, into fixed device slots that `CKA_ID`
    /// names (ykcs11). Such a token holds real keys next to the scratch slot, so `scratch` cannot
    /// mark the whole token. Each generation by the probe replaces the slot's key, and the key that
    /// the last generation made stays there (PIV cannot erase a key). The probe refuses a slot that
    /// holds anything other than its own certificate (`CN=cakeys-probe`, which each run leaves
    /// there) or nothing. It is not empty.
    #[serde(default, deserialize_with = "scratch_id")]
    pub scratch_id: Option<super::CkaId>,
}

/// Reads `probe.scratchId`: the hex of a `CKA_ID` of at least one byte.
fn scratch_id<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<super::CkaId>, D::Error> {
    let text = String::deserialize(d)?;
    match crate::hex::decode(&text) {
        Some(id) if !id.is_empty() => Ok(Some(super::CkaId::new(id))),
        _ => Err(serde::de::Error::custom(format!("probe.scratchId {text:?} is not a hex CKA_ID"))),
    }
}

/// A token's settings for camigrate (`[tokens.<t>.migrate]`, docs/CAMIGRATE.md).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TokenMigrateCfg {
    /// The spec of this token's transport key (docs/CAMIGRATE.md D3): an RSA private key, realised
    /// on this token, that may unwrap and never leaves the token. A sealed move to this token wraps
    /// to this key, and never to a key that camigrate selects by its capabilities (camigrate's
    /// `--transport-spec` overrides it for one run). Its realisation records the public key in the
    /// lock, so any host can export to it. The key never leaves the tokens on which its spec
    /// realises it, as if it had `migrate.noExport`: camigrate refuses it (15) when a run names it,
    /// and leaves it out when a run names no objects.
    pub transport_with: Option<String>,
}

/// A token's settings for the Nix library (`[tokens.<t>.nix]`, docs/CAKEYS.md).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NixCfg {
    /// The `requiredSystemFeatures` entry. The default is `<featurePrefix><name>` (`lib.cakeys.mkKeys`'s
    /// `featurePrefix`, whose default is `token-`). The NixOS module advertises
    /// `<featurePrefix><n>` for each of its tokens, so this value names one of those features.
    pub system_feature: Option<String>,
    /// Environment variables that a build needs to reach this token (`P11_KIT_SERVER_ADDRESS`, a
    /// variable that names a PIN file). The Nix library's tools and keyring give them to the
    /// consumer; cakeys itself reads none of them.
    #[serde(default)]
    pub environment: std::collections::BTreeMap<String, String>,
}

/// A token's settings that are specific to its provider (`[tokens.<t>.options]`). The provider
/// parses them.
pub type Options = toml::Table;

impl TokenCfg {
    /// Returns a token with the label `token_label` and nothing else set. This is what a keys.toml
    /// entry with only `tokenLabel` parses to.
    #[must_use]
    pub fn labelled(token_label: String) -> TokenCfg {
        TokenCfg {
            directory: None,
            host_plaintext: false,
            module: None,
            module_environment: std::collections::BTreeMap::new(),
            provider: None,
            module_profile: None,
            profiles: Vec::new(),
            token_label,
            token_serial: None,
            pin_file: None,
            pin_env: None,
            so_credential_file: None,
            so_credential_env: None,
            options: Options::new(),
            place_defaults: false,
            create_defaults: false,
            probe: ProbeCfg::default(),
            migrate: TokenMigrateCfg::default(),
            nix: NixCfg::default(),
        }
    }

    /// Returns the provider that keys.toml names: `provider`, or otherwise the family of
    /// `moduleProfile` (`aws-cloudhsm` for `aws-cloudhsm/5.18+hsm2m-non-fips`). `None` means that
    /// the run detects the provider.
    #[must_use]
    pub fn named_provider(&self) -> Option<&str> {
        self.provider
            .as_deref()
            .or_else(|| self.module_profile.as_deref().map(|p| p.split_once('/').map_or(p, |(family, _)| family)))
    }

    /// Returns whether this is a file token (`directory`), whose objects are files.
    #[must_use]
    pub fn is_files(&self) -> bool {
        self.directory.is_some()
    }

    /// Returns a file token's directory, with its `$NAME` reference resolved by `env` at this
    /// call, or `None` for a PKCS#11 token. As for `module`, an unset variable fails only a run
    /// that reads this token.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) when `directory` names an unset variable.
    pub(crate) fn directory_path(&self, token: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<PathBuf>> {
        self.directory
            .as_deref()
            .map(|d| env_ref(d, &format!("token '{token}': directory"), env).map(PathBuf::from))
            .transpose()
    }

    /// Returns the module to load, with its `$NAME` reference resolved by `env` at this call. The
    /// caller calls this when it opens the token, so an unset variable fails only a run that uses
    /// this token without `--module`.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) when `module` names an unset variable.
    pub fn module_path(&self, token: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<String>> {
        self.module.as_deref().map(|m| env_ref(m, &format!("token '{token}': module"), env)).transpose()
    }

    /// Returns the variable `name` as this token's module sees it: from `moduleEnvironment`, or
    /// otherwise from `env`, the process's own environment. Code that looks for what the module
    /// found (its store, its TCTI) reads it here, so that it finds the same.
    pub fn module_var(&self, name: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        self.module_environment.get(name).cloned().or_else(|| env(name))
    }

    /// Returns the file that holds the user PIN (`pinFile`), with its `$NAME` reference resolved
    /// by `env` at this call. The caller calls this when it reads the PIN, so an unset variable
    /// fails only a run that logs in to this token. Returns `None` when keys.toml names no file.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) when `pinFile` names an unset variable, and `Validation` (17) for
    /// a file in the Nix store.
    pub fn pin_path(&self, token: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<PathBuf>> {
        secret_path(self.pin_file.as_deref(), &format!("token '{token}': pinFile"), env)
    }

    /// Returns the file that holds the admin credential (`soCredentialFile`), resolved as
    /// [`Self::pin_path`] resolves its file.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` (16) when `soCredentialFile` names an unset variable, and
    /// `Validation` (17) for a file in the Nix store.
    pub fn so_credential_path(&self, token: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<PathBuf>> {
        secret_path(self.so_credential_file.as_deref(), &format!("token '{token}': soCredentialFile"), env)
    }
}

/// Parses a token's `options` into the provider's own settings type. That type should deny
/// unknown fields, so that a typo is invalid (17) and the error names the token.
///
/// # Errors
///
/// Returns `Validation` if the table does not fit `T`: an unknown option name or a bad value.
pub fn parse_options<T: serde::de::DeserializeOwned>(token: &str, options: &Options) -> Result<T> {
    options.clone().try_into().map_err(|e| KmError::Validation(format!("tokens.{token}.options: {e}").into()))
}
