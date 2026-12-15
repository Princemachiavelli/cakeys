//! Command-line argument definitions and address resolution for `cakeys`.

use cakeys_cli_common::CommonArgs;
use cakeys_core::KmError;
use cakeys_core::config::Config;
use cakeys_core::id::Scheme;
use cakeys_core::types::ObjectClass;
use cakeys_pkcs11::ops::{self, Notes};
use clap::{Parser, Subcommand};

/// Content-addressed identity for PKCS#11 objects (docs/CAKEYS.md).
#[derive(Parser)]
#[command(version)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

/// The verbs. The first paragraph of each doc comment is the one line that `cakeys --help` and
/// `-h` show; `cakeys <verb> --help` shows every paragraph.
#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Check keys.toml statically, without opening any token.
    ///
    /// Check each spec's identity modes, opt-ins and types.
    Validate,
    /// Find an object by its locator, and print its identity as JSON.
    ///
    /// Never write to the lock or to the token.
    Resolve {
        #[command(flatten)]
        at: Address,
    },
    /// Compare objects with the lock, and record what the lock lacks.
    ///
    /// Find each object and compare it with the lock. Record what the lock lacks (missing
    /// hashes, realisation details) and what changed around the object, but never overwrite a
    /// hash. Never create an object; `create` does that.
    ///
    /// Print each object's identity as a JSON array.
    Lock {
        #[command(flatten)]
        at: Addresses,
        /// Compare with the lock only, and write nothing.
        ///
        /// A first use then exits 18, and its message shows the identity after `got:`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Create the keys that keys.toml declares, and record them in the lock.
    ///
    /// No other verb creates keys; `lock` creates only the TPM Attestation Key that a realisation
    /// needs. For every selected (spec, token) pair with origin = "create" whose object the lock
    /// does not pin yet, create the object, and then record it as `lock` does. A pair whose object
    /// the lock already pins is verified as `check` verifies it, and is otherwise left alone. The
    /// other pairs are skipped with a note.
    ///
    /// When nothing is named, every pair is selected. When one pair is named (an object or
    /// --spec, and --token), create or verify it, or say why not.
    ///
    /// Before any token is opened, each pair is checked against the capability profiles. If the
    /// profiles say that a pair cannot be created, the whole run is refused (exit 15), and nothing
    /// is created. If a key that the lock does not pin already exists under the pair's locator,
    /// the run stops (exit 19); `lock` records such a key.
    ///
    /// Print the created objects as JSON.
    Create {
        #[command(flatten)]
        at: Addresses,
        /// Print what would be done and why, as JSON, and write nothing.
        ///
        /// Each pair would be created, verified, skipped or refused. Exit 23 when the dry run
        /// passes, or the refusal's exit code (15, 20, etc.) when a pair is refused.
        #[arg(long)]
        dry_run: bool,
        /// Create the pairs that the profiles allow, and warn about the pairs that they refuse,
        /// instead of refusing the whole run.
        #[arg(long)]
        skip_unsupported: bool,
        /// Create the keys, but record nothing in the lock.
        ///
        /// The run is then a first use, which a person can review before `lock` records it.
        #[arg(long, conflicts_with = "dry_run")]
        no_update_lock: bool,
    },
    /// Delete objects that hold the expected identity.
    ///
    /// Delete each object by its locator if it holds the expected identity, and remove its
    /// realisation from the lock. An absent object counts as success.
    ///
    /// Print what happened to each object as a JSON array.
    Delete {
        #[command(flatten)]
        at: Addresses,
        /// Expected CA-ID of the one object named. It defaults to the CA-ID that the lock pins.
        #[arg(long)]
        if_match: Option<String>,
        /// Identify each object and check it as a delete would; destroy and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the lock entries whose spec or object is gone from keys.toml.
    ///
    /// Print each entry that is removed.
    Gc {
        /// Print the stale entries, and remove nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify an object against the lock, and print its URI (or, with --format value-hex or
    /// certificate-pem, its value).
    ///
    /// Verify the object before it is used, in a read-only session. Never write to the lock or to
    /// the token. `<object>.id.<scheme>` asks for one identity scheme, which the lock must pin.
    ///
    /// With --token alone (no object and no --spec), check every object that keys.toml places on
    /// that token, and print the token's module file. When any object fails, write each failure to
    /// stderr with its own exit code, and exit 20.
    Check {
        #[command(flatten)]
        at: Address,
        /// The output format.
        #[arg(long, value_enum, default_value_t = Format::Uri)]
        format: Format,
        /// Add `module-path=` with the module file that the check loaded.
        ///
        /// p11-kit and libp11 read it; pkcs11-provider takes its module from its own
        /// configuration.
        #[arg(long)]
        uri_module: bool,
        /// Add the user PIN.
        #[arg(long, value_enum)]
        uri_pin: Option<UriPin>,
        #[command(flatten)]
        validity: ValidityArgs,
    },
}

/// The time at which a key's attestation chain must be valid under `check`.
/// Every certificate of the chain, from the slot's certificate to the pinned root, must be
/// within its validity period at that time.
#[derive(clap::Args)]
pub(crate) struct ValidityArgs {
    /// Check the attestation chain's dates at this time instead of now.
    ///
    /// The dates are those of the chain's certificates. The format is RFC 3339 in UTC:
    /// YYYY-MM-DDTHH:MM:SSZ. It is meant for a host clock that is wrong, or for the time at which
    /// the lock was recorded.
    #[arg(long, value_name = "TIME", conflicts_with = "ignore_validity")]
    at: Option<String>,
    /// Do not check the attestation chain's certificate dates; a note says so.
    #[arg(long)]
    ignore_validity: bool,
}

impl ValidityArgs {
    /// Returns the time against which the chain's dates are checked: the `--at` time, or else
    /// the system clock's time (never `SOURCE_DATE_EPOCH`). With `--ignore-validity`, it adds a
    /// note and returns `Unchecked`.
    pub(crate) fn chain_time(&self, notes: &mut Notes) -> cakeys_core::Result<cakeys_pkcs11::ChainTime> {
        if self.ignore_validity {
            notes.note(format_args!("check: the attestation chain's certificate dates are not checked"));
            return Ok(cakeys_pkcs11::ChainTime::Unchecked);
        }
        self.at.as_deref().map_or_else(|| Ok(cakeys_pkcs11::ChainTime::now()), cakeys_pkcs11::ChainTime::parse)
    }
}

/// The target of a verb with one result (docs/CAKEYS.md): an object, narrowed by the spec and
/// the token when keys.toml realises it more than once. A name that keys.toml lacks is refused
/// with exit 17.
#[derive(clap::Args)]
pub(crate) struct Address {
    /// The object (`[objects.<name>]`), which may be left out when --spec names it.
    ///
    /// `check` also takes `<object>.id.<scheme>`. A `check` of every object on --token leaves the
    /// object out.
    pub(crate) object: Option<String>,
    /// The spec that realises the object, when several specs do.
    #[arg(long)]
    pub(crate) spec: Option<String>,
    /// The token that holds the object, when several tokens do.
    #[arg(long)]
    pub(crate) token: Option<String>,
}

impl Address {
    /// Returns the one (spec, token) pair that the address names. Only `check` accepts
    /// `.id.<scheme>`, so this function refuses it.
    pub(crate) fn pair(&self, cfg: &Config) -> Result<(String, String), KmError> {
        cfg.address(plain(self.object.as_deref())?, self.spec.as_deref(), self.token.as_deref())
    }
}

/// The targets of `lock`, `create` and `delete`: several objects, each narrowed by the specs
/// that realise it and by the token. Each one is the same kind of address as an [`Address`].
#[derive(clap::Args)]
pub(crate) struct Addresses {
    /// The objects (`[objects.<name>]`). They may be left out when --spec names them.
    pub(crate) objects: Vec<String>,
    /// A spec that realises one of the objects (repeatable).
    ///
    /// Name one when the object has several specs. When no object is named, the spec selects its
    /// own object.
    #[arg(long)]
    pub(crate) spec: Vec<String>,
    /// The token that holds the objects, when several tokens do.
    #[arg(long)]
    pub(crate) token: Option<String>,
}

/// An object and one of its specs, either of which may be left out (`Addresses::units`).
pub(crate) type Unit<'a> = (Option<&'a str>, Option<&'a str>);

impl Addresses {
    /// Returns each object with the specs named for it, or each spec alone when no object is
    /// named, or `(None, None)` when nothing is named. A spec that realises none of the named
    /// objects is refused with exit 17.
    pub(crate) fn units<'a>(&'a self, cfg: &Config) -> Result<Vec<Unit<'a>>, KmError> {
        for o in &self.objects {
            plain(Some(o))?;
        }
        if self.objects.is_empty() {
            if self.spec.is_empty() {
                return Ok(vec![(None, None)]);
            }
            return Ok(self.spec.iter().map(|s| (None, Some(s.as_str()))).collect());
        }
        let mut units = Vec::new();
        for o in &self.objects {
            let mut specs = self.spec.iter().filter(|s| cfg.specs().get(s.as_str()).is_some_and(|c| c.object == *o));
            match specs.next() {
                None => units.push((Some(o.as_str()), None)),
                Some(first) => {
                    units.push((Some(o.as_str()), Some(first.as_str())));
                    units.extend(specs.map(|s| (Some(o.as_str()), Some(s.as_str()))));
                }
            }
        }
        // A --spec that realises none of the named objects is refused. An unknown spec gets the
        // error that `Config::address` gives for it, as the pair of that spec alone would.
        if let Some(s) = self.spec.iter().find(|s| !units.iter().any(|(_, u)| *u == Some(s.as_str()))) {
            let Some(c) = cfg.specs().get(s.as_str()) else {
                return Err(cfg
                    .address(None, Some(s), self.token.as_deref())
                    .expect_err("unknown spec must fail address resolution"));
            };
            let named: Vec<String> = self.objects.iter().map(|o| format!("'{o}'")).collect();
            return Err(KmError::Validation(
                format!("spec '{s}' realises '{}', not {}", c.object, named.join(" or ")).into(),
            ));
        }
        Ok(units)
    }

    /// Returns the (spec, token) pair of each unit ([`Config::address`]), without duplicates.
    pub(crate) fn pairs(&self, cfg: &Config) -> Result<Vec<(String, String)>, KmError> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (object, spec) in self.units(cfg)? {
            let pair = cfg.address(object, spec, self.token.as_deref())?;
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
        Ok(pairs)
    }
}

/// Checks `object` in the form that every verb except `check` takes: a plain name, never
/// `<object>.id.<scheme>`.
fn plain(object: Option<&str>) -> Result<Option<&str>, KmError> {
    match object {
        Some(o) if ops::split_reference(o).1.is_some() => {
            Err(KmError::Validation(format!("'{o}': only check takes <object>.id.<scheme>").into()))
        }
        object => Ok(object),
    }
}

/// What `check` prints. `check --help` lists each value with its doc comment.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Format {
    /// The PKCS#11 URI.
    Uri,
    /// pkcs11-provider's key file that wraps the URI (the file that its `uri2pem.py` writes), for
    /// programs that take a private key only as a PEM file and load it through OpenSSL with
    /// pkcs11-provider.
    Pkcs11ProviderPem,
    /// The `CKA_VALUE` of a data object, as lowercase hex on one line. It is the value that the
    /// check read in its own session, and it is printed only if its `valuehash` is the verified
    /// identity.
    ValueHex,
    /// The `CKA_VALUE` of a certificate (its DER) as a PEM `CERTIFICATE`, for programs that take a
    /// certificate as a file. It is read as `value-hex` is, and printed only if its `certhash` is
    /// the verified identity.
    CertificatePem,
}

impl Format {
    /// Returns the value's name on the command line, for messages.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Format::Uri => "uri",
            Format::Pkcs11ProviderPem => "pkcs11-provider-pem",
            Format::ValueHex => "value-hex",
            Format::CertificatePem => "certificate-pem",
        }
    }

    /// For a format that prints an object's `CKA_VALUE`: the class of object that has the value,
    /// and the scheme whose verified ID the value must hash to.
    pub(crate) fn value_of(self) -> Option<(ObjectClass, Scheme)> {
        match self {
            Format::ValueHex => Some((ObjectClass::Data, Scheme::Valuehash)),
            Format::CertificatePem => Some((ObjectClass::Certificate, Scheme::Certhash)),
            Format::Uri | Format::Pkcs11ProviderPem => None,
        }
    }
}

/// How `check` puts the user PIN in the URI. `check --help` lists each value with its doc comment.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum UriPin {
    /// Refer to keys.toml's pinEnv (`pin-source=env:`, a pkcs11-provider extension) or pinFile
    /// (`pin-source=file:`).
    Source,
    /// Write the PIN itself (`pin-value=`) into the output, wherever the output goes.
    Value,
}

/// Returns the command line's definition: its verbs and flags, with the exit codes after its
/// help. It is used for parsing, and by the test that checks that an integration test uses every
/// flag (`tests/common/surface.rs`).
#[must_use]
pub fn command() -> clap::Command {
    cakeys_cli_common::with_exit_codes(
        <Cli as clap::CommandFactory>::command()
            .mut_arg("json", |a| a.help("Print the `validate` and `gc` reports as JSON.")),
    )
}
