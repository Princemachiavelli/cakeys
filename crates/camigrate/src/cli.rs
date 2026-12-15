//! Command-line argument definitions (`clap`) for `camigrate`.

use cakeys_cli_common::CommonArgs;
use cakeys_core::KmError;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

/// Move keys between PKCS#11 tokens, and check them against keys.lock (docs/CAMIGRATE.md). Every
/// verb names its direction: `--from` names the token that holds the objects, and `--to` names the
/// token that they go to.
#[derive(Parser)]
#[command(version)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Export objects that are realised on --from, in the form that the destination needs. The
    /// output is a bundle for `import` on --to, in which the keys are sealed to the transport key
    /// of --to and the public objects are copied as they are. With --to-transport-file, the keys
    /// are sealed to the key in that transport file instead. With --to-key-file, the output is one
    /// key in a passphrase-protected key file. With --dry-run, print for each object the method,
    /// the exposure of the material during the move, and the reason when the object cannot move.
    /// Named objects export all or nothing: if one of them cannot move, the export fails and
    /// writes nothing.
    Export(ExportArgs),
    /// Import objects onto --to. With --in and a bundle that `export` wrote, import each key under
    /// the spec that realises its object on --to, and unwrap it with the transport key that is
    /// realised there. With --in and a key file, import its key as the object that the lock pins
    /// with that key's identity. Without --in, import each object for which a pair on --to says
    /// `origin = "file"`, from its object's `migrate.file` (docs/FILE.md). Each object is checked
    /// against the lock before the token is touched, and it is recorded in the lock with its
    /// origin. Each object is handled on its own: an object that fails leaves nothing on the
    /// token, and the other objects still import. The run exits with the code of the first
    /// failure, or with 22 if it recorded any object in the lock. The row of each failed object
    /// shows that object's exit code. Print the outcome of each object as a JSON array.
    Import {
        /// Without --in, the objects to import from their files. The default is every object for
        /// which a pair on --to says `origin = "file"`.
        #[arg(conflicts_with = "input")]
        objects: Vec<String>,
        /// The token they go to.
        #[arg(long)]
        to: String,
        /// The spec under which to realise an object, when the object has several specs on --to
        /// (repeatable).
        #[arg(long)]
        spec: Vec<String>,
        /// A bundle or a key file. camigrate tells them apart by the content of the file.
        #[arg(long = "in", value_name = "FILE")]
        input: Option<PathBuf>,
        /// The spec on --to of the bundle's transport key, as the export named it. The default is
        /// the `transportWith` of --to. A bundle sealed to any other key is refused.
        #[arg(long, value_name = "SPEC", requires = "input")]
        transport_spec: Option<String>,
        /// A file that holds the passphrase of an encrypted key file. Without --in, the passphrase
        /// applies to every encrypted file, and it overrides the passphrase that keys.toml names.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Allow a key file's plaintext in this process's memory. A key file needs this flag.
        #[arg(long)]
        allow_host_plaintext: bool,
        /// Check each object against the lock and the token, and import nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Move objects from --from to --to. Both tokens must be reachable from this host. Each object
    /// is created on --to and recorded in the lock with its origin. Public objects are copied as
    /// they are. Keys are sealed to the transport key of --to, so they pass through the host only
    /// in wrapped form. Each object is handled on its own: an object that fails is undone, and the
    /// other objects still move. Print the outcome of each object as a JSON array, or print the
    /// plan with --dry-run.
    Migrate {
        /// The objects to move. The default is every object realised on --from.
        objects: Vec<String>,
        /// The token they are on.
        #[arg(long)]
        from: String,
        /// The token they go to.
        #[arg(long)]
        to: String,
        /// The spec under which to realise an object on --to, when the object has several specs
        /// there (repeatable).
        #[arg(long)]
        spec: Vec<String>,
        #[command(flatten)]
        how: MoveArgs,
    },
    /// Write the transport file of a token's transport key. The transport key is an RSA private
    /// key on that token that may unwrap, and it is realised and locked. Exports to the token seal
    /// their keys to it. With --trust-on, instead make the security officer of the --trust-on
    /// token trust the transport key, so that the keys on that token that are marked
    /// wrap-with-trusted can be wrapped under this key and under nothing else.
    Transport {
        /// The object of the transport key. The default is the token's `migrate.transportWith`.
        object: Option<String>,
        /// The spec of the transport key, when the object has several specs on --token.
        #[arg(long)]
        spec: Option<String>,
        /// The token the transport key is on.
        #[arg(long)]
        token: String,
        /// The file to write the transport file to. The default is stdout.
        #[arg(long, conflicts_with = "trust_on")]
        out: Option<PathBuf>,
        /// The source token on which the security officer creates a copy of the transport key
        /// that is marked `CKA_TRUSTED`. The SO logs in with the token's `soCredentialFile` or
        /// `soCredentialEnv`, and the copy is made from the public key that the lock records.
        #[arg(long, value_name = "SOURCE")]
        trust_on: Option<String>,
    },
}

/// The arguments of `export`.
#[derive(clap::Args)]
pub(crate) struct ExportArgs {
    /// The objects to export. The default is every object realised on --from that can move.
    /// The export warns about each object that cannot move, except an object whose spec sets
    /// `noExport` and a token's transport key.
    pub(crate) objects: Vec<String>,
    /// The token the objects are on.
    #[arg(long)]
    pub(crate) from: String,
    #[command(flatten)]
    pub(crate) dest: ExportDestArgs,
    /// The file to write the bundle to (the default is stdout), or the key file to write.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// A file that holds the passphrase (one line) under which the key file is encrypted.
    #[arg(long, value_name = "FILE", requires = "to_key_file")]
    pub(crate) passphrase_file: Option<PathBuf>,
    /// The spec of the transport key on the destination token. The default is that token's
    /// `transportWith`.
    #[arg(long, value_name = "SPEC", conflicts_with = "to_key_file")]
    pub(crate) transport_spec: Option<String>,
    /// Allow the key's plaintext in this process's memory. A key file needs this flag.
    #[arg(long, requires = "to_key_file")]
    pub(crate) allow_host_plaintext: bool,
    /// Print the plan and write nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

/// Where `export` sends the objects: a bundle for a token, or one key file. Clap requires one of
/// `--to` and `--to-key-file` ([`ExportDestArgs`]), and [`ExportDestArgs::dest`] turns the parsed
/// flags into this enum.
pub(crate) enum ExportDest<'a> {
    /// A bundle for the token `to`, sealed to the transport key in `transport_file` when one is
    /// given.
    Bundle { to: &'a str, transport_file: Option<&'a Path> },
    /// One key in a key file of this format.
    KeyFile(FileArg),
}

/// The flags of [`ExportDest`], as clap parses them.
#[derive(clap::Args)]
#[group(skip)]
#[command(group(clap::ArgGroup::new("destination").args(["to", "to_key_file"]).required(true)))]
pub(crate) struct ExportDestArgs {
    /// The token in keys.toml that the bundle is for. Its capabilities are read from the open
    /// token, or else from what the lock recorded for the token, or else from its transport
    /// file.
    #[arg(long)]
    pub(crate) to: Option<String>,
    /// The transport file (written by `camigrate transport`) of --to, for a token that this
    /// host cannot reach. The file must belong to that token, and it must name the transport
    /// key that the lock pins on that token.
    #[arg(long, value_name = "FILE", requires = "to")]
    pub(crate) to_transport_file: Option<PathBuf>,
    /// Export one key to a passphrase-protected key file of this format. This needs --out and
    /// --passphrase-file.
    #[arg(long, value_enum)]
    pub(crate) to_key_file: Option<FileArg>,
}

impl ExportDestArgs {
    /// Resolves the mutually exclusive destination flags into [`ExportDest`].
    pub(crate) fn dest(&self) -> cakeys_core::Result<ExportDest<'_>> {
        match (self.to_key_file, self.to.as_deref()) {
            (Some(format), _) => Ok(ExportDest::KeyFile(format)),
            (None, Some(to)) => Ok(ExportDest::Bundle { to, transport_file: self.to_transport_file.as_deref() }),
            // Unreachable through clap (the required `destination` ArgGroup enforces one of
            // `--to` or `--to-key-file`), kept as a defensive fallback for programmatic callers.
            (None, None) => Err(KmError::Validation("export needs --to or --to-key-file".into())),
        }
    }
}

/// The flags that control how `migrate` may move material. `export` takes the same flags.
#[derive(clap::Args)]
pub(crate) struct MoveArgs {
    /// Print the plan and move nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// The spec of the transport key on --to. The default is the `transportWith` of --to.
    #[arg(long, value_name = "SPEC")]
    pub(crate) transport_spec: Option<String>,
    /// The value of the global `--json` flag, which prints the plan as JSON.
    #[arg(skip)]
    pub(crate) json: bool,
    /// Allow the `host` and `file` methods, which put plaintext in this process's memory.
    #[arg(long)]
    pub(crate) allow_host_plaintext: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum FileArg {
    Pkcs8,
    Pkcs12,
}
