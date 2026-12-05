//! The repository's own checks, run as `cargo xtask <check>` here and by the flake's checks in
//! the Nix sandbox (docs/DEVELOPMENT.md, "Environment and the checks"). Each one is a policy
//! that no type, visibility or clippy lint holds; what clippy can say is in clippy.toml.
//!
//! Each check prints what it read and exits 0 when its policy holds, 1 with each finding on
//! stderr when it does not, and 2 when it cannot read its input: a source that does not parse,
//! a table it cannot read. A check that finds nothing to read fails, so a renamed subject cannot
//! make it pass empty.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod claims;
mod doc_references;
#[cfg(test)]
mod fixture;
mod mutants;
mod nextest;
mod rust;
mod test_count;
mod tidy;

/// Input that a check cannot judge: exit 2, never a pass.
#[derive(Debug)]
struct Unreadable(String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a check found wrong, one line each; empty when its policy holds.
type Findings = Vec<String>;

#[derive(Parser)]
#[command(about = "The repository's own checks (docs/DEVELOPMENT.md)")]
struct Cli {
    /// The repository's root: under `cargo xtask`, the workspace's; otherwise the current
    /// directory.
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    check: Check,
}

#[derive(Subcommand)]
enum Check {
    /// The policies over the Rust sources that clippy cannot hold (checks.source-lint).
    Tidy,
    /// What the docs and the Rust comments cite exists (checks.doc-references).
    DocReferences,
    /// Each test binary keeps its tests, and a test run ran what its binaries list
    /// (checks.test-count).
    TestCount(test_count::Args),
    /// Each security promise of the docs names the tests that hold it (checks.claims).
    Claims(claims::Args),
    /// Every source file cargo-mutants mutates is in one scope of the mutation gate
    /// (checks.mutants-scopes).
    MutantsScopes,
    /// The mutants no test caught, held to the baseline of those that may stay (the mutation
    /// gate, `nix run .#mutants-gate`).
    MutantsBaseline(mutants::baseline::Args),
    /// Mutation testing of the Nix library: the mutants checks.keys-toml's eval tests do not
    /// catch, held to nix/nix-mutants-baseline.toml (`nix run .#nix-mutants`).
    NixMutants(mutants::nix::Args),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // `cargo run` sets the package's directory, crates/xtask; a built binary runs where it is.
    let root = cli.root.unwrap_or_else(|| {
        std::env::var_os("CARGO_MANIFEST_DIR").map_or_else(|| PathBuf::from("."), |d| PathBuf::from(d).join("../.."))
    });
    let (name, result) = match cli.check {
        Check::Tidy => ("tidy", tidy::run(&root)),
        Check::DocReferences => ("doc-references", doc_references::run(&root)),
        Check::TestCount(args) => ("test-count", test_count::run(&root, &args)),
        Check::Claims(args) => ("claims", claims::run(&root, &args)),
        Check::MutantsScopes => ("mutants-scopes", mutants::scopes::run(&root)),
        Check::MutantsBaseline(args) => ("mutants-baseline", mutants::baseline::run(&root, &args)),
        Check::NixMutants(args) => ("nix-mutants", mutants::nix::run(&root, &args)),
    };
    match result {
        Ok(findings) if findings.is_empty() => ExitCode::SUCCESS,
        Ok(findings) => {
            for f in &findings {
                eprintln!("{name}: {f}");
            }
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("{name}: {e}");
            ExitCode::from(2)
        }
    }
}
