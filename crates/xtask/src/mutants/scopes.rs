//! Every source file that cargo-mutants would mutate is in one scope of the mutation gate's tiers
//! (nix/mutants-scopes.toml), or is excluded with its reason in cargo-mutants' own configuration
//! (.cargo/mutants.toml, `exclude_globs`). The file lists and mutant names come from cargo-mutants
//! itself (`--list-files`, `--list`), while scope and exclude patterns (exact paths or
//! `<dir>/**/*.rs`) are matched in-process against that list.
//!
//! It fails when
//! - a file cargo-mutants lists is in no scope, or in two, or both in a scope and excluded: a new
//!   crate, a new file and the new name of a renamed file fail this way;
//! - a pattern of a scope, or an exclude glob, matches no file: the old name of a renamed file
//!   fails this way;
//! - a scope names a package that is not a workspace crate;
//! - a part of a scope's `re` (split at each `|` outside a group) matches the name of no mutant
//!   of the scope's files: the old name of a renamed function fails this way.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::{Findings, Unreadable};

/// The tiers' file, from the root.
const SCOPES: &str = "nix/mutants-scopes.toml";
/// cargo-mutants' configuration, from the root.
const CONFIG: &str = ".cargo/mutants.toml";

/// One scope of a tier: what nix/crane-mutants.nix hands cargo-mutants.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
struct Scope {
    package: String,
    files: Vec<String>,
    re: Option<String>,
    name: Option<String>,
}

/// The tiers.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Tiers {
    #[serde(default)]
    unit: Vec<Scope>,
    #[serde(default)]
    tokens: Vec<Scope>,
}

/// The configuration's part this check reads.
#[derive(Deserialize, Debug, Default)]
struct Config {
    #[serde(default)]
    exclude_globs: Vec<String>,
}

/// A file as `cargo mutants --list-files --json` gives it.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ListedFile {
    package: String,
    path: String,
}

/// A mutant as `cargo mutants --list --json` gives it: its name is what `--re` matches.
#[derive(Deserialize)]
struct ListedMutant {
    name: String,
}

/// What cargo-mutants says about one scope.
#[derive(Debug, Default)]
struct ScopeListing {
    /// `[[tier]] name`, as a finding names the scope.
    label: String,
    /// Whether its package is a workspace crate.
    member: bool,
    /// Each pattern with the files of the scope's package it matches.
    patterns: Vec<(String, BTreeSet<String>)>,
    /// The parts of its `re` that match no mutant name of its files.
    unmatched: Vec<String>,
}

/// What cargo-mutants says about the workspace and the scopes.
#[derive(Debug, Default)]
struct Listing {
    /// The files it would mutate, the configuration applied.
    mutated: BTreeSet<String>,
    /// The files it would mutate without the configuration.
    every: BTreeSet<String>,
    /// Each exclude glob with how many files it matches.
    globs: Vec<(String, usize)>,
    /// Each scope.
    scopes: Vec<ScopeListing>,
}

/// The parts of a regular expression between the `|` signs that no group or character class encloses.
fn alternatives(re: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut start, mut escaped) = (Vec::new(), 0i32, 0, false);
    let (mut in_class, mut class_start) = (false, false);
    for (i, c) in re.char_indices() {
        if escaped {
            escaped = false;
            class_start = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            class_start = false;
            continue;
        }
        if in_class {
            if c == '^' && class_start {
                continue;
            }
            if c == ']' && !class_start {
                in_class = false;
            }
            class_start = false;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                class_start = true;
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => {
                parts.push(&re[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&re[start..]);
    parts
}

/// The parts of `re` that match none of `names`.
fn unmatched(re: &str, names: &[String]) -> Result<Vec<String>, Unreadable> {
    let mut out = Vec::new();
    for part in alternatives(re) {
        let r = regex::Regex::new(part).map_err(|e| Unreadable(format!("{SCOPES}: re {re:?}: {e}")))?;
        if !names.iter().any(|n| r.is_match(n)) {
            out.push(part.to_owned());
        }
    }
    Ok(out)
}

/// The findings, from what cargo-mutants listed.
fn judge(listing: &Listing) -> Findings {
    let mut findings = Findings::new();
    let excluded: BTreeSet<&String> = listing.every.difference(&listing.mutated).collect();
    let mut taken: BTreeMap<&String, Vec<&str>> = BTreeMap::new();
    for scope in &listing.scopes {
        let label = scope.label.as_str();
        if !scope.member {
            findings.push(format!("{label}: its package is not a workspace crate"));
            continue;
        }
        let mut files = BTreeSet::new();
        for (pattern, matched) in &scope.patterns {
            if matched.is_empty() {
                findings
                    .push(format!("{label}: {pattern} matches no source file of the package (renamed or deleted?)"));
            }
            files.extend(matched);
        }
        for f in files {
            if excluded.contains(f) {
                findings.push(format!("{f}: in {label}, and excluded in {CONFIG}"));
            } else {
                taken.entry(f).or_default().push(label);
            }
        }
        for part in &scope.unmatched {
            findings.push(format!("{label}: re part {part:?} matches no mutant of its files (renamed or moved?)"));
        }
    }
    for (glob, n) in &listing.globs {
        if *n == 0 {
            findings.push(format!("{CONFIG}: exclude glob {glob:?} matches no source file (renamed or deleted?)"));
        }
    }
    for f in &listing.mutated {
        match taken.get(f).map_or(0, Vec::len) {
            0 => findings.push(format!(
                "{f}: in no scope of {SCOPES} and not excluded: add it to a scope, or to {CONFIG}'s exclude_globs with the reason"
            )),
            1 => {}
            _ => findings.push(format!("{f}: in more than one scope: {}", taken[f].join(", "))),
        }
    }
    findings
}

/// `cargo mutants <args> --json` in `root`, its output parsed.
fn cargo_mutants<T: serde::de::DeserializeOwned>(root: &Path, args: &[&str]) -> Result<T, Unreadable> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(root)
        .arg("mutants")
        .args(args)
        .args(["--json", "--colors", "never"])
        .output()
        .map_err(|e| Unreadable(format!("cargo mutants: {e}")))?;
    if !out.status.success() {
        return Err(Unreadable(format!(
            "cargo mutants {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| Unreadable(format!("cargo mutants {}: {e}", args.join(" "))))
}

fn paths(files: Vec<ListedFile>) -> BTreeSet<String> {
    files.into_iter().map(|f| f.path).collect()
}

/// Compiles a supported scope/exclude glob pattern into an anchored regular expression matching
/// workspace-relative POSIX paths.
///
/// Only exact paths (no glob metacharacters) and recursive `dir/**/*.rs` patterns are accepted,
/// because `globset` (used by `cargo-mutants`) may interpret other forms such as bare `*` across
/// path separators differently.
pub(crate) fn glob_regex(pattern: &str) -> Result<regex::Regex, Unreadable> {
    let has_meta = |s: &str| s.chars().any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'));
    let re = if let Some(prefix) = pattern.strip_suffix("/**/*.rs") {
        if has_meta(prefix) {
            return Err(Unreadable(format!("glob {pattern:?}: unsupported metacharacters in prefix")));
        }
        format!("^{}/(?:.*/)?[^/]*\\.rs$", regex::escape(prefix))
    } else if !has_meta(pattern) {
        format!("^{}$", regex::escape(pattern))
    } else {
        return Err(Unreadable(format!(
            "glob {pattern:?}: unsupported pattern form (use an exact path or `<dir>/**/*.rs`)"
        )));
    };
    regex::Regex::new(&re).map_err(|e| Unreadable(format!("glob {pattern:?}: {e}")))
}

/// What cargo-mutants lists for the workspace and each scope.
///
/// Queries `cargo mutants --list-files` twice for the whole workspace (with and without config)
/// and matches every exclude glob and scope pattern in-process, instead of spawning a subprocess
/// per pattern. Scopes with a `re` filter still call `cargo mutants --list` once to obtain exact
/// mutant names.
fn list(root: &Path, tiers: &Tiers, config: &Config) -> Result<Listing, Unreadable> {
    let every: Vec<ListedFile> = cargo_mutants(root, &["--no-config", "--workspace", "--list-files"])?;
    let members: BTreeSet<String> = every.iter().map(|f| f.package.clone()).collect();
    let mut listing = Listing {
        mutated: paths(cargo_mutants(root, &["--workspace", "--list-files"])?),
        every: every.iter().map(|f| f.path.clone()).collect(),
        ..Listing::default()
    };
    for glob in &config.exclude_globs {
        let re = glob_regex(glob)?;
        let count = every.iter().filter(|f| re.is_match(&f.path)).count();
        listing.globs.push((glob.clone(), count));
    }
    for (tier, scopes) in [("unit", &tiers.unit), ("tokens", &tiers.tokens)] {
        for scope in scopes {
            let mut s = ScopeListing {
                label: format!("[[{tier}]] {}", scope.name.as_deref().unwrap_or(&scope.package)),
                member: members.contains(&scope.package),
                ..ScopeListing::default()
            };
            if s.member {
                for pattern in &scope.files {
                    let re = glob_regex(pattern)?;
                    let matched: BTreeSet<String> = every
                        .iter()
                        .filter(|f| f.package == scope.package && re.is_match(&f.path))
                        .map(|f| f.path.clone())
                        .collect();
                    s.patterns.push((pattern.clone(), matched));
                }
                if let Some(re) = &scope.re {
                    let mut args = vec!["--no-config", "--package", scope.package.as_str(), "--list"];
                    for f in &scope.files {
                        args.extend(["--file", f.as_str()]);
                    }
                    let mutants: Vec<ListedMutant> = cargo_mutants(root, &args)?;
                    let names: Vec<String> = mutants.into_iter().map(|m| m.name).collect();
                    s.unmatched = unmatched(re, &names)?;
                }
            }
            listing.scopes.push(s);
        }
    }
    Ok(listing)
}

/// Runs the check in `root`, with cargo-mutants on cargo's path.
pub(crate) fn run(root: &Path) -> Result<Findings, Unreadable> {
    let read = |rel: &str| std::fs::read_to_string(root.join(rel)).map_err(|e| Unreadable(format!("{rel}: {e}")));
    let tiers: Tiers = toml::from_str(&read(SCOPES)?).map_err(|e| Unreadable(format!("{SCOPES}: {e}")))?;
    let config: Config = toml::from_str(&read(CONFIG)?).map_err(|e| Unreadable(format!("{CONFIG}: {e}")))?;
    let listing = list(root, &tiers, &config)?;
    let findings = judge(&listing);
    if findings.is_empty() {
        println!(
            "mutants-scopes: each of the {} source files is in one scope ({} excluded)",
            listing.mutated.len(),
            listing.every.difference(&listing.mutated).count()
        );
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    fn scope(label: &str, patterns: &[(&str, &[&str])]) -> ScopeListing {
        ScopeListing {
            label: label.to_owned(),
            member: true,
            patterns: patterns.iter().map(|(p, m)| ((*p).to_owned(), set(m))).collect(),
            unmatched: Vec::new(),
        }
    }

    /// A workspace where every file is in one scope or excluded.
    fn holds() -> Listing {
        Listing {
            mutated: set(&["a/src/lib.rs", "a/src/x.rs", "b/src/lib.rs"]),
            every: set(&["a/src/lib.rs", "a/src/x.rs", "b/src/lib.rs", "b/src/main.rs"]),
            globs: vec![("b/src/main.rs".into(), 1)],
            scopes: vec![
                scope("[[unit]] a", &[("a/src/**/*.rs", &["a/src/lib.rs", "a/src/x.rs"])]),
                scope("[[tokens]] b", &[("b/src/lib.rs", &["b/src/lib.rs"])]),
            ],
        }
    }

    #[test]
    fn a_workspace_with_every_file_decided_passes() {
        assert_eq!(judge(&holds()), Findings::new());
    }

    #[test]
    fn a_file_in_no_scope_fails() {
        let mut l = holds();
        l.mutated.insert("c/src/lib.rs".into());
        let f = judge(&l);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("c/src/lib.rs: in no scope"), "{f:?}");
    }

    #[test]
    fn a_file_in_two_scopes_or_in_a_scope_and_excluded_fails() {
        let mut l = holds();
        l.scopes.push(scope("[[tokens]] a-x", &[("a/src/x.rs", &["a/src/x.rs"])]));
        assert_eq!(judge(&l), ["a/src/x.rs: in more than one scope: [[unit]] a, [[tokens]] a-x"]);
        let mut l = holds();
        l.scopes[1].patterns.push(("b/src/main.rs".into(), set(&["b/src/main.rs"])));
        assert_eq!(judge(&l), [format!("b/src/main.rs: in [[tokens]] b, and excluded in {CONFIG}")]);
    }

    #[test]
    fn a_pattern_or_glob_that_matches_nothing_fails() {
        let mut l = holds();
        l.scopes[0].patterns.push(("a/src/gone.rs".into(), BTreeSet::new()));
        l.globs.push(("b/src/old.rs".into(), 0));
        let f = judge(&l);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].contains("a/src/gone.rs matches no source file"));
        assert!(f[1].contains("\"b/src/old.rs\" matches no source file"));
    }

    #[test]
    fn a_package_that_is_no_member_fails() {
        let mut l = holds();
        l.scopes.push(ScopeListing { label: "[[unit]] gone".into(), ..ScopeListing::default() });
        assert_eq!(judge(&l), ["[[unit]] gone: its package is not a workspace crate"]);
    }

    #[test]
    fn each_part_of_re_matches_a_mutant() {
        let names = [
            "crates/x/src/probe.rs:10:5: replace check_slot -> Result<()> with Ok(())".to_owned(),
            "crates/x/src/probe.rs:20:9: replace == with != in Draft::row".to_owned(),
        ];
        assert_eq!(unmatched("check_slot|Draft::|(fin|ish)", &names).unwrap(), ["(fin|ish)"]);
        assert_eq!(unmatched("check_slot|Draft::", &names).unwrap(), Vec::<String>::new());
        let mut l = holds();
        l.scopes[0].unmatched = vec!["finish".into()];
        assert_eq!(judge(&l), ["[[unit]] a: re part \"finish\" matches no mutant of its files (renamed or moved?)"]);
    }

    #[test]
    fn alternatives_split_outside_groups_and_escapes() {
        assert_eq!(alternatives("a|(b|c)|d\\|e"), ["a", "(b|c)", "d\\|e"]);
        assert_eq!(alternatives("one"), ["one"]);
    }

    #[test]
    fn glob_regex_matches_exact_and_recursive_rs_and_refuses_other_forms() {
        let rec = glob_regex("crates/core/src/**/*.rs").unwrap();
        assert!(rec.is_match("crates/core/src/lib.rs"));
        assert!(rec.is_match("crates/core/src/id/spki.rs"));
        assert!(rec.is_match("crates/core/src/a/b/c.rs"));
        assert!(!rec.is_match("crates/core/src/lib.toml"));

        let exact = glob_regex("crates/pkcs11/src/provider.rs").unwrap();
        assert!(exact.is_match("crates/pkcs11/src/provider.rs"));
        assert!(!exact.is_match("crates/pkcs11/src/provider_rs"));

        for bad in ["crates/core/src/*.rs", "crates/*/src/**/*.rs", "crates/core/src/?.rs", "crates/{a,b}.rs"] {
            assert!(glob_regex(bad).is_err(), "expected {bad:?} to be refused");
        }
    }

    #[test]
    fn the_committed_tiers_and_config_read() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let tiers: Tiers = toml::from_str(&std::fs::read_to_string(root.join(SCOPES)).unwrap()).unwrap();
        let config: Config = toml::from_str(&std::fs::read_to_string(root.join(CONFIG)).unwrap()).unwrap();
        assert!(!tiers.unit.is_empty() && !tiers.tokens.is_empty());
        assert_ne!(config.exclude_globs, Vec::<String>::new());
        for s in tiers.unit.iter().chain(&tiers.tokens) {
            if let Some(re) = &s.re {
                regex::Regex::new(re).unwrap();
            }
        }
    }
}
