//! Mutation testing of the Nix PKCS#11 library and keys.toml schema (nix/pkcs11, nix/keys-toml.nix;
//! docs/DEVELOPMENT.md, "Mutation testing"): each mutant is one small change to one file, and
//! checks.keys-toml's eval-time tests (its `passthru.tests`) run against it. A mutant that no test
//! fails survives, and is held to nix/nix-mutants-baseline.toml as cargo-mutants' survivors are to
//! nix/mutants-baseline.toml, in the same format.
//!
//! The mutants, found by parsing each file (rnix): a comparison or boolean operator flipped
//! (`==` and `!=`, `&&` and `||`, `<` and `>=`, `>` and `<=`), `-` made `+`, the right side of a
//! `++` or `//` deleted, a `!` deleted, an `if` or `assert` condition made `true` or `false`, an
//! integer made one more (and 0), `true` and `false` swapped, and `lib.optional`,
//! `lib.optionals`, `lib.optionalString` and `lib.optionalAttrs` made empty. A mutant's key names
//! what it changes and the bindings it is under (`replace == with != in checkObject.params`),
//! never a line, so an edit above it does not change its key; the k-th identical key in a file
//! ends in ` #k`.
//!
//! Each job runs in a copy of the tracked tree: the mutated file is written there,
//! `nix-instantiate --eval` reports the tests that fail, and the file is put back. A mutant is
//! caught when a test fails or the evaluation fails; one that takes longer than the timeout is
//! listed, never gated. The tests that only the check's build runs (`cakeys validate` on the
//! random configurations, `uri.buildFile`'s builds) do not run here.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rnix::{NodeOrToken, SyntaxKind as K, SyntaxNode};

use super::baseline::{Baseline, bad, load_baseline, read, rewrite};
use crate::{Findings, Unreadable};

/// The files mutated when none are named. PKCS#11 specification data tables
/// (`nix/pkcs11/key-types.nix` and `nix/pkcs11/attributes.nix`) are excluded: mutating fixed
/// specification constants mostly yields survivors that would force tests to restate the tables
/// (the small structural helpers in `key-types.nix` remain covered by `checks.keys-toml`).
const DEFAULT_FILES: [&str; 6] = [
    "nix/pkcs11/default.nix",
    "nix/pkcs11/header.nix",
    "nix/pkcs11/uri.nix",
    "nix/pkcs11/curves.nix",
    "nix/keys-toml.nix",
    "nix/token-default.nix",
];

/// What the runner evaluates in a job's copy: the names of the tests that fail.
const EVAL: &str = r#"{ src, nixpkgs, headers }:
let
  pkgs = import nixpkgs { };
  inherit (pkgs) lib;
  pkcs11 = import (src + "/nix/pkcs11") { inherit lib; header = headers + "/pkcs11t.h"; };
  keysToml = import (src + "/nix/keys-toml.nix") { inherit lib pkcs11; settings.allowUncheckedUri = true; };
  defaultKeysToml = import (src + "/nix/keys-toml.nix") { inherit lib pkcs11; };
  check = import (src + "/nix/tests/keys-toml") { inherit pkgs pkcs11 keysToml defaultKeysToml; cakeys = null; };
in
map (t: t.name) (builtins.filter (t: !t.ok) check.tests)
"#;

/// The command line.
#[derive(clap::Args)]
pub(crate) struct Args {
    /// The files to mutate, relative to the root: nix/pkcs11's, nix/keys-toml.nix and nix/token-default.nix by default.
    files: Vec<String>,
    /// Print each mutant's file, line and key, and run nothing.
    #[arg(long)]
    list: bool,
    /// nixpkgs, whose lib the tests take (the flake's input; `nix run .#nix-mutants` passes it).
    #[arg(long, required_unless_present = "list")]
    nixpkgs: Option<PathBuf>,
    /// The OASIS headers' directory (the flake input pkcs11-oasis's published/3-02).
    #[arg(long, required_unless_present = "list")]
    headers: Option<PathBuf>,
    /// Mutants evaluated at once, each job in its own copy of the tree.
    #[arg(long, default_value_t = 4)]
    jobs: usize,
    /// Seconds after which a mutant's evaluation is stopped and listed as a timeout.
    #[arg(long, default_value_t = 120)]
    timeout: u64,
    /// The baseline: `<root>/nix/nix-mutants-baseline.toml` by default.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Remove the entries that are no longer survivors and lower `max` to the entry count.
    #[arg(long)]
    write: bool,
}

/// One change to one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mutant {
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) key: String,
    start: usize,
    end: usize,
    replacement: String,
}

impl Mutant {
    /// The file's text with this mutant applied.
    pub(crate) fn apply(&self, text: &str) -> String {
        format!("{}{}{}", &text[..self.start], self.replacement, &text[self.end..])
    }
}

/// A mutant's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    /// The tests that failed, or the evaluation's first error line.
    Caught(String),
    Missed,
    Timeout,
}

/// The text of a node with whitespace folded, cut to `max` characters.
fn short(text: &str, max: usize) -> String {
    let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if folded.chars().count() > max { format!("{}…", folded.chars().take(max).collect::<String>()) } else { folded }
}

/// The bindings a node is under, outermost first (`checkObject.params`), or `<file>`.
fn context(node: &SyntaxNode) -> String {
    let mut names: Vec<String> = node
        .ancestors()
        .filter(|a| a.kind() == K::NODE_ATTRPATH_VALUE)
        .filter_map(|a| a.children().find(|c| c.kind() == K::NODE_ATTRPATH))
        .map(|p| short(&p.text().to_string(), 60))
        .collect();
    names.reverse();
    if names.is_empty() { "<file>".to_owned() } else { names.join(".") }
}

/// A node's operator: its first direct token that is not whitespace or a comment.
fn operator(node: &SyntaxNode) -> Option<rnix::SyntaxToken> {
    node.children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .find(|t| !matches!(t.kind(), K::TOKEN_WHITESPACE | K::TOKEN_COMMENT | K::TOKEN_L_PAREN | K::TOKEN_R_PAREN))
}

/// The empty value each of nixpkgs' conditional builders gives when its condition is false.
fn empty_of(function: &str) -> Option<&'static str> {
    match function {
        "lib.optional" | "lib.optionals" | "lib.lists.optional" | "lib.lists.optionals" => Some("[ ]"),
        "lib.optionalString" | "lib.strings.optionalString" => Some("\"\""),
        "lib.optionalAttrs" | "lib.attrsets.optionalAttrs" => Some("{ }"),
        _ => None,
    }
}

/// A change: the byte range it replaces, the replacement, and the mutant's key before numbering.
type Change = (usize, usize, String, String);

/// The byte range of a node.
fn range(n: &SyntaxNode) -> (usize, usize) {
    (usize::from(n.text_range().start()), usize::from(n.text_range().end()))
}

/// The changes made at one node (its children have their own).
fn changes(node: &SyntaxNode, found: &mut Vec<Change>) {
    let at = context(node);
    let (start, end) = range(node);
    match node.kind() {
        K::NODE_BIN_OP => {
            let Some(op) = operator(node) else { return };
            let (os, oe) = (usize::from(op.text_range().start()), usize::from(op.text_range().end()));
            let flip = match op.text() {
                "==" => Some("!="),
                "!=" => Some("=="),
                "&&" => Some("||"),
                "||" => Some("&&"),
                "<" => Some(">="),
                ">=" => Some("<"),
                ">" => Some("<="),
                "<=" => Some(">"),
                "-" => Some("+"),
                _ => None,
            };
            if let Some(new) = flip {
                found.push((os, oe, new.to_owned(), format!("replace {} with {new} in {at}", op.text())));
            }
            if matches!(op.text(), "++" | "//") {
                let mut operands = node.children();
                if let (Some(lhs), Some(rhs)) = (operands.next(), operands.next()) {
                    found.push((
                        start,
                        end,
                        format!("({})", lhs.text()),
                        format!("delete {} {} in {at}", op.text(), short(&rhs.text().to_string(), 40)),
                    ));
                }
            }
        }
        K::NODE_UNARY_OP => {
            if operator(node).is_some_and(|t| t.text() == "!")
                && let Some(operand) = node.children().next()
            {
                found.push((start, end, format!("({})", operand.text()), format!("delete ! in {at}")));
            }
        }
        K::NODE_IF_ELSE | K::NODE_ASSERT => {
            let what = if node.kind() == K::NODE_ASSERT { "assert" } else { "if" };
            if let Some(cond) = node.children().next() {
                let (cs, ce) = range(&cond);
                for b in ["true", "false"] {
                    if what == "assert" && b == "false" {
                        continue;
                    }
                    found.push((cs, ce, b.to_owned(), format!("replace {what} condition with {b} in {at}")));
                }
            }
        }
        K::NODE_LITERAL => {
            let Some(int) = node.first_token().filter(|t| t.kind() == K::TOKEN_INTEGER) else { return };
            let Ok(n) = int.text().parse::<i64>() else { return };
            if let Some(next) = n.checked_add(1) {
                found.push((start, end, next.to_string(), format!("replace {n} with {next} in {at}")));
            }
            if n != 0 {
                found.push((start, end, "0".to_owned(), format!("replace {n} with 0 in {at}")));
            }
        }
        K::NODE_IDENT => {
            if node.parent().is_some_and(|p| {
                matches!(p.kind(), K::NODE_ATTRPATH | K::NODE_PAT_ENTRY | K::NODE_INHERIT | K::NODE_IDENT_PARAM)
            }) {
                return;
            }
            let t = node.text().to_string();
            let swap = match t.as_str() {
                "true" => "false",
                "false" => "true",
                _ => return,
            };
            found.push((start, end, swap.to_owned(), format!("replace {t} with {swap} in {at}")));
        }
        K::NODE_APPLY => {
            // `f cond x`: an apply whose function is an apply of one of the builders.
            let Some(inner) = node.children().next().filter(|c| c.kind() == K::NODE_APPLY) else { return };
            let Some(function) = inner.children().next() else { return };
            if let Some(empty) = empty_of(function.text().to_string().trim()) {
                found.push((start, end, empty.to_owned(), format!("replace {} with {empty} in {at}", function.text())));
            }
        }
        _ => {}
    }
}

/// Every mutant of one file, in file order.
///
/// # Errors
///
/// The file's parse errors.
pub(crate) fn mutants(file: &str, text: &str) -> Result<Vec<Mutant>, String> {
    let parse = rnix::Root::parse(text);
    if let Some(e) = parse.errors().first() {
        return Err(format!("{file}: {e}"));
    }
    let mut found: Vec<Change> = Vec::new();
    for node in parse.syntax().descendants() {
        changes(&node, &mut found);
    }
    found.sort_by_key(|f| (f.0, f.1));
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    Ok(found
        .into_iter()
        .map(|(start, end, replacement, key)| {
            let count = seen.entry(key.clone()).or_default();
            *count += 1;
            let key = if *count == 1 { key } else { format!("{key} #{count}") };
            Mutant {
                file: file.to_owned(),
                line: text[..start].matches('\n').count() + 1,
                key,
                start,
                end,
                replacement,
            }
        })
        .collect())
}

/// The tracked files of the tree at `root` (`git ls-files`), copied under `to`.
fn copy_tree(root: &Path, to: &Path) -> Result<(), Unreadable> {
    let out = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|e| bad(format!("git ls-files: {e}")))?;
    if !out.status.success() {
        return Err(bad(format!("git ls-files: {}", String::from_utf8_lossy(&out.stderr))));
    }
    for rel in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let rel = Path::new(std::str::from_utf8(rel).map_err(bad)?);
        let (from, dest) = (root.join(rel), to.join(rel));
        // A file deleted but not yet committed is still listed.
        if !from.is_file() {
            continue;
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| bad(format!("{}: {e}", parent.display())))?;
        }
        std::fs::copy(&from, &dest).map_err(|e| bad(format!("{}: {e}", from.display())))?;
    }
    Ok(())
}

/// The tests that fail in the tree at `src`, or the evaluation's error, or a timeout.
fn evaluate(src: &Path, eval: &Path, args: &Args) -> Result<Outcome, Unreadable> {
    let (Some(nixpkgs), Some(headers)) = (&args.nixpkgs, &args.headers) else {
        return Err(bad("--nixpkgs and --headers are needed to run the tests"));
    };
    let mut child = Command::new("nix-instantiate")
        .args(["--eval", "--strict", "--json"])
        .arg(eval)
        .arg("--arg")
        .arg("src")
        .arg(src)
        .arg("--arg")
        .arg("nixpkgs")
        .arg(nixpkgs)
        .arg("--arg")
        .arg("headers")
        .arg(headers)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| bad(format!("nix-instantiate: {e}")))?;
    // Drain stdout and stderr concurrently so large output cannot fill a 64 KiB pipe buffer and
    // deadlock `try_wait` until the timeout fires.
    let mut stdout_pipe = child.stdout.take().ok_or_else(|| bad("nix-instantiate: no stdout pipe"))?;
    let mut stderr_pipe = child.stderr.take().ok_or_else(|| bad("nix-instantiate: no stderr pipe"))?;
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(args.timeout);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(bad)? {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Ok(Outcome::Timeout);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_reader.join().map_err(|_| bad("nix-instantiate stdout reader panicked"))?;
    let stderr = stderr_reader.join().map_err(|_| bad("nix-instantiate stderr reader panicked"))?;
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr);
        let line = err.lines().rev().find(|l| l.trim_start().starts_with("error:")).unwrap_or("evaluation failed");
        return Ok(Outcome::Caught(short(line, 200)));
    }
    let failed: Vec<String> =
        serde_json::from_slice(&stdout).map_err(|e| bad(format!("the tests' output: {e}")))?;
    Ok(if failed.is_empty() { Outcome::Missed } else { Outcome::Caught(short(&failed.join("; "), 200)) })
}

/// Runs every mutant in `jobs` copies of the tree, and returns each one's outcome.
fn run_all(root: &Path, work: &Path, eval: &Path, mutants: &[Mutant], args: &Args) -> Result<Vec<Outcome>, Unreadable> {
    let jobs = args.jobs.clamp(1, mutants.len().max(1));
    let queue = Mutex::new(mutants.iter().enumerate().collect::<VecDeque<_>>());
    let results = Mutex::new(vec![None; mutants.len()]);
    let failure: Mutex<Option<Unreadable>> = Mutex::new(None);
    std::thread::scope(|s| {
        for j in 0..jobs {
            let (queue, results, failure) = (&queue, &results, &failure);
            s.spawn(move || {
                let job = || -> Result<(), Unreadable> {
                    let tree = work.join(format!("job-{j}"));
                    if tree.exists() {
                        std::fs::remove_dir_all(&tree).map_err(|e| bad(format!("{}: {e}", tree.display())))?;
                    }
                    copy_tree(root, &tree)?;
                    loop {
                        let next = queue.lock().map_err(|_| bad("a job panicked"))?.pop_front();
                        let Some((i, m)) = next else { return Ok(()) };
                        let path = tree.join(&m.file);
                        let original = read(&path)?;
                        std::fs::write(&path, m.apply(&original))
                            .map_err(|e| bad(format!("{}: {e}", path.display())))?;
                        let outcome = evaluate(&tree, eval, args);
                        std::fs::write(&path, &original).map_err(|e| bad(format!("{}: {e}", path.display())))?;
                        let outcome = outcome?;
                        eprintln!(
                            "nix-mutants: {} {}:{}: {}",
                            match outcome {
                                Outcome::Caught(_) => "caught ",
                                Outcome::Missed => "MISSED ",
                                Outcome::Timeout => "TIMEOUT",
                            },
                            m.file,
                            m.line,
                            m.key
                        );
                        results.lock().map_err(|_| bad("a job panicked"))?[i] = Some(outcome);
                    }
                };
                if let Err(e) = job()
                    && let Ok(mut f) = failure.lock()
                {
                    f.get_or_insert(e);
                    if let Ok(mut q) = queue.lock() {
                        q.clear();
                    }
                }
            });
        }
    });
    if let Some(e) = failure.into_inner().map_err(|_| bad("a job panicked"))? {
        return Err(e);
    }
    results
        .into_inner()
        .map_err(|_| bad("a job panicked"))?
        .into_iter()
        .map(|o| o.ok_or_else(|| bad("a mutant was not run")))
        .collect()
}

pub(crate) fn run(root: &Path, args: &Args) -> Result<Findings, Unreadable> {
    let files: Vec<String> =
        if args.files.is_empty() { DEFAULT_FILES.iter().map(|&f| f.to_owned()).collect() } else { args.files.clone() };
    let mut all = Vec::new();
    for f in &files {
        all.extend(mutants(f, &read(&root.join(f))?).map_err(bad)?);
    }
    if all.is_empty() {
        return Err(bad("no mutants in the files named"));
    }
    if args.list {
        for m in &all {
            println!("{}:{}: {}", m.file, m.line, m.key);
        }
        eprintln!("nix-mutants: {} mutants in {} files", all.len(), files.len());
        return Ok(vec![]);
    }
    let baseline_path = args.baseline.clone().unwrap_or_else(|| root.join("nix/nix-mutants-baseline.toml"));
    let mut b = load_baseline(&baseline_path)?;
    let work = root.join("target/nix-mutants");
    std::fs::create_dir_all(&work).map_err(|e| bad(format!("{}: {e}", work.display())))?;

    // The tree as it is must pass, or no mutant's outcome means anything.
    let clean = work.join("clean");
    if clean.exists() {
        std::fs::remove_dir_all(&clean).map_err(|e| bad(format!("{}: {e}", clean.display())))?;
    }
    copy_tree(root, &clean)?;
    let eval = work.join("eval.nix");
    std::fs::write(&eval, EVAL).map_err(|e| bad(format!("{}: {e}", eval.display())))?;
    match evaluate(&clean, &eval, args)? {
        Outcome::Missed => {}
        Outcome::Caught(what) => return Err(bad(format!("the unmutated tree fails its tests: {what}"))),
        Outcome::Timeout => return Err(bad("the unmutated tree's tests time out")),
    }

    let outcomes = run_all(root, &work, &eval, &all, args)?;
    let report_path = work.join("outcomes.txt");
    std::fs::write(&report_path, report(&all, &outcomes))
        .map_err(|e| bad(format!("{}: {e}", report_path.display())))?;
    let count = |want: fn(&Outcome) -> bool| outcomes.iter().filter(|o| want(o)).count();
    eprintln!(
        "nix-mutants: {} mutants, {} caught, {} missed, {} timeouts (each one's outcome: {})",
        all.len(),
        count(|o| matches!(o, Outcome::Caught(_))),
        count(|o| *o == Outcome::Missed),
        count(|o| *o == Outcome::Timeout),
        report_path.display()
    );
    for (m, _) in all.iter().zip(&outcomes).filter(|(_, o)| **o == Outcome::Timeout) {
        eprintln!("nix-mutants: timeout, not gated: {}:{}: {}", m.file, m.line, m.key);
    }

    let mutated: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    let mut verdict = judge(&b, &mutated, &all, &outcomes);
    if args.write {
        let max = b.max.min(verdict.entries);
        rewrite(&baseline_path, &verdict.stale, max)?;
        eprintln!(
            "nix-mutants: {} rewritten: {} removed, max = {max}",
            baseline_path.display(),
            verdict.stale.len(),
        );
        b = load_baseline(&baseline_path)?;
        verdict = judge(&b, &mutated, &all, &outcomes);
    }
    Ok(verdict.findings)
}

/// Each mutant's line, key and outcome, one per line.
fn report(all: &[Mutant], outcomes: &[Outcome]) -> String {
    let mut out = String::new();
    for (m, o) in all.iter().zip(outcomes) {
        let what = match o {
            Outcome::Caught(what) => format!("caught by {what}"),
            Outcome::Missed => "MISSED".to_owned(),
            Outcome::Timeout => "TIMEOUT".to_owned(),
        };
        let _ = writeln!(out, "{}:{}: {}: {what}", m.file, m.line, m.key);
    }
    out
}

/// What a run finds against the baseline.
struct Verdict {
    /// The survivors the baseline does not list.
    #[cfg(test)]
    unlisted: Vec<(String, String)>,
    /// The entries of the mutated files whose mutant was caught or is gone; a mutant that timed
    /// out is neither caught nor a survivor, so its entry stays.
    stale: BTreeSet<(String, String)>,
    findings: Findings,
    /// The entries left once the stale ones go.
    entries: usize,
}

/// The run's survivors against the baseline `b`. Only the files in `mutated` are judged: a run
/// over some files leaves the others' entries alone.
fn judge(b: &Baseline, mutated: &BTreeSet<&str>, all: &[Mutant], outcomes: &[Outcome]) -> Verdict {
    let with = |want: &Outcome| -> BTreeMap<(String, String), usize> {
        all.iter()
            .zip(outcomes)
            .filter(|(_, o)| *o == want)
            .map(|(m, _)| ((m.file.clone(), m.key.clone()), m.line))
            .collect()
    };
    let survivors = with(&Outcome::Missed);
    let timed_out = with(&Outcome::Timeout);
    let stale: BTreeSet<(String, String)> = b
        .entries
        .keys()
        .filter(|e| mutated.contains(e.0.as_str()) && !survivors.contains_key(*e) && !timed_out.contains_key(*e))
        .cloned()
        .collect();
    let unlisted: Vec<(String, String)> = survivors.keys().filter(|s| !b.entries.contains_key(*s)).cloned().collect();
    let mut findings: Findings = unlisted
        .iter()
        .map(|s| {
            format!("{}:{}: no test catches `{}`: kill it with a test, or list it with why", s.0, survivors[s], s.1)
        })
        .collect();
    findings
        .extend(stale.iter().map(|(f, k)| format!("{f}: `{k}` is no longer a survivor: remove its entry (--write)")));
    let entries = b.entries.len() - stale.len();
    if entries > b.max {
        findings.push(format!("{entries} entries, more than max = {}", b.max));
    }
    Verdict {
        #[cfg(test)]
        unlisted,
        stale,
        findings,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(text: &str) -> Vec<String> {
        mutants("t.nix", text).unwrap().into_iter().map(|m| m.key).collect()
    }

    #[test]
    fn each_operator_is_mutated_under_its_bindings() {
        assert_eq!(
            keys("{ a.b = x: if x == 1 && !y then lib.optional z \"e\" ++ w else true; }"),
            [
                "replace if condition with true in a.b",
                "replace if condition with false in a.b",
                "replace == with != in a.b",
                "replace 1 with 2 in a.b",
                "replace 1 with 0 in a.b",
                "replace && with || in a.b",
                "delete ! in a.b",
                "replace lib.optional with [ ] in a.b",
                "delete ++ w in a.b",
                "replace true with false in a.b",
            ]
        );
    }

    #[test]
    fn identical_keys_in_a_file_are_numbered() {
        assert_eq!(keys("{ c = [ (a == b) (a == b) ]; }"), ["replace == with != in c", "replace == with != in c #2"]);
    }

    /// Every mutant of the library parses: a replacement is wrapped where the context could
    /// read it otherwise.
    #[test]
    fn every_mutant_of_the_library_parses() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut count = 0;
        for f in DEFAULT_FILES {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            for m in mutants(f, &text).unwrap() {
                let mutated = m.apply(&text);
                assert!(rnix::Root::parse(&mutated).errors().is_empty(), "{f}:{}: {} does not parse", m.line, m.key);
                assert_ne!(mutated, text, "{f}:{}: {} changes nothing", m.line, m.key);
                count += 1;
            }
        }
        assert!(count > 100, "{count} mutants");
    }

    #[test]
    fn a_file_that_does_not_parse_is_refused() {
        assert!(mutants("t.nix", "{ a = ; }").is_err());
    }

    #[test]
    fn the_gate_flags_unlisted_survivors_and_stale_entries_but_never_a_timeout() {
        let m = |file: &str, key: &str| Mutant {
            file: file.to_owned(),
            line: 1,
            key: key.to_owned(),
            start: 0,
            end: 0,
            replacement: String::new(),
        };
        let b = Baseline {
            max: 3,
            entries: [
                (("a.nix".to_owned(), "listed".to_owned()), "why".to_owned()),
                (("a.nix".to_owned(), "caught now".to_owned()), "why".to_owned()),
                (("a.nix".to_owned(), "slow".to_owned()), "why".to_owned()),
                (("b.nix".to_owned(), "not run".to_owned()), "why".to_owned()),
            ]
            .into(),
        };
        let all = [m("a.nix", "listed"), m("a.nix", "caught now"), m("a.nix", "slow"), m("a.nix", "new")];
        let outcomes = [Outcome::Missed, Outcome::Caught("t".to_owned()), Outcome::Timeout, Outcome::Missed];
        let v = judge(&b, &["a.nix"].into(), &all, &outcomes);
        assert_eq!(v.unlisted, [("a.nix".to_owned(), "new".to_owned())]);
        assert_eq!(v.stale, [("a.nix".to_owned(), "caught now".to_owned())].into());
        assert_eq!(v.entries, 3);
        assert_eq!(v.findings.len(), 2, "{:?}", v.findings);
    }
}
