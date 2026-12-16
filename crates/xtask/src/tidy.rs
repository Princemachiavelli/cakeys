//! The policies over the workspace's Rust sources that no type, visibility or clippy lint can
//! hold (checks.source-lint; docs/DEVELOPMENT.md, "Environment and the checks"). What clippy
//! can say is in clippy.toml: only the parsers call `Reason::malformed` (`disallowed-methods`,
//! with an `#[expect]` in each parser). Each policy reads the parsed sources, a macro's body as
//! its tokens, so a comment or a string that quotes a needle does not match it; and each fails
//! when it finds nothing to check, so a renamed subject cannot make it pass empty.
//!
//! - `skip`: every test skips through crates/test-skip.rs. No other string of crates/ starts
//!   with `skipping`, the message that the helper prints.
//! - `harness`: the harness helpers of crates/cli/tests/common/ are written once. No other file
//!   of cakeys' tests implements `Deref`, runs `tpm2_ptool` itself, names a `CARGO_BIN_EXE_`
//!   binary instead of going through `Run`, spells the P-256 OID, or reads a `CAKEYS_*_MODULE`
//!   variable. No test of any crate checks the patched cryptoki's HMAC key type itself
//!   (`SHA384_HMAC` against `0x2c`), or reads an opt-in variable of a hardware suite
//!   (`OptIn { vars }` in common/mod.rs) instead of going through `opted_in`.
//! - `untraced`: a test that puts its own p11-fault in front of a module (it calls
//!   `fault_shim()`, or a function of its file that does) is named in nix/test-tokens.sh's
//!   untraced case, unless its whole suite is (`fault/*`). Otherwise the shim's calls to the
//!   module count as the tool's in the coverage trace.
//! - `units`: each `[[unit]]` row of a fault table (`crates/*/tests/fault_matrix/*.toml`) names a
//!   `fn` in crates/ whose body names the row's rule (`Rule::<Variant>`, or the rule's name in
//!   quotes), or asserts the row's check (`Check::<Variant>` and `assert_fires`), and says why
//!   no cell can.
//! - `held`: the tables of the tests that hold each plan rule (`RULE_TABLES`) give every rule
//!   of `cakeys_core::Rule` and no other name, each with tests (`"<path> <fn>"`, a `#[test]` fn
//!   in that file) or with the reason why no path of the tool meets it (`not-met`).
//! - `reconcile`: every check that crates/core/src/reconcile.rs refuses by, outside
//!   `#[cfg(test)]`, is a lock check (`lock.…`) or `identity.material`, so the lock model
//!   (`crates/core/tests/lock_mbt.rs`) maps each of its refusals through the check.
//! - `fuzzing`: every `mod fuzzing` carries `GATE`, so the fuzz targets' entry points are built
//!   only for the tests and the `fuzzing` feature.
//! - `exit-codes`: every `` `Variant` (NN) `` in a comment of a crate's src/ names a `KmError`
//!   variant and the code with which `KmError::exit_code` (crates/core/src/error.rs) exits it.
//! - `scripts`: no shell script under nix/ or scripts/ keeps a hand-copied exit-code table
//!   (`[17]="…"`) or compares an exit status directly with `22` (read it from `--help`).
//!
//! The names of the rules and checks are read from crates/core/src/check.rs (`names!`), and the
//! exit codes from the `match` of `exit_code`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use syn::visit::Visit;

use crate::doc_references::walk;
use crate::rust::{self, Leaf, Lit, Source, calls, reads};
use crate::{Findings, Unreadable};

/// The tables of the tests that hold each plan rule: cakeys' entry paths, and camigrate's.
const RULE_TABLES: [&str; 2] = ["crates/cli/tests/rules.toml", "crates/camigrate/tests/rules.toml"];
/// The attribute every `mod fuzzing` carries, its tokens without spaces.
const GATE: &str = r#"cfg(any(test,feature="fuzzing"))"#;
const SKIP_HELPER: &str = "crates/test-skip.rs";
const HARNESS: &str = "crates/cli/tests/common/";
const HARNESS_MOD: &str = "crates/cli/tests/common/mod.rs";
const TEST_TOKENS: &str = "nix/test-tokens.sh";
const CHECK_NAMES: &str = "crates/core/src/check.rs";
const ERRORS: &str = "crates/core/src/error.rs";
const RECONCILE: &str = "crates/core/src/reconcile.rs";
const P256_OID: [&str; 8] = ["0x2a", "0x86", "0x48", "0xce", "0x3d", "0x03", "0x01", "0x07"];
/// This crate: its own fixtures quote every needle.
const OWN: &str = "crates/xtask/";

static MODULE_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^CAKEYS_\w+_MODULE$").unwrap());
static DOCUMENTED_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`(\w+)` \((\d+)\)").unwrap());
/// A shell array entry keyed by a failure's exit code: a copy of the exit-code table, which
/// drifted from the tools' when the codes grew.
static EXIT_TABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(?:1\d|2[0-2])\]=").unwrap());
/// A comparison of a value with 22, the exit code that says the lock was written. A script that
/// accepts that code reads it from the `--help` table of the build it runs, because a copy of the
/// code in the script does not follow the build.
static LOCK_WRITTEN_COMPARED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?:=|-eq|-ne)\s*["']?22\b"#).unwrap());

/// The workspace's sources under crates/ (this crate's left out), each parsed once.
struct Tree<'a> {
    root: &'a Path,
    sources: Vec<Source>,
}

impl Tree<'_> {
    fn source(&self, rel: &str) -> Result<&Source, Unreadable> {
        self.sources.iter().find(|s| s.rel == rel).ok_or_else(|| Unreadable(format!("{rel}: not there")))
    }

    /// The integration tests: every source under a crate's tests/.
    fn tests(&self) -> impl Iterator<Item = &Source> {
        self.sources.iter().filter(|s| s.rel.split('/').nth(2) == Some("tests"))
    }

    fn src(&self) -> impl Iterator<Item = &Source> {
        self.sources.iter().filter(|s| s.rel.split('/').nth(2) == Some("src"))
    }

    /// The variants of `enum` in `names!` of `CHECK_NAMES`: variant -> name.
    fn names(&self, enum_: &str) -> Result<BTreeMap<String, String>, Unreadable> {
        enum_names(self.source(CHECK_NAMES)?, enum_)
    }
}

/// The variants of `enum_` in `names!` of `s` (`crates/core/src/check.rs`): variant -> name.
pub(crate) fn enum_names(s: &Source, enum_: &str) -> Result<BTreeMap<String, String>, Unreadable> {
    for item in &s.file.items {
        let syn::Item::Macro(m) = item else { continue };
        if !m.mac.path.is_ident("names") {
            continue;
        }
        let l = rust::leaves(m.mac.tokens.clone());
        if !(reads(&l, 0, &[enum_, "{"])) {
            continue;
        }
        let mut out = BTreeMap::new();
        let mut depth = 0;
        for (i, leaf) in l.iter().enumerate().skip(1) {
            match leaf {
                Leaf::Open(_) => depth += 1,
                Leaf::Close(_) => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
            if depth == 1
                && let (Some(v), true, Some(name)) =
                    (leaf.ident(), l.get(i + 1).is_some_and(|x| x.is("=")), l.get(i + 2).and_then(Leaf::str))
            {
                out.insert(v.to_owned(), name.to_owned());
            }
        }
        return Ok(out);
    }
    Err(Unreadable(format!("{}: no names! {{ {enum_} {{ … }} }}", s.rel)))
}

/// A policy: its findings over the tree, and its count of what it checked.
type Policy = for<'a> fn(&'a Tree<'a>, &FnIndex<'a>) -> Result<(Findings, String), Unreadable>;

/// Runs every policy over the tree at `root`: each one's count of what it checked on stdout,
/// and its findings.
///
/// # Errors
///
/// A source or table it cannot read.
pub(crate) fn run(root: &Path) -> Result<Findings, Unreadable> {
    let sources = rust::sources(root, &["crates"])?.into_iter().filter(|s| !s.rel.starts_with(OWN)).collect();
    let tree = Tree { root, sources };
    let fns = fn_index(&tree);
    let policies: [(&str, Policy); 9] = [
        ("skip", |t, _| Ok(skip(t))),
        ("harness", |t, _| harness(t)),
        ("untraced", |t, _| untraced(t)),
        ("units", units),
        ("held", held),
        ("reconcile", |t, _| reconcile(t)),
        ("fuzzing", |t, _| Ok(fuzzing(t))),
        ("exit-codes", |t, _| exit_codes(t)),
        ("scripts", |t, _| scripts(t)),
    ];
    let mut findings = Vec::new();
    for (name, policy) in policies {
        let (found, summary) = policy(&tree, &fns)?;
        println!("{name}: {summary}");
        findings.extend(found.into_iter().map(|f| format!("{name}: {f}")));
    }
    Ok(findings)
}

fn skip(tree: &Tree) -> (Findings, String) {
    let (mut found, mut failures) = (0, Vec::new());
    for s in &tree.sources {
        for leaf in s.leaves() {
            if let Leaf::Lit(Lit::Str(v), line) = &leaf
                && v.starts_with("skipping")
            {
                if s.rel == SKIP_HELPER {
                    found += 1;
                } else {
                    failures.push(format!("{}: a skip of its own; skip through {SKIP_HELPER}'s `skip`", s.at(*line)));
                }
            }
        }
    }
    if found == 0 {
        failures.push(format!("{SKIP_HELPER}: no skip message: the policy has no helper to name"));
    }
    (failures, format!("{found} skip helper"))
}

/// Each `var("…")` or `var_os("…")`: (its line, the variable).
fn env_reads(l: &[Leaf]) -> Vec<(usize, &str)> {
    (0..l.len().saturating_sub(2))
        .filter(|&i| (l[i].is("var") || l[i].is("var_os")) && l[i + 1].is("("))
        .filter_map(|i| Some((l[i + 2].line()?, l[i + 2].str()?)))
        .collect()
}

/// The variables of every `OptIn { vars: [...] }` in `HARNESS_MOD`.
fn opt_in_vars(tree: &Tree) -> Result<BTreeSet<String>, Unreadable> {
    struct Vars(BTreeSet<String>);
    impl Visit<'_> for Vars {
        fn visit_expr_struct(&mut self, e: &syn::ExprStruct) {
            if e.path.is_ident("OptIn") {
                for f in &e.fields {
                    if let syn::Member::Named(n) = &f.member
                        && n == "vars"
                        && let syn::Expr::Array(a) = &f.expr
                    {
                        for x in &a.elems {
                            if let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) = x {
                                self.0.insert(s.value());
                            }
                        }
                    }
                }
            }
            syn::visit::visit_expr_struct(self, e);
        }
    }
    let mut v = Vars(BTreeSet::new());
    v.visit_file(&tree.source(HARNESS_MOD)?.file);
    Ok(v.0)
}

/// Each `impl … Deref for …`: the line of its `Deref`.
fn deref_impls(file: &syn::File) -> Vec<usize> {
    struct Impls(Vec<usize>);
    impl Visit<'_> for Impls {
        fn visit_item_impl(&mut self, i: &syn::ItemImpl) {
            if let Some((path, _)) = &i.trait_
                && let Some(last) = path.segments.last()
                && last.ident == "Deref"
            {
                self.0.push(last.ident.span().start().line);
            }
            syn::visit::visit_item_impl(self, i);
        }
    }
    let mut v = Impls(Vec::new());
    v.visit_file(file);
    v.0
}

fn harness(tree: &Tree) -> Result<(Findings, String), Unreadable> {
    let opt_in = opt_in_vars(tree)?;
    let mut failures = Vec::new();
    if opt_in.is_empty() {
        failures.push(format!("{HARNESS_MOD}: no OptIn {{ vars }}: the policy has no variable to look for"));
    }
    let mut checked = 0;
    for s in tree.tests().filter(|s| s.rel != HARNESS_MOD) {
        checked += 1;
        let l = s.leaves();
        let mut found = |line: usize, what: &str| failures.push(format!("{}: {what}", s.at(line)));
        for (i, leaf) in l.iter().enumerate() {
            if reads(&l, i, &["SHA384_HMAC", ")", "=="])
                && matches!(l.get(i + 3), Some(Leaf::Lit(Lit::Other(n), _)) if n == "0x2c")
            {
                found(
                    leaf.line().unwrap_or(0),
                    "the HMAC key type checked again: call hmac_types_fixed or require_hmac_types_fixed",
                );
            }
        }
        for (line, var) in env_reads(&l) {
            if opt_in.contains(var) {
                found(line, &format!("reads the opt-in variable {var}: opt in through `opted_in`"));
            }
        }
        if !s.rel.starts_with("crates/cli/tests/") || s.rel.starts_with(HARNESS) {
            continue;
        }
        for line in deref_impls(&s.file) {
            found(line, "a suite's own Deref, written again outside tests/common/");
        }
        for (i, leaf) in l.iter().enumerate() {
            if reads(&l, i, &["Command", "::", "new", "("]) && l.get(i + 4).and_then(Leaf::str) == Some("tpm2_ptool") {
                found(leaf.line().unwrap_or(0), "a raw tpm2_ptool, written again outside tests/common/");
            }
            if let Leaf::Lit(Lit::Str(v), line) = leaf
                && v.starts_with("CARGO_BIN_EXE_")
            {
                found(*line, "a run of the binary bypassing Run, written again outside tests/common/");
            }
            let oid = P256_OID.iter().enumerate().all(|(k, byte)| {
                matches!(l.get(i + 2 * k), Some(Leaf::Lit(Lit::Other(n), _)) if n.eq_ignore_ascii_case(byte))
                    && (k + 1 == P256_OID.len() || l.get(i + 2 * k + 1).is_some_and(|c| c.is(",")))
            });
            if oid {
                found(leaf.line().unwrap_or(0), "the P-256 OID, written again outside tests/common/");
            }
        }
        for (line, var) in env_reads(&l) {
            if MODULE_VAR.is_match(var) {
                found(line, &format!("a suite's module ({var}) read past the gate, outside tests/common/"));
            }
        }
    }
    Ok((failures, format!("{checked} test sources, {} opt-in variables", opt_in.len())))
}

fn untraced(tree: &Tree) -> Result<(Findings, String), Unreadable> {
    let script = rust::read(tree.root, TEST_TOKENS)?;
    let joined = script.replace("\\\n", " ");
    let Some(case) = joined.lines().map(str::trim).find_map(|l| l.strip_suffix(") untraced=1 ;;")) else {
        return Ok((vec![format!("{TEST_TOKENS}: no `…) untraced=1 ;;` case")], "no untraced case".into()));
    };
    let listed: BTreeSet<&str> = case.split('|').map(str::trim).collect();
    let (mut failures, mut shimmed) = (Vec::new(), 0);
    for s in tree.tests() {
        // crates/<crate>/tests/<suite>.rs: a suite, not a file it reaches.
        let parts: Vec<&str> = s.rel.split('/').collect();
        let [_, _, _, file] = parts.as_slice() else { continue };
        let suite = file.trim_end_matches(".rs");
        if listed.contains(format!("{suite}/*").as_str()) {
            continue;
        }
        let fns = s.fns();
        let bodies: Vec<Vec<Leaf>> = fns.iter().map(rust::Fn::leaves).collect();
        // A test calls the shim itself, or transitively through helper functions in its file.
        let mut shims = BTreeSet::from(["fault_shim".to_owned()]);
        loop {
            let mut added = false;
            for (f, body) in fns.iter().zip(&bodies) {
                if !f.is_test() && !shims.contains(&f.name) && shims.iter().any(|name| calls(body, name)) {
                    shims.insert(f.name.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        for (f, body) in fns.iter().zip(&bodies) {
            if f.is_test() && shims.iter().any(|name| calls(body, name)) {
                shimmed += 1;
                if !listed.contains(format!("{suite}/{}", f.name).as_str()) {
                    failures.push(format!(
                        "{}: {} runs its own p11-fault traced: add {suite}/{} to {TEST_TOKENS}'s untraced case",
                        s.rel, f.name, f.name
                    ));
                }
            }
        }
    }
    if shimmed == 0 {
        failures.push(format!(
            "{TEST_TOKENS}: no test outside a whole untraced suite calls fault_shim(): the policy reads nothing"
        ));
    }
    Ok((failures, format!("{shimmed} tests with their own fault shim")))
}

/// Every fn with a body in crates/, by name: (its source's path, its parsed fn). Bodies are
/// tokenized lazily only when a policy inspects them.
type FnIndex<'a> = HashMap<String, Vec<(&'a str, rust::Fn<'a>)>>;

fn fn_index<'a>(tree: &'a Tree<'a>) -> FnIndex<'a> {
    let mut out: FnIndex<'a> = HashMap::new();
    for s in &tree.sources {
        for f in s.fns() {
            out.entry(f.name.clone()).or_default().push((s.rel.as_str(), f));
        }
    }
    out
}

#[derive(Deserialize)]
struct FaultTable {
    #[serde(default)]
    unit: Vec<UnitRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitRow {
    rule: String,
    test: String,
    why: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldEntry {
    tests: Option<Vec<String>>,
    #[serde(rename = "not-met")]
    not_met: Option<String>,
}

fn read_toml<T: serde::de::DeserializeOwned>(root: &Path, rel: &str) -> Result<T, Unreadable> {
    toml::from_str(&rust::read(root, rel)?).map_err(|e| Unreadable(format!("{rel}: {e}")))
}

fn units<'a>(tree: &'a Tree<'a>, fns: &FnIndex<'a>) -> Result<(Findings, String), Unreadable> {
    let rules = tree.names("Rule")?;
    let checks = tree.names("Check")?;
    let by_rule: HashMap<&str, &str> = rules.iter().map(|(v, n)| (n.as_str(), v.as_str())).collect();
    let by_check: HashMap<&str, &str> = checks.iter().map(|(v, n)| (n.as_str(), v.as_str())).collect();
    let mut tables: Vec<String> = Vec::new();
    for c in std::fs::read_dir(tree.root.join("crates")).into_iter().flatten().flatten() {
        let dir = c.path().join("tests/fault_matrix");
        for t in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if t.path().extension().is_some_and(|x| x == "toml") {
                tables.push(t.path().strip_prefix(tree.root).unwrap_or(&t.path()).to_string_lossy().into_owned());
            }
        }
    }
    tables.sort();
    let (mut failures, mut n) = (Vec::new(), 0);
    for rel in &tables {
        let table: FaultTable = read_toml(tree.root, rel)?;
        for u in table.unit {
            n += 1;
            let at = format!("{rel}: unit {} ({})", u.rule, u.test);
            if u.why.trim().is_empty() {
                failures.push(format!("{at}: no why"));
            }
            let (pattern, needs_assert) = if let Some(v) = by_rule.get(u.rule.as_str()) {
                (["Rule", "::", v], false)
            } else if let Some(v) = by_check.get(u.rule.as_str()) {
                (["Check", "::", v], true)
            } else {
                failures.push(format!("{at}: no rule or check {}", u.rule));
                continue;
            };
            let Some(bodies) = fns.get(&u.test) else {
                failures.push(format!("{at}: no fn {} in crates/", u.test));
                continue;
            };
            let names = |b: &[Leaf]| {
                let named = (0..b.len()).any(|i| reads(b, i, &pattern))
                    || (!needs_assert && b.iter().any(|l| l.str() == Some(u.rule.as_str())));
                named && (!needs_assert || calls(b, "assert_fires"))
            };
            if !bodies.iter().any(|(_, f)| names(&f.leaves())) {
                let how = if needs_assert { " in assert_fires" } else { "" };
                failures.push(format!("{at}: fn {} does not name it{how}", u.test));
            }
        }
    }
    if n == 0 {
        failures.push("crates/*/tests/fault_matrix/*.toml: no [[unit]] row: the policy reads nothing".into());
    }
    Ok((failures, format!("{n} unit rows")))
}

fn held<'a>(tree: &'a Tree<'a>, fns: &FnIndex<'a>) -> Result<(Findings, String), Unreadable> {
    let rules: BTreeSet<String> = tree.names("Rule")?.into_values().collect();
    let (mut failures, mut n) = (Vec::new(), 0);
    for rel in RULE_TABLES {
        if !tree.root.join(rel).is_file() {
            failures.push(format!("{rel}: not there"));
            continue;
        }
        let table: BTreeMap<String, HeldEntry> = read_toml(tree.root, rel)?;
        for name in rules.iter().filter(|r| !table.contains_key(*r)) {
            failures.push(format!("{rel}: no entry for the rule {name}"));
        }
        for (name, entry) in &table {
            let at = format!("{rel}: {name}");
            if !rules.contains(name) {
                failures.push(format!("{at}: no rule of that name"));
            }
            if entry.tests.is_some() == entry.not_met.is_some() {
                failures.push(format!("{at}: give either tests or not-met"));
                continue;
            }
            if let Some(why) = &entry.not_met {
                if why.trim().is_empty() {
                    failures.push(format!("{at}: not-met says no reason"));
                }
                continue;
            }
            let tests = entry.tests.as_deref().unwrap_or_default();
            if tests.is_empty() {
                failures.push(format!("{at}: no tests"));
            }
            for named in tests {
                n += 1;
                let (path, test) = named.split_once(' ').unwrap_or((named, ""));
                let there = fns.get(test).is_some_and(|v| v.iter().any(|(p, f)| *p == path && f.is_test()));
                if !there {
                    failures.push(format!("{at}: no #[test] fn {test} in {path}"));
                }
            }
        }
    }
    Ok((failures, format!("{n} tests named by {} tables", RULE_TABLES.len())))
}

fn reconcile(tree: &Tree) -> Result<(Findings, String), Unreadable> {
    let checks = tree.names("Check")?;
    let s = tree.source(RECONCILE)?;
    let l = rust::leaves(rust::item_tokens(&rust::without_cfg_test(&s.file.items)));
    let (mut failures, mut n) = (Vec::new(), 0);
    for i in 0..l.len() {
        if reads(&l, i, &["Check", "::"])
            && let Some(Leaf::Ident(v, line)) = l.get(i + 2)
        {
            n += 1;
            let lock = checks.get(v).is_some_and(|name| name.starts_with("lock.") || name == "identity.material");
            if !lock {
                failures.push(format!("{}: refuses by Check::{v}, which is no lock check", s.at(*line)));
            }
        }
    }
    if n == 0 {
        failures.push(format!("{RECONCILE}: names no Check: the policy reads nothing"));
    }
    Ok((failures, format!("{n} checks named")))
}

fn fuzzing(tree: &Tree) -> (Findings, String) {
    struct Mods(Vec<(usize, bool)>);
    impl Visit<'_> for Mods {
        fn visit_item_mod(&mut self, m: &syn::ItemMod) {
            if m.ident == "fuzzing" {
                let gated = m.attrs.iter().any(|a| {
                    let meta = quote::ToTokens::to_token_stream(&a.meta).to_string();
                    meta.split_whitespace().collect::<String>() == GATE
                });
                self.0.push((m.ident.span().start().line, gated));
            }
            syn::visit::visit_item_mod(self, m);
        }
    }
    let (mut failures, mut n) = (Vec::new(), 0);
    for s in &tree.sources {
        let mut v = Mods(Vec::new());
        v.visit_file(&s.file);
        for (line, gated) in v.0 {
            n += 1;
            if !gated {
                failures.push(format!("{}: `mod fuzzing` without #[{GATE}]", s.at(line)));
            }
        }
    }
    if n == 0 {
        failures.push("crates/: no `mod fuzzing`: the policy reads nothing".into());
    }
    (failures, format!("{n} fuzzing modules"))
}

/// The code `KmError::exit_code` returns for each variant: its `match` arms.
fn exit_code_table(s: &Source) -> BTreeMap<String, u64> {
    struct Arms(BTreeMap<String, u64>);
    impl Visit<'_> for Arms {
        fn visit_arm(&mut self, arm: &syn::Arm) {
            if let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(code), .. }) = &*arm.body
                && let Ok(code) = code.base10_parse::<u64>()
            {
                let l = rust::leaves(quote::ToTokens::to_token_stream(&arm.pat));
                for i in 0..l.len() {
                    if reads(&l, i, &["KmError", "::"])
                        && let Some(v) = l.get(i + 2).and_then(Leaf::ident)
                    {
                        self.0.insert(v.to_owned(), code);
                    }
                }
            }
            syn::visit::visit_arm(self, arm);
        }
    }
    let mut arms = Arms(BTreeMap::new());
    for item in &s.file.items {
        let syn::Item::Impl(i) = item else { continue };
        for ii in &i.items {
            if let syn::ImplItem::Fn(f) = ii
                && f.sig.ident == "exit_code"
            {
                arms.visit_block(&f.block);
            }
        }
    }
    arms.0
}

fn exit_codes(tree: &Tree) -> Result<(Findings, String), Unreadable> {
    let codes = exit_code_table(tree.source(ERRORS)?);
    if codes.is_empty() {
        return Ok((vec![format!("{ERRORS}: no `KmError::… => code` in fn exit_code")], "no exit codes".into()));
    }
    let (mut failures, mut n) = (Vec::new(), 0);
    for s in tree.src() {
        for (line, text) in s.comments() {
            for (k, text_line) in text.lines().enumerate() {
                for m in DOCUMENTED_CODE.captures_iter(text_line) {
                    let Some(&code) = codes.get(&m[1]) else { continue };
                    n += 1;
                    let said: u64 = m[2].parse().unwrap_or(u64::MAX);
                    if said != code {
                        failures.push(format!("{}: `{}` ({said}), but it exits {code}", s.at(line + k), &m[1]));
                    }
                }
            }
        }
    }
    if n == 0 {
        failures.push("crates/*/src: no documented exit code: the policy reads nothing".into());
    }
    Ok((failures, format!("{n} documented codes")))
}

fn scripts(tree: &Tree) -> Result<(Findings, String), Unreadable> {
    let mut files = walk(tree.root, "nix", |p| p.extension().is_some_and(|x| x == "sh"));
    files.extend(walk(tree.root, "scripts", |p| p.extension().is_some_and(|x| x == "sh")));
    let mut failures = Vec::new();
    for rel in &files {
        let text = rust::read(tree.root, rel)?;
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if EXIT_TABLE.is_match(line) {
                failures.push(format!(
                    "{rel}:{n}: an exit code's meaning copied by hand: read `cakeys --help`'s table, as nix/demo.sh does"
                ));
            }
            if LOCK_WRITTEN_COMPARED.is_match(line) {
                failures.push(format!(
                    "{rel}:{n}: an exit status compared with 22, the lock-written code, copied by hand: read it from the \
                     tool's `--help` table, as scripts/xversion.sh does"
                ));
            }
        }
    }
    if files.is_empty() {
        failures.push("nix/, scripts/: no shell scripts: the policy reads nothing".into());
    }
    Ok((failures, format!("{} shell scripts", files.len())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    const RULES: [&str; 2] = ["placement", "locator-free"];

    fn held_table() -> String {
        RULES
            .iter()
            .map(|r| format!("[{r}]\ntests = [\"crates/cli/tests/t.rs held_{}\"]\n\n", r.replace('-', "_")))
            .collect::<Vec<_>>()
            .concat()
    }

    const CAMIGRATE_HELD: &str = "[placement]\nnot-met = \"nothing lands\"\n\n[locator-free]\ntests = [\"crates/cli/tests/t.rs held_placement\"]\n";

    const T_RS: &str = r#"
// A comment may quote "skipping", env!("CARGO_BIN_EXE_cakeys") and fault_shim().
const S: &str = "the CARGO_BIN_EXE_ variables, and skipping";
#[test]
fn held_placement() {}
#[test]
fn held_locator_free() {}
#[test]
fn traced_shim() { let s = fault_shim(); }
#[test]
fn fires_placement() { assert_eq!(e.rule(), Some(Rule::Placement)); }
#[test]
fn fires_locator_free() { assert_eq!(row.rule.as_deref(), Some("locator-free")); }
#[test]
fn fires_chain_length() { assert_fires(&e, Check::ChainLength); }
"#;

    const ERROR_RS: &str = r"
impl KmError {
    /// `Conflict` (13) when it differs, `NotFound` (11) when it is gone.
    pub fn exit_code(&self) -> u8 {
        match self {
            KmError::HashMismatch { .. } => 10,
            KmError::NotFound(_) | KmError::Gone(_) => 11,
            KmError::Conflict(_) => 13,
        }
    }
}
";

    const RECONCILE_RS: &str = r#"
fn f() -> Reason { Reason::check(Check::LockSpec, "") }
fn g() { let c = Check::IdentityMaterial; }
#[cfg(test)]
mod tests {
    fn t() { assert_fires(&x, Check::ChainLength); }
}
"#;

    /// A tree where every policy holds, each with one subject at least.
    fn tree() -> Fixture {
        let held = held_table();
        Fixture::new(&[
            ("crates/test-skip.rs", "pub fn skip(name: &str) { eprintln!(\"skipping {name}\"); }\n"),
            (
                "crates/core/src/check.rs",
                r#"
macro_rules! names { ($($t:tt)*) => {}; }
names! {
    /// A rule.
    Rule {
        /// Placed.
        Placement = "placement",
        LocatorFree = "locator-free",
    }
}
names! {
    Check {
        LockSpec = "lock.spec",
        IdentityMaterial = "identity.material",
        ChainLength = "chain.length",
    }
}
"#,
            ),
            ("crates/core/src/error.rs", ERROR_RS),
            ("crates/core/src/reconcile.rs", RECONCILE_RS),
            (
                "crates/core/src/lib.rs",
                r#"
/// The entry points.
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
// `Conflict` (13), in a comment.
const S: &str = "`Conflict` (14) in a string";
"#,
            ),
            (
                "crates/cli/tests/common/mod.rs",
                r#"
pub const FTPM_OPT_IN: OptIn<2> =
    OptIn { vars: ["CAKEYS_FTPM_MODULE", "CAKEYS_FTPM_PROFILE"], require: "CAKEYS_FTPM_REQUIRE" };
impl std::ops::Deref for Env { type Target = Suite; }
pub fn module() -> String { std::env::var("CAKEYS_FTPM_MODULE").unwrap() }
pub const P256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub fn fixed() -> bool { std::os::raw::c_ulong::from(KeyType::SHA384_HMAC) == 0x2c }
"#,
            ),
            ("crates/cli/tests/t.rs", T_RS),
            ("crates/cli/tests/fault.rs", "#[test]\nfn any() { let s = fault_shim(); }\n"),
            (
                "crates/cli/tests/fault_matrix/cakeys.toml",
                r#"
[[unit]]
rule = "placement"
test = "fires_placement"
why = "no cell can"

[[unit]]
rule = "locator-free"
test = "fires_locator_free"
why = "no cell can"

[[unit]]
rule = "chain.length"
test = "fires_chain_length"
why = "no cell can"
"#,
            ),
            ("crates/cli/tests/rules.toml", &held),
            ("crates/camigrate/tests/rules.toml", CAMIGRATE_HELD),
            ("nix/test-tokens.sh", "case $suite/$test in\nfault/* | t/traced_shim) untraced=1 ;;\nesac\n"),
        ])
    }

    fn passes(f: &Fixture) {
        let found = run(&f.root).unwrap();
        assert!(found.is_empty(), "{found:#?}");
    }

    /// The tree with `files` written over it fails, each of `said` in a finding.
    fn fails(f: &Fixture, files: &[(&str, &str)], said: &[&str]) {
        f.write(files);
        let found = run(&f.root).unwrap();
        assert!(!found.is_empty(), "passed");
        for s in said {
            assert!(found.iter().any(|x| x.contains(s)), "{s:?} not in {found:#?}");
        }
    }

    fn t_rs_with(extra: &str) -> String {
        format!("{T_RS}{extra}\n")
    }

    #[test]
    fn the_tree_passes() {
        passes(&tree());
    }

    #[test]
    fn a_source_it_cannot_parse_is_unreadable() {
        let f = tree();
        f.write(&[("crates/cli/tests/u.rs", "fn t() { let s = \"no end; }\n")]);
        assert!(run(&f.root).is_err());
    }

    #[test]
    fn a_skip_of_its_own_fails_inside_a_macro_and_as_a_raw_string() {
        let f = tree();
        fails(
            &f,
            &[("crates/cli/tests/t.rs", &t_rs_with(r#"fn s() { eprintln!("skipping s"); }"#))],
            &["skip: crates/cli/tests/t.rs:"],
        );
        let f = tree();
        fails(
            &f,
            &[("crates/a/src/lib.rs", "fn s() { eprintln!(r\"skipping\"); }\n")],
            &["skip: crates/a/src/lib.rs:1"],
        );
    }

    #[test]
    fn a_skip_in_a_doc_comment_is_no_skip() {
        let f = tree();
        f.write(&[("crates/a/src/lib.rs", "/// skipping is said here\nfn s() {}\n")]);
        passes(&f);
    }

    #[test]
    fn no_skip_helper_fails() {
        fails(&tree(), &[("crates/test-skip.rs", "pub fn skip() {}\n")], &["no skip message"]);
    }

    #[test]
    fn each_harness_copy_outside_common_fails() {
        for (copy, said) in [
            ("impl std::ops::Deref for Mine {}", "own Deref"),
            ("impl Deref for Mine {}", "own Deref"),
            (r#"fn p() { Command::new("tpm2_ptool"); }"#, "raw tpm2_ptool"),
            (r#"fn b() { env!("CARGO_BIN_EXE_cakeys"); }"#, "bypassing Run"),
            ("const O: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];", "P-256 OID"),
            (r#"fn m() { std::env::var_os("CAKEYS_KRYOPTIC_MODULE"); }"#, "read past the gate"),
            (r#"fn m() { assert!(std::env::var("CAKEYS_KRYOPTIC_MODULE").is_ok()); }"#, "read past the gate"),
        ] {
            fails(&tree(), &[("crates/cli/tests/t.rs", &t_rs_with(copy))], &[said]);
        }
    }

    #[test]
    fn another_crates_tests_may_read_a_module() {
        let f = tree();
        f.write(&[("crates/b/tests/u.rs", "fn m() { std::env::var(\"CAKEYS_TEST_MODULE\"); }\n")]);
        passes(&f);
    }

    #[test]
    fn any_crates_own_hmac_check_or_opt_in_read_fails() {
        let own = "fn f() -> bool { c_ulong::from(KeyType::SHA384_HMAC) == 0x2c }\n";
        fails(&tree(), &[("crates/b/tests/u.rs", own)], &["HMAC key type checked again"]);
        let read = "fn f() { std::env::var(\"CAKEYS_FTPM_PROFILE\"); }\n";
        fails(&tree(), &[("crates/b/tests/u.rs", read)], &["opt-in variable CAKEYS_FTPM_PROFILE"]);
    }

    #[test]
    fn no_opt_in_fails() {
        fails(&tree(), &[("crates/cli/tests/common/mod.rs", "pub fn none() {}\n")], &["no OptIn"]);
    }

    #[test]
    fn a_shim_test_not_listed_fails_directly_or_through_a_helper() {
        let new = t_rs_with("#[test]\nfn new_shim() { fault_shim(); }");
        fails(&tree(), &[("crates/cli/tests/t.rs", &new)], &["add t/new_shim to nix/test-tokens.sh"]);
        let via = t_rs_with("fn shimmed() -> String { fault_shim() }\n#[test]\nfn via() { shimmed(); }");
        fails(&tree(), &[("crates/cli/tests/t.rs", &via)], &["add t/via to nix/test-tokens.sh"]);
        let in_macro = t_rs_with("#[test]\nfn in_macro() { assert!(fault_shim().is_empty()); }");
        fails(&tree(), &[("crates/cli/tests/t.rs", &in_macro)], &["add t/in_macro"]);
    }

    #[test]
    fn a_helper_or_a_file_a_suite_reaches_is_not_a_shim_test() {
        let f = tree();
        f.write(&[
            ("crates/cli/tests/t.rs", &t_rs_with("fn helper() { fault_shim(); }")),
            ("crates/cli/tests/reference/x.rs", "#[test]\nfn deep() { fault_shim(); }\n"),
        ]);
        passes(&f);
    }

    #[test]
    fn no_untraced_case_or_no_shim_fails() {
        fails(&tree(), &[("nix/test-tokens.sh", "esac\n")], &["no `…) untraced=1 ;;` case"]);
        let all = "case x in\nfault/* | t/*) untraced=1 ;;\nesac\n";
        fails(&tree(), &[("nix/test-tokens.sh", all)], &["no test outside a whole untraced suite"]);
    }

    fn unit(rule: &str, test: &str, why: &str) -> String {
        format!("[[unit]]\nrule = \"{rule}\"\ntest = \"{test}\"\nwhy = \"{why}\"\n")
    }

    const MATRIX: &str = "crates/cli/tests/fault_matrix/cakeys.toml";

    #[test]
    fn a_unit_whose_test_names_another_rule_fails() {
        fails(
            &tree(),
            &[(MATRIX, &unit("placement", "fires_locator_free", "x"))],
            &["fn fires_locator_free does not name it"],
        );
    }

    #[test]
    fn a_check_is_named_in_assert_fires() {
        let f = tree();
        f.write(&[("crates/cli/tests/t.rs", &t_rs_with("fn names_only() { let c = Check::ChainLength; }"))]);
        fails(&f, &[(MATRIX, &unit("chain.length", "names_only", "x"))], &["in assert_fires"]);
    }

    #[test]
    fn a_missing_fn_an_unknown_rule_and_no_why_fail() {
        fails(&tree(), &[(MATRIX, &unit("placement", "gone", "x"))], &["no fn gone in crates/"]);
        fails(&tree(), &[(MATRIX, &unit("no-such", "fires_placement", "x"))], &["no rule or check no-such"]);
        fails(&tree(), &[(MATRIX, &unit("placement", "fires_placement", " "))], &["no why"]);
    }

    #[test]
    fn a_rule_named_in_a_comment_does_not_count() {
        let f = tree();
        f.write(&[("crates/cli/tests/t.rs", &t_rs_with("fn commented() {\n    // Rule::Placement\n}"))]);
        fails(&f, &[(MATRIX, &unit("placement", "commented", "x"))], &["does not name it"]);
    }

    #[test]
    fn a_held_rule_left_out_or_unknown_fails() {
        let held = held_table();
        let first = held.split("[locator-free]").next().unwrap();
        fails(&tree(), &[("crates/cli/tests/rules.toml", first)], &["no entry for the rule locator-free"]);
        let gone = format!("{held}[gone]\nnot-met = \"x\"\n");
        fails(&tree(), &[("crates/cli/tests/rules.toml", &gone)], &["gone: no rule of that name"]);
    }

    #[test]
    fn a_held_test_not_in_its_file_or_not_a_test_fails() {
        let moved = held_table().replace("t.rs held_placement", "fault.rs held_placement");
        fails(
            &tree(),
            &[("crates/cli/tests/rules.toml", &moved)],
            &["no #[test] fn held_placement in crates/cli/tests/fault.rs"],
        );
        let untested = T_RS.replace("#[test]\nfn held_placement", "fn held_placement");
        fails(&tree(), &[("crates/cli/tests/t.rs", &untested)], &["no #[test] fn held_placement"]);
    }

    #[test]
    fn a_held_entry_needs_tests_or_a_reason() {
        for entry in
            ["tests = []", "not-met = \"\"", "tests = [\"crates/cli/tests/t.rs held_placement\"]\nnot-met = \"x\""]
        {
            let table = CAMIGRATE_HELD.replace("not-met = \"nothing lands\"", entry);
            fails(&tree(), &[("crates/camigrate/tests/rules.toml", &table)], &["placement"]);
        }
    }

    #[test]
    fn a_missing_held_table_fails() {
        let f = tree();
        std::fs::remove_file(f.root.join("crates/camigrate/tests/rules.toml")).unwrap();
        fails(&f, &[], &["crates/camigrate/tests/rules.toml"]);
    }

    #[test]
    fn a_reconcile_check_that_is_no_lock_check_fails() {
        let text = format!("{RECONCILE_RS}\nfn h() {{ Check::ChainLength; Check::Unknown; }}\n");
        fails(
            &tree(),
            &[("crates/core/src/reconcile.rs", &text)],
            &["Check::ChainLength, which is no lock check", "Check::Unknown"],
        );
        let in_macro = format!("{RECONCILE_RS}\nfn h() {{ assert!(matches!(c, Check::ChainLength)); }}\n");
        fails(&tree(), &[("crates/core/src/reconcile.rs", &in_macro)], &["Check::ChainLength"]);
        fails(&tree(), &[("crates/core/src/reconcile.rs", "fn f() {}\n")], &["names no Check"]);
    }

    #[test]
    fn an_ungated_or_otherwise_gated_fuzzing_module_fails() {
        for gate in ["", "#[cfg(test)]\n", "#[cfg(feature = \"fuzzing\")]\n"] {
            let text = format!("{gate}pub(crate) mod fuzzing {{}}\n");
            fails(&tree(), &[("crates/a/src/lib.rs", &text)], &["mod fuzzing` without"]);
        }
        let nested = "mod outer { mod fuzzing {} }\n";
        fails(&tree(), &[("crates/a/src/lib.rs", nested)], &["crates/a/src/lib.rs:1: `mod fuzzing`"]);
    }

    #[test]
    fn the_fuzzing_gate_among_other_attributes_holds() {
        let f = tree();
        f.write(&[(
            "crates/a/src/lib.rs",
            "#[cfg(any(test, feature = \"fuzzing\"))]\n#[doc(hidden)]\nmod fuzzing {}\n",
        )]);
        passes(&f);
        fails(&f, &[("crates/core/src/lib.rs", "mod other;\n"), ("crates/a/src/lib.rs", "")], &["no `mod fuzzing`"]);
    }

    #[test]
    fn a_wrong_exit_code_fails_and_a_name_that_is_no_variant_is_not_read() {
        let text = "fn f() {}\n/// `Conflict` (14), `Other` (99).\nfn g() {}\nfn h() {} // `NotFound` (12)\n";
        fails(
            &tree(),
            &[("crates/a/src/lib.rs", text)],
            &["crates/a/src/lib.rs:2: `Conflict` (14), but it exits 13", "crates/a/src/lib.rs:4: `NotFound` (12)"],
        );
        let f = tree();
        f.write(&[("crates/a/src/lib.rs", "/// `Conflict` (13), `Gone` (11), `Other` (99).\nfn f() {}\n")]);
        passes(&f);
    }

    #[test]
    fn no_documented_exit_code_fails() {
        let bare = ERROR_RS.replace("`Conflict` (13)", "").replace("`NotFound` (11)", "");
        fails(
            &tree(),
            &[
                ("crates/core/src/error.rs", &bare),
                ("crates/core/src/lib.rs", "#[cfg(any(test, feature = \"fuzzing\"))]\npub mod fuzzing;\n"),
            ],
            &["no documented exit code"],
        );
    }

    #[test]
    fn a_script_keeping_an_exit_table_or_comparing_22_fails() {
        let f = tree();
        fails(
            &f,
            &[("nix/demo.sh", "declare -A meaning=(\n  [0]=\"ok\" [17]=\"invalid\"\n  [22]=\"done\"\n)\n")],
            &["nix/demo.sh:2: an exit code's meaning copied by hand", "nix/demo.sh:3: "],
        );
        let f = tree();
        f.write(&[("scripts/x.sh", "[ \"$rc\" = 0 ] || [ \"$rc\" = 15 ] || exit 17\nargs[1]=x\n")]);
        passes(&f);
        let f = tree();
        let lines = ["[ \"$rc\" = 22 ]", "[[ $rc == 22 ]]", "[ $rc -eq 22 ]", "[ \"$rc\" -ne '22' ]", "[ $n = 220 ]"];
        fails(
            &f,
            &[("scripts/x.sh", &format!("{}\n", lines.join("\n")))],
            &["scripts/x.sh:1: an exit status compared with 22", "scripts/x.sh:4: "],
        );
    }
}
