//! The security promises of the docs name the tests, typed checks/rules/properties, and
//! mutation-tested guards that hold them (checks.claims; docs/claims.toml).
//!
//! Each claim `[claim.<id>]` in `docs/claims.toml` gives:
//! - `doc`: the top-level doc file (`docs/*.md` or `README.md`) carrying `<!-- claim: <id> -->`
//!   outside fenced code blocks (bijective: every doc anchor is registered once, and every
//!   registered claim has its anchor in `doc`);
//! - `desc`: a one-line summary of the guarantee;
//! - `tests`: active (non-`#[ignore]`d) nextest test names, or flake checks (`checks.<name>`);
//! - `checks` (optional): `cakeys_core::Check` variants enforced by `tests` (verified in the test
//!   sources or fault-matrix tables);
//! - `rules` (optional): `cakeys_core::Rule` variants enforced by `tests` (verified in the test
//!   sources, `rules.toml`, or fault-matrix tables);
//! - `properties` (optional): profile properties defined in `crates/profile/tests/properties.rs`;
//! - `guarded_by` (optional): `"crates/.../file.rs::fn_or_Type::method"` production guards that
//!   must exist outside `#[cfg(test)]`, must not be excluded by `.cargo/mutants.toml`, and must
//!   have zero surviving mutants in `nix/mutants-baseline.toml` (and, when `--outcomes` is given,
//!   at least one mutant and 100% caught in `outcomes.json`).
//!
//! The test list is the build's: one without every feature (darwin's, without `tpm2`) lacks some
//! tests, so `--partial-list` accepts a name the list lacks and says so.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use syn::ext::IdentExt as _;
use syn::visit::Visit;

use crate::doc_references::top_docs;
use crate::mutants::scopes::glob_regex;
use crate::rust::{self, Leaf, Source, calls, reads};
use crate::tidy::enum_names;
use crate::{Findings, Unreadable, nextest};

const REGISTER: &str = "docs/claims.toml";
const CHECK_NAMES: &str = "crates/core/src/check.rs";
const PROFILE_PROPERTIES: &str = "crates/profile/tests/properties.rs";
const MUTANTS_CONFIG: &str = ".cargo/mutants.toml";
const MUTANTS_BASELINE: &str = "nix/mutants-baseline.toml";
const RULE_TABLES: [&str; 2] = ["crates/cli/tests/rules.toml", "crates/camigrate/tests/rules.toml"];

static CLAIM_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<!--\s*claim\s*:([^>]*)-->").unwrap());
static VALID_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap());
static PROP_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"name:\s*"([^"]+)""#).unwrap());
static EVERY_PROP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\(\s*\n?\s*"([a-z0-9-]+)","#).unwrap());

/// The command line.
#[derive(clap::Args)]
pub(crate) struct Args {
    /// cargo-nextest's list of the tests (`--message-format json`).
    #[arg(long)]
    list: PathBuf,
    /// A JSON list of the names of the flake's checks.
    #[arg(long)]
    checks: PathBuf,
    /// The list is a build's without every feature: a test it lacks is said, not refused.
    #[arg(long)]
    partial_list: bool,
    /// Optional `cargo-mutants` `outcomes.json`: verifies every `guarded_by` function has at
    /// least one mutant and 100% caught.
    #[arg(long)]
    outcomes: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    #[serde(default)]
    claim: BTreeMap<String, Claim>,
}

/// One promise: its document anchor, description, tests, and optional typed/mutation bindings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    doc: String,
    desc: String,
    tests: Vec<String>,
    #[serde(default)]
    checks: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    properties: Vec<String>,
    #[serde(default)]
    guarded_by: Vec<String>,
}

/// What the tests and checks are: the names a register entry may give.
struct Known {
    tests: BTreeSet<String>,
    checks: BTreeSet<String>,
    partial: bool,
}

impl Known {
    /// Whether `name` (a test's, or `checks.<name>`) holds; with a partial list, a test it
    /// lacks is noted in `missing` and taken.
    fn holds(&self, name: &str, missing: &mut BTreeSet<String>) -> bool {
        if let Some(check) = name.strip_prefix("checks.") {
            return self.checks.contains(check);
        }
        if self.tests.contains(name) {
            return true;
        }
        if self.partial {
            missing.insert(name.to_owned());
        }
        self.partial
    }
}

/// Runs the check (see the module's documentation).
///
/// # Errors
///
/// The list, checks JSON, outcomes JSON, docs, sources, or register it cannot read.
pub(crate) fn run(root: &Path, args: &Args) -> Result<Findings, Unreadable> {
    // Only tests that actually run (`b.run()`) count: an `#[ignore]`d test cannot hold a claim.
    let tests = nextest::read(&args.list)?
        .into_values()
        .flat_map(|b| b.run().map(|n| n.rsplit("::").next().unwrap_or(n).to_owned()).collect::<Vec<_>>())
        .collect();
    let text = std::fs::read_to_string(&args.checks).map_err(|e| Unreadable(format!("--checks: {e}")))?;
    let checks: BTreeSet<String> =
        serde_json::from_str(&text).map_err(|e| Unreadable(format!("--checks: not a JSON list of names: {e}")))?;
    let known = Known { tests, checks, partial: args.partial_list };
    let outcomes = match &args.outcomes {
        Some(path) => Some(read_outcomes(path)?),
        None => None,
    };
    let register = rust::read(root, REGISTER)?;
    let (findings, stats, missing) = check(root, &register, &known, outcomes.as_ref())?;
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(String::as_str).collect();
        println!("claims: not in this build's list (taken as the full build's): {}", names.join(", "));
    }
    println!(
        "claims: {} claims registered ({} checks, {} rules, {} properties, {} guards verified)",
        stats.claims, stats.checks, stats.rules, stats.properties, stats.guards
    );
    Ok(findings)
}

#[derive(Default)]
struct Stats {
    claims: usize,
    checks: usize,
    rules: usize,
    properties: usize,
    guards: usize,
}

/// An active Markdown code fence (backticks or tildes of length >= 3).
#[derive(Clone, Copy)]
struct Fence {
    ch: u8,
    len: usize,
}

fn fence_marker(line: &str) -> Option<(u8, usize, &str)> {
    let trimmed = line.trim_start();
    let ch = *trimmed.as_bytes().first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let len = trimmed.bytes().take_while(|&b| b == ch).count();
    (len >= 3).then(|| (ch, len, &trimmed[len..]))
}

/// Map from claim id to the `(doc_path, 1-based line)` locations where `<!-- claim: <id> -->` appears.
type AnchorMap = BTreeMap<String, Vec<(String, usize)>>;

/// Scans `docs/*.md` and `README.md` (outside fenced code blocks) for `<!-- claim: <id> -->`
/// anchors. Returns `(anchors, malformed findings)`.
fn scan_anchors(root: &Path) -> Result<(AnchorMap, Findings), Unreadable> {
    let mut anchors: AnchorMap = BTreeMap::new();
    let mut findings = Findings::new();
    for rel in top_docs(root) {
        let text = rust::read(root, &rel)?;
        let mut fence: Option<Fence> = None;
        for (i, line) in text.lines().enumerate() {
            if let Some(open) = fence {
                if let Some((ch, len, rest)) = fence_marker(line)
                    && ch == open.ch
                    && len >= open.len
                    && rest.trim().is_empty()
                {
                    fence = None;
                }
                continue;
            }
            if let Some((ch, len, rest)) = fence_marker(line)
                && (ch == b'~' || !rest.contains('`'))
            {
                fence = Some(Fence { ch, len });
                continue;
            }
            for cap in CLAIM_COMMENT.captures_iter(line) {
                let raw = cap[1].trim();
                if VALID_ID.is_match(raw) {
                    anchors.entry(raw.to_owned()).or_default().push((rel.clone(), i + 1));
                } else {
                    findings.push(format!(
                        "{rel}:{}: malformed claim anchor `<!-- claim: {raw} -->` (expected kebab-case id)",
                        i + 1
                    ));
                }
            }
        }
    }
    Ok((anchors, findings))
}

/// Workspace context loaded once when any claim binds typed targets (`checks`/`rules`/`properties`)
/// or `guarded_by` mutation guards.
struct WorkspaceContext {
    check_names: BTreeMap<String, String>,
    rule_names: BTreeMap<String, String>,
    properties: BTreeSet<String>,
    /// Test fn name -> tokens reachable from that test (itself + file-local helpers it calls).
    test_tokens: HashMap<String, Vec<Vec<Leaf>>>,
    /// Fault-matrix table stem -> check/rule kebab names exercised by its `[[block]]` cells or `covers`.
    fault_matrix_rules: HashMap<String, BTreeSet<String>>,
    /// Rule kebab name -> test fn names listed for it in `crates/*/tests/rules.toml`.
    held_rule_tests: HashMap<String, BTreeSet<String>>,
    /// Source rel path -> defined non-`#[cfg(test)]` function names (`fn_name` and `Type::method`).
    prod_fns: HashMap<String, BTreeSet<String>>,
    /// Globs excluded from mutation testing in `.cargo/mutants.toml`.
    excluded_globs: Vec<Regex>,
    /// Surviving mutants in `nix/mutants-baseline.toml`, keyed by `(file, fn_name)`.
    baseline_survivors: HashMap<(String, String), Vec<String>>,
}

#[derive(Deserialize)]
struct MutantsConfig {
    #[serde(default)]
    exclude_globs: Vec<String>,
}

#[derive(Deserialize)]
struct HeldEntry {
    #[serde(default)]
    tests: Vec<String>,
}

impl WorkspaceContext {
    fn load(root: &Path) -> Result<Self, Unreadable> {
        let sources: Vec<Source> = if root.join("crates").is_dir() {
            rust::sources(root, &["crates"])?.into_iter().filter(|s| !s.rel.starts_with("crates/xtask/")).collect()
        } else {
            Vec::new()
        };
        let check_src = sources.iter().find(|s| s.rel == CHECK_NAMES);
        let check_names = match check_src {
            Some(s) => enum_names(s, "Check")?,
            None => BTreeMap::new(),
        };
        let rule_names = match check_src {
            Some(s) => enum_names(s, "Rule")?,
            None => BTreeMap::new(),
        };
        let properties = load_properties(root)?;
        let test_tokens = build_test_tokens(&sources);
        let fault_matrix_rules = load_fault_matrix_rules(root)?;
        let held_rule_tests = load_held_rule_tests(root)?;
        let prod_fns = sources.iter().map(|s| (s.rel.clone(), defined_prod_fns(s))).collect();
        let excluded_globs = load_excluded_globs(root)?;
        let baseline_survivors = load_baseline_survivors(root)?;
        Ok(Self {
            check_names,
            rule_names,
            properties,
            test_tokens,
            fault_matrix_rules,
            held_rule_tests,
            prod_fns,
            excluded_globs,
            baseline_survivors,
        })
    }

    /// Whether `test` (or a file-local helper it calls) references `<kind>::<variant>` or `kebab`.
    fn test_checks_symbol(&self, test: &str, kind: &str, variant: &str, kebab: &str) -> bool {
        let pattern = [kind, "::", variant];
        if let Some(bodies) = self.test_tokens.get(test)
            && bodies.iter().any(|body| {
                (0..body.len()).any(|i| reads(body, i, &pattern)) || body.iter().any(|l| l.str() == Some(kebab))
            })
        {
            return true;
        }
        if test.contains("fault_matrix") {
            let matches_table = if test.starts_with("tpm2") {
                self.fault_matrix_rules.get("tpm2").is_some_and(|s| s.contains(kebab))
            } else {
                self.fault_matrix_rules.iter().any(|(stem, s)| stem != "tpm2" && s.contains(kebab))
            };
            if matches_table {
                return true;
            }
        }
        kind == "Rule" && self.held_rule_tests.get(kebab).is_some_and(|ts| ts.contains(test))
    }

    fn is_excluded_from_mutants(&self, rel: &str) -> bool {
        self.excluded_globs.iter().any(|r| r.is_match(rel))
    }
}

/// Builds a map from every test function name in `sources` to the flattened token streams of the
/// test body plus every file-local helper function it calls (transitively).
fn build_test_tokens(sources: &[Source]) -> HashMap<String, Vec<Vec<Leaf>>> {
    let mut out: HashMap<String, Vec<Vec<Leaf>>> = HashMap::new();
    for s in sources {
        let fns = s.fns();
        if !fns.iter().any(rust::Fn::is_test) {
            continue;
        }
        let leaves: Vec<Vec<Leaf>> = fns.iter().map(rust::Fn::leaves).collect();
        let helpers: Vec<(usize, &str)> =
            fns.iter().enumerate().filter(|(_, f)| !f.is_test()).map(|(i, f)| (i, f.name.as_str())).collect();
        for (idx, f) in fns.iter().enumerate() {
            if !f.is_test() {
                continue;
            }
            let mut visited = BTreeSet::from([idx]);
            let mut queue = vec![idx];
            let mut combined = Vec::new();
            while let Some(cur) = queue.pop() {
                combined.extend(leaves[cur].iter().cloned());
                for &(h_idx, h_name) in &helpers {
                    if !visited.contains(&h_idx) && calls(&leaves[cur], h_name) {
                        visited.insert(h_idx);
                        queue.push(h_idx);
                    }
                }
            }
            out.entry(f.name.clone()).or_default().push(combined);
        }
    }
    out
}

/// Extracts every non-`#[cfg(test)]` function name defined in `s`: both bare `fn_name` and
/// qualified `Type::method` (for `impl Type` / `impl Trait for Type` blocks).
fn defined_prod_fns(s: &Source) -> BTreeSet<String> {
    struct Collector {
        out: BTreeSet<String>,
        current_type: Option<String>,
    }
    impl<'a> Visit<'a> for Collector {
        fn visit_item_fn(&mut self, f: &'a syn::ItemFn) {
            self.out.insert(f.sig.ident.unraw().to_string());
            syn::visit::visit_item_fn(self, f);
        }
        fn visit_item_impl(&mut self, i: &'a syn::ItemImpl) {
            let ty = type_ident(&i.self_ty);
            let prev = std::mem::replace(&mut self.current_type, ty);
            syn::visit::visit_item_impl(self, i);
            self.current_type = prev;
        }
        fn visit_impl_item_fn(&mut self, f: &'a syn::ImplItemFn) {
            let name = f.sig.ident.unraw().to_string();
            if let Some(ty) = &self.current_type {
                self.out.insert(format!("{ty}::{name}"));
            }
            self.out.insert(name);
            syn::visit::visit_impl_item_fn(self, f);
        }
        fn visit_trait_item_fn(&mut self, f: &'a syn::TraitItemFn) {
            if f.default.is_some() {
                self.out.insert(f.sig.ident.unraw().to_string());
            }
            syn::visit::visit_trait_item_fn(self, f);
        }
    }
    let items = rust::without_cfg_test(&s.file.items);
    let mut c = Collector { out: BTreeSet::new(), current_type: None };
    for item in &items {
        c.visit_item(item);
    }
    c.out
}

fn type_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.unraw().to_string()),
        syn::Type::Reference(r) => type_ident(&r.elem),
        _ => None,
    }
}

fn load_properties(root: &Path) -> Result<BTreeSet<String>, Unreadable> {
    let path = root.join(PROFILE_PROPERTIES);
    if !path.is_file() {
        return Ok(BTreeSet::new());
    }
    let text = rust::read(root, PROFILE_PROPERTIES)?;
    let mut props: BTreeSet<String> = PROP_NAME.captures_iter(&text).map(|c| c[1].to_owned()).collect();
    if let Some((_, tail)) = text.split_once("const EVERY:") {
        let block = tail.split_once("];").map_or(tail, |(b, _)| b);
        props.extend(EVERY_PROP.captures_iter(block).map(|c| c[1].to_owned()));
    }
    Ok(props)
}

fn load_fault_matrix_rules(root: &Path) -> Result<HashMap<String, BTreeSet<String>>, Unreadable> {
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    let crates_dir = root.join("crates");
    for c in std::fs::read_dir(&crates_dir).into_iter().flatten().flatten() {
        let dir = c.path().join("tests/fault_matrix");
        for t in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = t.path();
            if path.extension().is_some_and(|x| x == "toml") {
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_owned();
                let text =
                    std::fs::read_to_string(&path).map_err(|e| Unreadable(format!("{}: {e}", path.display())))?;
                let val: toml::Value =
                    toml::from_str(&text).map_err(|e| Unreadable(format!("{}: {e}", path.display())))?;
                let set = out.entry(stem).or_default();
                if let Some(covers) = val.get("covers").and_then(toml::Value::as_array) {
                    for item in covers.iter().filter_map(toml::Value::as_str) {
                        set.insert(item.to_owned());
                    }
                }
                if let Some(blocks) = val.get("block").and_then(toml::Value::as_array) {
                    for b in blocks {
                        if let Some(rule) = b.get("expect").and_then(|e| e.get("rule")).and_then(toml::Value::as_str) {
                            set.insert(rule.to_owned());
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn load_held_rule_tests(root: &Path) -> Result<HashMap<String, BTreeSet<String>>, Unreadable> {
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for rel in RULE_TABLES {
        if !root.join(rel).is_file() {
            continue;
        }
        let text = rust::read(root, rel)?;
        let table: BTreeMap<String, HeldEntry> =
            toml::from_str(&text).map_err(|e| Unreadable(format!("{rel}: {e}")))?;
        for (rule, entry) in table {
            let set = out.entry(rule).or_default();
            for spec in entry.tests {
                if let Some((_, fn_name)) = spec.split_once(' ') {
                    set.insert(fn_name.to_owned());
                }
            }
        }
    }
    Ok(out)
}

fn load_excluded_globs(root: &Path) -> Result<Vec<Regex>, Unreadable> {
    if !root.join(MUTANTS_CONFIG).is_file() {
        return Ok(Vec::new());
    }
    let cfg: MutantsConfig =
        toml::from_str(&rust::read(root, MUTANTS_CONFIG)?).map_err(|e| Unreadable(format!("{MUTANTS_CONFIG}: {e}")))?;
    cfg.exclude_globs.iter().map(|g| glob_regex(g)).collect()
}

/// Extracts the function name from a `cargo-mutants` baseline key, e.g.:
/// - `"replace == with != in compare #2"` -> `Some("compare")`
/// - `"replace match guard x with true in Draft::generation_refused"` -> `Some("Draft::generation_refused")`
/// - `"replace patched -> bool with true"` -> `Some("patched")`
/// - `"replace fuzzing::ec_point_fix with ()"` -> `Some("fuzzing::ec_point_fix")`
fn mutant_fn(key: &str) -> Option<&str> {
    let key = match key.rsplit_once(" #") {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => key,
    };
    if let Some((_, tail)) = key.rsplit_once(" in ") {
        return Some(tail.trim());
    }
    if let Some(rest) = key.strip_prefix("replace ") {
        let name = rest.split(" -> ").next().unwrap_or(rest).split(" with ").next().unwrap_or(rest).trim();
        if !name.is_empty() && !name.starts_with('<') {
            return Some(name);
        }
    }
    None
}

fn load_baseline_survivors(root: &Path) -> Result<HashMap<(String, String), Vec<String>>, Unreadable> {
    let mut out: HashMap<(String, String), Vec<String>> = HashMap::new();
    if !root.join(MUTANTS_BASELINE).is_file() {
        return Ok(out);
    }
    let text = rust::read(root, MUTANTS_BASELINE)?;
    let root_tbl: toml::Table = toml::from_str(&text).map_err(|e| Unreadable(format!("{MUTANTS_BASELINE}: {e}")))?;
    for (file, val) in root_tbl {
        let Some(entries) = val.as_table() else { continue };
        for key in entries.keys() {
            if let Some(fn_name) = mutant_fn(key) {
                out.entry((file.clone(), fn_name.to_owned())).or_default().push(key.clone());
                if let Some((_, short)) = fn_name.rsplit_once("::") {
                    out.entry((file.clone(), short.to_owned())).or_default().push(key.clone());
                }
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct OutcomesFile {
    outcomes: Vec<OutcomeRow>,
}

#[derive(Deserialize)]
struct OutcomeRow {
    scenario: serde_json::Value,
    summary: String,
}

/// Parsed `outcomes.json`: `(file, fn_name)` -> `(caught_count, uncaught_summaries)`.
type OutcomesIndex = HashMap<(String, String), (usize, Vec<String>)>;

fn read_outcomes(path: &Path) -> Result<OutcomesIndex, Unreadable> {
    let text = std::fs::read_to_string(path).map_err(|e| Unreadable(format!("--outcomes {}: {e}", path.display())))?;
    let parsed: OutcomesFile =
        serde_json::from_str(&text).map_err(|e| Unreadable(format!("--outcomes {}: {e}", path.display())))?;
    let mut index: OutcomesIndex = HashMap::new();
    for row in parsed.outcomes {
        let Some(mutant) = row.scenario.get("Mutant") else { continue };
        let Some(file) = mutant.get("file").and_then(serde_json::Value::as_str) else { continue };
        let Some(func) =
            mutant.get("function").and_then(|f| f.get("function_name")).and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let keys = match func.rsplit_once("::") {
            Some((_, short)) => vec![func.to_owned(), short.to_owned()],
            None => vec![func.to_owned()],
        };
        for k in keys {
            let entry = index.entry((file.to_owned(), k)).or_default();
            if row.summary == "CaughtMutant" {
                entry.0 += 1;
            } else if row.summary != "Unviable" {
                entry.1.push(format!(
                    "{}: {}",
                    row.summary,
                    mutant.get("name").and_then(|v| v.as_str()).unwrap_or(func)
                ));
            }
        }
    }
    Ok(index)
}

/// Checks `docs/claims.toml`, all `<!-- claim: id -->` doc anchors, typed targets, and guards.
fn check(
    root: &Path,
    register: &str,
    known: &Known,
    outcomes: Option<&OutcomesIndex>,
) -> Result<(Findings, Stats, BTreeSet<String>), Unreadable> {
    let register: Register = toml::from_str(register).map_err(|e| Unreadable(format!("{REGISTER}: {e}")))?;
    let (anchors, mut findings) = scan_anchors(root)?;
    let mut missing = BTreeSet::new();

    for (id, locs) in &anchors {
        if locs.len() > 1 {
            let places: Vec<String> = locs.iter().map(|(d, l)| format!("{d}:{l}")).collect();
            findings.push(format!("claim anchor `{id}` appears {} times: {}", locs.len(), places.join(", ")));
        }
        if !register.claim.contains_key(id) {
            let (d, l) = &locs[0];
            findings.push(format!("{d}:{l}: claim anchor `{id}` is not registered in {REGISTER}"));
        }
    }

    let needs_ws = register
        .claim
        .values()
        .any(|c| !c.checks.is_empty() || !c.rules.is_empty() || !c.properties.is_empty() || !c.guarded_by.is_empty());
    let ws = if needs_ws { Some(WorkspaceContext::load(root)?) } else { None };

    let mut stats = Stats { claims: register.claim.len(), ..Stats::default() };
    for (id, c) in &register.claim {
        let at = format!("{REGISTER}: claim.{id}");
        if !VALID_ID.is_match(id) {
            findings.push(format!("{at}: claim id must be kebab-case (`[a-z0-9][a-z0-9-]*`)"));
        }
        if c.desc.trim().is_empty() || c.tests.is_empty() {
            findings.push(format!("{at}: give a non-empty `desc` and at least one test in `tests`"));
        }
        for t in &c.tests {
            if !known.holds(t, &mut missing) {
                findings.push(format!("{at}: `{t}` is no active test of the list, nor a check of the flake"));
            }
        }
        match anchors.get(id).map(Vec::as_slice) {
            Some([(doc, _)]) if doc == &c.doc => {}
            Some([(doc, line)]) => {
                findings.push(format!("{at}: `doc` says {}, but `<!-- claim: {id} -->` is in {doc}:{line}", c.doc));
            }
            Some(_) => {} // duplicate already reported above
            None => {
                findings.push(format!("{at}: missing `<!-- claim: {id} -->` anchor in {}", c.doc));
            }
        }
        if let Some(ws) = &ws {
            check_typed_targets(&at, c, ws, &mut stats, &mut findings);
            check_guards(&at, c, ws, outcomes, &mut stats, &mut findings);
        }
    }
    Ok((findings, stats, missing))
}

fn check_typed_targets(at: &str, c: &Claim, ws: &WorkspaceContext, stats: &mut Stats, findings: &mut Findings) {
    for variant in &c.checks {
        stats.checks += 1;
        let Some(kebab) = ws.check_names.get(variant) else {
            findings.push(format!("{at}: `checks` names unknown Check variant `{variant}`"));
            continue;
        };
        if !c.tests.iter().any(|t| ws.test_checks_symbol(t, "Check", variant, kebab)) {
            findings.push(format!(
                "{at}: none of `tests` references `Check::{variant}` (`{kebab}`) or a fault-matrix covering it"
            ));
        }
    }
    for variant in &c.rules {
        stats.rules += 1;
        let Some(kebab) = ws.rule_names.get(variant) else {
            findings.push(format!("{at}: `rules` names unknown Rule variant `{variant}`"));
            continue;
        };
        if !c.tests.iter().any(|t| ws.test_checks_symbol(t, "Rule", variant, kebab)) {
            findings.push(format!(
                "{at}: none of `tests` references `Rule::{variant}` (`{kebab}`), a fault-matrix, or rules.toml for it"
            ));
        }
    }
    for prop in &c.properties {
        stats.properties += 1;
        if !ws.properties.contains(prop) {
            findings.push(format!("{at}: `properties` names unknown property `{prop}` (not in {PROFILE_PROPERTIES})"));
        }
    }
}

fn check_guards(
    at: &str,
    c: &Claim,
    ws: &WorkspaceContext,
    outcomes: Option<&OutcomesIndex>,
    stats: &mut Stats,
    findings: &mut Findings,
) {
    for spec in &c.guarded_by {
        stats.guards += 1;
        let Some((file, fn_name)) = spec.split_once("::") else {
            findings.push(format!("{at}: malformed `guarded_by` `{spec}` (expected `<file>::<fn>`)"));
            continue;
        };
        let Some(defined) = ws.prod_fns.get(file) else {
            findings.push(format!("{at}: `guarded_by` file `{file}` does not exist under crates/"));
            continue;
        };
        if !defined.contains(fn_name) {
            findings.push(format!("{at}: `guarded_by` `{spec}` is no non-test fn in `{file}`"));
            continue;
        }
        if ws.is_excluded_from_mutants(file) {
            findings.push(format!(
                "{at}: `guarded_by` file `{file}` is excluded from mutation testing in {MUTANTS_CONFIG}"
            ));
        }
        if let Some(survivors) = ws.baseline_survivors.get(&(file.to_owned(), fn_name.to_owned())) {
            findings.push(format!(
                "{at}: `guarded_by` `{spec}` has surviving mutant(s) in {MUTANTS_BASELINE}: {}",
                survivors.join("; ")
            ));
        }
        if let Some(outcomes) = outcomes {
            match outcomes.get(&(file.to_owned(), fn_name.to_owned())) {
                None | Some((0, _)) => {
                    findings.push(format!("{at}: `guarded_by` `{spec}` had no caught mutants in --outcomes"));
                }
                Some((_, uncaught)) if !uncaught.is_empty() => {
                    findings.push(format!(
                        "{at}: `guarded_by` `{spec}` had uncaught mutant(s) in --outcomes: {}",
                        uncaught.join("; ")
                    ));
                }
                Some(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    const DESIGN: &str = "# Design

## 3. Identity

A lock is never empty. <!-- claim: lock-not-empty -->
A PIN is never printed, and a secret is never logged. <!-- claim: pin-not-printed -->

```text
<!-- claim: inside-code-fence -->
~~~
<!-- claim: lock-not-empty -->
```
";

    const CHECK_RS: &str = r#"
macro_rules! names { ($e:ident { $($v:ident = $n:literal),* $(,)? }) => {} }
names! { Check { AttestTpmMaterial = "attest.tpm.material", LockIds = "lock.ids" } }
names! { Rule { LocatorUnique = "locator-unique" } }
"#;

    const GUARD_RS: &str = r"
pub fn check_material() -> bool { true }
pub struct Verifier;
impl Verifier {
    pub fn verify_lock(&self) -> bool { true }
}
#[cfg(test)]
mod tests {
    fn test_only_helper() {}
    fn helper_asserts() { assert_fires(Check::AttestTpmMaterial); }
    #[test]
    fn holds_the_claim() { helper_asserts(); }
    #[test]
    fn checks_the_rule() { let _ = Rule::LocatorUnique; }
}
";

    const PROPS_RS: &str = r#"
const PROPERTIES: &[Property] = &[Property { name: "rsa-sizes" }];
const EVERY: &[(&str, &str)] = &[
    (
        "no-unverified-yes-rows",
        "desc",
    ),
];
"#;

    fn tree(files: &[(&str, &str)]) -> Fixture {
        let mut all = vec![
            ("docs/DESIGN.md", DESIGN),
            ("crates/core/src/check.rs", CHECK_RS),
            ("crates/core/src/guard.rs", GUARD_RS),
            ("crates/profile/tests/properties.rs", PROPS_RS),
            (".cargo/mutants.toml", "exclude_globs = [\"crates/core/src/ignored.rs\"]\n"),
            ("crates/core/src/ignored.rs", "pub fn skipped_guard() {}\n"),
            ("nix/mutants-baseline.toml", "max = 1\n"),
        ];
        all.extend_from_slice(files);
        Fixture::new(&all)
    }

    fn known(partial: bool) -> Known {
        Known {
            tests: ["holds_the_claim".to_owned(), "checks_the_rule".to_owned()].into(),
            checks: ["vm".to_owned()].into(),
            partial,
        }
    }

    const ALL: &str = r#"
[claim.lock-not-empty]
doc = "docs/DESIGN.md"
desc = "The lock holds something."
tests = ["holds_the_claim"]
checks = ["AttestTpmMaterial"]
properties = ["no-unverified-yes-rows", "rsa-sizes"]
guarded_by = ["crates/core/src/guard.rs::check_material", "crates/core/src/guard.rs::Verifier::verify_lock"]

[claim.pin-not-printed]
doc = "docs/DESIGN.md"
desc = "Secrets stay out of the output."
tests = ["checks.vm", "checks_the_rule"]
rules = ["LocatorUnique"]
"#;

    #[test]
    fn valid_anchors_typed_targets_and_guards_pass_and_ignore_code_fences() {
        let f = tree(&[]);
        let (found, stats, _) = check(&f.root, ALL, &known(false), None).unwrap();
        assert_eq!(found, Vec::<String>::new());
        assert_eq!((stats.claims, stats.checks, stats.rules, stats.properties, stats.guards), (2, 1, 1, 2, 2));
    }

    #[test]
    fn anchors_must_be_bijective_unique_well_formed_and_in_declared_doc() {
        let f = tree(&[(
            "docs/DESIGN.md",
            "# D\n<!-- claim: lock-not-empty -->\n<!-- claim: lock-not-empty -->\n<!-- claim: Bad_Id -->\n<!-- claim: orphan-id -->\n",
        )]);
        let (found, _, _) = check(&f.root, ALL, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("appears 2 times")), "{found:?}");
        assert!(found.iter().any(|m| m.contains("malformed claim anchor")), "{found:?}");
        assert!(found.iter().any(|m| m.contains("`orphan-id` is not registered")), "{found:?}");
        assert!(found.iter().any(|m| m.contains("missing `<!-- claim: pin-not-printed -->`")), "{found:?}");

        let wrong_doc = ALL.replace("doc = \"docs/DESIGN.md\"", "doc = \"docs/OTHER.md\"");
        let f2 = tree(&[]);
        let (found, _, _) = check(&f2.root, &wrong_doc, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("`doc` says docs/OTHER.md")), "{found:?}");
    }

    #[test]
    fn typed_targets_reject_unknown_or_unreferenced_variants_and_properties() {
        let f = tree(&[]);
        let bad_check = ALL.replace("AttestTpmMaterial", "LockIds");
        let (found, _, _) = check(&f.root, &bad_check, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("none of `tests` references `Check::LockIds`")), "{found:?}");

        let unknown = ALL.replace("AttestTpmMaterial", "NoSuchCheck").replace("rsa-sizes", "no-such-prop");
        let (found, _, _) = check(&f.root, &unknown, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("unknown Check variant `NoSuchCheck`")), "{found:?}");
        assert!(found.iter().any(|m| m.contains("unknown property `no-such-prop`")), "{found:?}");
    }

    #[test]
    fn guards_reject_missing_test_only_excluded_and_surviving_baseline_mutants() {
        let baseline =
            "max = 2\n[\"crates/core/src/guard.rs\"]\n\"replace check_material -> bool with false\" = \"survived\"\n";
        let f = tree(&[("nix/mutants-baseline.toml", baseline)]);
        let (found, _, _) = check(&f.root, ALL, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("has surviving mutant(s)")), "{found:?}");

        let excluded_and_test = ALL
            .replace("crates/core/src/guard.rs::check_material", "crates/core/src/ignored.rs::skipped_guard")
            .replace("crates/core/src/guard.rs::Verifier::verify_lock", "crates/core/src/guard.rs::test_only_helper");
        let f2 = tree(&[]);
        let (found, _, _) = check(&f2.root, &excluded_and_test, &known(false), None).unwrap();
        assert!(found.iter().any(|m| m.contains("excluded from mutation testing")), "{found:?}");
        assert!(found.iter().any(|m| m.contains("is no non-test fn")), "{found:?}");
    }

    #[test]
    fn outcomes_flag_checks_caught_and_uncaught_mutants() {
        let f = tree(&[]);
        let mut ok: OutcomesIndex = HashMap::new();
        ok.insert(("crates/core/src/guard.rs".into(), "check_material".into()), (2, vec![]));
        ok.insert(("crates/core/src/guard.rs".into(), "Verifier::verify_lock".into()), (1, vec![]));
        assert_eq!(check(&f.root, ALL, &known(false), Some(&ok)).unwrap().0, Vec::<String>::new());

        ok.insert(("crates/core/src/guard.rs".into(), "check_material".into()), (1, vec!["MissedMutant: x".into()]));
        let (found, _, _) = check(&f.root, ALL, &known(false), Some(&ok)).unwrap();
        assert!(found.iter().any(|m| m.contains("uncaught mutant(s) in --outcomes")), "{found:?}");
    }

    #[test]
    fn a_test_not_in_the_list_fails_unless_the_list_is_partial() {
        let f = tree(&[]);
        let gone = ALL
            .replace("tests = [\"holds_the_claim\"]", "tests = [\"gone_test\"]")
            .replace("checks = [\"AttestTpmMaterial\"]", "");
        let (got, _, _) = check(&f.root, &gone, &known(false), None).unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("`gone_test` is no active test"), "{got:?}");
        assert_eq!(check(&f.root, &gone, &known(true), None).unwrap().0, Vec::<String>::new());
    }

    #[test]
    fn an_entry_needs_desc_and_tests_and_rejects_unknown_fields() {
        let f = tree(&[]);
        let empty = ALL.replace("desc = \"The lock holds something.\"", "desc = \" \"");
        assert!(check(&f.root, &empty, &known(false), None).unwrap().0.iter().any(|m| m.contains("non-empty `desc`")));
        let bad = ALL.replace("desc = \"The lock holds something.\"", "says = \"legacy\"");
        assert!(check(&f.root, &bad, &known(false), None).is_err());
    }
}
