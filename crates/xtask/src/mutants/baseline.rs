//! The mutation gate (docs/DEVELOPMENT.md, "Mutation testing"): the mutants no test caught,
//! held to nix/mutants-baseline.toml, the survivors that may stay, each with why.
//!
//! Each REPORT is an output of cakeys-crane's `mutants` (nix/package-crane.nix): a directory per
//! scope, holding cargo-mutants' outcomes.json and its lists, and all-mutants.json, the scope's
//! every mutant (`cargo mutants --list --json`). The reports together are one run (the shards of
//! a tier, the token tier's first pass and the pass on what it left): a mutant any of them caught
//! is caught.
//!
//! A survivor's key is cargo-mutants' own name for the mutant without its `file:line:col: `
//! prefix, in its file's table: `replace == with != in Lock::compare`, `replace record ->
//! Result<()> with Ok(())`. cargo-mutants names the function in each name, and the key holds no
//! line or column, so an edit above a mutant does not change its key. Whitespace is folded, and a
//! key longer than 120 characters is cut. The k-th identical key in a file ends in ` #k`, counted
//! over the scope's every mutant (all-mutants.json), not over the run's.
//!
//! What fails, by mode:
//! - diff (a pull request's `--in-diff` run): a survivor the baseline does not list;
//! - touched (the weekly `--in-diff` run): also an entry whose mutant the run caught;
//! - sweep (the monthly run of every scope): also an entry no mutant of the run has.
//!
//! In every mode, more entries than `max` fail: adding one means raising `max` by hand, in the
//! diff, with its why. Timeouts and unviable mutants are listed, never gated. `enforce = false` is
//! report mode: what would fail is printed and the gate passes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;

use crate::rust::{Leaf, leaves};
use crate::{Findings, Unreadable};

/// A key longer than this is cut: it stays readable, and ` #k` tells apart what the cut makes
/// identical.
const KEY_MAX: usize = 120;

/// The command line.
#[derive(clap::Args)]
pub(crate) struct Args {
    /// What the run is, which decides what fails.
    #[arg(long, value_enum)]
    mode: Mode,
    /// The checkout the reports were built from (missed.md reads the functions there): the
    /// repository's root by default.
    #[arg(long)]
    source: Option<PathBuf>,
    /// The baseline: `<source>/nix/mutants-baseline.toml` by default.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Remove the entries this mode finds stale and lower `max` to the entry count; never add an
    /// entry, never raise `max`.
    #[arg(long, conflicts_with = "seed")]
    write: bool,
    /// A sweep in report mode only: also list every survivor not listed, as
    /// `{ why = "seeded <date>", reviewed = false }`, and set `max` to the count.
    #[arg(long)]
    seed: bool,
    /// Write `<DIR>/all/{caught,missed,timeout,unviable}.txt`, one line per mutant of the run
    /// (scripts/badges.sh).
    #[arg(long, value_name = "DIR")]
    merged: Option<PathBuf>,
    /// Write the survivors as Markdown, by file and function (docs/REVIEWING.md, "Start from the
    /// survivors").
    #[arg(long, value_name = "FILE")]
    missed: Option<PathBuf>,
    /// The reports of one run.
    #[arg(required = true)]
    reports: Vec<PathBuf>,
}

/// What a run is.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Mode {
    /// A pull request's `--in-diff` run.
    Diff,
    /// The weekly `--in-diff` run over the last week's changes.
    Touched,
    /// The monthly run of every scope.
    Sweep,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Diff => "diff",
            Mode::Touched => "touched",
            Mode::Sweep => "sweep",
        }
    }
}

/// A place in a source, as cargo-mutants gives it (both from 1).
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Pos {
    line: usize,
    column: usize,
}

/// A span of a source.
#[derive(Deserialize, Clone, Copy, Debug)]
struct Span {
    start: Pos,
    end: Pos,
}

/// The function a mutant is in.
#[derive(Deserialize, Clone, Debug)]
struct Function {
    function_name: String,
    span: Span,
}

/// A mutant, as outcomes.json and `cargo mutants --list --json` give it.
#[derive(Deserialize, Clone, Debug)]
struct Mutant {
    name: String,
    file: String,
    function: Option<Function>,
    span: Span,
}

/// A mutant's outcome, as cargo-mutants summarises it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Status {
    Missed,
    Timeout,
    Unviable,
    Caught,
}

impl Status {
    fn parse(summary: &str) -> Option<Status> {
        Some(match summary {
            "CaughtMutant" => Status::Caught,
            "Unviable" => Status::Unviable,
            "Timeout" => Status::Timeout,
            "MissedMutant" => Status::Missed,
            _ => return None,
        })
    }

    /// Which outcome wins when several reports examined a mutant: caught (or unviable, the same
    /// code) first, then a timeout, then missed.
    fn rank(self) -> u8 {
        match self {
            Status::Caught | Status::Unviable => 3,
            Status::Timeout => 2,
            Status::Missed => 1,
        }
    }

    fn file(self) -> &'static str {
        match self {
            Status::Caught => "caught",
            Status::Unviable => "unviable",
            Status::Timeout => "timeout",
            Status::Missed => "missed",
        }
    }
}

/// One run, from its reports.
#[derive(Default)]
struct Run {
    /// The outcome of each mutant examined, by name.
    outcome: BTreeMap<String, Status>,
    /// Every mutant examined or listed, by name.
    known: BTreeMap<String, Mutant>,
    /// What an earlier pass caught, which only its name records (`--iterate`).
    earlier: BTreeSet<String>,
}

pub(super) fn bad(what: impl std::fmt::Display) -> Unreadable {
    Unreadable(what.to_string())
}

pub(super) fn read(path: &Path) -> Result<String, Unreadable> {
    std::fs::read_to_string(path).map_err(|e| bad(format!("{}: {e}", path.display())))
}

fn json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Unreadable> {
    serde_json::from_str(&read(path)?).map_err(|e| bad(format!("{}: {e}", path.display())))
}

fn load_reports(reports: &[PathBuf]) -> Result<Run, Unreadable> {
    #[derive(Deserialize)]
    struct Outcomes {
        outcomes: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Row {
        scenario: serde_json::Value,
        summary: String,
    }
    let mut run = Run::default();
    for report in reports {
        let mut scopes: Vec<PathBuf> = std::fs::read_dir(report)
            .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect())
            .unwrap_or_default();
        scopes.sort();
        if scopes.is_empty() {
            return Err(bad(format!("{}: not a mutants report (no scope directories)", report.display())));
        }
        for scope in scopes {
            let at = scope.display();
            if !scope.join("missed.txt").is_file() {
                return Err(bad(format!("{at}: no missed.txt")));
            }
            // A scope's `re` (re.txt, nix/package-crane.nix), applied again: cargo-mutants 27.1
            // adds its "delete field" mutants without `--re`, so a scope of one function would
            // gate the struct expressions of every other function in its files.
            let re = match std::fs::read_to_string(scope.join("re.txt")) {
                Ok(text) => Some(regex::Regex::new(text.trim()).map_err(|e| bad(format!("{at}: re.txt: {e}")))?),
                Err(_) => None,
            };
            let kept = |name: &str| re.as_ref().is_none_or(|r| r.is_match(name));
            if scope.join("outcomes.json").is_file() {
                let outcomes: Outcomes = json(&scope.join("outcomes.json"))?;
                for row in outcomes.outcomes {
                    let Some(m) = row.scenario.get("Mutant") else { continue };
                    let m: Mutant =
                        serde_json::from_value(m.clone()).map_err(|e| bad(format!("{at}: outcomes.json: {e}")))?;
                    if !kept(&m.name) {
                        continue;
                    }
                    let status = Status::parse(&row.summary)
                        .ok_or_else(|| bad(format!("{at}: outcome {:?} for {}", row.summary, m.name)))?;
                    let better = run.outcome.get(&m.name).is_none_or(|o| status.rank() > o.rank());
                    if better {
                        run.outcome.insert(m.name.clone(), status);
                    }
                    run.known.insert(m.name.clone(), m);
                }
            } else if ["missed.txt", "caught.txt"]
                .iter()
                .any(|t| std::fs::read_to_string(scope.join(t)).is_ok_and(|s| !s.trim().is_empty()))
            {
                return Err(bad(format!("{at}: mutants listed but no outcomes.json")));
            }
            if scope.join("all-mutants.json").is_file() {
                let all: Vec<Mutant> = json(&scope.join("all-mutants.json"))?;
                for m in all.into_iter().filter(|m| kept(&m.name)) {
                    run.known.entry(m.name.clone()).or_insert(m);
                }
            }
            if let Ok(text) = std::fs::read_to_string(scope.join("previously_caught.txt")) {
                run.earlier.extend(text.lines().filter(|l| !l.is_empty() && kept(l)).map(str::to_owned));
            }
        }
    }
    Ok(run)
}

/// A mutant's key before its ` #k`: its name without the `file:line:col: ` prefix, whitespace
/// folded, cut at `KEY_MAX`.
fn base_key(m: &Mutant) -> String {
    let prefix = format!("{}:{}:{}: ", m.file, m.span.start.line, m.span.start.column);
    let what = m.name.strip_prefix(&prefix).unwrap_or(&m.name);
    let folded = what.split_whitespace().collect::<Vec<_>>().join(" ");
    if folded.chars().count() <= KEY_MAX {
        folded
    } else {
        let mut cut: String = folded.chars().take(KEY_MAX - 1).collect();
        cut.push('…');
        cut
    }
}

/// (file, key) per mutant name, the k-th identical key in a file (in source order) ending in
/// ` #k`.
fn keys(known: &BTreeMap<String, Mutant>) -> BTreeMap<String, (String, String)> {
    let mut groups: BTreeMap<(String, String), Vec<(Pos, &str)>> = BTreeMap::new();
    for (name, m) in known {
        groups.entry((m.file.clone(), base_key(m))).or_default().push((m.span.start, name));
    }
    let mut out = BTreeMap::new();
    for ((file, base), mut members) in groups {
        members.sort();
        for (k, (_, name)) in members.into_iter().enumerate() {
            let key = if k == 0 { base.clone() } else { format!("{base} #{}", k + 1) };
            out.insert(name.to_owned(), (file.clone(), key));
        }
    }
    out
}

/// A baseline entry: the reason the survivor may stay, and whether a person reviewed it.
#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub(super) why: String,
    pub(super) reviewed: bool,
}

/// The baseline: whether it is enforced, its `max`, and its entries by (file, key).
pub(super) struct Baseline {
    pub(super) enforce: bool,
    pub(super) max: usize,
    pub(super) entries: BTreeMap<(String, String), Entry>,
}

pub(super) fn load_baseline(path: &Path) -> Result<Baseline, Unreadable> {
    let at = path.display();
    let mut table: toml::Table = toml::from_str(&read(path)?).map_err(|e| bad(format!("{at}: {e}")))?;
    let enforce = table.remove("enforce").unwrap_or(toml::Value::Boolean(true));
    let max = table.remove("max");
    let (Some(enforce), Some(Ok(max))) = (enforce.as_bool(), max.and_then(|m| m.as_integer()).map(usize::try_from))
    else {
        return Err(bad(format!("{at}: needs `max = <entries>` and a boolean `enforce`")));
    };
    let mut entries = BTreeMap::new();
    for (file, value) in table {
        let toml::Value::Table(t) = value else {
            return Err(bad(format!("{at}: {file:?} is not a file's table")));
        };
        for (key, value) in t {
            let entry = match &value {
                toml::Value::String(s) => Some(Entry { why: s.clone(), reviewed: true }),
                toml::Value::Table(t) => t.get("why").and_then(toml::Value::as_str).map(|why| Entry {
                    why: why.to_owned(),
                    reviewed: t.get("reviewed").and_then(toml::Value::as_bool).unwrap_or(true),
                }),
                _ => None,
            };
            match entry {
                Some(e) if !e.why.trim().is_empty() => {
                    entries.insert((file.clone(), key), e);
                }
                _ => return Err(bad(format!("{at}: {file}: {key:?} needs a why"))),
            }
        }
    }
    Ok(Baseline { enforce, max, entries })
}

/// The baseline with the entries `remove` names dropped, `add` ((file, key) and the date it was
/// seeded) added to their files' tables, and `max` set. Its comments stay; a table left empty
/// goes.
pub(super) fn rewrite(
    path: &Path,
    remove: &BTreeSet<(String, String)>,
    add: &[(String, String)],
    when: &str,
    max: usize,
) -> Result<(), Unreadable> {
    let at = path.display();
    let mut doc = toml_edit::DocumentMut::from_str(&read(path)?).map_err(|e| bad(format!("{at}: {e}")))?;
    let Some(item) = doc.get_mut("max").and_then(toml_edit::Item::as_value_mut) else {
        return Err(bad(format!("{at}: no `max`")));
    };
    let decor = item.decor().clone();
    *item = toml_edit::Value::from(i64::try_from(max).map_err(bad)?);
    *item.decor_mut() = decor;
    for (file, key) in remove {
        if let Some(t) = doc.get_mut(file).and_then(toml_edit::Item::as_table_like_mut) {
            t.remove(key);
        }
    }
    for (file, key) in add {
        if doc.get(file).is_none() {
            let mut t = toml_edit::Table::new();
            t.decor_mut().set_prefix("\n");
            doc.insert(file, toml_edit::Item::Table(t));
        }
        let Some(t) = doc.get_mut(file).and_then(toml_edit::Item::as_table_like_mut) else {
            return Err(bad(format!("{at}: {file:?} is not a file's table")));
        };
        let mut entry = toml_edit::InlineTable::new();
        entry.insert("why", format!("seeded {when}").into());
        entry.insert("reviewed", false.into());
        t.insert(key, toml_edit::value(entry));
    }
    let empty: Vec<String> = doc
        .iter()
        .filter(|(_, item)| item.as_table_like().is_some_and(toml_edit::TableLike::is_empty))
        .map(|(k, _)| k.to_owned())
        .collect();
    for k in empty {
        doc.remove(&k);
    }
    let text = doc.to_string();
    std::fs::write(path, format!("{}\n", text.trim_end_matches('\n'))).map_err(|e| bad(format!("{at}: {e}")))
}

/// Today's date in UTC, `YYYY-MM-DD`.
pub(super) fn today() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (y, m, d) = civil(i64::try_from(secs / 86_400).unwrap_or(0));
    format!("{y:04}-{m:02}-{d:02}")
}

/// The proleptic Gregorian date `days` after 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The `Check::` and `Rule::` variants that the code of lines `first..=last` of `file` names,
/// comments left out (`Rule::ALL`, the list of every rule, is no decision).
fn decisions(source: &str, first: usize, last: usize) -> BTreeSet<String> {
    let lines: Vec<&str> = source.lines().collect();
    let body = lines.get(first.saturating_sub(1)..last.min(lines.len())).unwrap_or(&[]).join("\n");
    let toks: Vec<Leaf> = match proc_macro2::TokenStream::from_str(&body) {
        Ok(t) => leaves(t),
        // A span that does not tokenize alone: the whole file's tokens on those lines.
        Err(_) => proc_macro2::TokenStream::from_str(source)
            .map(leaves)
            .unwrap_or_default()
            .into_iter()
            .filter(|l| l.line().is_none_or(|n| (first..=last).contains(&n)))
            .collect(),
    };
    let mut out = BTreeSet::new();
    for w in toks.windows(3) {
        if let (Some(kind @ ("Check" | "Rule")), true, Some(v)) = (w[0].ident(), w[1].is("::"), w[2].ident())
            && v != "ALL"
            && v.starts_with(|c: char| c.is_ascii_uppercase())
        {
            out.insert(format!("{kind}::{v}"));
        }
    }
    out
}

/// Text for a Markdown table cell: a `|` would end the cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

/// missed.md: the survivors by file and function, with each function's `Check` and `Rule`
/// variants and each survivor's baseline status.
fn missed_markdown(
    survivors: &[&String],
    key: &BTreeMap<String, (String, String)>,
    known: &BTreeMap<String, Mutant>,
    entries: &BTreeMap<(String, String), Entry>,
    source: &Path,
    summary: &str,
) -> Result<String, Unreadable> {
    let mut functions: BTreeMap<(String, usize, String), Vec<&String>> = BTreeMap::new();
    for &name in survivors {
        let m = &known[name];
        let (start, function) =
            m.function.as_ref().map_or((0, String::new()), |f| (f.span.start.line, f.function_name.clone()));
        functions.entry((m.file.clone(), start, function)).or_default().push(name);
    }
    let mut out = format!(
        "# Surviving mutants\n\n{summary}\n\n\
         Each row is a mutant that no test caught: the code changed as the row says, and every test\n\
         still passed. The baseline column says whether nix/mutants-baseline.toml lists the mutant:\n\
         \"new\" when it does not (the gate fails on it), \"not reviewed\" for an entry that a sweep\n\
         seeded, and \"reviewed\" for an entry that a person wrote or reviewed. Each new or not reviewed\n\
         row needs a test that is seen failing on the mutant, a finding, or a reviewed why\n\
         (docs/REVIEWING.md, \"Start from the survivors\").\n"
    );
    let mut last_file = None;
    for ((file, start, function), mut names) in functions {
        if last_file.as_ref() != Some(&file) {
            let _ = write!(out, "\n## `{file}`\n");
            last_file = Some(file.clone());
        }
        if function.is_empty() {
            out.push_str("\n### Outside any function\n\n");
        } else {
            let _ = write!(out, "\n### `{function}`, line {start}\n\n");
            let span = known[names[0]].function.as_ref().map(|f| f.span);
            let text = read(&source.join(&file)).map_err(|_| {
                bad(format!("{}: the reports' source is not here (--source)", source.join(&file).display()))
            })?;
            let named = span.map(|s| decisions(&text, s.start.line, s.end.line)).unwrap_or_default();
            if named.is_empty() {
                out.push_str("The function names no `Check` and no `Rule`.\n\n");
            } else {
                let list: Vec<String> = named.iter().map(|n| format!("`{n}`")).collect();
                let _ = write!(out, "The checks and rules that the function names: {}.\n\n", list.join(", "));
            }
        }
        out.push_str("| Line | Mutant | Baseline |\n|---:|---|---|\n");
        names.sort_by_key(|n| (known[*n].span.start, *n));
        for name in names {
            let (file_, k) = &key[name];
            let status = match entries.get(&(file_.clone(), k.clone())) {
                None => "new".to_owned(),
                Some(e) => format!("{}: {}", if e.reviewed { "reviewed" } else { "not reviewed" }, e.why),
            };
            let _ = writeln!(out, "| {} | `{}` | {} |", known[name].span.start.line, cell(k), cell(&status));
        }
    }
    Ok(out)
}

/// Prints a section of the gate's report: FAIL with each item added to `fail`, or a note.
fn section(title: &str, items: &[(String, String)], fail: Option<&mut Findings>) {
    if items.is_empty() {
        return;
    }
    println!("\n{}: {title}:", if fail.is_some() { "FAIL" } else { "note" });
    for (file, k) in items {
        println!("  {file}: \"{k}\"");
    }
    if let Some(findings) = fail {
        findings.extend(items.iter().map(|(file, k)| format!("{file}: \"{k}\": {title}")));
    }
}

/// `<dir>/all/{caught,missed,timeout,unviable}.txt`, one line per mutant of the run, a mutant
/// an earlier pass caught among the caught.
fn write_merged(dir: &Path, run: &Run) -> Result<(), Unreadable> {
    let mut status: BTreeMap<&String, Status> = run.outcome.iter().map(|(n, s)| (n, *s)).collect();
    for n in &run.earlier {
        status.entry(n).or_insert(Status::Caught);
    }
    let all = dir.join("all");
    std::fs::create_dir_all(&all).map_err(|e| bad(format!("{}: {e}", all.display())))?;
    for s in [Status::Caught, Status::Missed, Status::Timeout, Status::Unviable] {
        let text: String = status.iter().filter(|(_, o)| **o == s).map(|(n, _)| [n.as_str(), "\n"].concat()).collect();
        let path = all.join(format!("{}.txt", s.file()));
        std::fs::write(&path, text).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    }
    Ok(())
}

/// Runs the gate over `args.reports`.
pub(crate) fn run(root: &Path, args: &Args) -> Result<Findings, Unreadable> {
    let source = args.source.clone().unwrap_or_else(|| root.to_owned());
    let baseline = args.baseline.clone().unwrap_or_else(|| source.join("nix/mutants-baseline.toml"));
    let run = load_reports(&args.reports)?;
    let key = keys(&run.known);
    let mut b = load_baseline(&baseline)?;
    if args.seed && (b.enforce || args.mode != Mode::Sweep) {
        return Err(bad("--seed: only a sweep's run seeds the baseline, and only in report mode (enforce = false)"));
    }

    let named = |s: Status| -> Vec<&String> { run.outcome.iter().filter(|(_, o)| **o == s).map(|(n, _)| n).collect() };
    let keys_of = |names: &[&String]| -> BTreeSet<(String, String)> { names.iter().map(|n| key[*n].clone()).collect() };
    let missed = named(Status::Missed);
    let survivors = keys_of(&missed);
    let caught: BTreeSet<_> =
        keys_of(&named(Status::Caught)).union(&keys_of(&named(Status::Unviable))).cloned().collect();
    let examined: BTreeSet<_> = run.outcome.keys().map(|n| key[n].clone()).collect();
    let stale_in = |b: &Baseline| -> BTreeSet<(String, String)> {
        let mut stale = BTreeSet::new();
        if args.mode != Mode::Diff {
            stale.extend(b.entries.keys().filter(|e| caught.contains(*e) && !survivors.contains(*e)).cloned());
        }
        if args.mode == Mode::Sweep {
            stale.extend(
                b.entries
                    .keys()
                    .filter(|e| !survivors.contains(*e) && !caught.contains(*e) && !examined.contains(*e))
                    .cloned(),
            );
        }
        stale
    };
    let mut stale = stale_in(&b);
    let noted: Vec<(String, String)> = if args.mode == Mode::Diff {
        b.entries.keys().filter(|e| caught.contains(*e) && !survivors.contains(*e)).cloned().collect()
    } else {
        Vec::new()
    };

    if args.write || args.seed {
        let remove: BTreeSet<_> = stale.iter().chain(&noted).cloned().collect();
        let add: Vec<(String, String)> = if args.seed {
            survivors.iter().filter(|s| !b.entries.contains_key(*s)).cloned().collect()
        } else {
            Vec::new()
        };
        let count = b.entries.len() - b.entries.keys().filter(|e| remove.contains(*e)).count() + add.len();
        let max = if args.seed { count } else { b.max.min(count) };
        rewrite(&baseline, &remove, &add, &today(), max)?;
        b = load_baseline(&baseline)?;
        stale = stale_in(&b).intersection(&stale).cloned().collect();
    }
    let unlisted: Vec<_> = survivors.iter().filter(|s| !b.entries.contains_key(*s)).cloned().collect();

    let caught_n = named(Status::Caught).len() + run.earlier.iter().filter(|n| !run.outcome.contains_key(*n)).count();
    let listed = survivors.iter().filter(|s| b.entries.contains_key(*s)).count();
    let summary = format!(
        "mutants gate ({}): {} examined: {caught_n} caught, {} missed ({listed} listed), {} timeout, \
         {} unviable; the baseline has {} entries, max = {}",
        args.mode.name(),
        run.outcome.len(),
        survivors.len(),
        named(Status::Timeout).len(),
        named(Status::Unviable).len(),
        b.entries.len(),
        b.max,
    );
    println!("{summary}");
    if let Some(path) = &args.missed {
        let md = missed_markdown(&missed, &key, &run.known, &b.entries, &source, &summary)?;
        std::fs::write(path, md).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    }

    let mut findings = Findings::new();
    section(
        "survivors the baseline does not list (a test that catches each, or an entry with its why)",
        &unlisted,
        Some(&mut findings),
    );
    let stale: Vec<_> = stale.into_iter().collect();
    section("entries that no longer survive (--write removes them)", &stale, Some(&mut findings));
    section("entries whose mutant this run caught (--write removes them)", &noted, None);
    let timeouts: Vec<_> = keys_of(&named(Status::Timeout)).into_iter().collect();
    section("timeouts (a hang, not gated)", &timeouts, None);
    if b.entries.len() > b.max {
        println!(
            "\nFAIL: the baseline has {} entries, over max = {}: raise max by hand, in the diff, with each entry's why",
            b.entries.len(),
            b.max
        );
        findings.push(format!("the baseline has {} entries, over max = {}", b.entries.len(), b.max));
    }

    if let Some(dir) = &args.merged {
        write_merged(dir, &run)?;
    }

    if !findings.is_empty() && !b.enforce {
        println!("\nreport mode (enforce = false): this would fail; it passes until the baseline is seeded");
        return Ok(Findings::new());
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FILE: &str = "crates/x/lib.rs";
    const SOURCE: &str = "pub fn same(a: u32, b: u32) -> bool {\n    a == b\n}\n\npub fn small(a: u32) -> bool {\n    a == 1 || a == 2\n}\n";
    const SAME_TRUE: &str = "replace same -> bool with true";
    const SAME_EQ: &str = "replace == with != in same";
    const SMALL_EQ: &str = "replace == with != in small";

    /// A mutant as outcomes.json and `--list --json` give it.
    fn mutant(
        function: &str,
        genre: &str,
        line: usize,
        col: usize,
        end: usize,
        with: &str,
        original: &str,
    ) -> serde_json::Value {
        let span = json!({"start": {"line": line, "column": col}, "end": {"line": line, "column": end}});
        let what = if genre == "FnValue" {
            format!("replace {function} -> bool with {with}")
        } else {
            format!("replace {original} with {with} in {function}")
        };
        json!({
            "name": format!("{FILE}:{line}:{col}: {what}"),
            "package": "x",
            "file": FILE,
            "function": {"function_name": function, "return_type": "-> bool", "span": span},
            "span": span,
            "replacement": with,
            "genre": genre,
        })
    }

    fn mutants(shift: usize) -> BTreeMap<&'static str, serde_json::Value> {
        BTreeMap::from([
            ("same=true", mutant("same", "FnValue", 2 + shift, 5, 11, "true", "==")),
            ("same==", mutant("same", "BinaryOperator", 2 + shift, 7, 9, "!=", "==")),
            ("small==1", mutant("small", "BinaryOperator", 6 + shift, 7, 9, "!=", "==")),
            ("small==2", mutant("small", "BinaryOperator", 6 + shift, 17, 19, "!=", "==")),
        ])
    }

    /// A tree to run the gate in: a source, a baseline, reports.
    struct Case {
        root: tempfile::TempDir,
        reports: usize,
    }

    impl Case {
        fn new() -> Case {
            let c = Case { root: tempfile::tempdir().unwrap(), reports: 0 };
            c.source(SOURCE);
            c
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.root.path().join(rel)
        }

        fn source(&self, text: &str) {
            std::fs::create_dir_all(self.path("crates/x")).unwrap();
            std::fs::write(self.path(FILE), text).unwrap();
        }

        fn report(&mut self, outcomes: &[(&str, &str)]) -> PathBuf {
            self.report_of(outcomes, &mutants(0))
        }

        fn report_of(&mut self, outcomes: &[(&str, &str)], ms: &BTreeMap<&str, serde_json::Value>) -> PathBuf {
            self.reports += 1;
            let report = self.path(&format!("report-{}", self.reports));
            let scope = report.join("x");
            std::fs::create_dir_all(&scope).unwrap();
            let mut rows = vec![json!({"scenario": "Baseline", "summary": "Success"})];
            rows.extend(outcomes.iter().map(|(m, s)| json!({"scenario": {"Mutant": ms[m]}, "summary": s})));
            std::fs::write(scope.join("outcomes.json"), json!({"outcomes": rows}).to_string()).unwrap();
            for (summary, txt) in [
                ("CaughtMutant", "caught.txt"),
                ("MissedMutant", "missed.txt"),
                ("Timeout", "timeout.txt"),
                ("Unviable", "unviable.txt"),
            ] {
                let names: String = outcomes
                    .iter()
                    .filter(|(_, s)| *s == summary)
                    .map(|(m, _)| [ms[m]["name"].as_str().unwrap(), "\n"].concat())
                    .collect();
                std::fs::write(scope.join(txt), names).unwrap();
            }
            let all: Vec<_> = ms.values().cloned().collect();
            std::fs::write(scope.join("all-mutants.json"), serde_json::Value::from(all).to_string()).unwrap();
            report
        }

        fn baseline(&self, entries: &[&str], max: Option<usize>, enforce: bool) {
            let mut text = format!("enforce = {enforce}\nmax = {}  # only goes down\n", max.unwrap_or(entries.len()));
            if !entries.is_empty() {
                let _ = write!(text, "\n[\"{FILE}\"]\n");
                for e in entries {
                    let _ = writeln!(text, "\"{e}\" = \"why\"");
                }
            }
            std::fs::create_dir_all(self.path("nix")).unwrap();
            std::fs::write(self.path("nix/mutants-baseline.toml"), text).unwrap();
        }

        fn read_baseline(&self) -> toml::Table {
            toml::from_str(&std::fs::read_to_string(self.path("nix/mutants-baseline.toml")).unwrap()).unwrap()
        }

        /// The gate's findings, or the bad input.
        fn run(&self, mode: Mode, reports: &[&PathBuf], extra: &[&str]) -> Result<Findings, Unreadable> {
            let mut argv = vec!["gate".to_owned(), "--mode".into(), mode.name().into()];
            argv.extend(extra.iter().map(|s| (*s).to_owned()));
            argv.extend(reports.iter().map(|r| r.display().to_string()));
            let cli = <Cli as clap::Parser>::try_parse_from(argv).unwrap();
            run(self.root.path(), &cli.args)
        }

        /// Whether the gate passes, or the bad input.
        fn gate(&self, mode: Mode, reports: &[&PathBuf], extra: &[&str]) -> Result<bool, Unreadable> {
            self.run(mode, reports, extra).map(|f| f.is_empty())
        }

        /// The gate's findings.
        fn findings(&self, mode: Mode, reports: &[&PathBuf], extra: &[&str]) -> Findings {
            self.run(mode, reports, extra).unwrap()
        }
    }

    /// The gate's command line alone.
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }

    fn names(findings: &Findings) -> Vec<String> {
        findings.iter().filter_map(|f| f.split('"').nth(1).map(str::to_owned)).collect()
    }

    const MODES: [Mode; 3] = [Mode::Diff, Mode::Touched, Mode::Sweep];

    #[test]
    fn an_unlisted_survivor_fails() {
        let mut c = Case::new();
        c.baseline(&[SAME_TRUE], None, true);
        let r = c.report(&[("same=true", "MissedMutant"), ("same==", "MissedMutant")]);
        for mode in MODES {
            assert_eq!(names(&c.findings(mode, &[&r], &[])), [SAME_EQ]);
        }
    }

    #[test]
    fn a_listed_survivor_passes() {
        let mut c = Case::new();
        c.baseline(&[SAME_TRUE, SAME_EQ], None, true);
        let r = c.report(&[("same=true", "MissedMutant"), ("same==", "MissedMutant"), ("small==1", "CaughtMutant")]);
        assert!(c.gate(Mode::Sweep, &[&r], &[]).unwrap());
    }

    #[test]
    fn a_stale_entry_fails_by_mode() {
        let gone = "replace gone -> bool with true";
        for (stale, outcomes, fails) in
            [(SAME_EQ, vec![("same==", "CaughtMutant")], [false, true, true]), (gone, vec![], [false, false, true])]
        {
            let mut c = Case::new();
            c.baseline(&[SAME_TRUE, stale], None, true);
            let mut all = vec![("same=true", "MissedMutant")];
            all.extend(outcomes);
            let r = c.report(&all);
            for (mode, fail) in MODES.into_iter().zip(fails) {
                let f = c.findings(mode, &[&r], &[]);
                assert_eq!(names(&f) == [stale], fail, "{stale} {}", mode.name());
                assert_eq!(f.is_empty(), !fail);
            }
        }
    }

    #[test]
    fn the_key_survives_a_line_shift() {
        let mut c = Case::new();
        c.baseline(&[SAME_EQ, &format!("{SMALL_EQ} #2")], None, true);
        c.source(&format!("// A comment\n// and another.\n{SOURCE}"));
        let ms = mutants(2);
        let r = c.report_of(&[("same==", "MissedMutant"), ("small==2", "MissedMutant")], &ms);
        assert!(c.gate(Mode::Sweep, &[&r], &[]).unwrap());
    }

    #[test]
    fn duplicates_get_k_counted_over_every_mutant() {
        let mut c = Case::new();
        c.baseline(&[], None, true);
        let r = c.report(&[("small==1", "MissedMutant"), ("small==2", "MissedMutant")]);
        assert_eq!(names(&c.findings(Mode::Diff, &[&r], &[])), [SMALL_EQ.to_owned(), format!("{SMALL_EQ} #2")]);
        let r = c.report(&[("small==2", "MissedMutant")]);
        assert_eq!(names(&c.findings(Mode::Diff, &[&r], &[])), [format!("{SMALL_EQ} #2")]);
    }

    #[test]
    fn reports_are_one_run() {
        let mut c = Case::new();
        c.baseline(&[], None, true);
        let first = c.report(&[("same==", "MissedMutant"), ("small==1", "CaughtMutant")]);
        let tokens = c.report(&[("same==", "CaughtMutant")]);
        assert!(c.gate(Mode::Diff, &[&first, &tokens], &[]).unwrap());
    }

    /// A scope's `re` holds even for the mutants cargo-mutants lets past it: a survivor of
    /// another function is not gated, and does not count for the `#k` of the scope's own.
    #[test]
    fn a_scope_re_keeps_only_its_functions() {
        let mut c = Case::new();
        c.baseline(&[], None, true);
        let r = c.report(&[("same==", "MissedMutant"), ("small==2", "MissedMutant")]);
        std::fs::write(r.join("x/re.txt"), "small\n").unwrap();
        assert_eq!(names(&c.findings(Mode::Diff, &[&r], &[])), [format!("{SMALL_EQ} #2")]);
        std::fs::write(r.join("x/re.txt"), "(").unwrap();
        assert!(c.run(Mode::Diff, &[&r], &[]).is_err());
    }

    #[test]
    fn timeouts_and_unviable_are_listed_not_gated() {
        let mut c = Case::new();
        c.baseline(&[], None, true);
        let r = c.report(&[("same==", "Timeout"), ("small==1", "Unviable")]);
        assert!(c.gate(Mode::Sweep, &[&r], &[]).unwrap());
    }

    #[test]
    fn more_entries_than_max_fails() {
        let mut c = Case::new();
        c.baseline(&[SAME_TRUE, SAME_EQ], Some(1), true);
        let r = c.report(&[("same=true", "MissedMutant"), ("same==", "MissedMutant")]);
        let f = c.findings(Mode::Diff, &[&r], &[]);
        assert_eq!(f, ["the baseline has 2 entries, over max = 1"]);
    }

    #[test]
    fn report_mode_passes_what_would_fail() {
        let mut c = Case::new();
        c.baseline(&[], None, false);
        let r = c.report(&[("same==", "MissedMutant")]);
        assert!(c.gate(Mode::Sweep, &[&r], &[]).unwrap());
    }

    #[test]
    fn a_report_that_is_none_is_bad_input() {
        let c = Case::new();
        c.baseline(&[], None, true);
        let empty = c.path("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(c.gate(Mode::Diff, &[&empty], &[]).is_err());
    }

    #[test]
    fn write_removes_stale_entries_and_lowers_max() {
        let mut c = Case::new();
        c.baseline(&[SAME_TRUE, SAME_EQ], Some(5), true);
        let r = c.report(&[("same=true", "MissedMutant"), ("same==", "CaughtMutant")]);
        assert!(c.gate(Mode::Sweep, &[&r], &["--write"]).unwrap());
        let want: toml::Table =
            toml::from_str(&format!("enforce = true\nmax = 1\n[\"{FILE}\"]\n\"{SAME_TRUE}\" = \"why\"\n")).unwrap();
        assert_eq!(c.read_baseline(), want);
    }

    #[test]
    fn write_never_raises_max() {
        let mut c = Case::new();
        c.baseline(&[SAME_TRUE, SAME_EQ], Some(1), true);
        let r = c.report(&[("same=true", "MissedMutant"), ("same==", "MissedMutant"), ("small==1", "MissedMutant")]);
        assert!(!c.gate(Mode::Sweep, &[&r], &["--write"]).unwrap());
        let want: toml::Table = toml::from_str(&format!(
            "enforce = true\nmax = 1\n[\"{FILE}\"]\n\"{SAME_TRUE}\" = \"why\"\n\"{SAME_EQ}\" = \"why\"\n"
        ))
        .unwrap();
        assert_eq!(c.read_baseline(), want);
    }

    #[test]
    fn write_keeps_the_comments_and_drops_emptied_tables() {
        let mut c = Case::new();
        std::fs::create_dir_all(c.path("nix")).unwrap();
        let head = "# The baseline.\nenforce = true\n# Only goes down.\nmax = 3  # by hand\n";
        let stale_a = "\n[\"crates/a.rs\"]\n\"f\" = \"why\"\n";
        let stale_b = "\n[\"crates/b.rs\"]\n\"g\" = \"why\"\n";
        let kept = format!("\n[\"{FILE}\"]\n# same\n\"{SAME_TRUE}\" = \"why\"\n");
        std::fs::write(c.path("nix/mutants-baseline.toml"), format!("{head}{stale_a}{stale_b}{kept}")).unwrap();
        let report = c.report(&[("same=true", "MissedMutant")]);
        assert!(c.gate(Mode::Sweep, &[&report], &["--write"]).unwrap());
        assert_eq!(
            std::fs::read_to_string(c.path("nix/mutants-baseline.toml")).unwrap(),
            format!("{}{kept}", head.replace('3', "1"))
        );
    }

    #[test]
    fn seed_lists_every_survivor_in_report_mode_only() {
        let mut c = Case::new();
        let r = c.report(&[("same=true", "MissedMutant"), ("small==1", "MissedMutant"), ("small==2", "MissedMutant")]);
        c.baseline(&[], None, true);
        assert!(c.gate(Mode::Sweep, &[&r], &["--seed"]).is_err());
        c.baseline(&[], None, false);
        assert!(c.gate(Mode::Sweep, &[&r], &["--seed"]).unwrap());
        let seeded = c.read_baseline();
        assert_eq!(seeded["max"].as_integer(), Some(3));
        let file = seeded[FILE].as_table().unwrap();
        let keys: Vec<&String> = file.keys().collect();
        assert_eq!(keys, [SMALL_EQ, &format!("{SMALL_EQ} #2"), SAME_TRUE]);
        let text = std::fs::read_to_string(c.path("nix/mutants-baseline.toml")).unwrap();
        assert!(text.contains(&format!("\n[\"{FILE}\"]\n\"{SMALL_EQ}\" = {{ why = \"seeded ")), "{text}");
        assert_eq!(file[SAME_TRUE]["reviewed"].as_bool(), Some(false));
        assert!(file[SAME_TRUE]["why"].as_str().unwrap().starts_with("seeded 20"));
        let path = c.path("nix/mutants-baseline.toml");
        let text = std::fs::read_to_string(&path).unwrap().replace("enforce = false", "enforce = true");
        std::fs::write(&path, text).unwrap();
        assert!(c.gate(Mode::Sweep, &[&r], &[]).unwrap());
    }

    /// The committed baseline, as the gate and the seeding sweep read it.
    fn committed() -> String {
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../nix/mutants-baseline.toml")).unwrap()
    }

    #[test]
    fn the_committed_baseline_loads_within_its_max() {
        let mut c = Case::new();
        std::fs::create_dir_all(c.path("nix")).unwrap();
        std::fs::write(c.path("nix/mutants-baseline.toml"), committed()).unwrap();
        let r = c.report(&[]);
        assert!(c.gate(Mode::Diff, &[&r], &[]).unwrap());
        let b = load_baseline(&c.path("nix/mutants-baseline.toml")).unwrap();
        assert!(b.entries.len() <= b.max);
    }

    #[test]
    fn a_seeded_baseline_passes_and_one_new_survivor_fails() {
        let mut c = Case::new();
        std::fs::create_dir_all(c.path("nix")).unwrap();
        let path = c.path("nix/mutants-baseline.toml");
        // The committed file before its first table, in report mode with `max = 0`.
        let head = committed().split("\n[").next().unwrap().to_owned();
        let head: String = head
            .lines()
            .map(|l| {
                if l.starts_with("enforce =") {
                    "enforce = false".to_owned()
                } else if l.starts_with("max =") {
                    "max = 0".to_owned()
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{head}\n")).unwrap();
        let sweep = [
            ("same=true", "MissedMutant"),
            ("same==", "CaughtMutant"),
            ("small==1", "MissedMutant"),
            ("small==2", "MissedMutant"),
        ];
        let r = c.report(&sweep);
        assert!(c.gate(Mode::Sweep, &[&r], &["--seed"]).unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(committed().lines().next().unwrap()));
        std::fs::write(&path, text.replace("enforce = false", "enforce = true")).unwrap();
        for mode in MODES {
            assert!(c.gate(mode, &[&r], &[]).unwrap());
        }
        let mut lost = sweep;
        lost[1].1 = "MissedMutant";
        let r = c.report(&lost);
        for mode in MODES {
            assert_eq!(names(&c.findings(mode, &[&r], &[])), [SAME_EQ]);
        }
    }

    #[test]
    fn missed_lists_each_survivor_by_function_with_its_status() {
        let mut c = Case::new();
        c.source(
            "pub fn same(a: u32, b: u32) -> bool {\n    let _ = (\"http://x\", Check::PopSign, /* Rule::InBlock */ Rule::Placement, Rule::ALL); // not Check::InComment\n    a == b\n}\n\npub fn small(a: u32) -> bool {\n    a == 1 || a == 2\n}\n",
        );
        let mut ms = mutants(1);
        ms.insert("small||", mutant("small", "BinaryOperator", 7, 12, 14, "&&", "||"));
        for m in ms.values_mut() {
            let (start, end) = if m["function"]["function_name"] == "same" { (1, 4) } else { (6, 8) };
            m["function"]["span"] = json!({"start": {"line": start, "column": 1}, "end": {"line": end, "column": 2}});
        }
        std::fs::create_dir_all(c.path("nix")).unwrap();
        std::fs::write(
            c.path("nix/mutants-baseline.toml"),
            format!(
                "enforce = true\nmax = 2\n\n[\"{FILE}\"]\n\"{SAME_TRUE}\" = {{ why = \"seeded 2026-12-07\", reviewed = false }}\n\"{SMALL_EQ}\" = \"a reviewed why\"\n"
            ),
        )
        .unwrap();
        let r = c.report_of(
            &[
                ("same=true", "MissedMutant"),
                ("same==", "MissedMutant"),
                ("small==1", "MissedMutant"),
                ("small==2", "CaughtMutant"),
                ("small||", "MissedMutant"),
            ],
            &ms,
        );
        let md = c.path("missed.md");
        let md_arg = md.display().to_string();
        assert!(!c.gate(Mode::Diff, &[&r], &["--missed", &md_arg]).unwrap());
        let text = std::fs::read_to_string(&md).unwrap();
        assert!(text.contains(&format!("## `{FILE}`")));
        let (_, rest) = text.split_once("### `same`, line 1\n").unwrap();
        let (same, small) = rest.split_once("### `small`, line 6\n").unwrap();
        assert!(same.contains("names: `Check::PopSign`, `Rule::Placement`."), "{same}");
        assert!(!same.contains("Rule::ALL") && !same.contains("InComment") && !same.contains("InBlock"));
        assert!(same.contains(&format!("| 3 | `{SAME_EQ}` | new |")), "{same}");
        assert!(same.contains(&format!("| 3 | `{SAME_TRUE}` | not reviewed: seeded 2026-12-07 |")));
        assert!(small.contains("names no `Check` and no `Rule`"));
        assert!(small.contains(&format!("| 7 | `{SMALL_EQ}` | reviewed: a reviewed why |")));
        assert!(small.contains("| 7 | `replace \\|\\| with && in small` | new |"), "{small}");
        assert_eq!(text.matches("| 7 |").count(), 2);
    }

    #[test]
    fn merged_lists_every_mutant_by_outcome() {
        let mut c = Case::new();
        c.baseline(&[], None, false);
        let r = c.report(&[("same==", "MissedMutant"), ("small==1", "CaughtMutant"), ("small==2", "Unviable")]);
        let dir = c.path("merged");
        let arg = dir.display().to_string();
        assert!(c.gate(Mode::Sweep, &[&r], &["--merged", &arg]).unwrap());
        let caught = std::fs::read_to_string(dir.join("all/caught.txt")).unwrap();
        assert_eq!(caught.lines().count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("all/missed.txt")).unwrap().lines().count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("all/unviable.txt")).unwrap().lines().count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("all/timeout.txt")).unwrap(), "");
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_423), (2025, 12, 1));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }
}
