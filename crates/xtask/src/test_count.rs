//! Every test binary keeps its tests (checks.test-count; docs/DEVELOPMENT.md, "Testing").
//!
//! The tests are cargo-nextest's list of them (`cargo nextest list --message-format json`, which
//! the crane build's check phase writes): every test of every binary the build's cargo arguments
//! make, a test that a macro makes included, under nextest's name for the binary.
//!
//! - With the manifest (nix/test-count.toml): each binary has at least the tests the manifest
//!   gives it, and every test binary with tests is listed. A test that disappears fails here
//!   unless the same diff lowers the manifest, where a reviewer sees it; a new test in an existing
//!   binary needs no edit, while a new test binary must be recorded with `--list <list> --write`.
//!   `--report-only` prints the counts and compares nothing: a build without every feature (the
//!   `tpm2` feature off, as on darwin) lists fewer tests than the manifest, which holds the full
//!   build's.
//! - With `--junit` (the run's report, `.config/nextest.toml`) and `--skips` (the lines
//!   crates/test-skip.rs appends): what the run ran and skipped, per binary. Every binary of the
//!   list must have run each of its tests that is not ignored, and no other. `--partial` is for a
//!   filtered run: it reports, and compares nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::nextest::{self, Binary};
use crate::{Findings, Unreadable};

/// The manifest's place in the tree.
const MANIFEST: &str = "nix/test-count.toml";

/// The command line.
#[derive(clap::Args)]
pub(crate) struct Args {
    /// cargo-nextest's list of the tests (`--message-format json`).
    #[arg(long)]
    list: PathBuf,
    /// The fewest tests each binary may have (`nix/test-count.toml` under the root by default).
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Write the manifest from the list as it is.
    #[arg(long, conflicts_with_all = ["junit", "report_only"])]
    write: bool,
    /// Print the counts and compare nothing with the manifest.
    #[arg(long, conflicts_with = "junit")]
    report_only: bool,
    /// The run's `JUnit` report: compare what ran with the list.
    #[arg(long)]
    junit: Option<PathBuf>,
    /// The skip log the run's tests appended to (`$CAKEYS_SKIP_LOG`).
    #[arg(long, requires = "junit")]
    skips: Option<PathBuf>,
    /// A filtered run: report what ran, compare nothing.
    #[arg(long, requires = "junit")]
    partial: bool,
}

/// Runs the check (see the module's documentation).
///
/// # Errors
///
/// A list, report, log or manifest it cannot read.
pub(crate) fn run(root: &Path, args: &Args) -> Result<Findings, Unreadable> {
    let list = nextest::read(&args.list)?;
    let manifest = args.manifest.clone().unwrap_or_else(|| root.join(MANIFEST));
    if let Some(junit) = &args.junit {
        let ran = read_junit(junit)?;
        let skips = match &args.skips {
            Some(p) => read_skips(p)?,
            None => BTreeMap::new(),
        };
        let (table, found) = report(&list, &ran, &skips, args.partial);
        print!("{table}");
        return Ok(found);
    }
    if args.write {
        let old = std::fs::read_to_string(&manifest).unwrap_or_default();
        std::fs::write(&manifest, write_manifest(&old, &list))
            .map_err(|e| Unreadable(format!("{}: {e}", manifest.display())))?;
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&manifest).map_err(|e| Unreadable(format!("{}: {e}", manifest.display())))?;
    let minimum = read_manifest(&text).map_err(|e| Unreadable(format!("{}: {e}", manifest.display())))?;
    let (table, found) = compare(&list, &minimum);
    print!("{table}");
    if args.report_only {
        println!("test-count: report only (a build without every feature): nothing compared");
        return Ok(Vec::new());
    }
    Ok(found)
}

/// The manifest: each binary's fewest tests.
fn read_manifest(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let t: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    t.into_iter()
        .map(|(k, v)| match v.as_integer().and_then(|n| usize::try_from(n).ok()) {
            Some(n) => Ok((k, n)),
            None => Err(format!("{k}: not a count")),
        })
        .collect()
}

/// The manifest with every binary that has a test, its comment header kept.
fn write_manifest(old: &str, list: &BTreeMap<String, Binary>) -> String {
    let mut out: String = old.lines().filter(|l| l.starts_with('#')).flat_map(|l| [l, "\n"]).collect();
    if !out.is_empty() {
        out.push('\n');
    }
    for (id, b) in list.iter().filter(|(_, b)| !b.tests.is_empty()) {
        let key = if id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            id.clone()
        } else {
            format!("\"{id}\"")
        };
        let _ = writeln!(out, "{key} = {}", b.tests.len());
    }
    out
}

/// Each binary's count against its minimum: the table, and the binaries below theirs or missing
/// from the manifest.
fn compare(list: &BTreeMap<String, Binary>, minimum: &BTreeMap<String, usize>) -> (String, Findings) {
    let (mut table, mut found) = (String::new(), Vec::new());
    let ids: BTreeSet<&String> = list.keys().chain(minimum.keys()).collect();
    for id in ids {
        let has = list.get(id).map_or(0, |b| b.tests.len());
        let want = minimum.get(id).copied();
        let floor = match want {
            Some(n) if n > 0 => format!("(at least {n})"),
            _ => String::new(),
        };
        let _ = writeln!(table, "{id:<40} {has:>5} {floor}");
        match want {
            Some(n) if has < n => {
                found.push(format!(
                    "{id}: {has} tests, {MANIFEST} says at least {n}: a test went; bring it back, or lower \
                     {MANIFEST} in this diff (--write) and say why"
                ));
            }
            None if has > 0 => {
                found.push(format!(
                    "{id}: {has} tests, but not listed in {MANIFEST}: record it with `cargo xtask test-count --list <list> --write`"
                ));
            }
            _ => {}
        }
    }
    let total: usize = list.values().map(|b| b.tests.len()).sum();
    let packages: BTreeSet<&str> = list.values().map(|b| b.package.as_str()).collect();
    let _ = writeln!(table, "test-count: {total} tests in {} binaries of {} packages", list.len(), packages.len());
    (table, found)
}

/// The tests a `JUnit` report ran, by binary (each `testsuite`'s name).
fn read_junit(path: &Path) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
    let text = std::fs::read_to_string(path).map_err(|e| Unreadable(format!("{}: {e}", path.display())))?;
    parse_junit(&text).map_err(|e| Unreadable(format!("{}: {e}", path.display())))
}

fn parse_junit(xml: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    let (mut out, mut suite): (BTreeMap<String, Vec<String>>, Option<String>) = (BTreeMap::new(), None);
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) if e.name().0 == "testsuite" => {
                let name = attribute(&e, "name")?;
                out.entry(name.clone()).or_default();
                suite = Some(name);
            }
            Event::Empty(e) if e.name().0 == "testsuite" => {
                let name = attribute(&e, "name")?;
                out.entry(name).or_default();
            }
            Event::Start(e) | Event::Empty(e) if e.name().0 == "testcase" => {
                let name = attribute(&e, "name")?;
                let Some(s) = &suite else { return Err(format!("testcase {name} outside a testsuite")) };
                out.entry(s.clone()).or_default().push(name);
            }
            Event::End(e) if e.name().0 == "testsuite" => suite = None,
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

fn attribute(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Result<String, String> {
    let a = e
        .try_get_attribute(key)
        .map_err(|x| x.to_string())?
        .ok_or_else(|| format!("a {} without its {}", e.name().0, key))?;
    a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map(std::borrow::Cow::into_owned).map_err(|x| x.to_string())
}

/// The skip log: each line `binary<TAB>test<TAB>why`, the tests skipped by binary.
fn read_skips(path: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, Unreadable> {
    let text = std::fs::read_to_string(path).map_err(|e| Unreadable(format!("{}: {e}", path.display())))?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let (Some(binary), Some(case), Some(_require), Some(_why), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Unreadable(format!(
                "{}:{}: malformed skip-log line (expected `binary<TAB>test<TAB>require<TAB>why`)",
                path.display(),
                i + 1
            )));
        };
        out.entry(binary.to_owned()).or_default().insert(case.to_owned());
    }
    Ok(out)
}

/// What the run ran and skipped, per binary: the table, and each binary that did not run
/// exactly the tests the list has for it (nothing compared when `partial`).
fn report(
    list: &BTreeMap<String, Binary>,
    ran: &BTreeMap<String, Vec<String>>,
    skipped: &BTreeMap<String, BTreeSet<String>>,
    partial: bool,
) -> (String, Findings) {
    let (mut table, mut found) = (format!("{:<40} {:>5} {:>8}\n", "test binary", "ran", "skipped"), Vec::new());
    let ids: BTreeSet<&String> = list.keys().chain(ran.keys()).collect();
    for id in ids {
        let expected: BTreeSet<&str> = list.get(id).map(|b| b.run().collect()).unwrap_or_default();
        let Some(tests) = ran.get(id) else {
            if !expected.is_empty() && !partial {
                found.push(format!("{id}: listed with {} tests, and the run ran none of them", expected.len()));
                let _ = writeln!(table, "{id:<40} {:>5}          NOT RUN", "-");
            }
            continue;
        };
        let n_skipped = skipped.get(id).map_or(0, BTreeSet::len);
        let _ = writeln!(table, "{id:<40} {:>5} {n_skipped:>8}", tests.len());
        if partial {
            continue;
        }
        let got: BTreeSet<&str> = tests.iter().map(String::as_str).collect();
        let missing: Vec<&&str> = expected.difference(&got).collect();
        let extra: Vec<&&str> = got.difference(&expected).collect();
        if !missing.is_empty() || !extra.is_empty() || got.len() != tests.len() {
            let mut what = format!("{id}: ran {} tests, its list has {}", tests.len(), expected.len());
            for n in missing {
                let _ = write!(what, "\n  not run: {n}");
            }
            for n in extra {
                let _ = write!(what, "\n  not in the list: {n}");
            }
            found.push(what);
        }
    }
    if !partial {
        for id in skipped.keys().filter(|id| !ran.contains_key(*id)) {
            found.push(format!("{id}: the skip log names it, the JUnit report does not"));
        }
    }
    let total: usize = ran.values().map(Vec::len).sum();
    let n_skips: usize = skipped.values().map(BTreeSet::len).sum();
    let _ = writeln!(table, "test-count: {total} tests ran in {} binaries, {n_skips} of them skipped", ran.len());
    for (id, tests) in skipped {
        for t in tests {
            let _ = writeln!(table, "  skipped: {id} {t}");
        }
    }
    (table, found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nextest::tests::list;

    fn inventory() -> BTreeMap<String, Binary> {
        let json = list(&[
            ("a", "a", &[("tests::one", false), ("tests::two", false), ("tests::slow", true)]),
            ("a::flat", "a", &[("flat", false)]),
            ("a::bin/a", "a", &[]),
            ("b-lib::it", "b-lib", &[("one", false)]),
        ]);
        nextest::parse(&json).unwrap()
    }

    fn minimum(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
    }

    #[test]
    fn each_binary_has_at_least_its_minimum_an_ignored_test_counting() {
        let (table, found) = compare(&inventory(), &minimum(&[("a", 3), ("a::flat", 1), ("b-lib::it", 1)]));
        assert!(found.is_empty(), "{found:?}");
        assert!(table.contains("test-count: 5 tests in 4 binaries of 2 packages"), "{table}");
    }

    #[test]
    fn a_test_gone_or_a_binary_gone_fails() {
        let (_, found) = compare(&inventory(), &minimum(&[("a", 4), ("a::gone", 1), ("b-lib::it", 1)]));
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].starts_with("a: 3 tests"), "{found:?}");
        assert!(found[1].starts_with("a::flat: 1 tests, but not listed"), "{found:?}");
        assert!(found[2].starts_with("a::gone: 0 tests"), "{found:?}");
    }

    #[test]
    fn the_manifest_written_reads_back_and_keeps_its_header() {
        let text = write_manifest("# header\nold = 1\n", &inventory());
        assert!(text.starts_with("# header\n\n"), "{text}");
        assert!(!text.contains("bin/a"), "a binary without tests is no entry: {text}");
        let read = read_manifest(&text).unwrap();
        assert_eq!(read, minimum(&[("a", 3), ("a::flat", 1), ("b-lib::it", 1)]));
        assert_eq!(compare(&inventory(), &read).1, Vec::<String>::new());
    }

    const JUNIT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="4">
  <testsuite name="a" tests="2"><testcase name="tests::one" classname="a"/><testcase name="tests::two" classname="a"></testcase></testsuite>
  <testsuite name="a::flat" tests="1"><testcase name="flat" classname="a::flat"/></testsuite>
  <testsuite name="b-lib::it" tests="1"><testcase name="one" classname="b-lib::it"/></testsuite>
</testsuites>"#;

    fn skips(lines: &[(&str, &str)]) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (b, t) in lines {
            out.entry((*b).to_owned()).or_default().insert((*t).to_owned());
        }
        out
    }

    #[test]
    fn a_run_of_every_listed_test_passes_and_its_skips_are_named() {
        let ran = parse_junit(JUNIT).unwrap();
        let (table, found) = report(&inventory(), &ran, &skips(&[("a", "tests::two")]), false);
        assert!(found.is_empty(), "{found:?}");
        assert!(table.contains("4 tests ran in 3 binaries, 1 of them skipped"), "{table}");
        assert!(table.contains("  skipped: a tests::two"), "{table}");
    }

    #[test]
    fn a_test_left_out_a_binary_not_run_or_a_stray_skip_fails() {
        let left_out = JUNIT.replace(r#"<testcase name="tests::two" classname="a"></testcase>"#, "");
        let (_, found) = report(&inventory(), &parse_junit(&left_out).unwrap(), &BTreeMap::new(), false);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("not run: tests::two"), "{found:?}");

        let no_binary = JUNIT.replace(
            r#"<testsuite name="a::flat" tests="1"><testcase name="flat" classname="a::flat"/></testsuite>"#,
            "",
        );
        let ran = parse_junit(&no_binary).unwrap();
        let (_, found) = report(&inventory(), &ran, &skips(&[("c", "x")]), false);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("a::flat: listed with 1 tests"), "{found:?}");
        assert!(found[1].starts_with("c: the skip log names it"), "{found:?}");

        let (_, found) = report(&inventory(), &ran, &BTreeMap::new(), true);
        assert!(found.is_empty(), "a partial run compares nothing: {found:?}");
    }
}
