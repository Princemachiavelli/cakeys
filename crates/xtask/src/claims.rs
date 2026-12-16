//! The security promises of the docs name the tests that hold them (checks.claims;
//! docs/claims.toml).
//!
//! docs/claims.toml is a manifest of promises: one `[claim.<name>]` per promise, giving its
//! `doc`, the `heading` it is under, `says` (a short phrase of it, found once under that heading
//! outside fenced code blocks), a one-line `desc`, and `tests`. Each test must be a non-ignored
//! test of cargo-nextest's list (by its name without its module path), or a check of the flake as
//! `checks.<name>`.
//!
//! The list is the build's: one without every feature (darwin's, without `tpm2`) lacks some
//! tests, so `--partial-list` accepts a name the list lacks and says so.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Deserialize;

use crate::{Findings, Unreadable, nextest};

const REGISTER: &str = "docs/claims.toml";

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}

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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    #[serde(default)]
    claim: BTreeMap<String, Claim>,
}

/// One promise: its document anchor, description, and tests.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    doc: String,
    heading: String,
    says: String,
    desc: String,
    tests: Vec<String>,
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
/// The list, the checks' names or the register it cannot read.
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
    let register = crate::rust::read(root, REGISTER)?;
    let (findings, entries, missing) = check(root, &register, &known)?;
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(String::as_str).collect();
        println!("claims: not in this build's list (taken as the full build's): {}", names.join(", "));
    }
    println!("claims: {entries} claims registered");
    Ok(findings)
}

/// A section of a document: the text under one heading, up to the next heading of any level.
struct Section<'a> {
    /// The heading's text, without its `#`s; "" before the first heading.
    heading: &'a str,
    /// Each non-fenced line's number and text.
    lines: Vec<(usize, &'a str)>,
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

/// The sections of a document. Lines inside fenced code blocks are excluded.
fn sections(text: &str) -> Vec<Section<'_>> {
    let mut out = vec![Section { heading: "", lines: Vec::new() }];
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
        if line.starts_with('#') {
            out.push(Section { heading: line.trim_start_matches('#').trim(), lines: Vec::new() });
            continue;
        }
        if let Some(s) = out.last_mut() {
            s.lines.push((i + 1, line));
        }
    }
    out
}

/// The lines of `section` (outside fenced code) that `says` is on (whitespace and line breaks
/// aside), or how many times it is there when that is not once.
fn find(section: &Section<'_>, says: &str) -> Result<std::ops::RangeInclusive<usize>, usize> {
    let words: Vec<String> = says.split_whitespace().map(regex::escape).collect();
    if words.is_empty() {
        return Err(0);
    }
    let text: Vec<&str> = section.lines.iter().map(|(_, l)| *l).collect();
    let text = text.join("\n");
    let found: Vec<regex::Match<'_>> = re(&words.join(r"\s+")).find_iter(&text).collect();
    let [m] = found.as_slice() else { return Err(found.len()) };
    let line = |at: usize| section.lines[text[..at].matches('\n').count()].0;
    Ok(line(m.start())..=line(m.end()))
}

/// (the findings, the entries, the tests a partial list lacks).
fn check(root: &Path, register: &str, known: &Known) -> Result<(Findings, usize, BTreeSet<String>), Unreadable> {
    let register: Register = toml::from_str(register).map_err(|e| Unreadable(format!("{REGISTER}: {e}")))?;
    let (mut findings, mut missing) = (Vec::new(), BTreeSet::new());
    let mut texts = BTreeMap::new();
    for doc in register.claim.values().map(|c| c.doc.as_str()) {
        if !texts.contains_key(doc) {
            match std::fs::read_to_string(root.join(doc)) {
                Ok(t) => {
                    texts.insert(doc, t);
                }
                Err(e) => findings.push(format!("{doc}: {e}")),
            }
        }
    }
    let parsed: BTreeMap<&str, Vec<Section<'_>>> = texts.iter().map(|(d, t)| (*d, sections(t))).collect();

    let mut registered: BTreeSet<(&str, usize)> = BTreeSet::new();
    for (name, c) in &register.claim {
        let at = format!("{REGISTER}: claim.{name}");
        if c.desc.trim().is_empty() || c.tests.is_empty() {
            findings.push(format!("{at}: give a non-empty `desc` and at least one test in `tests`"));
        }
        for t in &c.tests {
            if !known.holds(t, &mut missing) {
                findings.push(format!("{at}: `{t}` is no active test of the list, nor a check of the flake"));
            }
        }
        let Some(doc) = parsed.get(c.doc.as_str()) else { continue };
        let under: Vec<&Section<'_>> = doc.iter().filter(|s| s.heading == c.heading).collect();
        let [section] = under.as_slice() else {
            findings.push(format!("{at}: {} has {} headings {:?}, not one", c.doc, under.len(), c.heading));
            continue;
        };
        match find(section, &c.says) {
            Ok(lines) => {
                let first = *lines.start();
                if lines.clone().any(|n| registered.contains(&(c.doc.as_str(), n))) {
                    findings.push(format!("{at}: {}:{first} is registered already", c.doc));
                }
                registered.extend(lines.map(|n| (c.doc.as_str(), n)));
            }
            Err(n) => findings.push(format!("{at}: {:?} is under {:?} {n} times, not once", c.says, c.heading)),
        }
    }
    Ok((findings, register.claim.len(), missing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    const DESIGN: &str = "# Design

## 3. Identity

A lock is never empty.
A PIN is never printed, and a secret is
never logged in the clear.

```text
# not a heading
~~~
A lock is never empty.
```
";

    fn tree(design: &str) -> Fixture {
        Fixture::new(&[("docs/DESIGN.md", design)])
    }

    fn known(partial: bool) -> Known {
        Known { tests: ["holds_the_claim".to_owned()].into(), checks: ["vm".to_owned()].into(), partial }
    }

    const ALL: &str = r#"
[claim.lock-not-empty]
doc = "docs/DESIGN.md"
heading = "3. Identity"
says = "A lock is never empty."
desc = "The lock holds something."
tests = ["holds_the_claim"]

[claim.pin-not-printed]
doc = "docs/DESIGN.md"
heading = "3. Identity"
says = "A PIN is never printed, and a secret is never logged"
desc = "Secrets stay out of the output."
tests = ["checks.vm"]
"#;

    fn findings(design: &str, register: &str, partial: bool) -> Findings {
        let f = tree(design);
        check(&f.root, register, &known(partial)).unwrap().0
    }

    #[test]
    fn a_register_passes_spans_lines_and_ignores_fenced_code() {
        assert_eq!(findings(DESIGN, ALL, false), Vec::<String>::new());
    }

    #[test]
    fn a_test_not_in_the_list_fails_unless_the_list_is_partial() {
        let gone = ALL.replace("tests = [\"holds_the_claim\"]", "tests = [\"gone_test\"]");
        let got = findings(DESIGN, &gone, false);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("`gone_test` is no active test"), "{got:?}");
        assert_eq!(findings(DESIGN, &gone, true), Vec::<String>::new());
        let check = ALL.replace("checks.vm", "checks.gone");
        assert!(findings(DESIGN, &check, true)[0].contains("`checks.gone`"));
    }

    #[test]
    fn a_phrase_found_twice_or_never_or_registered_twice_or_under_no_heading_fails() {
        let twice = format!(
            "{ALL}\n[claim.again]\ndoc = \"docs/DESIGN.md\"\nheading = \"3. Identity\"\nsays = \"A lock is\"\ndesc = \"x\"\ntests = [\"holds_the_claim\"]\n"
        );
        assert!(findings(DESIGN, &twice, false).iter().any(|f| f.contains("is registered already")));
        let never = ALL.replace("A lock is never empty.", "A lock is not here.");
        assert!(findings(DESIGN, &never, false).iter().any(|f| f.contains("0 times, not once")));
        let nowhere =
            ALL.replace("heading = \"3. Identity\"\nsays = \"A lock", "heading = \"3. Gone\"\nsays = \"A lock");
        assert!(findings(DESIGN, &nowhere, false).iter().any(|f| f.contains("0 headings \"3. Gone\"")));
    }

    #[test]
    fn an_entry_needs_desc_and_tests() {
        for bad in [
            ALL.replace("desc = \"The lock holds something.\"", "desc = \" \""),
            ALL.replace("tests = [\"holds_the_claim\"]", "tests = []"),
        ] {
            let got = findings(DESIGN, &bad, false);
            assert!(got.iter().any(|f| f.contains("non-empty `desc` and at least one test")), "{bad}\n{got:?}");
        }
    }

    #[test]
    fn an_entry_of_an_unknown_field_or_shape_is_unreadable() {
        let f = tree(DESIGN);
        for bad in [
            ALL.replace("desc = \"The lock holds something.\"", "kind = \"enforced\""),
            ALL.replace("tests = [\"checks.vm\"]", "tests = \"checks.vm\""),
            ALL.replace("heading = \"3. Identity\"\nsays = \"A lock", "says = \"A lock"),
        ] {
            assert!(check(&f.root, &bad, &known(false)).is_err(), "{bad}");
        }
    }
}
