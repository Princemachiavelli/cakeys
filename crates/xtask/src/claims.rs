//! The security promises of the docs name the tests that hold them (checks.claims;
//! docs/claims.toml).
//!
//! docs/claims.toml is a test plan: one `[claim.<name>]` per promise, giving its `doc`, the
//! `heading` it is under, `says` (a short phrase of it, found once under that heading), a one-line
//! `desc` and `tests`. A test is one of cargo-nextest's list, by its name without its module path,
//! or a check of the flake as `checks.<name>`. A sentence that reads as a promise but is none (a
//! definition, a fact of a module, advice) has `descriptive = "<why>"` in place of `desc` and
//! `tests`.
//!
//! A new promise is caught by its words. A line of `DOCUMENTS`, outside fenced code and the
//! `EXEMPT` sections, is a promise when it has both
//!
//! - a word of `UNIVERSAL`: never, always, the one way, only way, no other, nothing can or may;
//!   and
//! - a word of `SUBJECT`: plaintext, a PIN, a secret or private key, overwriting, deleting or
//!   destroying, identity, attestation, the lock, a refusal, what is left, extracted or written, a
//!   bundle, a transport key, a slot, the scratch slot.
//!
//! Such a line that no entry registers fails: register it with its tests, or soften it. An entry
//! may also register a promise the words miss.
//!
//! docs/DESIGN.md §8.1, "Enforced (with tests)", is held to its heading (`ENFORCED`): each of its
//! bullets names in backticks a test of the list, or a check as `checks.<name>`. A bullet no test
//! holds goes to §8.2, the known gaps.
//!
//! The list is the build's: one without every feature (darwin's, without `tpm2`) lacks some
//! tests, so `--partial-list` accepts a name the list lacks and says so.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use crate::{Findings, Unreadable, nextest};

const REGISTER: &str = "docs/claims.toml";
/// The documents that say what the tools guarantee.
const DOCUMENTS: [&str; 4] = ["docs/CAKEYS.md", "docs/CAMIGRATE.md", "docs/CAPROBE.md", "docs/DESIGN.md"];
/// The section held to its heading: (document, heading), each bullet naming a test.
const ENFORCED: (&str, &str) = ("docs/DESIGN.md", "8.1 Enforced (with tests)");
/// The sections the words do not scan: §8.1, which names its tests in its bullets, and the
/// sections that report what third-party modules do, what was built when, or what is not enforced.
const EXEMPT: [(&str, &str); 6] = [
    ENFORCED,
    ("docs/DESIGN.md", "8.2 Not enforced / known gaps"),
    ("docs/CAMIGRATE.md", "What the backends can do"),
    ("docs/CAMIGRATE.md", "Results"),
    ("docs/CAMIGRATE.md", "Tests"),
    ("docs/CAPROBE.md", "What the probes found"),
];

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}

static UNIVERSAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(?:never|always|the one way|only way|no other|nothing (?:can|may))\b"));
static SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)plaintext|\bPINs?\b|secret|private|overwrit|delete|destroy|identit|attest|\block|refus|in (?:the )?clear|\bleav|extract|bundle|transport|\bslot|scratch|\bwrit",
    )
});
/// A bullet's backticked name.
static NAMED: LazyLock<Regex> = LazyLock::new(|| re(r"`([A-Za-z_]\w*)(?:\(\))?`"));
/// A bullet's name of one of the flake's checks.
static NAMED_CHECK: LazyLock<Regex> = LazyLock::new(|| re(r"`checks\.([A-Za-z][\w-]*)`"));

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

/// One promise: `desc` and `tests`, or `descriptive`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    doc: String,
    heading: String,
    says: String,
    desc: Option<String>,
    #[serde(default)]
    tests: Vec<String>,
    descriptive: Option<String>,
}

/// What the tests and checks are: the names a register entry or a bullet may give.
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
    let tests = nextest::read(&args.list)?
        .into_values()
        .flat_map(|b| b.tests.into_keys())
        .map(|n| n.rsplit("::").next().unwrap_or(&n).to_owned())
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
    /// Each line's number, its text, and whether it is fenced code.
    lines: Vec<(usize, &'a str, bool)>,
}

/// The sections of a document. A `#` line in fenced code is no heading.
fn sections(text: &str) -> Vec<Section<'_>> {
    let mut out = vec![Section { heading: "", lines: Vec::new() }];
    let mut fenced = false;
    for (i, line) in text.lines().enumerate() {
        let fence = line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~");
        if !fenced && !fence && line.starts_with('#') {
            out.push(Section { heading: line.trim_start_matches('#').trim(), lines: Vec::new() });
            continue;
        }
        if let Some(s) = out.last_mut() {
            s.lines.push((i + 1, line, fenced || fence));
        }
        fenced ^= fence;
    }
    out
}

/// The numbers of the lines of a section that the words call a promise.
fn promises(section: &Section<'_>) -> Vec<usize> {
    section
        .lines
        .iter()
        .filter(|(_, line, fenced)| !fenced && UNIVERSAL.is_match(line) && SUBJECT.is_match(line))
        .map(|(n, _, _)| *n)
        .collect()
}

/// The lines of `section` that `says` is on (whitespace and line breaks aside), or how many
/// times it is there when that is not once.
fn find(section: &Section<'_>, says: &str) -> Result<std::ops::RangeInclusive<usize>, usize> {
    let words: Vec<String> = says.split_whitespace().map(regex::escape).collect();
    if words.is_empty() {
        return Err(0);
    }
    let text: Vec<&str> = section.lines.iter().map(|(_, l, _)| *l).collect();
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
    for doc in register.claim.values().map(|c| c.doc.as_str()).chain(DOCUMENTS) {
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
        match (&c.desc, c.tests.is_empty(), &c.descriptive) {
            (Some(_), false, None) => {}
            (None, true, Some(why)) if !why.trim().is_empty() => {}
            _ => findings.push(format!("{at}: give `desc` and `tests`, or `descriptive` alone")),
        }
        for t in &c.tests {
            if !known.holds(t, &mut missing) {
                findings.push(format!("{at}: `{t}` is no test of the list, nor a check of the flake"));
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

    for doc in DOCUMENTS {
        let Some(secs) = parsed.get(doc) else { continue };
        for (d, h) in EXEMPT.into_iter().filter(|(d, _)| *d == doc) {
            if !secs.iter().any(|s| s.heading == h) {
                findings.push(format!("{d} has no heading {h:?}: claims' EXEMPT names it"));
            }
        }
        let lines: BTreeMap<usize, &str> = secs.iter().flat_map(|s| s.lines.iter().map(|(n, l, _)| (*n, *l))).collect();
        for s in secs.iter().filter(|s| !EXEMPT.contains(&(doc, s.heading))) {
            for n in promises(s).into_iter().filter(|n| !registered.contains(&(doc, *n))) {
                findings.push(format!(
                    "{doc}:{n}: {}: a promise no entry of {REGISTER} registers: register it with its tests, or soften it",
                    lines[&n].trim()
                ));
            }
        }
        if doc == ENFORCED.0 {
            findings.extend(unheld(secs, known, &mut missing));
        }
    }
    Ok((findings, register.claim.len(), missing))
}

/// The bullets of a section, each (its first line, its text joined). Fenced code is not read.
fn bullets(section: &Section<'_>) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for (n, line, fenced) in &section.lines {
        if *fenced {
        } else if let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            out.push((*n, rest.trim().to_owned()));
        } else if line.starts_with(' ')
            && !line.trim().is_empty()
            && let Some(last) = out.last_mut()
        {
            last.1 = format!("{} {}", last.1, line.trim());
        }
    }
    out
}

/// Each bullet of `ENFORCED` that names no test of the list and no check.
fn unheld(sections: &[Section<'_>], known: &Known, missing: &mut BTreeSet<String>) -> Findings {
    let (doc, heading) = ENFORCED;
    let Some(found) = sections.iter().find(|s| s.heading == heading).map(bullets).filter(|b| !b.is_empty()) else {
        return vec![format!("{doc} has no bullets under {heading:?}: claims' ENFORCED names it")];
    };
    found
        .into_iter()
        .filter(|(_, bullet)| {
            let tests = NAMED.captures_iter(bullet).any(|c| known.tests.contains(&c[1]));
            let checks = NAMED_CHECK.captures_iter(bullet).any(|c| known.checks.contains(&c[1]));
            // A partial list holds a bullet whose snake names it lacks.
            let lacking: Vec<String> = NAMED
                .captures_iter(bullet)
                .map(|c| c[1].to_owned())
                .filter(|n| n.contains('_') && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                .collect();
            let partial = known.partial && !lacking.is_empty();
            if !tests && !checks && partial {
                missing.extend(lacking);
            }
            !tests && !checks && !partial
        })
        .map(|(n, bullet)| {
            let short: String = bullet.chars().take(60).collect();
            format!(
                "{doc}:{n}: a bullet of {heading:?} names no test in backticks (a test, or `checks.<name>`): name the one \
                 that holds it, or move it to the known gaps ({short}…)"
            )
        })
        .collect()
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
Every verb takes the global options, and never a lock.

```text
# not a heading
never a lock
```

## 8. Security model

### 8.1 Enforced (with tests)

- **Held** (`holds_the_claim`), never a lock.

### 8.2 Not enforced / known gaps

- A lock is never checked twice.
";

    fn tree(design: &str) -> Fixture {
        Fixture::new(&[
            ("docs/DESIGN.md", design),
            ("docs/CAKEYS.md", "# cakeys\n"),
            ("docs/CAMIGRATE.md", "# camigrate\n## What the backends can do\n## Results\n## Tests\n"),
            ("docs/CAPROBE.md", "# caprobe\n## What the probes found\n"),
        ])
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

[claim.global-options]
doc = "docs/DESIGN.md"
heading = "3. Identity"
says = "takes the global options"
descriptive = "usage, not a promise"
"#;

    fn findings(design: &str, register: &str, partial: bool) -> Findings {
        let f = tree(design);
        check(&f.root, register, &known(partial)).unwrap().0
    }

    #[test]
    fn the_promises_are_the_universal_lines_about_a_subject_outside_fences_and_exempt_sections() {
        let secs = sections(DESIGN);
        let got: Vec<(&str, usize)> = secs
            .iter()
            .filter(|s| !EXEMPT.contains(&("docs/DESIGN.md", s.heading)))
            .flat_map(|s| promises(s).into_iter().map(|n| (s.heading, n)))
            .collect();
        assert_eq!(got, [("3. Identity", 5), ("3. Identity", 6), ("3. Identity", 7), ("3. Identity", 8)]);
        let headings: Vec<&str> = secs.iter().map(|s| s.heading).collect();
        assert_eq!(
            headings,
            [
                "",
                "Design",
                "3. Identity",
                "8. Security model",
                "8.1 Enforced (with tests)",
                "8.2 Not enforced / known gaps"
            ]
        );
    }

    #[test]
    fn a_register_of_every_promise_passes_and_a_phrase_spans_lines() {
        assert_eq!(findings(DESIGN, ALL, false), Vec::<String>::new());
    }

    #[test]
    fn an_unregistered_promise_fails() {
        let one = ALL.split("\n[claim.").take(2).collect::<Vec<_>>().join("\n[claim.");
        let got = findings(DESIGN, &one, false);
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got[0].starts_with("docs/DESIGN.md:6: A PIN"), "{got:?}");
        assert!(got[2].starts_with("docs/DESIGN.md:8: Every verb"), "{got:?}");
    }

    #[test]
    fn a_test_not_in_the_list_fails_unless_the_list_is_partial() {
        let gone = ALL.replace("tests = [\"holds_the_claim\"]", "tests = [\"gone_test\"]");
        let got = findings(DESIGN, &gone, false);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("`gone_test` is no test"), "{got:?}");
        assert_eq!(findings(DESIGN, &gone, true), Vec::<String>::new());
        let check = ALL.replace("checks.vm", "checks.gone");
        assert!(findings(DESIGN, &check, true)[0].contains("`checks.gone`"));
    }

    #[test]
    fn a_phrase_found_twice_or_never_or_registered_twice_or_under_no_heading_fails() {
        let twice = format!(
            "{ALL}\n[claim.again]\ndoc = \"docs/DESIGN.md\"\nheading = \"3. Identity\"\nsays = \"A lock is\"\ndescriptive = \"x\"\n"
        );
        assert!(findings(DESIGN, &twice, false).iter().any(|f| f.contains("is registered already")));
        let never = ALL.replace("A lock is never empty.", "A lock is not here.");
        assert!(findings(DESIGN, &never, false).iter().any(|f| f.contains("0 times, not once")));
        let nowhere =
            ALL.replace("heading = \"3. Identity\"\nsays = \"A lock", "heading = \"3. Gone\"\nsays = \"A lock");
        assert!(findings(DESIGN, &nowhere, false).iter().any(|f| f.contains("0 headings \"3. Gone\"")));
    }

    #[test]
    fn an_entry_gives_desc_and_tests_or_descriptive() {
        for bad in [
            ALL.replace("desc = \"The lock holds something.\"\n", ""),
            ALL.replace("tests = [\"holds_the_claim\"]", "tests = []"),
            ALL.replace("descriptive = \"usage, not a promise\"", "descriptive = \" \""),
            ALL.replace("tests = [\"checks.vm\"]", "tests = [\"checks.vm\"]\ndescriptive = \"x\""),
        ] {
            let got = findings(DESIGN, &bad, false);
            assert!(got.iter().any(|f| f.contains("give `desc` and `tests`")), "{bad}\n{got:?}");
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

    #[test]
    fn an_exempt_heading_that_is_gone_fails() {
        let gone = DESIGN.replace("### 8.2 Not enforced / known gaps", "### 8.2 Gaps");
        // Its lines are scanned again, too.
        let got = findings(&gone, ALL, false);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("no heading \"8.2 Not enforced / known gaps\""), "{got:?}");
        assert!(got[1].starts_with("docs/DESIGN.md:23: - A lock is never checked twice"), "{got:?}");
    }

    #[test]
    fn an_enforced_bullet_names_a_test_or_a_check() {
        let untested = DESIGN.replace("(`holds_the_claim`)", "(`not_a_test`)");
        let got = findings(&untested, ALL, false);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("docs/DESIGN.md:19: a bullet"), "{got:?}");
        let by_check = DESIGN.replace("(`holds_the_claim`)", "(`checks.vm`)");
        assert_eq!(findings(&by_check, ALL, false), Vec::<String>::new());
        let none = DESIGN.replace("- **Held** (`holds_the_claim`), never a lock.\n", "");
        assert!(findings(&none, ALL, false)[0].contains("has no bullets"));
    }
}
