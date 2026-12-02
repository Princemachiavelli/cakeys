//! A universal claim of the docs names the tests that hold it (checks.claims; docs/claims.toml).
//!
//! A line of the documents that say what the tools guarantee (`DOCUMENTS`) is a claim when it
//! speaks for every case (every, never, always, the one way, the only way, no other, nothing can
//! or may) about a security subject (plaintext, a PIN, a secret or private key, overwriting,
//! deleting or destroying, identity, attestation, the lock, a refusal, what is left, extracted or
//! written, a bundle, a transport key, a slot, the scratch slot). Fenced code is not read. Each
//! claim is registered in the register: an entry whose `says`, a phrase found once in its `doc`
//! (whitespace and line breaks aside), is on the claim's line, with
//!
//! - `kind = "enforced"` and `tests`, each a test of cargo-nextest's list (by its name, without
//!   its module path) or a check of the flake as `checks.<name>` (a NixOS or Nix test), and
//!   optionally the entry `paths` those tests cover; or
//! - `kind = "descriptive"` and `why` it is no guarantee a test can hold.
//!
//! An unregistered claim fails: a new one is registered with its tests, or softened in its
//! document (the line stops matching, or its entry becomes descriptive). An entry may register
//! a claim the words miss.
//!
//! docs/DESIGN.md §8.1, "Enforced (with tests)", is held to its heading (`ENFORCED`): each of
//! its bullets names in backticks a test of the list, or a check as `checks.<name>`. A bullet
//! no test holds goes to §8.2, the known gaps.
//!
//! The list is the build's: one without every feature (darwin's, without `tpm2`) lacks some
//! tests, so `--partial-list` accepts a name the list lacks and says so.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use crate::{Findings, Unreadable, nextest};

const REGISTER: &str = "docs/claims.toml";
/// The documents that say what the tools guarantee.
const DOCUMENTS: [&str; 4] = ["docs/CAKEYS.md", "docs/CAMIGRATE.md", "docs/CAPROBE.md", "docs/DESIGN.md"];
/// The section held to its heading: (document, heading), each bullet naming a test.
const ENFORCED: (&str, &str) = ("docs/DESIGN.md", "### 8.1 Enforced (with tests)");

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}

static UNIVERSAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(?:every\w*|never|always|the one way|only way|no other|nothing (?:can|may))\b"));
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
    /// Print the unregistered claims.
    #[arg(long)]
    unregistered: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    #[serde(default)]
    claim: Vec<Claim>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "lowercase")]
enum Claim {
    Enforced {
        doc: String,
        says: String,
        tests: Vec<String>,
        #[serde(default)]
        #[expect(dead_code, reason = "what the tests cover, for a reader of the register")]
        paths: Vec<String>,
    },
    Descriptive {
        doc: String,
        says: String,
        why: String,
    },
}

impl Claim {
    fn doc_says(&self) -> (&str, &str) {
        match self {
            Claim::Enforced { doc, says, .. } | Claim::Descriptive { doc, says, .. } => (doc, says),
        }
    }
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
    let (findings, unregistered, entries, missing) = check(root, &register, &known)?;
    if args.unregistered {
        for u in &unregistered {
            println!("{u}");
        }
    }
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(String::as_str).collect();
        println!("claims: not in this build's list (taken as the full build's): {}", names.join(", "));
    }
    println!("claims: {entries} claims registered, {} unregistered", unregistered.len());
    Ok(findings)
}

/// The numbers of the lines of a document that are claims, with their text.
fn claims(text: &str) -> Vec<(usize, String)> {
    let mut fenced = false;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            fenced = !fenced;
        } else if !fenced && UNIVERSAL.is_match(line) && SUBJECT.is_match(line) {
            out.push((i + 1, line.trim().to_owned()));
        }
    }
    out
}

/// The bullets of the section under `heading`, each (its first line, its text joined), or None
/// without the heading. Fenced code is not read.
fn bullets(text: &str, heading: &str) -> Option<Vec<(usize, String)>> {
    let (mut out, mut fenced): (Option<Vec<(usize, String)>>, bool) = (None, false);
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            fenced = !fenced;
        } else if fenced {
        } else if line.starts_with('#') {
            if out.is_some() {
                break;
            }
            if line.trim() == heading {
                out = Some(Vec::new());
            }
        } else if let Some(b) = &mut out {
            if let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
                b.push((i + 1, rest.trim().to_owned()));
            } else if line.starts_with(' ')
                && !line.trim().is_empty()
                && let Some(last) = b.last_mut()
            {
                last.1 = format!("{} {}", last.1, line.trim());
            }
        }
    }
    out
}

type Checked = (Findings, Vec<String>, usize, BTreeSet<String>);

/// (the findings, the unregistered claims, the entries, the tests a partial list lacks).
fn check(root: &Path, register: &str, known: &Known) -> Result<Checked, Unreadable> {
    let register: Register = toml::from_str(register).map_err(|e| Unreadable(format!("{REGISTER}: {e}")))?;
    let (mut findings, mut missing) = (Vec::new(), BTreeSet::new());
    let mut texts: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut registered: BTreeSet<(String, usize)> = BTreeSet::new();
    for (i, entry) in register.claim.iter().enumerate() {
        let (doc, says) = entry.doc_says();
        let at = format!("{REGISTER}: claim {} ({says:?})", i + 1);
        match entry {
            Claim::Enforced { tests, .. } if tests.is_empty() => findings.push(format!("{at}: no tests")),
            Claim::Descriptive { why, .. } if why.trim().is_empty() => findings.push(format!("{at}: no why")),
            _ => {}
        }
        if !texts.contains_key(doc) {
            let Ok(t) = std::fs::read_to_string(root.join(doc)) else {
                findings.push(format!("{at}: {doc} does not exist"));
                continue;
            };
            texts.insert(doc.to_owned(), t);
        }
        let text = &texts[doc];
        let words: Vec<String> = says.split_whitespace().map(regex::escape).collect();
        let phrase = re(&words.join(r"\s+"));
        let found: Vec<regex::Match<'_>> = phrase.find_iter(text).collect();
        let [m] = found.as_slice() else {
            findings.push(format!("{at}: found {} times in {doc}, not once", found.len()));
            continue;
        };
        let first = text[..m.start()].matches('\n').count() + 1;
        let last = text[..m.end()].matches('\n').count() + 1;
        if (first..=last).any(|n| registered.contains(&(doc.to_owned(), n))) {
            findings.push(format!("{at}: {doc}:{first} is registered already"));
        }
        registered.extend((first..=last).map(|n| (doc.to_owned(), n)));
        if let Claim::Enforced { tests, .. } = entry {
            for t in tests {
                if !known.holds(t, &mut missing) {
                    findings.push(format!("{at}: `{t}` is no test of the list, nor a check of the flake"));
                }
            }
        }
    }

    let mut unregistered = Vec::new();
    for doc in DOCUMENTS {
        if !texts.contains_key(doc) {
            let Ok(t) = std::fs::read_to_string(root.join(doc)) else {
                findings.push(format!("{doc} does not exist: claims' DOCUMENTS names it"));
                continue;
            };
            texts.insert(doc.to_owned(), t);
        }
        let text = &texts[doc];
        unregistered.extend(
            claims(text)
                .into_iter()
                .filter(|(n, _)| !registered.contains(&(doc.to_owned(), *n)))
                .map(|(n, line)| format!("{doc}:{n}: {line}")),
        );
        if doc == ENFORCED.0 {
            findings.extend(unheld(text, known, &mut missing));
        }
    }
    for u in &unregistered {
        findings.push(format!("{u}: an unregistered claim: register it in {REGISTER} with its tests, or soften it"));
    }
    Ok((findings, unregistered, register.claim.len(), missing))
}

/// Each bullet of `ENFORCED` that names no test of the list and no check.
fn unheld(text: &str, known: &Known, missing: &mut BTreeSet<String>) -> Findings {
    let (doc, heading) = ENFORCED;
    let Some(found) = bullets(text, heading).filter(|b| !b.is_empty()) else {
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

Every lock is checked.
A PIN is never printed, and a secret is
never logged in the clear.
Every verb takes the global options.

```text
never a lock
```

### 8.1 Enforced (with tests)

- **Held** (`holds_the_claim`).
";

    fn tree(design: &str) -> Fixture {
        Fixture::new(&[
            ("docs/DESIGN.md", design),
            ("docs/CAKEYS.md", "# cakeys\n"),
            ("docs/CAMIGRATE.md", "# camigrate\n"),
            ("docs/CAPROBE.md", "# caprobe\n"),
        ])
    }

    fn known(partial: bool) -> Known {
        Known { tests: ["holds_the_claim".to_owned()].into(), checks: ["vm".to_owned()].into(), partial }
    }

    const ALL: &str = r#"
[[claim]]
doc = "docs/DESIGN.md"
says = "Every lock is checked."
kind = "enforced"
tests = ["holds_the_claim"]
paths = ["check"]

[[claim]]
doc = "docs/DESIGN.md"
says = "A PIN is never printed, and a secret is never logged"
kind = "enforced"
tests = ["checks.vm"]
"#;

    fn findings(design: &str, register: &str, partial: bool) -> Findings {
        let f = tree(design);
        check(&f.root, register, &known(partial)).unwrap().0
    }

    #[test]
    fn the_claims_are_the_universal_lines_about_a_subject_outside_fences() {
        let got: Vec<usize> = claims(DESIGN).into_iter().map(|(n, _)| n).collect();
        assert_eq!(got, [3, 4, 5]);
    }

    #[test]
    fn a_register_of_every_claim_passes_and_a_phrase_spans_lines() {
        assert_eq!(findings(DESIGN, ALL, false), Vec::<String>::new());
    }

    #[test]
    fn an_unregistered_claim_fails() {
        let one = ALL.split("\n[[claim]]").take(2).collect::<Vec<_>>().join("\n[[claim]]");
        let got = findings(DESIGN, &one, false);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].starts_with("docs/DESIGN.md:4: A PIN"), "{got:?}");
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
    fn a_phrase_found_twice_or_never_or_registered_twice_fails() {
        let twice = format!(
            "{ALL}\n[[claim]]\ndoc = \"docs/DESIGN.md\"\nsays = \"Every lock\"\nkind = \"descriptive\"\nwhy = \"x\"\n"
        );
        assert!(findings(DESIGN, &twice, false).iter().any(|f| f.contains("is registered already")));
        let never = ALL.replace("Every lock is checked.", "Every lock is not here.");
        assert!(findings(DESIGN, &never, false).iter().any(|f| f.contains("found 0 times")));
    }

    #[test]
    fn an_entry_of_an_unknown_kind_or_shape_is_unreadable() {
        let f = tree(DESIGN);
        for bad in [
            ALL.replace("kind = \"enforced\"\ntests = [\"checks.vm\"]", "kind = \"other\""),
            ALL.replace("paths = [\"check\"]", "why = \"x\""),
            ALL.replace("tests = [\"checks.vm\"]", "tests = \"checks.vm\""),
        ] {
            assert!(check(&f.root, &bad, &known(false)).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_enforced_bullet_names_a_test_or_a_check() {
        let untested = DESIGN.replace("(`holds_the_claim`)", "(`not_a_test`)");
        let got = findings(&untested, ALL, false);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("docs/DESIGN.md:14: a bullet"), "{got:?}");
        let by_check = DESIGN.replace("(`holds_the_claim`)", "(`checks.vm`)");
        assert_eq!(findings(&by_check, ALL, false), Vec::<String>::new());
        let none = DESIGN.replace("- **Held** (`holds_the_claim`).\n", "");
        assert!(findings(&none, ALL, false)[0].contains("has no bullets"));
    }
}
