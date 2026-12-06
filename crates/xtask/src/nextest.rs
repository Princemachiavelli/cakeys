//! The test inventory as cargo-nextest lists it (`cargo nextest list --message-format json`):
//! every test of every test binary the cargo arguments build, macro-made tests included, under
//! nextest's name for the binary (`cakeys-core`, `cakeys::fault`, `cakeys::bin/cakeys`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::Unreadable;

/// One test binary: its package and its tests, each with whether a run leaves it out.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Binary {
    /// The package that builds it.
    pub(crate) package: String,
    /// Each test's full name (`tests::a_name`), and whether a run leaves it out: it is
    /// `#[ignore]`d, or outside the list's filter or partition (`--partition`, which marks it
    /// a mismatch, as a test slice's list does).
    pub(crate) tests: BTreeMap<String, bool>,
}

impl Binary {
    /// The tests a run with the list's arguments runs: those it does not leave out.
    pub(crate) fn run(&self) -> impl Iterator<Item = &str> {
        self.tests.iter().filter(|(_, ignored)| !**ignored).map(|(n, _)| n.as_str())
    }
}

#[derive(Deserialize)]
struct List {
    #[serde(rename = "rust-suites")]
    suites: BTreeMap<String, Suite>,
}

#[derive(Deserialize)]
struct Suite {
    #[serde(rename = "package-name")]
    package: String,
    #[serde(default)]
    testcases: BTreeMap<String, Case>,
}

#[derive(Deserialize)]
struct Case {
    #[serde(default = "test_kind")]
    kind: String,
    ignored: bool,
    #[serde(rename = "filter-match")]
    filter_match: Option<FilterMatch>,
}

#[derive(Deserialize)]
struct FilterMatch {
    status: String,
}

impl Case {
    /// Whether a run with the list's arguments leaves the test out.
    fn left_out(&self) -> bool {
        self.ignored || self.filter_match.as_ref().is_some_and(|m| m.status == "mismatch")
    }
}

fn test_kind() -> String {
    "test".into()
}

/// Parses a list's JSON: each binary by nextest's name for it.
pub(crate) fn parse(json: &str) -> Result<BTreeMap<String, Binary>, String> {
    let list: List = serde_json::from_str(json).map_err(|e| e.to_string())?;
    Ok(list
        .suites
        .into_iter()
        .map(|(id, s)| {
            let tests =
                s.testcases.into_iter().filter(|(_, c)| c.kind == "test").map(|(n, c)| (n, c.left_out())).collect();
            (id, Binary { package: s.package, tests })
        })
        .collect())
}

/// Reads the list at `path`.
pub(crate) fn read(path: &Path) -> Result<BTreeMap<String, Binary>, Unreadable> {
    let text = std::fs::read_to_string(path).map_err(|e| Unreadable(format!("{}: {e}", path.display())))?;
    parse(&text).map_err(|e| Unreadable(format!("{}: not a nextest list: {e}", path.display())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A binary of a list: its name, its package, its tests as (name, ignored).
    pub(crate) type Listed<'a> = (&'a str, &'a str, &'a [(&'a str, bool)]);

    /// A nextest list of `binaries`.
    pub(crate) fn list(binaries: &[Listed<'_>]) -> String {
        let suites: serde_json::Map<String, serde_json::Value> = binaries
            .iter()
            .map(|(id, package, tests)| {
                let cases: serde_json::Map<String, serde_json::Value> = tests
                    .iter()
                    .map(|(n, ignored)| {
                        let case = serde_json::json!({ "kind": "test", "ignored": ignored, "filter-match": { "status": "matches" } });
                        ((*n).to_owned(), case)
                    })
                    .collect();
                let suite = serde_json::json!({ "package-name": package, "binary-id": id, "kind": "lib", "status": "listed", "testcases": cases });
                ((*id).to_owned(), suite)
            })
            .collect();
        serde_json::json!({ "test-count": 0, "rust-suites": suites }).to_string()
    }

    #[test]
    fn a_list_reads_each_binary_and_its_tests() {
        let json = list(&[("a", "a", &[("tests::one", false), ("two", true)]), ("a::bin/a", "a", &[])]);
        let got = parse(&json).unwrap();
        assert_eq!(got["a"].tests.len(), 2);
        assert_eq!(got["a"].run().collect::<Vec<_>>(), ["tests::one"]);
        assert!(got["a::bin/a"].tests.is_empty());
    }

    #[test]
    fn a_test_outside_the_lists_partition_is_not_run() {
        let mut json: serde_json::Value =
            serde_json::from_str(&list(&[("a", "a", &[("one", false), ("two", false)])])).unwrap();
        json["rust-suites"]["a"]["testcases"]["two"]["filter-match"] =
            serde_json::json!({ "status": "mismatch", "reason": "partition" });
        let got = parse(&json.to_string()).unwrap();
        assert_eq!(got["a"].tests.len(), 2);
        assert_eq!(got["a"].run().collect::<Vec<_>>(), ["one"]);
    }
}
