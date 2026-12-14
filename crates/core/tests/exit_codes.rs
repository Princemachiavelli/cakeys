//! These tests check that the exit-code tables that the documentation gives are the codes with which
//! the errors exit. The codes that the sources' comments give (`` `Variant` (NN) ``) are
//! checks.source-lint's (`cargo xtask tidy`).

use cakeys_core::KmError;
use std::path::Path;

/// `EXIT_CODES`, the table that every `--help` prints, holds every code with which an error exits,
/// the lock-written code, the dry-run code, 0, 1 and 2, and no other code. The exit-code table of docs/CAKEYS.md
/// lists the same codes. Each row must describe its code with the same words as `EXIT_CODES`: the
/// words up to the first `:`, or all the words when there is no `:`, ignoring backticks.
#[test]
fn the_exit_code_table_lists_every_code() {
    use std::collections::{BTreeMap, BTreeSet};
    let doc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/CAKEYS.md");
    let doc = std::fs::read_to_string(&doc).unwrap_or_else(|e| panic!("{}: {e}", doc.display()));
    let rows: BTreeMap<u8, &str> = doc
        .lines()
        .filter_map(|l| {
            let (n, rest) = l.strip_prefix("| ")?.split_once(" |")?;
            Some((n.parse().ok()?, rest.split(" |").next()?.trim()))
        })
        .collect();
    let table: BTreeSet<u8> = rows.keys().copied().collect();
    let name = |means: &str| means.replace('`', "").split(':').next().unwrap_or_default().trim().to_owned();
    for (code, means) in cakeys_core::EXIT_CODES {
        let row = rows.get(&code).map_or_else(String::new, |r| name(r));
        assert_eq!(row, name(means), "docs/CAKEYS.md's exit {code} (left) is not EXIT_CODES' (right)");
    }
    let errors: Vec<u8> = KmError::every_variant().iter().map(|(_, e)| e.exit_code()).filter(|c| *c >= 10).collect();
    let mut codes: BTreeSet<u8> = errors.iter().copied().collect();
    assert_eq!(codes.len(), errors.len(), "two variants share a code");
    assert!(!codes.contains(&cakeys_core::LOCK_WRITTEN), "an error exits with the lock-written code");
    assert!(!codes.contains(&cakeys_core::DRY_RUN_PASSED), "an error exits with the dry-run code");
    assert!(!codes.contains(&cakeys_core::LOCK_PARTIAL), "an error exits with the partial-lock code");
    codes.extend([0, 1, 2, cakeys_core::LOCK_WRITTEN, cakeys_core::DRY_RUN_PASSED, cakeys_core::LOCK_PARTIAL]);
    let listed: BTreeSet<u8> = cakeys_core::EXIT_CODES.iter().map(|(c, _)| *c).collect();
    assert_eq!(listed, codes, "EXIT_CODES (left) is not the codes the tools exit with (right)");
    assert_eq!(table, codes, "docs/CAKEYS.md's exit codes (left) are not the ones the tools exit with (right)");
}
