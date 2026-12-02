//! Checks of the rules for the fault tables. Every rule of the plan (`cakeys_core::Rule`) must have
//! a cell that fires it, a unit test that fires it, or an exemption that says why nothing can fire
//! it; that a unit row's test exists and names its rule is checks.source-lint's (nix/source-lint.py,
//! `units`). Every name in a table must be a rule or a check (`cakeys_core::Check`). Every check that a
//! table `covers` must be named by one of the table's cells. Every (fault class, verb, object
//! class) of a table must be covered by a cell or decided with a reason. Every table must have the
//! form that its runner (`tests/common/fault_matrix.rs`) reads. The tests use no token, so plain
//! `cargo test` runs them on every system.

mod common;

use cakeys_core::{Check, Rule};
use common::fault_matrix::Table;

/// Returns the tables. Each table is read by the runner of its tool.
fn tables() -> Vec<Table> {
    vec![Table::cakeys(), Table::camigrate(), Table::caprobe(), Table::tpm2()]
}

/// Every rule by which a plan can refuse is named by a cell of some table (its `rule`, or a dry
/// run's `deferred`), by a unit row whose test fires the rule, or by an exemption with its reason,
/// within the table's `exempt.max`. A check that no injected fault fires is a finding.
#[test]
fn every_rule_has_a_lie_that_fires_it() {
    let names: Vec<&str> = Rule::ALL.iter().map(|r| r.name()).collect();
    let tables = tables();
    let uncovered: Vec<&str> =
        names.iter().copied().filter(|r| tables.iter().all(|t| t.uncovered(&[r]).contains(r))).collect();
    assert!(uncovered.is_empty(), "no cell, unit row or exemption names these rules: {uncovered:?}");
    for t in &tables {
        let unknown: Vec<String> =
            t.named_rules().into_iter().filter(|r| Rule::named(r).is_none() && Check::named(r).is_none()).collect();
        assert!(unknown.is_empty(), "{}: names no rule or check: {unknown:?}", t.path.display());
        let unknown: Vec<&String> = t.covers.iter().filter(|c| Check::named(c).is_none()).collect();
        assert!(unknown.is_empty(), "{}: covers no check: {unknown:?}", t.path.display());
        let covers: Vec<&str> = t.covers.iter().map(String::as_str).collect();
        let uncovered = t.uncovered(&covers);
        assert!(uncovered.is_empty(), "{}: no cell names these checks that it covers: {uncovered:?}", t.path.display());
    }
}

/// Every (fault class, verb, object class) of each table belongs to a cell, or an `na` row decides
/// it with a reason. Each table also has the form that its runner reads: every fault, verb and object
/// that a block names exists, every fault is injected by some cell, no cell is in two blocks, a
/// rule appears only where a row can name it, a change appears only with its reason, and the number
/// of exemptions is at most `exempt.max`.
#[test]
fn every_point_of_the_grid_is_a_cell_or_decided() {
    for t in tables() {
        let problems = t.problems();
        assert!(problems.is_empty(), "{}:\n{}", t.path.display(), problems.join("\n"));
        let gaps = t.gaps();
        assert!(gaps.is_empty(), "{}: no cell and no na:\n{}", t.path.display(), gaps.join("\n"));
    }
}
