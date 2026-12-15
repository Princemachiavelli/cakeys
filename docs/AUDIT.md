# Deferred Audit & Refactoring Notes

This document records the remaining findings from the workspace audit that were deferred (either
because they trade off verification coverage or remain open for follow-up). Completed cleanup,
deduplication, and refactoring items are tracked in git history.

## 1. Remaining Optional Rust Refactors

- **Remaining large source files:** `crates/caprobe/src/probe.rs` (~1,400 lines),
  `crates/p11-fault/src/hooks.rs` (~1,135 lines), and `crates/cli/tests/tpm2.rs` (~1,760 lines)
  remain unsplit.
- **Inert D6 unwrap-refusal filter:** `refusals_of` in `crates/camigrate/src/tokens.rs` is now
  unit-tested (no longer baselined), but still matches no spec attribute in practice; decide
  whether to keep or retire D6 unwrap-template attribute filtering.

## 2. Remaining Nix Items

- **Further Nix organization:** `nix/package-common.nix` remains unsplit (its only consumer is
  `nix/package-crane.nix`, whose mutants and reports modules are now split out).

## 3. Verification & Meta-Checks to Re-evaluate

Kept intact so refactoring proceeds with full guardrails; re-evaluate based on how useful each
proves in practice:

- **`crates/xtask/src/claims.rs` + `docs/claims.toml`:** High prose-editing friction; checks
  test-name existence (stripping module/binary prefixes) rather than assertion content.
- **`crates/xtask/src/doc_references.rs`:** `syn`-based global identifier bag with hand-maintained
  allowlists; overlaps partially with `checks.doc` (rustdoc's broken intra-doc link check), though
  it uniquely catches stale backticked names in plain `docs/*.md` and `//` comments.
- **`crates/xtask/src/tidy.rs` + `crates/xtask/src/rust.rs`:** `skip`, `reconcile`, and `fuzzing`
  are high-value low-cost guards; `harness`, `untraced`, `units`, `held`, and `exit-codes` carry
  higher AST/syntax coupling (`syn`/`quote`).
