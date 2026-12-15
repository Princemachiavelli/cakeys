# Deferred Audit & Refactoring Notes

This document records the remaining findings from the workspace audit that were intentionally
deferred (either because they trade off verification coverage or involve larger structural
decisions). Completed cleanup, deduplication, and refactoring items are tracked in git history.

## 1. Remaining Optional Rust Refactors

- **Shared test harness vs Cargo compile-time env vars:** `crates/cli/tests/common/mod.rs` and
  `crates/test-skip.rs` are included via `#[path]` into integration test binaries because they read
  per-binary Cargo env vars (`CARGO_BIN_EXE_*`, `CARGO_TARGET_TMPDIR`, `CARGO_CRATE_NAME`,
  `cfg!(feature = "tpm2")`). Moving non-env-dependent helpers (like `fault_matrix` and DER oracles)
  into a `publish = false` dev-dependency crate would reduce test recompile time while keeping the
  thin per-binary macro/env wrapper.
- **Gate `crates/core/src/testing.rs`:** Currently compiled unconditionally into production
  binaries even though callers are under tests; could be gated behind a `testing` feature.
- **Move `crates/pkcs11/src/files.rs` out of `cakeys-pkcs11`:** `files.rs` never touches PKCS#11
  or `cryptoki`; moving it alongside backend-agnostic verb helpers (`PairCheck`,
  `requested_scheme`, `scheme_locked`, `split_reference`) into `cakeys-core` would keep
  `cakeys-pkcs11` strictly the PKCS#11 backend.
- **Remaining large source files:** `crates/caprobe/src/probe.rs` (`Draft` + structured evidence
  formatting), `crates/caprobe/src/probe/moves.rs`, `crates/pkcs11/src/token/possession.rs`,
  `crates/cli/src/lib.rs`, `crates/p11-fault/src/hooks.rs`, and `crates/cli/tests/tpm2.rs`.
- **Hand-rolled DER TLV helpers:** Small DER TLV writers remain in `crates/caprobe/src/probe/moves.rs`,
  `crates/camigrate/src/keyfile.rs`, `crates/core/src/chain.rs` (tests), and
  `crates/cli/tests/common/mod.rs`.
- **Inert D6 unwrap-refusal filter:** `refusals_of`/`unwrap_refusals` in
  `crates/camigrate/src/tokens.rs` currently matches no spec attribute (generating 6 inert entries
  in `nix/mutants-baseline.toml`); remove only if D6 unwrap-template attribute filtering is
  deliberately retired.

## 2. Remaining Test & Nix Items

- **Deduplicate reference suite snapshots & fault pass-through runs:** `crates/cli/tests/reference/`
  runs identically in `softhsm`, `kryoptic`, and `fault` (no fault plan), producing ~180 duplicate
  `.snap` files differing only by temp-dir prefix (`cakeys-(softhsm|kryoptic|fault)-`), and the
  `fault` binary still runs the full reference suite rather than a targeted smoke subset.
- **Remaining minor test & shell cleanup:** `alive()` is duplicated in `nix/tpm2-test-env.sh` and
  `nix/p11kit-test-env.sh`; `crates/p11-fault/src/lib.rs` still builds a temporary path from the
  process ID instead of `tempfile`; and token-free `every_committed_table_keeps_the_properties`
  still lives in `crates/cli/tests/reference/matrix.rs`.
- **Triage unreviewed mutation survivors:** 8 entries in `nix/mutants-baseline.toml` remain
  `reviewed = false` (`crates/caprobe/src/probe/bound.rs` and `crates/caprobe/src/probe/extras.rs`).
- **Further Nix organization:** `nix/package-common.nix` and `nix/package-crane.nix` can be split
  by concern (package build, test slices, mutants harness, reports); `.github/workflows/mutants.yml`
  daily diff could track the last swept commit instead of `--before='1 day ago'`.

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
- **Quint & MBT (`crates/core/spec/lock.qnt`, `crates/core/tests/lock_mbt.rs`):** Pins
  `quint-connect = "=0.1.2"`, requires Node.js `quint` on `PATH` for plain `cargo test -p cakeys-core`,
  and bounds Apalache to `--max-steps 2`. Options: either guard `lock_mbt.rs` with `test-skip.rs`
  and raise `--max-steps`, or replace `quint-connect` with a pure-Rust stateful `proptest` model.
