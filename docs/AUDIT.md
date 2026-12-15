# Deferred Audit & Refactoring Notes

This document records the remaining findings from the workspace audit so that code refactors can
land first and test/verification coverage can be re-evaluated afterward.

## 1. Structural Rust Refactors

### Crate Boundaries & Shared Test Support

- **Extract shared test support crate:** `crates/cli/tests/common/mod.rs` (3,326 lines across 5
  files, including `fault_matrix.rs`) is included via `#[path]` into 33 integration test binaries
  across `cli`, `camigrate`, and `caprobe` (~110k lines recompiled per test build). `crates/test-skip.rs`
  is similarly included in 9 places. Extracting an internal `publish = false` dev-dependency crate
  (with `fault_matrix` separated or feature-gated) avoids recompiling the harness for every test
  binary.
- **Gate `crates/core/src/testing.rs`:** Currently compiled unconditionally into production
  binaries even though every caller is under tests; gate it behind a `testing` feature or move it
  into the dev-support crate.
- **Move `crates/pkcs11/src/files.rs` out of `cakeys-pkcs11`:** `files.rs` never touches PKCS#11
  or `cryptoki`; moving it alongside the backend-agnostic verb helpers (`PairCheck`,
  `requested_scheme`, `scheme_locked`, `split_reference`) into `cakeys-core` keeps `cakeys-pkcs11`
  strictly the PKCS#11 backend.
- **Narrow file-level `#![expect(clippy::disallowed_methods)]`:** `crates/core/src/chain.rs`,
  `crates/tpm2-pkcs11/src/attest/esys.rs`, and `crates/tpm2-pkcs11/src/attest/vendor.rs` suppress
  the `Reason::malformed` lint across entire files (>3,000 lines of verification logic) instead of
  only on their decoding/unmarshaling helper functions.
- **Replace wildcard `use super::*` buckets:** 14 split files under `crates/pkcs11/src/token/` and
  `crates/pkcs11/src/ops/` plus `crates/camigrate/src/file_verbs.rs` rely on
  `#[allow(clippy::wildcard_imports)]`; converting them to explicit imports eliminates most
  remaining `#[allow]` attributes in the workspace.

### Duplication to Consolidate

- **Three PEM block splitters:** `crates/core/src/chain.rs` (`pem_certs`),
  `crates/pkcs11/src/files.rs` (`pem_blocks`), and `crates/camigrate/src/keyfile.rs` (`pem_blocks`)
  each scan PEM boundaries differently (plus hand-rolled PEM armoring in
  `crates/tpm2-pkcs11/src/ptool.rs`). Consolidate into one helper in `cakeys-core`.
- **TPM certify statement verification:** `crates/tpm2-pkcs11/src/attest/esys.rs`
  (`verify_certified`) and `crates/tpm2-pkcs11/src/attest/vendor.rs` (`check_statement`) duplicate
  the 7-step verification sequence. Extract one shared verifier.
- **Hand-rolled crypto already in workspace dependencies:** `crates/caprobe/src/probe/secrets.rs`
  hand-rolls `aes256_cbc` (despite using `cbc` in the same file) and `hmac_sha256` (despite `hmac`
  being a workspace dependency). Hand-rolled DER TLV helpers also appear in 4 files
  (`crates/caprobe/src/probe/moves.rs`, `crates/camigrate/src/keyfile.rs`,
  `crates/core/src/chain.rs`, `crates/cli/tests/common/mod.rs`).
- **PKCS#11 helpers duplicated outside `cakeys-pkcs11`:**
  - OAEP parameter construction in `crates/caprobe/src/probe/moves.rs` (`rsa_aes`) and
    `crates/caprobe/src/probe/wraps.rs` duplicates `cakeys_pkcs11::token::oaep_of`.
  - `key_type_of` in `crates/caprobe/src/probe/moves.rs` duplicates
    `crates/pkcs11/src/token/types.rs`.
  - `#[cfg(feature = "kwp")]` twin wrappers are duplicated across
    `crates/camigrate/src/sealed.rs`, `crates/caprobe/src/probe/moves.rs`, and
    `crates/caprobe/src/probe/wraps.rs` (creating 4 baseline entries in
    `nix/mutants-baseline.toml`); centralize them once in `cakeys-pkcs11`.
  - `CKA_VALUE` attribute extraction is repeated 6+ times across `camigrate` and `caprobe`.
  - Duplicate constants: curve OIDs in `crates/aws-cloudhsm/src/lib.rs` and
    `crates/tpm2-pkcs11/src/attest/vendor.rs`, TPM2 vendor attribute/mechanism constants across
    `crates/tpm2-pkcs11/src/attest/store.rs`, `crates/tpm2-pkcs11/src/attest/vendor.rs`, and
    `crates/p11-fault/src/record.rs` (move to `p11-names`), `CRYPTOKI_LACKS` in
    `crates/caprobe/src/probe.rs` vs `crates/pkcs11/src/binding.rs`, and the 22-entry `MECHANISMS`
    table in `crates/kmsp11/src/lib.rs` vs `p11-names::mechanism`.
- **CLI boilerplate:** `crates/cli/src/lib.rs` and `crates/camigrate/src/lib.rs` duplicate the
  same 5 global flags, lock-path defaulting, and `command()` wrapper (extract `CommonArgs` into
  `cakeys-cli-common`). Replace the manual `FromArgMatches`/`Args` implementation on `ExportDest`
  in `crates/camigrate/src/lib.rs` with a small conversion method, and reuse a single unknown-provider
  formatter in `crates/pkcs11/src/registry.rs` and `crates/cli/src/lib.rs`.
- **Enum/pipeline duplication:** `crates/core/src/id.rs` (`Curve`) mirrors `cakeys_names::Curve`;
  `crates/profile/src/names.rs` (`Proof`) mirrors `cakeys_names::Proof`;
  `crates/profile/src/effective.rs` duplicates the resolution pipeline across `generate_secret` and
  `generate`; `crates/profile/src/baseline.rs` (`Baseline`) can derive `Default`.

### Monolithic Files & Small Cleanups

- **Split large source files:**
  - `crates/caprobe/src/probe.rs` (1,753 lines): split `Draft` and structured `evidence_text`
    formatting (replacing string-keyed post-hoc row rewriting and parenthesis stripping, and using
    `Vec<OaepHash>` instead of `Vec<String>` for `wrap_oaep`).
  - `crates/tpm2-pkcs11/src/attest/esys.rs` (1,599 lines): split verification, AK/EK activation,
    and store certify; introduce a request struct to eliminate 8-argument functions; use
    `tss_esapi` algorithm constants instead of raw `0x000B`/`0x000C`/`0x0010` and `ct_eq` for
    secret comparison. Derive `Clone` on `Cert` (`crates/core/src/chain.rs`) to avoid re-parsing
    embedded AMD roots and double-verifying chains in `crates/tpm2-pkcs11/src/attest/ek.rs`.
  - Other candidates: `crates/camigrate/src/lib.rs`, `crates/caprobe/src/probe/moves.rs`,
    `crates/core/src/id.rs`, `crates/pkcs11/src/provider.rs`,
    `crates/pkcs11/src/token/possession.rs`, `crates/cli/src/lib.rs`,
    `crates/p11-fault/src/hooks.rs`.
- **Minor cleanups:**
  - Cache `DEVICE_FAILED_RV` / `mechanism_refused` return values instead of linear string scans in
    `crates/pkcs11/src/token/rv.rs` and `crates/pkcs11/src/token/identity.rs`.
  - Remove the `Vec` allocation + `std::ptr::eq` check in
    `crates/pkcs11/src/ops/capabilities.rs`.
  - Remove the inert D6 filter (`refusals_of`/`unwrap_refusals`) in
    `crates/camigrate/src/tokens.rs` and redundant match guards/arms noted in
    `nix/mutants-baseline.toml` (`crates/core/src/config/object.rs`,
    `crates/caprobe/src/probe/moves.rs`, `crates/profile/src/capability.rs`).
  - Use `zeroize::Zeroizing` on `Secret` in `crates/pkcs11/src/token/host.rs`, and `bool` instead
    of signed zero-compared counters (`unread` in `crates/caprobe/src/probe.rs`, `checked` in
    `crates/pkcs11/src/ops/identity.rs`).
  - Replace manual PID-keyed temp directories in unit tests (`crates/profile/src/lib.rs`,
    `crates/caprobe/src/lib.rs`, `crates/caprobe/src/supports.rs`,
    `crates/caprobe/src/coverage.rs`, `crates/p11-fault/src/lib.rs`) with `tempfile::tempdir()`.

## 2. Test Suite, Snapshot & Fuzzing Improvements

- **Deduplicate reference suite snapshots & pass-through runs:** `crates/cli/tests/reference/`
  runs identically in `softhsm`, `kryoptic`, and `fault` (no fault plan), producing 288 `.snap`
  files where ~180 are semantically identical to `softhsm` (differing only by temp-dir prefix).
  Redacting `cakeys-(softhsm|kryoptic|fault)-` in `snapshot_settings()`
  (`crates/cli/tests/common/mod.rs`) and trimming `crates/cli/tests/fault.rs`'s pass-through to a
  targeted smoke subset cuts ~190 snapshots and 70 duplicate test runs.
- **Redact `tpm2-pkcs11` FAPI doc version in snapshots:** `blob/1.10.1/docs/FAPI.md` is pinned in
  42 assertions/snapshots across `crates/cli/tests/tpm2.rs` and `crates/cli/tests/snapshots/`;
  redacting the version segment prevents unrelated nixpkgs updates from breaking 42 snapshots.
- **Split `crates/cli/tests/tpm2.rs` (1,760 lines):** Move `tpm2_object_matrix` and
  `tpm2_vendor_attestation_fault_matrix` into dedicated test files, and move token-free
  `every_committed_table_keeps_the_properties` (`crates/cli/tests/reference/matrix.rs`) out of the
  per-token suites.
- **Consolidate duplicated test helpers:** `fired()` JSONL trace parsing is implemented 4 times
  (`crates/cli/tests/common/fault_matrix.rs`, `crates/cli/tests/fault.rs`,
  `crates/camigrate/tests/fault.rs`, `crates/caprobe/tests/fault.rs`), `RUN_LIMIT` is duplicated
  in 3 `yubikey.rs` suites, and `alive()` is copied between `nix/tpm2-test-env.sh` and
  `nix/p11kit-test-env.sh`.
- **Seed `fuzz/corpus/tpms_attest/`:** `nix/fuzz.nix` currently runs 100k smoke iterations on
  `tpms_attest` and `attest_encoding` with zero seed files.
- **Enforce `nix/test-count.toml` completeness:** Update `crates/xtask/src/test_count.rs` to flag
  test binaries missing from `nix/test-count.toml` (not only `has < want`).
- **Triage unreviewed mutation survivors:** 9 entries in `nix/mutants-baseline.toml` remain
  `reviewed = false` (`crates/caprobe/src/probe/bound.rs` and `crates/caprobe/src/probe/extras.rs`).
  Also `crates/xtask/src/mutants/scopes.rs` can match globs in-process against a single
  `cargo mutants --list-files` invocation instead of spawning subprocesses per pattern.

## 3. Nix & Build Organization

- **Consolidate `nix/package-common.nix` and split `nix/package-crane.nix`:** `package-common.nix`
  now has only one consumer (`package-crane.nix`, 779 lines). Split by concern (package build,
  test slices, mutants harness, reports) and update `scripts/provenance.sh` to query
  `nix eval --json .#cakeys.patchedCryptoki` instead of `sed`-scraping `package-common.nix`.
- **Shrink `checks.nix` (668 lines):** Move inline Nix eval suites (`lib`, `module-assertions`)
  into `nix/tests/` and consider moving inline `rg`/`jq` checks (`provenance`, `token-setup`,
  `ci-jobs`) into `xtask` or scripts.
- **Drop `mutantsDiff` alias:** `nix/package-crane.nix` defines a 1-line alias for `mutantsTier`
  used only by `scripts/mutants-diff.sh`.
- **Replace daily mutants time window:** `.github/workflows/mutants.yml` computes daily diffs via
  `git rev-list -1 --before='1 day ago'`, which can skip or double-test commits on cron jitter.

## 4. Verification & Meta-Checks to Re-evaluate After Refactors

Kept intact for now so refactoring proceeds with full guardrails; revisit once the code refactors
above settle:

- **`crates/xtask/src/claims.rs` + `docs/claims.toml` (1,214 lines):** High prose-editing friction;
  checks test-name existence (stripping module/binary prefixes, so `fault_matrix_ok` is ambiguous
  across crates) rather than assertion content.
- **`crates/xtask/src/doc_references.rs` (773 lines):** `syn`-based global identifier bag with
  hand-maintained `FOREIGN_NAMES`/`FOREIGN_PATHS` allowlists; overlaps partially with `checks.doc`
  (rustdoc's broken intra-doc link check), though it uniquely catches stale backticked names in
  plain `docs/*.md` and `//` comments.
- **`crates/xtask/src/tidy.rs` (951 lines) + `crates/xtask/src/rust.rs` (524 lines):** `skip`,
  `reconcile`, and `fuzzing` are high-value low-cost guards; `harness`, `untraced`, `units`,
  `held`, and `exit-codes` carry higher AST/syntax coupling (`syn`/`quote`).
- **Quint & MBT (`crates/core/spec/lock.qnt`, `crates/core/tests/lock_mbt.rs`):** Currently pins
  `quint-connect = "=0.1.2"` (`#[doc(hidden)]` runner), requires Node.js `quint` on `PATH` for
  plain `cargo test -p cakeys-core` and `mutants`, and bounds Apalache to `--max-steps 2`. Options
  later: either guard `lock_mbt.rs` with `test-skip.rs` and raise `--max-steps`, or replace
  `quint-connect` with a pure-Rust stateful `proptest` model.
