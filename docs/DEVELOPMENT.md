# Development

This document describes how to build, test and change cakeys. It also gives the rules that
protect the hardware attached to the development machine.

## Environment and the checks

Development happens on NixOS, or on macOS with Determinate Nix. Neither system provides a usable
`cargo` or `python3` of its own. For example, the `python3` of macOS lacks the `tomllib` module,
so run the repository's scripts through `nix develop -c`.

- Build and test with `nix develop -c cargo …`. Run any other tool with
  `nix shell nixpkgs#<name> -c …`. Search with `rg`, not `grep`. Every shell script starts with
  `#!/usr/bin/env bash`.
- Format with `nix fmt -- --no-cache`. The option makes treefmt read every file, because its cache
  has skipped changed files before.
- **For each change:** run `nix develop -c cargo clippy --workspace --all-targets -- -D warnings`
  and the unit tests. Clippy runs with all of its pedantic lints, so a function that can panic
  needs a `# Panics` section in its doc comment. An exemption from a lint is written at the site
  that needs it, as `#[expect(lint, reason = "…")]`. `Cargo.toml` allows `#[allow(…, reason)]`
  only where `#[expect]` cannot be fulfilled: on a `use` item, or where the lint does not fire in
  every test binary. `clippy.toml` holds the policies clippy can say (`disallowed-methods`).
- The repository's own checks over its sources, docs and test inventory are a Rust crate,
  `crates/xtask`, run as `nix develop -c cargo xtask <check>` (`tidy`, `doc-references`,
  `claims`, `test-count`, `mutants-scopes`, `mutants-baseline`; `--help` lists them). The flake's
  checks run the same binary in the sandbox. Its tests are normal `#[test]`s, in the crane build.
- **After a significant change:** run `nix build .#checks-crane-only`. It builds every check
  except the fuzz smoke run and the Kani proofs, whose builds cannot reuse the dependencies of the
  crane build. The crane build caches its dependencies for each `Cargo.lock`.
- **At the end of a piece of work:** run the tiers below. T0 must pass. T1 and T2 must be run, or
  recorded as not run.
- **CI** runs on GitHub Actions, on x86_64 Linux, for pushes to `main`, for pull requests, and by
  hand. `.github/workflows/checks.yml` builds every check once, on separate runners that all
  start at once: `.#checks-light` (every check except the test suites, the VM tests, the fuzz run
  and Kani) after `nix flake check --no-build` has evaluated every output; `tests-1` and `tests-2`,
  each a slice of the crane build's test suites on test binaries built the same way, so that a
  slice compiles nothing of its own; `.#checks-vm` (the VM tests and the fuzz run) on a runner
  with KVM; and Kani on a runner of its own. No check but the slices waits for the test suites:
  the others run the tools from `packages.cakeys`, the build without its check phase. Two lists in
  flake.nix (`vmChecks`, `testChecks`) make the split, and `checks.ci-jobs` fails when the
  workflow does not build each part exactly once. The jobs run Determinate Nix
  (determinate-nix-action, pinned to a commit) with the Cachix cache. darwin's checks
  (`.#packages.aarch64-darwin.checks-no-vm`, the test slices included) run daily on `main` and by
  hand (`.github/workflows/daily.yml`), not on a pull request: they took 13 to 36 minutes. So
  does `packages.cakeys-crane`, the release build with every suite in its check phase: the
  slices build in the mutants profile, and a bug that shows only in release would pass them.
- **Stacked pull requests.** A pull request that builds on another one is based on that one's
  branch, not on `main`, so that its diff, its review and its mutants are its own commits. Only
  the pull request based on `main`, the next to merge, runs `checks.yml` and `mutants.yml`
  (`branches: [main]`); higher in a stack, nothing runs and no check is left behind, not even a
  skipped one, which a required check would take for a pass. When a pull request merges,
  `.github/workflows/stack.yml` bases the ones on its branch on its base, and comments with the
  rebase that drops the merged commits (`main`'s history is linear, so they are not the same
  commits). The rebase's push runs the checks. Retargeting to `main` by hand dispatches both
  workflows; adding `full-ci` higher in a stack dispatches one `checks.yml` run (re-add it for
  another). The builds of this
  repository's own pull requests are pushed to the Cachix cache, as `main`'s are, so each re-push,
  and the next pull request of a stack, reuse what was built before. A fork's pull request only
  reads the cache.
- **Merge queue.** `main` merges through GitHub's merge queue (rebase, so the history stays
  linear). A pull request whose checks passed is added to the queue ("Merge when ready", or
  `gh pr merge --auto --rebase`). It is not rebased by hand on each merge before it: the queue
  runs `checks.yml` and `mutants.yml` (the `merge_group` event) on `main` with the pull requests
  ahead of it, and merges it when they pass. In the queue, `unit` passes at once, because the pull
  request's own run gated the mutants of its diff, and `nix` runs again.
- `.github/workflows/reports.yml` builds `packages.coverage` on each push to `main`.
  `.github/workflows/mutants.yml` runs the mutation gate's unit tier on the diff of each pull
  request, both tiers on each day's changes to `main`, and a monthly sweep of every mutant. `scripts/badges.sh` reduces each report
  to one number: the share of lines that the tests cover, and the share of viable mutants that the
  tests caught (from the sweep). Each workflow pushes its number to the `badges` branch, which the
  README's badges read. The builds run with a read-only token. Only a separate publish job for each
  report may push, and that job runs no code from the repository.
- The token suites (SoftHSM, kryoptic, p11-kit, swtpm) run only in the check phase of the Nix
  build and in `scripts/local-tests.sh`. Under plain `cargo test`, they skip. When the tokens are
  configured but the tests run in one process (plain `cargo test`), all tests share one token set,
  and the suites do not pass. The token suites need a token set for each test, which only the
  per-test runner provides (OPEN.md, "Engineering"). So a change to how cakeys uses a token is not
  tested until a Nix check has run.
- The crane build of the checks (`packages.cakeys-crane`; `packages.cakeys` is the same build
  without the check phase) runs the tests under `cargo-nextest`, one process per test, and starts
  each process through `nix/test-tokens.sh`. That script gives the test a SoftHSM token and a
  kryoptic database of its own (copies of templates), and, for the suites that use them, its own
  `p11-kit server` and its own swtpm. There is no shared server and no shared swtpm, so a suite
  that the runner's lists leave out fails instead of sharing one. One script, `nix/token-env.sh`,
  sets the tokens up. The check phase, the runner, `scripts/local-tests.sh`, the profile script
  (`scripts/regen-profiles.sh`), `scripts/pkcs11-check.sh`, the demo (`nix/demo.sh`) and the
  examples (`examples/lib.sh`) all source it. Because each test has tokens of its own, the tests
  run in parallel, and no test depends on what another test left on a token. On 2026-11-14, the
  268 tests of that time ran in about 40 s, where the camigrate suite alone had taken 130 s on one
  thread. `checks.test-count` prints each test binary's count from cargo-nextest's list, and
  `nix/test-count.toml` holds the counts that it requires.
  `nix build .#cakeys-crane` runs this test run alone.
- `scripts/local-tests.sh [nextest arguments]` runs the same test run outside Nix, in seconds per
  test. It is the quickest way to test a change to how cakeys uses a token. The script builds
  against the patched cryptoki: it applies the patches that `nix/package-common.nix` lists, under
  `target/local-tests/`, and it builds in a copy of the tree, so the repository's `Cargo.lock`
  does not change. It refuses to run when cryptoki does not resolve to the patched copy. It
  requires every reference token, so only the hardware and cloud suites can skip
  (`CAKEYS_REQUIRE_ALL`, below). A Nix check still decides whether a change passes.
- **Linker and profiles.** On Linux every Rust build links with mold: the crane builds, the fuzz
  run and the dev shell, and with it `scripts/local-tests.sh`, use nixpkgs'
  `stdenvAdapters.useMoldLinker` (`linkerStdenv` in `pkgs.nix`). Kani's own build keeps the plain
  stdenv, and darwin keeps its linker. The crane build and every check build in release, crane's
  default. Debug builds (`cargo build` and `cargo test` in the dev shell,
  `scripts/local-tests.sh`, the mutation gate) optimise every dependency at `opt-level = 2` and
  none of the workspace's crates (`[profile.dev.package."*"]` in `Cargo.toml`), and keep full
  debuginfo. The mutation gate builds in `[profile.mutants]`, the debug build without debuginfo
  (`.cargo/mutants.toml`, `profile`).
- `nix flake check` sees only the files that git tracks, so run `git add` on new files first.
- `packages.cakeys-crane` is the crane build that the checks use, including its test suites.
  `packages.cakeys` is the same build without its check phase, and it is what users and the NixOS
  module get. `nix/package-common.nix` holds the source, the outputs, the patches, the features
  and the test environment of both.
- A generated profile must stay byte-identical to the committed one. The probe refuses to write
  through a cryptoki without the patches, and the Nix-built binary carries them.
  `scripts/regen-profiles.sh` regenerates the software tokens' profiles, and
  `scripts/regen-optee-profile.sh` the OP-TEE PKCS#11 TA's, in QEMU; the provenance record of
  every other profile names its command. The tests that compare the software tokens' profiles and
  the baseline rewrite them under `UPDATE_EXPECT=1` ("Snapshots", below); run `nix fmt` after the
  baseline is rewritten.
- What only hardware or a cloud account can measure has its last run beside it, in
  `<file>.provenance.json`, and `profiles/REPROBE.toml` lists the files that are owed a run. After
  a run on the device, write the record with `scripts/provenance.sh` and drop the file's
  REPROBE.toml entry (CAPROBE.md, "Provenance").
- On the development machine, another process's swtpm uses port 23211, which is also the default
  port of `nix/tpm2-test-env.sh`. Pass another port: as the third argument of
  `nix/tpm2-test-env.sh`, or in `TPM_PORT` for the scripts that read it (`examples/lib.sh`,
  `scripts/regen-profiles.sh` and `scripts/pkcs11-check.sh`). The per-test runner takes its ports
  from `CAKEYS_TPM_PORT_BASE`, which is 24000 by default.

**Frozen names.** Tests pin the scheme names, the method names, the exposure levels, the bundle
format, the spec digests and the exit codes: `scheme_definitions_are_pinned`, `scheme_names_are_pinned`,
`method_names_are_pinned_and_round_trip` (the method names and the exposure levels),
`the_format_is_pinned_and_round_trips` (the bundle), `spec_digests_are_pinned`, and
`crates/core/tests/exit_codes.rs` (the exit codes, against the table in docs/CAKEYS.md). If one of
those tests fails, the change is wrong, not the test.

**Git.** Work on a branch. The user decides what is pushed and what is merged. Match the style and
the comment density of the surrounding code.

**Built-in material.** Every trust anchor or key that a build embeds, or verifies with, is pinned
by its SHA-256 in the code that uses it, so that the build does not depend on git to keep the file
unchanged. Yubico's roots are pinned in `crates/ykcs11/build.rs`, and AMD's fTPM roots in
`crates/tpm2-pkcs11/build.rs`. Both call the check in `crates/pin-roots.rs`, so a changed file
fails the build. Google's kmsp11 release key is pinned in `nix/kmsp11.nix`, so a changed file
fails evaluation. A new anchor or key gets the same pin, with its hash taken from the publisher's
copy, not from the repository's copy. Test fixtures need no pin.

## The gate, in tiers

Hardware is scarce, so not every merge can run every check. The table gives what each tier runs,
what it needs, and when it must pass.

| Tier | What | Needs | Must pass |
|---|---|---|---|
| T0 | `.#checks-no-vm` (in CI, `light` and the test slices `tests-1` and `tests-2`). It holds the crane build with its software-token suites (SoftHSM, kryoptic, p11-kit, swtpm, the fault shim), clippy, rustdoc, formatting, `doc-references` and `claims` (each security promise of the documents that say what the tools guarantee names its tests in the test plan `docs/claims.toml`). It holds `test-count` (each test binary keeps the tests that `nix/test-count.toml` gives it), `source-lint` (`cargo xtask tidy`: the policies over the Rust sources that no type, visibility or clippy lint holds) and `mutants-scopes`. It holds `provenance`: each hardware or cloud artifact is the file that its provenance record names, or `profiles/REPROBE.toml` lists it. It holds `fuzz-lock` and `kani-library-lock`, which check that the second lockfiles still match: `fuzz/Cargo.lock` must hold what the fuzz crate needs at the versions of `Cargo.lock`, and `nix/kani/library-Cargo.lock` must be the Kani nightly's own (a drifted `fuzz/Cargo.lock` kept the `vm` job failing from 38967ae to 61b7000). On a pull request, the `unit` job of `.github/workflows/mutants.yml` is also T0 | Linux, no hardware | before a merge to `main` |
| T1 | `.#checks-vm`: the NixOS VM tests and the fuzz smoke run. The token tier of the mutation gate, run daily on `main`, is also T1 | Linux with KVM | before a merge, or within a day after it. When T1 fails, the fix is a new commit, and it comes before other work |
| T2 | the YubiKey, AMD fTPM, Cloud KMS and CloudHSM suites and probes (`nix run .#coverage-full`, `scripts/cloud/*.sh`) | the device, or a cloud account that bills | on a schedule or before a release, and recorded in the artifact's [provenance record](CAPROBE.md#provenance) |

- **A change does not merge while T0 fails.** On macOS, single Linux checks build locally through
  the Linux builder of Determinate Nix:
  `nix build --option builders '' -L .#checks.aarch64-linux.<name>`. CI builds the same set for
  x86_64 on every pull request. The VM tests need KVM, so they are left to CI.
  `checks.aarch64-linux.examples` builds locally, but it skips `examples/inject`, whose tool runs
  only on x86-64. CI's x86_64 build runs that example.
- **Results that T2 has not confirmed stay visible.** `profiles/REPROBE.toml` lists the artifacts
  that are owed a run, and `checks.provenance` fails on a changed artifact that it does not list.
  `.github/CODEOWNERS` asks for the owner's review of a change to the code on a hardware path.
- **Nothing skips silently.** Every T0 test run sets `CAKEYS_REQUIRE_ALL`, and under that variable
  only the T2 suites may skip ("Testing", below). `checks.test-count` fails when a test disappears
  without an edit of the manifest.
- **Every commit says what ran.** Write the `Ran:` and `Not run:` trailers, and follow the fix
  protocol in [REVIEWING.md](REVIEWING.md).
- **On GitHub, no check is required.** The workflows `checks` and `mutants` run on every pull
  request, but a failing check does not block a merge, so read their results before you merge.
  Requiring a check is a setting of the repository, not a file in it.

## Hardware rules

Two real devices are attached to the development machine, and both hold things that the user
depends on. These rules have no exceptions. If a task cannot be done within them, stop and report.

**The TPM (AMD fTPM, firmware 3.87).** The TPM unlocks the disk and is part of secure boot.

- Never run `tpm2_clear`, never change a hierarchy's auth value, never use the lockout auth, never
  extend a PCR, and never define, write or undefine NV indices.
- Never evict or change the persistent handles `0x81000001`, `0x81000002` and `0x81010001`. Record
  the output of `tpm2_getcap handles-persistent` before and after any TPM work, and compare the
  two.
- Never send a wrong PIN or auth value. The dictionary-attack counter is shared with the disk
  unlock. Afterwards, check that `TPM2_PT_LOCKOUT_COUNTER` is still 0.
- Reach the TPM through `nix/ftpm-test-env.sh` (tpm2-abrmd over `/dev/tpmrm0`), never through
  `/dev/tpm0`.
- The only persistent object that cakeys has made is its Attestation Key at `0x81000016`
  (2026-11-14). `tpm2_evictcontrol -C o -c 0x81000016` removes it.

**The YubiKey (5C NFC FIPS, firmware 5.7.4).**

- Slots 82, 83 and 84 hold the user's keys. Never write to them, never generate, import or delete a
  key there, and do not run a proof of possession on them. `examples/yubikey-secureboot.*`
  describes those keys. Its specs adopt them `publicOnly` and its token has no PIN, so `check` and
  `lock` with that configuration only read the public keys and certificates (the user allowed it
  on 2026-11-30). Never add a PIN, a proof or `create` to it.
- Test keys go only in the retired slots 90–95 (`CKA_ID` 13–18). The scratch slot for write probes
  is `probe.scratchId = "17"`, which is slot 94. camigrate's import test uses slot 95; ask before
  running it. The probe accepts the scratch slot only when the slot is empty, or when it holds the
  probe's own certificate (`CN=cakeys-probe`) issued over the key in the slot, which each run
  leaves there. A slot that holds an older mark (a fixed certificate, which older probes wrote),
  or a slot from a run that stopped part way, is refused until it is emptied
  (`scripts/yubikey-empty-slots.py <mgm file> 94`).
- The credentials are files in `/data/srcs/waste/yubikey_data`: `PIN.txt` holds the PIN, and
  `piv_mnmgt_key.current.txt` holds the management key. Pass them as file paths (`pinFile`,
  `soCredentialFile`). Never print them, copy them into the repository, or put them in a commit, a
  log or a report.
- The PIN allows 3 tries. Never guess it. If a login fails once, stop.

## Testing

| Suite | Where | What |
|---|---|---|
| unit | `cargo test --workspace` | The unit tests cover the digests (pinned), the curves and OIDs, SPKI round trips, the registry, the P-521 fix-up, hex parsing, the host's computation for proof of possession (both sides of the ECDH MAC), the signature verifiers, the scheme names, the order of AES strengths, the observed policy vectors, the attestation scheme definitions and the lock invariants, the lock rules (first use, what a write may override, changes of attestation, provenance warnings), and the PIV chain verifier (with a fixture chain, and with Yubico's own roots and intermediates) |
| `crates/core/tests/properties.rs` | `cargo test --workspace` | Properties checked with proptest. Recording and then comparing passes, and a second write changes nothing. After a realisation is recorded, other material exits 10, and a weaker binding or a replaced object exits 14, both for a compare and for a write; a drift fails only a compare; and a write that succeeds never overwrites a locked ID. Material links only through a shared scheme: disjoint schemes exit 14, other material exits 10, and otherwise the write fills the gaps. The attestation and commitment-label encodings are injective. An `Sri` reads exactly what `sri` writes. The key and certificate parsers and the loaders never panic. A mutation check by hand (2026-11-14) showed that the test fails when the binding-downgrade rule or the shared-scheme rule is disabled |
| `crates/core/tests/lock_mbt.rs` | the package build; `cargo test` with `quint` on `PATH` (`nix develop` provides it) | A model-based test (quint-connect). `quint run` simulates `crates/core/spec/lock.qnt`: 500 traces of 12 runs each, from a fixed seed. The test replays each trace against `reconcile`. After every run, the lock (projected onto the model's lock), the verdict (the exit code, or whether the lock changed) and the rule that decided the run must equal the model's, and the lock must load. The replay must reach every rule that the model's `decidedBy` witnesses name. A second test requires that every lock check by which `reconcile.rs` refuses is either a rule of the model or in the list of checks that the model leaves out. A mutation check by hand (2026-11-18) showed that the model without its binding-downgrade rule makes the test fail, and that with this test alone, 9 of the 113 viable mutants of `reconcile.rs` survive, all in behavior that the model leaves out. See "The lock model and the Rust" below |
| shared properties | `cargo test --workspace` | Each property is written once, as a function (`cakeys_core::fuzzing`, `cakeys_tpm2_pkcs11::fuzzing`, `camigrate::fuzzing`; OPEN.md, "Kani and fuzzing"), and runs in three ways: as a proptest under `cargo test`, as a cargo-fuzz target (`checks.fuzz`), and, where a proof fits, as a Kani proof (`checks.kani`). `hex::decode` accepts exactly hex of whole bytes, and `encode` round-trips (`fuzzing::tests::only_hex_decodes`, `hex_round_trips`; fuzz target `hex`; both proved in `checks.kani`, for every input of up to four bytes and two bytes respectively). The attestation encoding reads back to its fields (`attest_encoding_reads_back`; target `attest_encoding`). A lock that loads, and a bundle that reads, reads back unchanged from its own output (`lock_round_trips`, `bundle_round_trips`, seeded with the repository's locks and the sample bundle; targets `lock` and `bundle`). A key file is read or refused, and a private key is read only from a file that the shape scan says holds one (`key_file`, seeded with the key-file fixtures; target `key_file`). tpm2-pkcs11's `fix_ec_point` repairs exactly the malformed short form (`ec_point_fix_holds_on_any_bytes`; target `p521_point`). This property found that `fix_ec_point` changed a valid DER point of 128 bytes |
| `checks.kani` | `nix flake check` (x86_64-linux) | `cargo kani -p cakeys-core`, with Kani from `nix/kani.nix`. It proves the properties in core's `fuzzing` module for every input up to each proof's bound. There are two proofs today, and each is also a proptest (OPEN.md, "Kani and fuzzing"). It is not in `checks-crane-only`, and CI builds it in the `kani` job |
| `checks.quint` | sandbox | `lock.qnt` typechecks. A simulation from a fixed seed (2000 traces of 12 runs) holds every invariant and reaches every rule that can decide a run. Apalache proves the invariants for every run of up to two steps, which takes about two minutes |
| `checks.fuzz`, `apps.fuzz` | package build / host | The cargo-fuzz targets in `fuzz/` cover the key, key-file and certificate parsers, the lock and config loaders, the bundle, tpm2-pkcs11's store rows, `TPMS_ATTEST` and the P-521 point fix-up, the PIV attestation chain with its dates, a profile's round trip through emit and parse, and the shared hex and attestation-encoding properties. They build with the stable rustc (`RUSTC_BOOTSTRAP=1`, no sanitizer, debug assertions on). The check runs 100 000 inputs per target, from a fixed seed and the fixtures. `nix run .#fuzz -- <target> [libFuzzer flags]` runs one target for as long as wanted |
| `tests/softhsm.rs`, `tests/kryoptic.rs` | package build | One shared suite (`tests/reference/`) runs against each software reference token. It covers the lifecycle, and it checks every type and scheme against independent oracles: a hand-written DER encoder, fixtures hashed by openssl, and the RustCrypto crates `hmac`, `cmac`, `aes`, `aes-kw` and `des`. Both tokens must give the same verdicts. Each token's own facts are in its `Reference` descriptor (`tests/common/`) |
| `tests/tpm2.rs` | package build, `nix/tpm2-test-env.sh` | swtpm, tpm2-abrmd and tpm2-pkcs11. It tests the native `tpm-certify` attestation (the provisioning and validation of the Attestation Key, reads that never provision, a lost attestation as a downgrade, and cross-checks), one material attested on two tokens with an attestation each, and the move of attested material to SoftHSM through the shared portable scheme. It also runs with `CAKEYS_TPM_VENDOR_MODULE`: nixpkgs' module with the vendor-mechanism patches of `upstream/tpm2-pkcs11/` (`nix/tpm2-pkcs11-vendor.nix`, built from upstream master). With that module, `CKM_TPM2_CERTIFY` must give the same attestation ID and root as the store; an Attestation Key that is a token object (`akLabel`) must attest with no TCTI and no store; and the module's attestation statements, falsified behind p11-fault (`tests/fault_matrix/tpm2.toml`: another signature, another run's nonce, another public area, another object certified), must each be refused by the check that the falsification targets |
| cakeys-tpm2-pkcs11's `swtpm_*` tests (`src/attest/swtpm.rs`) | package build, the mutation gate's unit tier; `nix/tpm2-test-env.sh` | swtpm, tpm2-abrmd and both tpm2-pkcs11 modules, in the crate's own tests. They call the attestation's steps directly: the Attestation Key made only under `lock`, the EK's credential activated and a credential for another Name refused, the route by the mechanisms the module answers for, the module's and the store's certify, and a module that misreports `CKA_EXTRACTABLE` refused |
| `tests/p11kit.rs` | package build, `nix/p11kit-test-env.sh` | SoftHSM behind `p11-kit server`, compared with direct access to SoftHSM |
| `tests/fault.rs` | package build | `crates/p11-fault` (docs/FAULT_SHIM.md). The test runs the reference suite again through the shim, which forwards to SoftHSM with no fault plan, and the suite must pass as it does with SoftHSM directly. It leaves out the object matrix, which would only repeat SoftHSM's table. It runs `pkcs11-tool` through the shim. It runs cakeys against a module whose calls fail: each run must exit 16 and name the failed call, and the trace must show that each rule fired |
| `tests/fault_matrix.rs`, `tests/fault_matrix_lint.rs` | package build; the lint also under `cargo test --workspace` | The fault matrix (docs/FAULT_SHIM.md). A lie is a fault plan under which the module returns false data, for example the value of another object. The shim forwards to SoftHSM and injects one lie per cell (`tests/fault_matrix/cakeys.toml`), and each verb of cakeys meets each lie about each kind of object. There is one test per class of lie. Every cell asserts its exit code, the rule and the device bit that its row names, the state of the lock and the token after the run, and that its rule fired. Every run exits 22 exactly when it changed the lock, and a `check` changes nothing. After `check` and `lock`, the lock holds no public value of 16 bytes or more that the token returned (`a_lock_holds_no_token_output`). The lint needs no token. It requires that a cell, a unit test or an exemption fires every rule of the plan, and that a cell covers, or a row decides, every combination of lie class, verb and object class. camigrate's and caprobe's own `tests/fault_matrix.rs` run their tables through the same runner |
| `crates/camigrate/tests/fault.rs`, `crates/caprobe/tests/fault.rs` | package build | The shim is loaded in place of the source module or the target module of a move: each failing step must be refused, the target must be left clean, and the lock must be unchanged. The shim is also loaded in place of the module that the write probes use: what a module that refuses or returns false data does becomes the profile's row and note, or is recorded as undetermined |
| `tests/references.rs` | package build | A cross-reference test. The same material is planted on SoftHSM, on kryoptic (with raw and DER Edwards points), on SoftHSM behind p11-kit, and on tpm2-pkcs11 (only what `tpm2_ptool` imports): the P-256 and RSA fixtures, P-384, P-521, Ed25519 and Ed448 keys exported from one reference, AES, generic secret and HMAC values, a certificate and a data object. When the material is realised into one lock, it has one identity per scheme on every token. The same scenario gives the same verdict on every token: an absent object exits 11, two objects 12, another type 13, and a swapped private key 13 |
| `crates/camigrate/tests/dry_run.rs` | package build | The dry-run property. For every source and target reference and the types that each accepts, the verdict of the plan is the outcome, and a ready move is recorded with its `origin` and verified by `cakeys`. The test also covers the bundle, key files, `enforced`, the host paths, and the exit code of each refusal |
| the dry-run check | package build, inside `tests/common/xref.rs` | Before every `camigrate` `export`, `import` or `migrate` that a test runs, the harness runs the same command with `--dry-run`. The dry run must leave the lock, the output file and each token that it names unchanged, and the real run must keep the dry run's verdict. A dry run that passed may still end in 10 or 13, which only the real material can show. On 2026-11-14, the dry-run check added about 80 s to the camigrate suite |
| `tests/surface.rs` (each tool) | `cargo test --workspace` | Every verb and flag that clap defines must appear in an integration test of that tool, as read from the test sources. `UNTESTED` lists the exceptions with the reason for each, and the test fails when an entry is stale. The test shows only that each flag appears in some test; it does not show which verb a flag was tested with |
| `caprobe/tests/supports.rs` | `cargo test --workspace` | `caprobe supports` against the embedded profiles, a layer, a hardware pair, a class and `--profiles` |
| `packages.coverage` | by hand: `nix build .#coverage`; CI on `main` (the README badge) | `cargo-llvm-cov` over the whole test run, including the token suites (the tests start instrumented binaries). `result/summary.txt` gives each file's line, region and function coverage. `result/missing.txt` gives each file's uncovered line numbers. `result/html/index.html` shows every source file with the uncovered lines and regions marked. `result/uncovered-functions.txt` lists the functions that no test entered. `result/lcov.info` holds the same data for an editor. It is a report, never a check |
| `apps.coverage-full` | by hand, on the host: `nix run .#coverage-full` (scripts/coverage-full.sh) | The same measurement outside the sandbox, with the suites run as `scripts/local-tests.sh` runs them. When their variables are set, the opt-in hardware suites are then added to the same report: the YubiKey suites (`CAKEYS_TEST_YUBIKEY_PIN`, `_MGM`) and the real-TPM suites (`CAKEYS_FTPM_PROFILE`, `CAKEYS_FTPM_ATTEST=1`). `CAKEYS_YUBIKEY_WIPE=1` empties the test slots 90-95 with scripts/yubikey-empty-slots.py, which uses the management key alone, so that camigrate's import runs and cakeys' suite generates every key. The hardware suites run one test at a time and stop at the first failure. The TPM's persistent handles and its lockout counter are compared before and after. The report is in `target/coverage-full/`, and `suites.txt` names what ran |
| `packages.mutants` | by hand: `nix build .#mutants`; CI: `.github/workflows/mutants.yml` on each pull request, daily and monthly | The unit tier of the mutation gate. cargo-mutants mutates the unit tier's files of `nix/mutants-scopes.toml`, and each package's mutants run against that package's own tests. `result/<scope>/missed.txt` lists the mutants that no test caught. "Mutation testing" below describes the gate, its token tier and its baseline |
| `tests/yubikey.rs` | opt-in, never in the Nix build (`CAKEYS_TEST_YUBIKEY_MODULE`, `_PIN`, `_MGM`, which are file paths; the secrets are read only from those files) | A real YubiKey, read and written. The first test generates a key into the test's PIV slot `0x95` in an SO step. Then, logged in as the user again, it attests the key, proves possession by signing, records the key and verifies it. `delete` is refused (15), and the realisation is kept. Running `lock` again changes nothing. Each CLI run has a time limit, so a touch or PIN prompt fails the test instead of waiting (`rw_lifecycle_generates_attests_proves_and_refuses_delete_without_touch`). A second test does the same for the other key types, in slots 90–93 (`rw_key_types_generate_attest_and_prove_each_way_without_touch`) |
| `checks.vm` / `test-nspawn` | QEMU / systemd-nspawn | The CLI flow. In the VM, the test also builds, in the guest's Nix sandbox, a consumer derivation that runs the key check (the "pseudo-FOD" test): that check never creates a key, it fails on first use and prints the value that it got, and the consumer builds once the lock is recorded |
| `checks.module`, `checks.tpm`, `checks.lib` | QEMU / eval | The NixOS module, the hook, pcscd, the TPM ACL, and the Nix library. `checks.module-assertions` evaluates the module's assertions without a VM |
| `checks.keys-toml` | eval / sandbox | The Nix PKCS#11 library and keys.toml schema (`nix/pkcs11`, `nix/keys-toml.nix`): the header's names against p11-names, every key type, every URI a lock records, properties over random inputs from a seed, the URI vectors cakeys' encoder writes (`crates/pkcs11/tests/data/uri-vectors.json`), and `cakeys validate` taking every random keys.toml the schema takes and refusing its single faults. Another seed: `nix build --impure --expr '(builtins.getFlake "git+file://$PWD").checks.x86_64-linux.keys-toml.withSeed "<seed>"'` |
| `checks.examples` | sandbox, Linux | Runs every `examples/*/run.sh` on throwaway tokens (SoftHSM, kryoptic, and tpm2-pkcs11 on swtpm) and requires each step's exit code. The examples create every object kind and move it to every token kind, perform a TLS handshake and an EFI signature through pkcs11-provider on a TPM key, and run a Python program that signs through the checked URI. The check also evaluates the units of `examples/tls/configuration.nix` and `examples/secure-boot/sign.nix`, and it validates the YubiKey configuration against its lock. `examples/inject` runs only on x86-64; on other systems, the check requires the tool's refusal and logs the skip. The check runs with `CAKEYS_ALLOW_NIX_STORE_KEYS=1` |
| `checks.minimal` | package build | cakeys, caprobe and camigrate build without their `tpm2` and `ykcs11` features, and so without tpm2-tss and sqlite |
| `checks.doc` | package build | rustdoc over every crate, private items included, with `-D warnings`, so every doc link must resolve. Write an evidence tag in a doc comment as `\[run\]`; otherwise rustdoc reads it as a link |
| `checks.msrv` | package build | `cargo check --all-targets` with the toolchain at `Cargo.toml`'s `rust-version` (from rust-overlay), with the dependencies built by that toolchain too |
| `checks.doc-references` | sandbox | Checks that what the docs and the Rust comments cite exists (`cargo xtask doc-references`, over the sources as `syn` parses them; its tests are `crates/xtask`'s). A test or function that the docs name in backticks (a snake name of four or more words) must be a `fn` in `crates/` or `fuzz/`. In a `//`, `///` or `//!` comment, a snake name (`a_b`) must be a name that the Rust code defines (an item, field, variant, parameter or module) or uses in a way that only an item can be used (after `.` or `::`, in a `use`, an attribute or a macro's body). A link in a doc comment (``[`Type::item`]``) is rustdoc's: `checks.doc` denies a broken one, and this check covers what rustdoc does not read (a name in plain backticks, a `//` comment, the docs' Markdown). In both, each segment of a path (`KeyAlg::of_spki`) must pass the same test. So the names of std, cryptoki and other dependencies pass without a list, and so does a path that starts at another crate. Every `docs/*.md` file and every Rust source (`crates/…/*.rs`) cited from the docs, the sources, the scripts or Nix must exist, and every relative Markdown link must resolve. A script must not keep its own copy of the exit-code table. The check lists the names of software that the code never names, and the paths of other software, each with what it is; an entry that no citation needs fails |
| `checks.claims` | sandbox | `cargo xtask claims`. `docs/claims.toml` is the test plan of CAKEYS, CAMIGRATE, CAPROBE and DESIGN.md: one `[claim.<name>]` per security promise, with its `doc`, its `heading`, `says` (a short phrase of it, found once under that heading), a one-line `desc` and its `tests`, or `descriptive = "<why>"` for a sentence that reads as a promise but is none. A new promise is caught by its words: a line with never, always, the one way, only way, no other, or nothing can or may, about a security subject (a PIN, the lock, a slot, plaintext, …), fails unless an entry registers it; fenced code and the sections that report on modules or gaps (`EXEMPT` in `crates/xtask/src/claims.rs`) are not scanned. Each bullet of [DESIGN.md §8.1](DESIGN.md#81-enforced-with-tests), "Enforced (with tests)", must name in backticks a test that holds it. A test is one of cargo-nextest's list from the crane build (a macro's test too), and a NixOS or Nix test is named as `checks.<name>`. A build without every feature (darwin) lists fewer tests; there a name the list lacks is printed, not refused |
| `checks.provenance` | sandbox | Each `<file>.provenance.json` is an in-toto Statement about `<file>` with its command, commit, date, tool versions and device, and its sha256 is the file's unless `profiles/REPROBE.toml` lists the file. Each listed file exists and has a record. The check prints the runs that are owed (CAPROBE.md, "Provenance") |
| `checks.formatting` | treefmt | `nix fmt` would change nothing. The check runs the formatters and linters in `treefmt.nix`: rustfmt with `rustfmt.toml`, nixfmt, taplo, shfmt, rumdl, keep-sorted, statix, deadnix, shellcheck and typos |
| `checks.test-count` | sandbox | No test binary may have fewer tests than `nix/test-count.toml` gives it (`cargo xtask test-count`), counted from cargo-nextest's list of the crane build's tests. See "No test goes unnoticed" below |
| `checks.source-lint` | sandbox | The policies over the Rust sources that no type, visibility or clippy lint can hold (`cargo xtask tidy`, over the sources as `syn` parses them and a macro's body by its tokens; its tests are `crates/xtask`'s). Every test skips through `crates/test-skip.rs`. The harness helpers of `crates/cli/tests/common/` are written once, and no test reads a hardware suite's opt-in variable past `opted_in`. A test that puts its own p11-fault in front of a module is in `nix/test-tokens.sh`'s untraced case. Each `[[unit]]` row of a fault table names a `fn` that fires its rule. `crates/cli/tests/rules.toml` and `crates/camigrate/tests/rules.toml` give every plan rule the `#[test]` fns that hold it, or the reason that no path meets it. Every check by which `reconcile.rs` refuses is a lock check or `identity.material`. Every `mod fuzzing` carries `#[cfg(any(test, feature = "fuzzing", kani))]`. Every `` `Variant` (NN) `` in a comment of a crate's `src/` gives the code with which that `KmError` exits. Each policy fails when it finds nothing to check. That only the parsers call `Reason::malformed` is clippy's (`clippy.toml`'s `disallowed-methods`, with an `#[expect]` in each parser, which fails once the parser stops calling it) |
| `checks.mutants-scopes` | sandbox | Every source file that cargo-mutants would mutate must be in a scope of one of the mutation gate's tiers (`nix/mutants-scopes.toml`), or be excluded with its reason in cargo-mutants' own configuration (`.cargo/mutants.toml`, `exclude_globs`). Every pattern and exclusion must match a file, and every part of a scope's `re` must match one of the scope's mutants (`cargo xtask mutants-scopes`, from `cargo mutants --list-files` and `--list`, which build nothing). So a new crate, a new file, or a renamed file or function fails the check until the scopes decide it ("Mutation testing" below) |
| `scripts/xversion.sh` | by hand, for each refactor | A lock recorded by one build verifies, compares and records again byte-identically with another build, for every object class |

`tests/yubikey.rs` and the camigrate YubiKey import (`crates/camigrate/tests/yubikey.rs`) are
opt-in, and so is the real-TPM attestation test (`CAKEYS_FTPM_ATTEST=1`, through
`nix/ftpm-test-env.sh`). `packages.test-nspawn` needs the `uid-range` system feature, so it is
not in `checks`.

A test that cannot run in the current environment skips through one helper, `skip` in
`crates/test-skip.rs`. The helper fails instead of skipping when the test's `*_REQUIRE` variable
is set. It also fails when `CAKEYS_REQUIRE_ALL` is set and the variable does not belong to a
hardware or cloud suite (the `HARDWARE` list; in a build without `tpm2`, the swtpm's variables
count as hardware too). cakeys' harness test fails on a skip written any other way. The software
tokens' variables are `CAKEYS_TEST_REQUIRE` (SoftHSM), `CAKEYS_KRYOPTIC_REQUIRE`,
`CAKEYS_P11KIT_REQUIRE`, `CAKEYS_TPM_REQUIRE` (swtpm), `CAKEYS_TPM_VENDOR_REQUIRE` (the
tpm2-pkcs11 vendor module on swtpm) and `CAKEYS_FAULT_REQUIRE`. `test_env` (`nix/token-env.sh`)
sets them, and `CAKEYS_REQUIRE_ALL`, for the Nix builds and for `scripts/local-tests.sh` (the
swtpm's two only where the caller has the TPM modules). It sets them once for the whole run,
separately from the routing in `nix/test-tokens.sh`, so a suite that the routing misses fails.
The hardware suites' variables are `CAKEYS_YUBIKEY_REQUIRE` (with `CAKEYS_TEST_YUBIKEY_PIN` and
`_MGM`), `CAKEYS_FTPM_REQUIRE` (with `CAKEYS_FTPM_MODULE` and `CAKEYS_FTPM_PROFILE`) and
`CAKEYS_FTPM_ATTEST_REQUIRE` (with `CAKEYS_FTPM_ATTEST=1`). The cloud suite's variable is
`CAKEYS_CLOUD_REQUIRE`. A suite's opt-in variables must be set all together or not at all. When a
suite's require variable is set without them, the suite fails, instead of passing after it ran
nothing. `scripts/coverage-full.sh` sets each require variable together with its suite's
variables, and only for that suite's pass.

**No test goes unnoticed.** The build of the test slices' binaries (`tests.build`) writes
cargo-nextest's list of the tests that its cargo arguments build (`cargo nextest list
--message-format json`), every test that a macro makes included; the crane build's check phase
writes the same list as its `testlist` output. `checks.test-count` (`cargo xtask test-count`)
counts each test binary's tests in the slices' list, under nextest's name for the binary, and fails where
a binary has fewer than `nix/test-count.toml` gives it. When a test goes away, bring it back, or
lower the manifest in the same diff and say why: `cargo xtask test-count --list <list> --write`
records the list as it is. A new test needs no edit. The manifest is the full build's: a build
without every feature (darwin, without tpm2) lists fewer tests and only reports its counts. At
run time, nextest writes every test that it ran to `<target>/nextest/default/junit.xml`
(`.config/nextest.toml`), and `skip` logs each skip to `$CAKEYS_SKIP_LOG` (`test_env`). After the
check phase and after `scripts/local-tests.sh`, `cargo xtask test-count --junit` prints each
binary's counts of tests run and skipped, and the skips by name. It fails when a binary ran other
tests than the run's list has, which means that a binary was lost or a test was left out. When `scripts/local-tests.sh` is
given nextest arguments, it only reports. Every nextest run that the builds and the scripts start
passes `--no-tests=fail`.

### Mutation testing

A mutant is a small change that cargo-mutants makes to the code, such as `==` replaced by `!=`,
or a function body replaced by a default value. A test run that fails on the mutant catches it.
A mutant with which every test still passes is a survivor, and it marks a decision in the code
that no test checks. The mutation gate compares the survivors with a list of the survivors that
may stay, so that a change cannot add an unchecked decision without a reason.

**What is mutated.** `nix/mutants-scopes.toml` lists the source files in two tiers, and
`nix/package-crane.nix` reads it.

- The unit tier holds code whose own package's tests can catch its mutants: `cakeys-core`,
  `cakeys-names`, `cakeys-profile`, camigrate's plan, bundle, file, transport, side and trust files
  and its function `refuse_admin_in_nix_build`, the tpm2-pkcs11 attestation verifiers and
  `fix_ec_point` (Linux only), kmsp11, aws-cloudhsm and ykcs11's attestation verifier.
  cargo-mutants runs only the mutated package's tests, under cargo-nextest, so a mutant takes
  seconds. The tests of cakeys-tpm2-pkcs11 named `swtpm_*` open a software TPM with tpm2-pkcs11's
  token on it: in this tier too, `nix/test-tokens.sh` starts a swtpm for each of them, from the
  TPM variables alone (`tpmEnv` in `nix/package-common.nix`;
  `tpmTested` in `nix/package-crane.nix` names the packages that get them). The tier has
  about 2,400 mutants.
- The token tier holds code that only the token suites reach: pkcs11's token operations and
  rules, camigrate's verbs, caprobe's probes, cli-common, and tpm2-pkcs11's plaintext import
  through tpm2_ptool (`crates/tpm2-pkcs11/src/ptool.rs`, Linux only). cargo-mutants first runs the
  mutated package's own tests. For each mutant that those tests miss, it then runs every crate's
  tests under cargo-nextest with a token set per test, except the kryoptic, p11-kit, surface and
  harness test binaries. A mutant takes minutes there. The tier has about 1,900 mutants.
- cargo-mutants' own configuration, `.cargo/mutants.toml`, excludes every other source file
  (`exclude_globs`), each with its reason, and names the profile the mutants build in
  (`mutants`: no debuginfo).
- **What a mutant costs.** Each run starts from the dependencies built once per `Cargo.lock` in
  that profile (`mutantsDeps` in `nix/package-crane.nix`), and each of a unit run's parallel jobs
  copies them (`--copy-target`), so only the workspace's crates are built per mutant. Tests run
  under cargo-nextest: the test binaries in parallel, stopping at the first failure. A mutant
  that no test catches costs the package's slowest test: in `cakeys-core` that is
  `lock_mbt`'s `reconcile_refines_the_lock_model` (500 Quint traces, about 20 s), against well
  under a second for every other test of the crate. On 2026-12-03 (x86_64, 16 cores), this
  setup took a caught mutant of `crates/core/src/config/io.rs` from 36 s to 14 s of build, and a
  scope's wall time from 322 s to 136 s (`crates/camigrate/src/file.rs`: 798 s to 274 s;
  `crates/tpm2-pkcs11/src/attest/esys.rs`: 265 s to 124 s), with the same mutants caught. Building
  `mutantsDeps` once took 168 s.
- `checks.mutants-scopes` (T0) compares both files with what cargo-mutants lists. A new crate, a
  new file, and a renamed file or function fail that check until the files decide them.

**The baseline.** `nix/mutants-baseline.toml` lists the survivors that may stay, by file, and
`cargo xtask mutants-baseline` (`nix run .#mutants-gate`) compares a report with it.

- An entry's key is cargo-mutants' own name for the mutant without its `file:line:col:` prefix
  (`replace == with != in compare`), with a space and `#k` added for the k-th identical name in
  one file. The key holds no line number, so an edit above a mutant does not change its key.
- An entry's value is the reason that the mutant may stay: a string for a reviewed entry, or
  `{ why = "seeded <date>", reviewed = false }` for an entry that a sweep added and that no one
  has reviewed yet.
- The gate fails on a survivor that the baseline does not list. The daily run also fails on an
  entry whose mutant the run caught. The monthly sweep also fails on an entry whose mutant the run
  caught or no longer has, for example because the function changed. `--write` removes such
  entries.
- The gate fails when the baseline has more entries than `max`. `--write` never raises `max`, so
  a new entry needs `max` raised by hand in the same diff, with the entry's reason.
- Timeouts and unviable mutants are listed in the output and never fail the gate.
- While the baseline sets `enforce = false`, the gate is in report mode: it prints what would
  fail and exits 0. The commit that adds the seeded baseline sets `enforce = true` (the steps
  are below).

**CI** (`.github/workflows/mutants.yml`, x86_64 Linux):

- On a pull request, the gate runs the unit tier only, the job `unit`, over the lines that the
  change touches (`--in-diff`): minutes. It is T0, so a new survivor blocks the merge. The token
  tier (minutes a mutant, an hour and more a change) does not run on a pull request; for a change
  to its files, run it on a Linux builder (below) and record the run in `Ran:`.
- Every day at 02:00 UTC, both tiers run on the last day's changes to `main`, with the unit tier
  in 2 shards, the token tier's first pass in 2 and its second pass in 8. The token tier is T1:
  when it fails, the fix is a new commit. On the first
  Monday of a month, the sweep runs instead: every mutant of both tiers, with the unit tier in 4
  shards, the token tier's first pass in 4 and its second pass in 32. The sweep publishes the
  README's badge (the caught mutants as a share of the viable ones).
- Every gate writes `missed.md`. It lists the survivors by file and function, each function with
  the `Check` and `Rule` variants that its code names, and each survivor with its baseline status
  (new, not reviewed, or reviewed). A pull request's and a day's `missed.md` are in the job
  summary. The sweep uploads its `missed.md` as the artifact `mutants-missed`, and a review starts
  from it ([REVIEWING.md](REVIEWING.md), "Start from the survivors").
- By hand: `gh workflow run mutants.yml -f run=sweep`, `-f run=daily` or `-f run=calibrate`.
  The calibration runs both passes of the token tier over `crates/pkcs11/src/token/policy.rs`
  (67 mutants on 2026-11-26) and writes the time per mutant into the summary of each `tokens` job.

**Locally.**

- `scripts/mutants-diff.sh [--tokens] [BASE]` runs a pull request's gate on this machine's Linux
  builder, over the diff since BASE (`origin/main` by default). It runs the unit tier, and with
  `--tokens` the token tier too.
- On darwin, the unit tier also runs outside Nix, for every crate except cakeys-tpm2-pkcs11, which
  darwin does not build: `nix develop -c cargo mutants -p <crate> --in-diff <(git diff origin/main)`.
- `cakeys-crane.mutantsOf { package; files; re ? null; }` runs one scope with the token suites
  (`nix/package-crane.nix` shows the command).

**When the gate fails on a survivor,** write a test that fails on the mutant, and see it fail by
applying the mutant by hand. If the mutant changes nothing that a test can observe, add its entry
with that reason instead, and raise `max` by one in the same commit.

**Seeding the baseline.** This is done once, and the gate stays in report mode until it is done.

1. Run `gh workflow run mutants.yml --ref main -f run=calibrate`, and read the time per mutant
   in the summaries of its two `tokens` jobs. Each of the sweep's 32 token shards must end within
   the job limit of 355 minutes, after a build of about 30 minutes. A shard's time is about 1,900
   mutants, less those that the first pass catches, divided by 32, times the time per mutant. If
   that is more than about 300 minutes, raise the third number in the `sweep` case of the `plan`
   job (`set -- 4 4 32`) before step 2. Add about 10 minutes for each scope a shard touches (its
   unmutated run). The sweep of 2026-11-27 (run 45925263162) ran out of time in 10 of its then
   16 shards. The one of 2026-12-02 (run 46890926532) took about 10 minutes per second-pass
   mutant, and its 32 shards took 2.3 to over 5.9 hours (one ran out) while cargo-mutants dealt
   them in slices of consecutive mutants; the shards are now dealt round-robin, which evens them
   out.
2. Run `gh workflow run mutants.yml --ref main -f run=sweep`. The sweep's gate passes in report
   mode, and the job `sweep` uploads two artifacts: `mutants-baseline-seeded` (the baseline with
   every survivor listed as `{ why = "seeded <date>", reviewed = false }` and `max` set to their
   count) and `mutants-missed`. The job `sweep` runs only when every shard succeeded. If a shard
   ran out of time, raise that tier's shard count and run the sweep again.
3. Run `gh run download <run-id> -n mutants-baseline-seeded -D /tmp/seed`. Copy
   `/tmp/seed/mutants-baseline.toml` over `nix/mutants-baseline.toml`, change
   `enforce = false` to `enforce = true`, run `nix fmt -- nix/mutants-baseline.toml`, and commit
   with the run's URL in `Ran:`. Commit it before other Rust changes reach `main`, because the
   seed lists the survivors of the commit that the sweep ran on.
4. Optionally, make the job `unit` of the workflow `mutants` a required status check for `main`
   in the repository's settings. No check is required today, so without this step a new survivor
   fails the job but does not block a merge.

**The Nix library.** `cargo xtask nix-mutants` (`nix run .#nix-mutants [-- <file>...]`) mutates
`nix/pkcs11`, `nix/keys-toml.nix` and `nix/token-default.nix`, which cargo-mutants does not read, and runs the eval-time
tests of `checks.keys-toml` (its `passthru.tests`) against each mutant.

- It parses each file (rnix) and makes these mutants:
  - a comparison or boolean operator flipped;
  - `-` made `+`;
  - the right side of a `++` or `//` deleted, and a `!` deleted;
  - an `if` or `assert` condition made constant;
  - an integer made one more, and 0;
  - `true` and `false` swapped;
  - `lib.optional`, `lib.optionals`, `lib.optionalString` and `lib.optionalAttrs` made empty.

  `--list` prints them. Each runs in its own copy of the tracked tree with
  `nix-instantiate --eval`, and a test that fails or an evaluation that fails catches it. On
  2026-12-05 (x86_64, 8 jobs), the 607 mutants took 44 s.
- `nix/nix-mutants-baseline.toml` lists the survivors that may stay, in the format of
  `nix/mutants-baseline.toml`. Each key names what the mutant changes and the bindings it is under
  (`replace == with != in checkObject`), never a line. Every run is a sweep of the files it
  mutates: it fails on a survivor the baseline does not list, on an entry whose mutant it caught
  or no longer has, and on more entries than `max`. `--write` removes stale entries, and
  `--seed` lists every survivor while the file sets `enforce = false`.
- The tests that only the check's build runs (`cakeys validate` over the random configurations,
  the URIs `uri.buildFile` builds) are not run against the mutants. The tables written from the
  specification (lengths, classes, boolean attributes) are baselined, not restated in tests.
- CI runs every mutant in the job `nix` of `.github/workflows/mutants.yml`, on every pull request
  and scheduled run.

### Snapshots

What a tool says (its errors, notes and refusals, on stderr or stdout) is compared with a reviewed
snapshot, never searched for a phrase. The tests use [insta](https://insta.rs): `assert_said!`
(`crates/cli/tests/common/mod.rs`) is insta's `assert_snapshot!` with the redactions of what
varies from run to run (the build's, the source's and the tests' directories, store paths, SRI
digests, token serials). A snapshot is inline (`@"…"`) where one output is short, and a file
under `tests/snapshots/` otherwise; the shared reference suite takes files, which insta names by
the binary that ran them,
because each token says it differently. A snapshot holds the whole output, so a change to any of
it shows in review. What a refusal means is still asserted by its exit code, the rule that its row
names and the state that it left (`Workdir::refused`, `crates/cli/tests/common/state.rs`).

A committed file that a test regenerates and that must stay a plain file (the golden files below:
the object matrix's tables, the profiles of the software tokens, `spec-coverage/cakeys.toml` and
the baseline) is compared with [expect-test](https://docs.rs/expect-test)'s `expect_file!`.

One command updates both after a change of what a tool says or of a regenerated file:

```console
$ scripts/local-tests.sh --update-snapshots [nextest arguments]
$ nix develop -c cargo insta review
```

The first runs the suites with `INSTA_UPDATE=new INSTA_FORCE_PASS=1 UPDATE_EXPECT=1`. Each
snapshot that differs is kept as pending (`.pending-snap`, `.snap.new`; git ignores both) and each
expect-test file is rewritten, and the script copies them back from its copy of the tree. The
second shows each pending snapshot's diff to accept or reject. For the tests that need no token,
`UPDATE_EXPECT=1 nix develop -c cargo insta test --review -p <crate>` does both in one step. The Nix build sets `INSTA_UPDATE=no`, so
it never writes a snapshot, and a missing snapshot fails.

### Golden files

A golden file is a file that a build regenerates and compares with: the object matrix's tables
(`spec-coverage/objects/`), the profiles of the software tokens, `spec-coverage/cakeys.toml` and
the baseline. The code under test writes these files, so a test that compares with one detects a
change, but it cannot tell whether the change is an error. Three measures
protect them:

- **The pull request shows each change.** A golden file is committed text, so the diff of the
  pull request names each row that moved; its description says why the new value is right.
- **A regeneration is reviewed before it replaces the file.** Every test that compares a golden
  file does it with expect-test, and rewrites the file only under `UPDATE_EXPECT=1`
  (`scripts/local-tests.sh --update-snapshots`, "Snapshots", above); git shows the diff.
  `scripts/coverage-file.sh` and `nix build .#spec-coverage` rewrite `spec-coverage/cakeys.toml`
  in the same way from a traced run. caprobe, which also writes the profiles of hardware and cloud
  tokens, goes through `cakeys_profile::regenerate`: `caprobe probe --out` replaces a file that
  differs from the new text only with `--accept`, which the regeneration scripts pass when
  `CAKEYS_ACCEPT=1` is set. Otherwise, the text is written beside the file as `<file>.new`, which
  git ignores, to be compared with the file before it is accepted.
- **Properties check the tables and the profiles.** A property states what a golden file must say
  whatever the code produces. It is derived from PKCS #11, from DESIGN.md or from the module's own
  documentation, and never from the file. The properties are in
  `crates/cli/tests/object_matrix/properties.rs` for the object matrix (each token's fresh table
  before it is compared or regenerated, and every committed table without a token), in
  `crates/profile/tests/properties.rs` for the software tokens' profiles, and in
  `every_regenerated_yes_says_by_whom` for the profiles' provenance. Each property is seen failing
  when its row is flipped in a copy of the file. When a regeneration breaks a property, that is a
  finding; the property is never changed to fit the regeneration.

## Verification beyond tests

Up to 2026-11-14, the bugs came from three places. The first was the design: an identity taken
from an unbound public object, a forged `CKA_PUBLIC_KEY_INFO` that was accepted, and a per-device
attestation stored per object. The second was the behavior of modules and bindings: ykcs11's
delete, tpm2-pkcs11's P-521 point, cryptoki's HMAC constants, and p11-kit's dropped mechanisms.
Very few bugs came from the pure logic. Only tests against real modules catch the second kind,
and a proof of the Rust code would target the kind with the fewest bugs. So the order of work is
this: the reference tokens and the cross-reference tests (done), proptest and cargo-fuzz (done),
then models of the design, and Kani proofs for small pure functions (three so far, in
`checks.kani`). The models are Quint for the lock rules (begun, below), Alloy for the lock's
structure and its merge rule, and Tamarin for proof of possession and attestation
([OPEN.md](OPEN.md)). Verus or Aeneas would come only for a small part of the code that is
separated from the rest, after a model states what that part must satisfy.

### The lock model and the Rust

`crates/core/spec/lock.qnt` states what `reconcile`, `compare` and `record` do to an abstract lock.
The abstract lock holds objects with their type, IDs and label, and realisations with their mode,
binding, attestation, schemes, policy, immutables and spec digest. The model has one `realise`
step per cakeys run. It also states the properties that the rules exist for:

- a failed run or a compare writes nothing;
- no run overwrites a locked ID or type;
- all of an object's IDs are of one material;
- a class has one object per material;
- a realisation's schemes are among its object's IDs;
- a successful run never lowers a recorded mode, binding, attestation, scheme set or immutable;
- what a write recorded compares without a difference and records again unchanged.

The model's header lists what the model leaves out, among them imports and provenance,
observations, pairs, locators, and labels other than the default.

The model supports two different claims, and this section keeps them apart:

- **The model satisfies its properties.** `checks.quint` simulates the model, and Apalache proves
  the properties for every run of up to two steps from the empty lock. This is a proof about the
  model, within that bound.
- **The Rust behaves like the model.** This is tested, not proven. `lock_mbt.rs` replays
  simulated traces through the real `reconcile` and compares the state, the verdict and the
  deciding rule after every step. Three results show that the test can detect a difference.
  First, every rule is reached: `checks.quint` fails when a `decidedBy` witness is never seen,
  and the test itself fails when its own 500 traces never reach one. Second, a rule taken out of
  the model makes the test fail. Third, cargo-mutants was run over `reconcile.rs` with this test
  as the only test, and each surviving mutant was
  either behavior that the model leaves out or a change to no observable behavior.

The projection (`State::from_driver`) is the part of the test that nothing else checks, so the
test's result depends on it being right. It maps the lock, as serialised, onto the model's shape,
field by field. It refuses anything that the model does not name, instead of dropping it: every
field of the serialised lock is either read or named as one that the model leaves out (the
locator, the observations), so a new field fails the test. A refusal maps to a rule of the model
by the check that the refusal names (`cakeys_core::Check`, docs/CAKEYS.md "Rules and checks").
The model's rule is the check's name without `lock.`, and `identity.material` maps to `mismatch`.
A refusal that names no check, or that names a check that the model leaves out, fails the step.

A change to a lock rule that the model's traces reach fails `lock_mbt.rs` unless the model
changes with it. A rule that depends on what the model leaves out or fixes is never reached, so a
change to that rule passes. The model's header lists what it leaves out
or fixes: imports, locators and `publicOnly`, pairs, and, in its fixed keys.toml, no RSA key and
no object that two specs share. The test `every_lock_rule_is_modelled_or_left_out` lists the
checks that the model leaves out (`LEFT_OUT`: `lock.import-ids` and `lock.same-object`). It
requires that every lock check by which `reconcile.rs` refuses is either a rule of the model or
one of those checks, and never both. It also requires that a second spec of one object on one
token, which is one such case that the model leaves out, is refused by `lock.same-object`.
