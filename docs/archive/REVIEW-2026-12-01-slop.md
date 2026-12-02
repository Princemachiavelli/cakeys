# Review 2026-12-01: AI-slop patterns

Checked against the ten patterns of Ohad Ravid's "The Big List of Slop"
(<https://ohadravid.github.io/posts/2026-11-list-of-slop/>). Four read-only reviewers split the
tree: (A) core, profile, names, p11-names; (B) pkcs11, tpm2-pkcs11, ykcs11, kmsp11, aws-cloudhsm,
p11-fault; (C) cli, cli-common, caprobe; (D) camigrate, fuzz, nix/*.py, scripts, examples. Fixtures,
patches, headers, lock files, spec-coverage data and docs/archive were skipped. Line numbers are as
of 24ff6a5.

Patterns: 1 MacGyver class · 2 Validate, don't parse · 3 Load-bearing façade · 4 Paranoia-driven
tests · 5 Insanity-driven tests · 6 Sneaky dict side dish · 7 Thesaurus naming · 8 Pinching
keystrokes · 9 Parsing XML with regexes · 10 Disposable reusable construct.

Absent or near-absent: 1 (only `Notes`), 5, 7 (no fancy synonyms), 8 (domain abbreviations only).
Fuzz targets and the cloud scripts' jq usage are clean.

## Priority fixes (first six)

| # | Item | Status |
|---|------|--------|
| P1 | camigrate `Plan` as an enum instead of `ready: bool` + Options | done, 9f6a8f9: `status: Status { Ready { method, exposure } \| Blocked { way, reasons, refused } }`; private `Wire` keeps the JSON; the 4 `unwrap_or(Sealed)` gone |
| P2 | `Outcome.more` (`serde_json::Map`) side channel → typed payload | done, 58106e4: `Outcome<X = NoFields>`, `DryPlan`/`RefusalRow`, `Realisation`, camigrate `Moved`; `Outcome::twin` deleted |
| P3 | kmsp11 `keys.json` via `#[derive(Deserialize)]` | done, bc8c20d: `Purpose` enum, `KeyType`, `Mechanism` newtype, `deny_unknown_fields`; row-count pins dropped |
| P4 | One shared Rust lexer for nix/*.py | done, deb4775: `nix/rust-lexer.py` + tests; every script's output byte-identical; mutants-scopes no longer ends a test module at a `}` in a string |
| P5 | caprobe `bound.rs` `dedup()` before sort | done, 3b9b44e: not a bug (set_generation keys rows by capability); the dead `dedup()` calls removed |
| P6 | `(R9)` allow-reasons and `T2, profiles/LEDGER.toml` in a user message | done, 9ec169b; ledger acknowledged in 868cc84 |

## Outcome

Every finding below is closed on branch `worktree-slop-fixes`. The plan further down is kept as
written; its ledger steps were superseded by phase G3.

| Phase | What | Where |
|---|---|---|
| A, B, C5, E2, E4–E6 (wave 1) | Typed config (`Object::parse`, `Sri`, `SchemeKey`, `CkaId`, `Locator`), deprecation register removed, `Realisation` fully typed (row keys in declaration order, approved); `UntestedTable`, `BASELINE_FILE`, `Row.rv`, `BTreeSet` rows; p11-fault `Hook`/`Reads` enums; script edits by table, not regex | up to 2a9b763 |
| C, D, E1, E3, F2 (wave 2) | `MechanismInfo`, `Derived`, `Library`, rv by value, ykcs11 placement; camigrate destinations/transport/verdict types, no `unreachable!`; `refused(first, rest)`; source-text tests replaced by a lint and rule tables | up to e57b84d |
| F3 | `km` → `run`, liars → fault matrix, `landing.rs` → `rules.rs`, "twin" wording | a760719–6617989 |
| G1 | `cargo xtask` (syn, `nextest list`, cargo-mutants' config) replaces the Python lexer, source lint, test count, claims, doc references and mutants scripts; `Reason::malformed` via clippy `disallowed-methods` | d98fdf4, 3693633 |
| G2 | insta snapshots for the tools' prose (229 asserts), expect-test for golden files; oracle-count removed | 5e25617 |
| G3 | `profiles/LEDGER.toml` and its scripts replaced by in-toto provenance records, `profiles/REPROBE.toml`, CODEOWNERS | 33d855c |
| G4 | `docs/claims.toml` as a test plan (111 → 77 entries), a smaller scanner | 56f0d42 |
| F1, F4, residue | 122 history comments restated; `Set::added`, non-optional baseline, typed `requires-provider`, `pem_certs` markers; object matrix and coverage on expect-test; stale docs | 1b07016 |
| Kani | tpm2-pkcs11's `fix_ec_point` proof dropped (fuzzing and proptest cover it; the proof outgrew memory); core's proofs stay | 37e267c |

Owed: the hardware and cloud re-probes that `profiles/REPROBE.toml` lists (T2, by the owner).

## Findings

### 2 — Validate, don't parse

- `crates/camigrate/src/plan.rs:79` — `Plan { method: Option, exposure: Option, ready: bool,
  reasons, refused: Option }`; ~43 sites test `ready` then re-unwrap. `exposure.unwrap_or(Sealed)`
  ×4 (`landing.rs:66,172`, `lib.rs:806,1056`); `unreachable!` at `lib.rs:801`,
  `file_verbs.rs:24`. (P1)
- `crates/camigrate/src/tokens.rs:547,717,731`, `lib.rs:838,844` — `Dest` matched, then matched
  again with `unreachable!`; `debug_assert_eq!(t.token, *to, "Dest::transport checked it")`.
- `crates/camigrate/src/lib.rs:428-449` — `export_verb(&Cmd)` with `unreachable!` for non-export;
  `(None, _, None) => unreachable!("clap requires …")`. `lib.rs:1055` set-then-`unreachable!`.
- `crates/core/src/plan.rs:42-58`, `config/mod.rs:37` — `Config` publicly `Deserialize`, so
  `Target::new` re-validates; `plan.rs:497` test builds an unvalidated config to hit it.
- `crates/core/src/config/object.rs:43-62,270-284` — `ObjectCfg` loose bag; `o.kind()?` result
  discarded at `mod.rs:239`; `Object::new` fallible "never fails for a loaded file"; `Deref` to
  `ObjectCfg`.
- `crates/core/src/config/lock.rs:51`, `reconcile.rs:39` — ids `BTreeMap<String,String>`;
  `is_sri` ×9, `Scheme::from_name` re-parsed at reconcile.rs:480,545,558,598. (Unknown schemes
  must round-trip; use known-or-Other key.)
- `crates/core/src/config/spec.rs:187-212`, `config/check.rs:55,75,77` — `Locator.id` hex string
  validated then decoded repeatedly; label/id "and/or" as two Options.
- `crates/profile/src/profile.rs:328` — `untested: BTreeMap<String,_>` mixes mechanisms and
  capability keys; reparsed at :415,:476,:592-594,:636; `untested_problems` has no non-test caller.
- `crates/profile/src/lib.rs:47,61-65`, `embedded.rs:7` — `baseline: Option` + "only one
  baseline" check over a one-element slice; `baseline()` Result mapped by 11 callers. (Caveat: a
  `--profiles` dir may replace the baseline, lib.rs:544.)
- `crates/kmsp11/src/lib.rs:66,105` — `keys.json` walked as `serde_json::Value`; `mechanism(name);`
  result discarded; `purpose`/`kind` stay strings. (P3)
- `crates/cli/tests/common/liars.rs:238-362` — hand-walked `toml::Value` with a `known = [..]`
  key list instead of `deny_unknown_fields`.
- `crates/p11-fault/src/plan.rs:538-591` — push actions then `match actions.len()`.
- `crates/caprobe/src/probe/bound.rs:57-107` — Vec-as-set; `dedup()` before sort, `ec.cannot`
  never sorted (near-bug). Same sort/dedup at `probe.rs:771`, `wraps.rs:248`, `scratch.rs:96,136`.
  (P5)
- `crates/ykcs11/src/lib.rs:166` — `piv_slot(&format!("{id:02x}"))` re-encodes a parsed byte.
- `crates/cli/src/lib.rs:640,704` — `refused(..).map_or_else(|| anyhow!("no refusal"))` after an
  emptiness check.

### 9 — Hand-parsing structured text

- `nix/test-count.py:55`, `nix/ledger.py:79`, `nix/doc-references.py:77-81`, `nix/claims.py:50`,
  `nix/mutants-scopes.py:34-37,91` — five Rust lexers; mutants-scopes counts braces ignoring
  strings. `liars.rs:27` notes tests hand-written because test-count can't see macros. (P4)
- Rust-source substring tests: `crates/cli/tests/harness.rs:141,225,268,300,333`,
  `liar_lint.rs:115`, `rules.rs:310`, `crates/caprobe/src/probe/checked.rs:53`,
  `crates/core/tests/checks.rs:50`, `lock_mbt.rs:629`, `fuzzing_surface.rs:30`,
  `exit_codes.rs:35`, `crates/cli-common/tests/provider_contract.rs:851`,
  `crates/camigrate/tests/rules.rs:56`.
- `nix/mutants-baseline.py:193-213,252` — TOML rewritten with regexes; `//` comment strip cuts URLs.
- `nix/claims.py:57,96` — check names read from checks.nix by two-space indentation.
- `crates/camigrate/tests/dry_run.rs:1046,2306`, `camigrate/tests/liars.rs:219` — TOML edited by
  string splicing next to a proper `toml::Table` edit.
- `crates/caprobe/tests/template_hook.rs:98-153` — byte-exact TOML `contains` after parsing it.
- `crates/cli/tests/reference/rows.rs:8`, `cli/tests/common/xref.rs:289` — stdout reparsed as
  `serde_json::Value` though `state::rows` gives `Vec<Outcome>`.
- `crates/pkcs11/src/token/rv.rs:45,134` — device-failure test via Debug → SNAKE_CASE → list.
- `crates/names/src/lib.rs:381`, `profile/src/capability.rs:611` — device failure from free-text
  `evidence` substring.
- `crates/p11-fault/src/forward.rs:88,98`, `plan.rs:394,484` — `stringify!` hook names matched
  against literals.
- `crates/core/src/chain.rs:277` — PEM block boundary offset arithmetic.
- `crates/pkcs11/src/resolution.rs:638` — `c.to_string().split('.')` on a typed `Capability`.
- `scripts/local-tests.sh:89`, `nix/demo.sh:281` — sed over Cargo.toml / keys.lock.
- `crates/core/src/pop.rs:373` — reason sliced out of error text.

### 6 — Untyped side channels

- `crates/cli-common/src/outcome.rs:48`, `crates/cli/src/lib.rs:767` — `#[serde(flatten)] more:
  serde_json::Map` filled with `json!`; tests read `more["action"]`; camigrate
  `row.more.insert("method", ..)`. (P2)
- `crates/pkcs11/src/token/measure.rs:59,79` — 3-/4-tuples; sole caller builds `MechanismInfo`.
- `crates/pkcs11/src/token/possession.rs:809` — `Derived` 3-tuple with nested `(String, CkError)`.
- `crates/camigrate/src/keyfile.rs:114` — `PrivateKey` 3-tuple.
- `crates/pkcs11/src/token/library.rs:24` — `Library(Pkcs11, String, Logins)` positional.
- `crates/pkcs11/src/gate.rs:42` — `Result<Result<Stack, String>>`.
- `crates/p11-fault/src/trace.rs:343` — `json!` + insert loops.
- `crates/profile/src/effective.rs:432`, `pkcs11/src/resolution.rs:337` — magic keys in notes map.

### 3 — Load-bearing façade / dead-but-tested

- `crates/cli-common/src/outcome.rs:124` — `Outcome::twin` only called by its own test; harness
  has `Dry::kept_by` copy (`cli/tests/common/xref.rs`).
- `crates/core/src/types.rs:98` — `KeyType::is_hash_bound_hmac`, only caller a test.
- `crates/ykcs11/src/lib.rs:69,95,130` — `placement()` → `check_create`; `keeps_destroyed_keys`.
- `crates/camigrate/src/landing.rs:340,498` — `source_target` → `realised_target(.., "object")`.

### 4/5 — Paranoia / change-detector / mirror tests

- `crates/core/src/id.rs:118,196-222,1221` — `DEPRECATED: [Scheme; 0]`, emptiness test,
  `#[cfg(test)]` thread-local hook in production code.
- `crates/camigrate/tests/rules.rs:50,53` — non-empty asserts on `&'static` literals.
- `crates/caprobe/tests/supports.rs:92` — `!help.contains("unpatched")`.
- `crates/cli/tests/offline.rs:89-111` — stderr pinned line by line.
- `crates/kmsp11/src/lib.rs:473` — row counts 28/21/5 pinned.
- `crates/core/tests/checks.rs` — `modules == 6`, `checked > 30`.
- `crates/cli-common/tests/provider_contract.rs:851` — trait method order from source text.
- `crates/pkcs11/src/token/login.rs:294` — expectation mirrors `read_write`'s match.
- `crates/tpm2-pkcs11/src/lib.rs:119` — oracle copies the slice patterns under test.
- `crates/pkcs11/tests/library.rs:44` — `said.contains("1 passed")`.

### 10 — Disposable / duplicated helpers

- Five recursive `.rs` walkers: `cli/tests/liar_lint.rs:97`, `harness.rs:16`, `rules.rs:312`,
  `common/surface.rs:68`, `caprobe/src/probe/checked.rs:55`.
- `crates/cli-common/src/lib.rs:49,68` — `activate` closure, `embedded_count()`.
- `crates/camigrate/src/transport.rs:119` — `msg_of` ≈ `trust::reason`.

### 1 — MacGyver

- `crates/core/src/reconcile.rs:75-130` — `Notes` = message buffer + stderr mode + lock-written
  exit state.

### 7/8 — Naming

- `km`/`km_alone` (~219 test call sites) for running the binary; "liars" for the fault matrix;
  `landing.rs` holds rule checks; `Outcome::twin`.

### Process-history residue

- ~90 comments narrating history ("once", "used to", "Before the fix"), e.g. `landing.rs:1`,
  `tokens.rs:493`, `plan.rs:151`, `outcome.rs:2`, `exit_codes.rs:2`, `error.rs:261`.
- `(R9)` in 16 `#[allow]` reasons, defined only in `docs/archive/REFACTOR-2026-11-12.md`. (P6)
- `crates/profile/src/profile.rs:468` user-facing "(T2, profiles/LEDGER.toml)", asserted at :810.
  (P6)

## Plan for the remaining findings

Ordered by dependency. Every step that touches a hardware or cloud path (core, pkcs11, the
provider crates, caprobe, profile, camigrate's token code) needs an `[artifact.acknowledged]`
renewal in profiles/LEDGER.toml (`nix develop -c python3 -I nix/ledger.py .` prints the hashes)
or a re-probe. Each step: clippy `-D warnings`, the crate's tests, and `nix build
.#checks-crane-only` before merging.

Already resolved as a side effect: `KeyType::is_hash_bound_hmac` (pattern 3) now has a real caller
in kmsp11 (P3); `Outcome::twin` (pattern 3) was deleted by P2.

Left open by the first six:

- P1 kept two `unreachable!`s that guard invariants the type cannot hold: camigrate lib.rs export
  ("ready implies the method travels in a bundle", enforced by `limit_bundle_plans`) and
  file_verbs.rs ("the verdict returns one plan"). Closing them means `verdict` and the `limit_*`
  passes return proof types; fold into D1.
- P2's `Realisation` still serializes through `serde_json::Value`, because the printed rows sort
  their keys (serde_json without `preserve_order`) and `Resolved` declares its fields in another
  order. Typing it fully means either sorting `Resolved`'s field declarations or accepting a
  one-time change of the row key order (a format change: docs/CAKEYS.md, golden rows). Decide
  with the owner; see E3.
- P4's lexer makes E1 cheaper: a single token-based lint can replace the substring tests.
- docs/DEVELOPMENT.md says "900 tests"; the count is 905 (already so at 24ff6a5).

### Phase A — type the configuration (core)

1. **A1 Private raw config.** Deserialize into a private `RawConfig`; `Config` is built only by
   `parse_config_with`. Then `Target::new` can fail only with `NotFound`, and the
   `a_spec_of_an_undefined_object_is_refused` test goes. Unblocks A2.
2. **A2 Parsed objects.** Keep the parsed `ObjectKind` in `Config.objects`; `Object::new`
   becomes infallible; drop `Deref<Target = ObjectCfg>` and the `mod.rs:239` discarded parse.
3. **A3 `Sri` newtype and scheme keys.** `ids: BTreeMap<SchemeKey, Sri>`, where `SchemeKey` is
   known-or-`Other(String)` (unknown schemes must round-trip, reconcile.rs:558). Removes the
   `is_sri` calls in lock.rs and the `Scheme::from_name` re-parses in reconcile.rs.
4. **A4 `CkaId` and `Locator`.** `CkaId(Vec<u8>)` with hex serde; `Locator` as
   `Label | Id | Both`. Removes the decode-again sites in config/check.rs and the dead "not hex"
   branch in pkcs11/src/token/uri.rs:200.
5. **A5 Deprecation machinery.** Remove `Scheme::DEPRECATED: [Scheme; 0]`, its emptiness test and
   the `#[cfg(test)]` thread-local hook, or replace the hook with a deprecation set passed in.
   Decide with the owner: the branches are written ahead of a real deprecation.
6. **A6 `Notes`.** Move `lock_written` out of the message sink into the run's outcome
   (reconcile.rs:75).

### Phase B — profiles

1. **B1 `[untested]` split.** Deserialize into `capabilities: BTreeMap<Capability, Untested>` and
   `mechanisms: BTreeMap<String, Untested>`; run `untested_problems` in `from_toml` (runtime
   profiles are unchecked today).
2. **B2 Baseline.** Check whether a `--profiles` directory may replace the embedded baseline
   (lib.rs:544). If it may, keep the `Option` but drop the loop over a one-element slice; if not,
   use `baseline: Baseline` and an infallible `baseline()`.
3. **B3 Typed return value on rows.** Record `rv` on `Row` instead of scanning `evidence` text
   (names/src/lib.rs:381); keep the scan only for legacy rows. This changes the profile format, so
   it needs regenerated software profiles and the ledger.
4. **B4 `GenerateRow` sets.** `BTreeSet` for `can`/`cannot`/`*_bits`/`*_bytes` once B3's format work
   is open; check emit order and secrets.rs/extras.rs, which read `can_bytes` in order.

### Phase C — pkcs11 and providers

1. **C1** `measure.rs`: return `BTreeMap<String, MechanismInfo>`; inline `mechanism_info`.
2. **C2** Structs for `possession::Derived`, `token::Library`, and an enum for gate.rs's
   `Result<Result<Stack, String>>`.
3. **C3** rv.rs: compare device-failure return values numerically through `p11_names`, not by
   `Debug` text.
4. **C4** ykcs11: fold `check_create` into `placement`; `piv_slot(u8)`.
5. **C5** p11-fault: one-action-per-rule in the type; `Hook`/`Reads` enums generated by the
   `forward.rs` macro; trace lines as a `Serialize` struct.
6. **C6** Tests: login.rs literal 4×2 expectation table; tpm2 `ec_point_fix` oracle via a DER
   parser.

### Phase D — camigrate (after P1)

1. **D1** `Dest`: compute target and `To` in one match; a `CheckedTransport` type replaces the
   `debug_assert`; clap `ExportArgs` for `export_verb`; `get_or_insert_with` for `sealing`.
2. **D2** Merge `source_target`/`realised_target`; `msg_of` → `trust::reason`; `PrivateKey`
   struct.
3. **D3** Rename `landing.rs` to say what it holds (rule checks).

### Phase E — tests and tooling (after P2 and P4)

1. **E1** Replace the Rust-source substring tests (harness.rs, liar_lint.rs, rules.rs,
   checked.rs, core/tests/checks.rs, lock_mbt.rs, fuzzing_surface.rs, exit_codes.rs,
   provider_contract.rs k7, camigrate/tests/rules.rs) with visibility, clippy
   `disallowed_methods`/`disallowed_types`, or one lint on the shared lexer from P4. One
   `rust_sources(dir)` walker for whatever remains.
2. **E2** liars.rs tables via `#[derive(Deserialize)] #[serde(deny_unknown_fields)]`.
3. **E3** Read rows back as typed `Outcome` (reference/rows.rs, xref.rs `Dry::of`), using P2's
   `Outcome<DryPlan>`; type `Realisation` fully once the row key order is settled (see above).
4. **E4** TOML edits in tests through `toml::Table` (dry_run.rs:1046,2306, camigrate liars.rs);
   template_hook.rs asserts on the parsed `Profile`.
5. **E5** Delete paranoia/change-detector asserts: camigrate rules.rs:50,53; caprobe
   supports.rs:92; offline.rs stderr pin (keep exit code, stdout, lock); checks.rs counts;
   library.rs `"1 passed"`; pop.rs:373 error slicing.
6. **E6** Tooling: mutants-baseline.py TOML rewrite (tomlkit or line edits without regex
   clean-up passes); claims.py check names from a Nix-written JSON; `cargo metadata | jq` in
   local-tests.sh; demo.sh lock read via `fromTOML`.

### Phase F — residue

1. **F1** History-narration comment sweep (~90 sites; `rg -n '\b(once|used to|Before the fix|Before,)\b'
   crates`), in the style of 24ff6a5.
2. **F2** cli `refused()` taking a non-empty type (cli/src/lib.rs:640,704).
3. **F3** Renames with the owner's agreement only (wide churn): `km` → `run`, "liars" →
   fault matrix.
4. **F4** Small helpers: `activate`/`embedded_count` (cli-common), `pem_certs` boundary scan
   (chain.rs:277), resolution.rs:638 kind via the enum, notes-map magic keys.
