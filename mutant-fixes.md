# mutant-fixes: state and remaining steps

Branch `mutant-fixes`, draft PR #10. A working note for this branch; delete it before merging.

## Done (committed on this branch)

- **Unit-tier survivors of the slop merge (PR #9).** The slop PR's gate (run 46798392730) left
  43 survivors and 10 timeouts. Each survivor now has a test in its own package (core, profile,
  kmsp11, camigrate plan/trust, tpm2-pkcs11 esys), or is a reviewed baseline entry.
  `scripts/mutants-diff.sh 590f136^1` then showed 350 examined, 266 caught, 3 missed, 0 timeouts.
  The 3 were then caught or listed.
- **Slop pass over the new tests.** `PartialEq<&str> for Sri` (test-only) removed. No test pins a
  Debug form or a literal name. Three reviewed baseline entries, `max = 3`:
  - Sri's Debug and SchemeKey's Debug: debug form only.
  - `fuzzing::ec_point_fix -> ()`: a fuzz oracle.
- **CI sharding.** The sweep's token tier is in 32 shards: in 16, 10 of the shards ran out of the
  355 minutes (run 45925263162). The weekly run is in 4/4/16 shards: unsharded, its first pass ran
  out of time (run 46403204948).
- **Gate `re` leak.** cargo-mutants 27.1 lets "delete field" mutants past `--re`. A scope now
  writes its `re` to `re.txt`, and `mutants-gate` applies it again.
- **Darwin snapshots.** The snapshots now map macOS's dlopen wording and `.dylib` to the Linux
  text. Main's checks had failed on darwin alone (run 46832575531).
- **A flaky note order.** A token's differing observations list their spec groups in name order,
  not digest order. That order failed a shard's unmutated baseline in sweep run 46854372363,
  which was cancelled.
- **Shards dealt round-robin** (aab2143). Sweep run 46890926532 (on 28a7f77) passed every unit
  and first-pass shard, but its token shards, dealt in cargo-mutants' default slices, took 2.3 to
  over 5.9 hours: shard 8/32 drew `ops/identity.rs`'s survivors and ran out of time, so the run
  could not seed and was cancelled. A second-pass mutant takes about 10 minutes, not 4.

## Running: the sweep that seeds the baseline

- Run 46987167632 (`gh workflow run mutants.yml --ref mutant-fixes -f run=sweep`), on aab2143,
  started 2026-12-02 about 22:45 UTC.
- Stages: `unit` ×4 and `tokens-first` ×4 (about 3.5 hours), then `tokens` ×32 (about 20 run at
  once, so two waves of about 3.5 hours each), then `sweep`.
- Expected end: roughly 09:00–11:00 UTC on 2026-12-03, from run 46890926532's timings.
- Check it:
  `gh run view 46987167632 --json jobs -q '[.jobs[] | "\(.name | split(" ")[0]):\(.status)/\(.conclusion)"] | group_by(.) | map("\(.[0]) x\(length)") | join(", ")'`
- The job `sweep` runs only when every shard succeeded. It uploads `mutants-baseline-seeded` and
  `mutants-missed`.

## When it finishes

1. **Every shard succeeded:**
   1. `gh run download 46987167632 -n mutants-baseline-seeded -D /tmp/seed`, then copy
      `/tmp/seed/mutants-baseline.toml` over `nix/mutants-baseline.toml`. The seed keeps the
      three reviewed entries and sets `max` to the count.
   2. Set `enforce = true`, run `nix fmt -- nix/mutants-baseline.toml`, and check that the gate
      passes over the run's reports. Commit with the run's URL in `Ran:`
      (docs/DEVELOPMENT.md, "Seeding the baseline", step 3).
   3. `gh run download 46987167632 -n mutants-missed`: the survivors by file and function. The
      token tier's survivors are the new information. The 166 first-pass candidates from PR #9
      were never put through the token suites. Triage them as the unit tier was: a test in a
      token suite, or a reviewed entry.
   4. The seed lists the survivors of aab2143. Merge PR #10 before other Rust changes reach main,
      or seed again.
2. **A shard failed on its unmutated baseline** (`cargo test failed in an unmutated tree`): a
   flaky test. Find it in the shard's log, fix it, push, and dispatch the sweep again.
3. **A shard ran out of the 355 minutes:** raise the third number of the `sweep` case in
   `.github/workflows/mutants.yml` (`set -- 4 4 32`) and dispatch again.

A job's log while its run is still going is only on the API:
`curl -L -H "Authorization: Bearer $(gh auth token)" https://api.github.com/repos/Princemachiavelli/cakeys/actions/jobs/<job-id>/logs`.

## Not done here

- The token tier's survivors: complete only when this sweep ends. An early look, from the 20
  token shards of run 46890926532 that finished (`gh run download 46890926532 -p
  'report-tokens-[0-9]*'`, then each scope's `missed.txt`): 142 survivors, plus 9 in shard 8's
  log (identity.rs: two Debug impls, `+=` in `check_identity`, and five `host_commit` arms), so
  likely about 230 in all. By file: caprobe `probe/moves.rs` 22, `probe/bound.rs` 22,
  `probe/extras.rs` 12, `probe/secrets.rs` 11, camigrate `tokens.rs` 10, then 22 files with 1 to
  6 each. The caprobe probes are the bulk: a test that reads a probe's answer for a token
  whose answer is known would catch most of them.
- magic-nix-cache hit GitHub's cache rate limit on 2026-12-02 (HTTP 418), so builds ran from
  source. Nothing was changed for it.
- Optional: make `mutants / unit` a required status check for `main`
  (docs/DEVELOPMENT.md, "Seeding the baseline", step 4).
