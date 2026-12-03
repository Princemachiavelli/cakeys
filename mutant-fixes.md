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

- **Baseline seeded, gate enforcing.** Sweep run 46987167632 (on aab2143) passed every shard on
  2026-12-03: 4329 examined, 3007 caught, 513 missed, 51 timeouts, 758 unviable. Its
  `mutants-baseline-seeded` is now `nix/mutants-baseline.toml`, with `enforce = true` and
  `max = 513`: the 3 reviewed entries and 510 seeded ones (`reviewed = false`). The gate passes
  over the run's 40 reports. Survivors by tier: unit 312 (the whole tree, not PR #9's diff
  alone), tokens 214. Token shards took 2.3 to 5.3 hours, the slowest 37 minutes inside the
  355-minute limit: if the token suites grow, raise the 32 in `set -- 4 4 32`.

## Next

1. Merge PR #10 before other Rust changes reach main: the seed lists the survivors of aab2143.
2. Triage the 510 seeded entries (`gh run download 46987167632 -n mutants-missed`, kept 90
   days): a test seen failing on the mutant, or a reviewed why; lower `max` as entries go. The
   most: tpm2-pkcs11 `attest/esys.rs` 52, profile `capability.rs` 39, caprobe `probe/moves.rs`
   31, tpm2-pkcs11 `attest/vendor.rs` 29, `attest/credential.rs` 22, caprobe `probe/secrets.rs`
   22 and `probe/bound.rs` 22. The caprobe probes: a test that reads a probe's answer for a
   token whose answer is known would catch most of them.

## Not done here
- magic-nix-cache hit GitHub's cache rate limit on 2026-12-02 (HTTP 418), so builds ran from
  source. Nothing was changed for it.
- Optional: make `mutants / unit` a required status check for `main`
  (docs/DEVELOPMENT.md, "Seeding the baseline", step 4).
