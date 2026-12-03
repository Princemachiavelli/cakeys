# nixpkgs PR fact sheet: kani

<!--
DRAFT NOTE (delete before posting): nixpkgs CONTRIBUTING.md "Use of LLM output in prose" says PR
descriptions must not contain LLM output, and PR summaries must disclose automation separately
from commits. The text below was drafted by Claude. Treat it as a fact sheet: rewrite the
summary in your own words, keep or adjust the disclosure line, and tick only boxes you have
verified yourself. The commit carries `Assisted-by: Claude Code (Claude Opus 5.5)`.
-->

Title: kani: init at 0.68.0

Opened as draft NixOS/nixpkgs#596902 (branch `kani-init`), with nixpkgs' blank template as the
body. It was retitled on 2026-12-03 to "kani: init at 0.68.0-unstable-2026-10-12". It has three
commits; squash them before marking it ready.

**Update 2026-12-03, the rustc 1.100 pin.** nixpkgs staging moves to rustc 1.100 and drops 1.99.
Kani 0.68.0 fails on 1.100.0 with 31 rustc-internal errors. Kani commits were built on 1.100.0:

| Kani | nightly | errors |
|---|---|---|
| main `02261a06` | 2026-11-23 | 70 |
| `faffcee3b` | 2026-11-12 | 46 |
| `0aac16ef6` | 2026-10-23 | 7 |
| `8fe038913` | 2026-10-12 | 5 |
| `a52785a9c` | 2026-09-25 | 2 |

rustc 1.100 branched on 2026-09-26, between Kani's 09-25 pin and its next bump `08c1e7ca1`. The
package therefore pins `a52785a9c` as `0.68.0-unstable-2026-10-12`. It applies that bump's
`resolve.rs` hunk through `fetchpatch` with `includes`, which adapts Kani to rust-lang/rust#161349,
the HIR `use` tree that shipped in 1.100. It builds with `rustPackages_1_100`, which is present on
master (1.100.0) and on staging (1.100.1).

On 1.100.0 the version check and `passthru.tests.proofs` pass ("2 successfully verified
harnesses, 1 failures, 3 total"). Not re-run on the pin: the 153-test sample against the
reference nightly build. The summary below still describes 0.68.0 on 1.99, so revise the rustc
paragraph and the test sentence before retyping it.

Draft summary to retype (LLM-written; do not paste as-is):

> Kani is a bit-precise model checker for Rust, backed by CBMC: https://github.com/model-checking/kani
>
> This builds Kani from source against nixpkgs' stable rustc. kani-compiler is a rustc driver, so
> the build sets `RUSTC_BOOTSTRAP=1`, as Kani's own cargo config does. Kani 0.68.0 pins a nightly
> from six days after rustc 1.99 branched, and it builds against 1.99.1 without patches. Because
> it uses rustc internals, it has to move in lockstep with nixpkgs' rustc, so there is no
> `updateScript`.
>
> The standard library that Kani rebuilds with `-Z build-std` comes from `rustPlatform.rustLibSrc`
> and `rustVendorSrc`, so there is no IFD and nothing is downloaded at run time. The install
> layout matches Kani's release bundle, and `kani`/`cargo-kani` wrap the driver with the
> toolchain, CBMC and Kissat on PATH.
>
> #465718 also packages Kani, but it downloads the release bundle on first run, which its review
> asked to replace with a source build. This PR is that source build.
>
> `passthru.tests.proofs` runs `cargo kani` on three harnesses (two must verify, one must fail).
> I also ran a sample of 153 of Kani's own tests against this build and a build on Kani's pinned
> nightly: every exit status matched.
>
> Only x86_64-linux is built and tested. The closure is about 2.7 GiB.
>
> AI disclosure: the package was written with Claude Code (Claude Opus 5.5), as the commit's
> `Assisted-by` trailer says. I reviewed and tested it.

Kani is a bit-precise model checker for Rust, backed by CBMC: <https://github.com/model-checking/kani>

Facts for the summary:

- Built from source against nixpkgs' stable rustc 1.99.1, no nightly toolchain. kani-compiler is a
  rustc driver (`rustc_private`), so the build uses `RUSTC_BOOTSTRAP=1` (as clippy and
  cuda-oxide do). Kani's own `.cargo/config.toml` already sets `RUSTC_BOOTSTRAP = "1"`.
- Kani 0.68.0 pins nightly-2026-08-21 (1.100.0-nightly, 8925ea358). rustc 1.99 branched from
  master on 2026-08-15 (merge base 0844f35a), six days earlier. kani-compiler 0.68.0 compiles
  against 1.99.1 without source patches.
- Kani rebuilds std with `-Z build-std`. Std's sources come from `rustPlatform.rustLibSrc` and its
  dependencies from `rustPlatform.rustVendorSrc`, joined into the cargo vendor dir as
  vodozemac-wasm does, so there is no IFD.
- One `substituteInPlace` in Kani's build tool: it adds `--sysroot` to the host rustflags of the
  sysroot build. Without it, cargo looks for the library sources in rustc.unwrapped, which does
  not have them.
- Version coupling: kani-compiler uses rustc's internal APIs, so it must be bumped in lockstep
  with nixpkgs' rustc. A rustc bump (1.100) may break this package. 0.68.0 is the latest Kani
  release, and 0.67.0 pins nightly-2025-11-21. Kani main currently pins nightly-2026-11-23, so
  until a new release ships, no Kani release targets a later rustc than 0.68.0 does. No
  `updateScript`, because nix-update would not respect this coupling.
- Runtime layout matches Kani's release bundle (`libexec/kani-<v>/{bin,lib,playback,no_core,
  library,toolchain}`). `bin/kani` and `bin/cargo-kani` wrap kani-driver with the toolchain,
  CBMC, Kissat and the C compiler on PATH.
- CBMC 6.11.0 is what Kani 0.68.0 pins. Kani pins Kissat 4.0.1 and nixpkgs has 4.0.4. Kissat is
  only used with `--solver kissat`.
- Not included: kani-cov, cbmc-viewer (`--visualize`), and the LLBC/Aeneas backend (the `llbc`
  feature is off; the charon submodule is fetched only because cargo reads its manifest).
- x86_64-linux only: that is the only platform built and tested. Upstream also supports
  aarch64-linux and darwin.
- Closure size is about 2.7 GiB (rustc, LLVM, gcc, CBMC).

## Things done

- [ ] Fits [CONTRIBUTING.md], [pkgs/README.md], [maintainers/README.md] and other READMEs.
- [ ] Follows the [automation/AI policy].
- Built on platform:
  - [x] x86_64-linux
  - [ ] aarch64-linux
  - [ ] aarch64-darwin
- Tested, as applicable:
  - [x] Basic functionality of all binary files, usually in `./result/bin/`.
  - [ ] Ran `nixpkgs-review` on this PR. See [nixpkgs-review usage].
  - [x] [Package tests] at `passthru.tests`.
  - [ ] [NixOS tests] in [nixos/tests].
  - [ ] Tests in [lib/tests] or [pkgs/test] for functions and "core" functionality.
- [Nixpkgs Release Notes]
  - [ ] Package update: when the change is major or breaking.
- [NixOS Release Notes]
  - [ ] Module addition: when adding a new NixOS module.
  - [ ] Module update: when the change is significant.

Testing done (facts):

- `nix-build -A kani -A kani.passthru.tests.proofs` on upstream/master 35fb3ea7289d (rustc
  1.99.1). versionCheckHook passes (`Kani Rust Verifier 0.68.0`, `CBMC 6.11.0`).
- `passthru.tests.proofs` runs `cargo kani` on a small crate with three harnesses: an arithmetic
  property and a `Vec` push/pop with symbolic length (both must verify), and an
  `Option::unwrap` on overflowing `checked_add` (must fail). Result: "2 successfully verified
  harnesses, 1 failures, 3 total".
- A deterministic sample (every 4th file) of 153 of the 610 non-fixme files in Kani 0.68.0's
  `tests/kani`, run with `kani <file>` and the file's `kani-flags` with this build and with a
  reference build of the same Kani on its pinned nightly-2026-08-21: every exit status matched.
  127 verified, 18 `kani-verify-fail` tests exited 1 (17 confirmed as `VERIFICATION:- FAILED`),
  and 8 failed identically in both for runner reasons: the runner copied single files, so
  sibling helper files and the edition flag were missing. The verification lines (harness
  results, `Complete -` summaries, failed checks, unsupported constructs) matched in 152 of
  153 logs. The exception is `LayoutRandomization/should_fail.rs` (53 vs 50 of 210 checks
  failed), which randomizes struct layout on each run.
- For the `passthru.tests` crate, the stable and nightly builds produced the same set of 392
  property checks and the same unsupported-construct warnings.
- `ldd` on kani-compiler resolves librustc_driver from the toolchain and libLLVM from
  `rustc.llvm`.

Disclosure: drafted with Claude Code (Claude Opus 5.5). <!-- adjust -->

[CONTRIBUTING.md]: https://github.com/NixOS/nixpkgs/blob/master/CONTRIBUTING.md
[automation/AI policy]: https://github.com/NixOS/nixpkgs/blob/master/CONTRIBUTING.md#automationai-policy
[lib/tests]: https://github.com/NixOS/nixpkgs/blob/master/lib/tests
[maintainers/README.md]: https://github.com/NixOS/nixpkgs/blob/master/maintainers/README.md
[nixos/tests]: https://github.com/NixOS/nixpkgs/blob/master/nixos/tests
[pkgs/README.md]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/README.md
[pkgs/test]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/test
[Package tests]: https://github.com/NixOS/nixpkgs/blob/master/pkgs/README.md#package-tests
[NixOS tests]: https://nixos.org/manual/nixos/unstable/index.html#sec-nixos-tests
[nixpkgs-review usage]: https://github.com/Mic92/nixpkgs-review#usage
[Nixpkgs Release Notes]: https://github.com/NixOS/nixpkgs/blob/master/doc/release-notes
[NixOS Release Notes]: https://github.com/NixOS/nixpkgs/blob/master/nixos/doc/manual/release-notes
