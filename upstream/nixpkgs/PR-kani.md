# nixpkgs PR fact sheet: kani

<!--
DRAFT NOTE (delete before posting): nixpkgs CONTRIBUTING.md "Use of LLM output in prose" bans
LLM output in PR descriptions and in commit-message bodies (after the first line). Everything
below was drafted by Claude. Treat it as a fact sheet: write the summary and any commit body in
your own words, keep or adjust the disclosure line, and tick only the boxes you have verified
yourself. The commit carries `Assisted-by: Claude Code (Claude Opus 5.5)`.
-->

**PR:** draft NixOS/nixpkgs#596902, title "kani: init at 0.68.0-unstable-2026-10-12". The body is
nixpkgs' blank template; the owner writes the description.

**Branch:** `kani-init` on Princemachiavelli/nixpkgs. It is one commit, `25073f26f46e`, on
master `35fb3ea7289d`, squashed and force-pushed on 2026-12-03. The commit has the subject and
the `Assisted-by` trailer only.

**Commit body.** It is deliberately empty, because of the policy above. A body to retype in your
own words (`git commit --amend`, then `git push --force-with-lease`) could say:

> Kani's compiler links rustc's unstable internals, so it only builds with the rustc its pinned
> nightly corresponds to. This pins the last Kani commit before its toolchain moved past the rustc
> 1.100 branch point, backports the one upstream change it needs for 1.100, and builds it with
> stable rustc 1.100 and RUSTC_BOOTSTRAP. Pick the next rev the same way when rustc moves.

## Why a pinned commit instead of release 0.68.0

nixpkgs staging moves to rustc 1.100 and drops 1.99. Kani 0.68.0 pins nightly-2026-08-21 and
builds on 1.99.1, but fails on 1.100.0 with 31 rustc-internal errors. No Kani release or commit
builds unchanged on 1.100.0. Each one below was built against `rustPackages_1_100`:

| Kani | nightly | errors on 1.100.0 |
|---|---|---|
| main `02261a06` | 2026-11-23 | 70 (too new) |
| `faffcee3b` | 2026-11-12 | 46 (too new) |
| `0aac16ef6` | 2026-10-23 | 7 (too new) |
| `8fe038913` | 2026-10-12 | 5 (too new) |
| `a52785a9c` | 2026-09-25 | 2 (too old: `hir::ItemKind::Use`) |
| 0.68.0 | 2026-08-21 | 31 |

rustc 1.100 branched from master on 2026-09-26 (merge base `fd9869585`). That falls between
Kani's 09-25 pin (`a52785a9c`, the last commit before the bump) and its next toolchain bump,
`08c1e7ca1` (to nightly-2026-10-11). The package pins `a52785a9c` as
`0.68.0-unstable-2026-10-12`.

It applies one hunk of `08c1e7ca1` through `fetchpatch` with `includes`:
`kani-compiler/src/kani_middle/resolve.rs`. That hunk adapts Kani to rust-lang/rust#161349, which
keeps `use a::{b, c}` as one HIR item, and that change shipped in 1.100.

`RUSTC_BOOTSTRAP=1` does not widen the window. It only enables feature gates. kani-compiler's
errors come from rustc-internal APIs that a given compiler either has or lacks.

## Draft summary to retype (LLM-written; do not paste as-is)

> Kani is a bit-precise model checker for Rust, backed by CBMC: https://github.com/model-checking/kani
>
> This builds Kani from source with nixpkgs' stable rustc 1.100 and `RUSTC_BOOTSTRAP=1`.
> kani-compiler is a rustc driver: it links rustc's internal crates, which have no stable API, so it
> builds only against a rustc close to the nightly Kani pins. No Kani release or commit builds on
> 1.100 as is. This pins the last commit before Kani's toolchain passed the 1.100 branch point
> (nightly-2026-09-25), and backports the one upstream change it needs for 1.100 (the `resolve.rs`
> part of Kani's next toolchain bump). Kani and rustc must be updated together, so there is no
> `updateScript`, and the package names `rustPackages_1_100` explicitly.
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
>
> Only x86_64-linux is built and tested. The closure is about 2.7 GiB.
>
> AI disclosure: the package was written with Claude Code (Claude Opus 5.5), as the commit's
> `Assisted-by` trailer says. I reviewed and tested it.

## Facts for the summary

- Built from source against nixpkgs' `rustPackages_1_100` (1.100.0 on master; staging's default
  is 1.100.1), with no nightly toolchain. kani-compiler is a rustc driver (`rustc_private`), so the
  build uses `RUSTC_BOOTSTRAP=1`, as clippy and cuda-oxide do. Kani's own `.cargo/config.toml`
  already sets `RUSTC_BOOTSTRAP = "1"`.
- The package takes `rustPackages_1_100` explicitly instead of the default `rustc`. It builds on
  master, where the default is still 1.99, and on staging. It also fails at eval, rather than in
  the build, once 1.100 is removed.
- Source: `fetchFromGitHub` at rev `a52785a9c3ca12cbf2512dc651440b627ce8792a` with
  `fetchSubmodules = true`, so the `charon` submodule always matches the rev. Only the `llbc`
  feature, which is off, uses charon, but cargo reads its manifest. The fetch also pulls the
  unused `firecracker` and `tests/perf/s2n-quic` test submodules (about 55 of the source's 76 MB).
- `kani --version` prints 0.68.0, the Cargo.toml version, so `preVersionCheck` checks for that
  instead of the `-unstable` version.
- Kani rebuilds std with `-Z build-std`. Std's sources come from `rustPlatform.rustLibSrc`, and its
  dependencies from `rustPlatform.rustVendorSrc`, joined into the cargo vendor dir as
  vodozemac-wasm does. There is no IFD.
- There is one `substituteInPlace` in Kani's build tool. It adds `--sysroot` to the host
  rustflags of the sysroot build. Without it, cargo looks for the library sources in
  rustc.unwrapped, which does not have them.
- The runtime layout matches Kani's release bundle
  (`libexec/kani-<v>/{bin,lib,playback,no_core,library,toolchain}`). `bin/kani` and
  `bin/cargo-kani` wrap kani-driver with the toolchain, CBMC, Kissat and the C compiler on PATH.
- CBMC 6.11.0 is what Kani pins. Kani pins Kissat 4.0.1, and nixpkgs has 4.0.4. Kissat is only
  used with `--solver kissat`.
- Not included: kani-cov, cbmc-viewer (`--visualize`) and the LLBC/Aeneas backend.
- x86_64-linux only, because it is the only platform built and tested. Upstream also supports
  aarch64-linux and darwin.
- The closure is about 2.7 GiB (rustc, LLVM, gcc, CBMC).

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

## Testing done (facts)

- The pinned package, run 2026-12-03 with `nix-build -A kani -A kani.passthru.tests.proofs` on
  `kani-init`, master `35fb3ea7289d`, `rustPackages_1_100` = rustc 1.100.0:
  - both wrappers carry `kani-rust-toolchain-1.100.0`;
  - versionCheckHook passes (`Kani Rust Verifier 0.68.0`);
  - `passthru.tests.proofs` gives "2 successfully verified harnesses, 1 failures, 3 total";
  - nixfmt is clean.
- `passthru.tests.proofs` runs `cargo kani` on a small crate with three harnesses. An arithmetic
  property and a `Vec` push/pop with symbolic length must both verify. An `Option::unwrap` on an
  overflowing `checked_add` must fail.
- Not yet done on the pin:
  - a build against staging's exact rustc 1.100.1, which is not in the binary cache yet;
  - `nixpkgs-vet`;
  - the larger sample of Kani's own tests.
- Earlier, for release 0.68.0 on rustc 1.99.1 (superseded by the pin):
  - The sample was 153 of the 610 non-fixme files in `tests/kani` (every 4th file), run with
    this build and with a reference build of Kani on its pinned nightly. Every exit status
    matched.
  - The verification lines matched in 152 of 153 logs. The exception randomizes struct layout
    on each run.
  - For the `passthru.tests` crate, both builds produced the same 392 property checks.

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
