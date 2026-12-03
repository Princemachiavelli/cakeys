# nixpkgs PR: kani

Draft NixOS/nixpkgs#596902 ("kani: init at 0.68.0-unstable-2026-10-12", branch `kani-init`,
one commit `25073f26f46e`) builds Kani from source with stable rustc 1.100 and
`RUSTC_BOOTSTRAP=1`; the PR body and any commit body must be written by hand (nixpkgs AI policy).
kani-compiler links rustc's unstable internals, so it builds only against a rustc close to its
pinned nightly, and no Kani release or commit builds on 1.100 as is: main, and the 11-12, 10-23 and
10-12 nightlies are too new (70, 46, 7, 5 errors), while 0.68.0 is too old (31). It therefore pins
`a52785a9c` (nightly-2026-09-25, the last commit before rustc 1.100 branched on 2026-09-26) and
fetches only the `resolve.rs` hunk of Kani's next toolchain bump `08c1e7ca1`, which adapts to the
HIR `use` tree in 1.100 (rust-lang/rust#161349). It takes `rustPackages_1_100` explicitly, which
exists on master and staging, and on each rustc bump the rev must be picked the same way (no
`updateScript`). The source is fetched with submodules, so `charon` always matches the rev. On
rustc 1.100.0 the version check and `passthru.tests.proofs` pass ("2 successfully verified
harnesses, 1 failures, 3 total"), x86_64-linux only. Not yet done: staging's exact rustc 1.100.1,
`nixpkgs-vet`, and a sample of Kani's own tests on the pin. #465718 also packages Kani, but by
downloading the release bundle, which its review asked to replace with a source build like this.
