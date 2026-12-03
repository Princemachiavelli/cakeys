# kani: init at 0.68.0-unstable-2026-10-12

This adds Kani, the Rust model checker, built from source.

Kani is tightly coupled to nightly Rust compiler internals, so it normally needs the exact
nightly it pins. Instead, I bisected Kani's history for the revision whose toolchain is closest
to the rustc in nixpkgs, and patched the remaining breakage so it builds with stable rustc. When
rustc is updated, the revision needs to be picked the same way.

Tested on x86_64-linux: the package builds and its tests pass.
