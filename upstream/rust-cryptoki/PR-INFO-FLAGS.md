# Draft PR for parallaxsecond/rust-cryptoki: tolerate nonzero reserved `CK_INFO.flags`

Status: **not filing (2026-12-03): no known module needs it.** On 2026-12-03 `C_GetInfo`
returned `flags = 0` for every module that could be run here: SoftHSM 2.7.0, kryoptic 1.5.4,
OpenSC 0.27.1 (both libraries), ykcs11 2.7.3, tpm2-pkcs11 1.10.1, p11-kit-proxy and -trust 0.26.5,
NSS softokn and its test module 3.125, yubihsm_pkcs11 2.8.0 and Belgian eID 5.1.31.

The modules that can't run without live services are kmsp11, AWS CloudHSM and opencryptoki.
cakeys' live CloudHSM and Cloud KMS profiles were probed at `e15d86c` with the unpatched crate,
which reads `C_GetInfo`, and they succeeded. kmsp11's own `NewCkInfo()` sets 0.

No report anywhere names a module that sets these flags. The cakeys patch
`nix/patches/cryptoki-nonzero-info-flags.patch` (dc3c9c4) has no known consumer either.

Earlier status: draft, not filed. Branch `jhoffer/Accept-nonzero-reserved-CK_INFO-flags` of Princemachiavelli/rust-cryptoki (pushed):
one commit, 9fc9bf6, on main as of 065d17d (2026-11-18). The title and
body below are the commit message without its trailers.

- Prior art checked 2026-12-02 (`gh pr list` / `gh issue list`, "CK_INFO", "info flags",
  "flags InvalidValue", "get_library_info"): none. The check dates from 0f3e633 ("Refactor
  general Info struct", 2021-12), unchanged since. Main's `info.rs`
  still refuses nonzero flags.
- Which module: not recorded. cakeys' dc3c9c4 added the patch with "Tolerate nonzero CK_INFO
  flags reported by vendor modules", and `nix/package-common.nix` says "some HSM modules"; no
  doc, test or profile names one. ykcs11 and tpm2-pkcs11 set `flags = 0` in their sources. So
  the PR argues from the spec and from the crate's own consistency, and names no module. If the
  module is known, one sentence naming it would strengthen the PR.
- Spec wording: PKCS#11 v3.1 §3.1 (OASIS HTML spec, `CK_INFO`): "bit flags reserved for future
  versions. MUST be zero for this version"; the 3.2 header `pkcs11t.h` comments the field
  "must be zero".
- Kept minimal: the flags value is not stored or exposed. An `Info::flags() -> CK_FLAGS`
  accessor (raw, since no flag is defined) could be added if a reviewer wants it.
- Checks (nixpkgs rustc/cargo, SoftHSM 2.7.0): `cargo fmt --all -- --check`,
  `cargo clippy --all-targets -- -D clippy::all -D clippy::cargo` and
  `RUSTDOCFLAGS=-Dwarnings cargo doc --document-private-items --no-deps` are clean;
  `cargo test -p cryptoki --lib` 18 passed (new `context::info::test::reserved_flags_are_ignored`
  included); `cargo test --no-fail-fast` against SoftHSM: everything passes except two tests
  that fail the same way on both branches (which touch disjoint files), so they are not this
  change: `get_info_test` (asserts cryptoki version major 2 for SoftHSM, this SoftHSM reports 3)
  and `aes_gcm_wycheproof` (3 valid vectors fail).

Local equivalent: `nix/patches/cryptoki-nonzero-info-flags.patch`. When a release has it, drop
that patch, its line in `nix/package-common.nix` and the "sixth" sentence of the comment there.

---

**Title:** Accept a `CK_INFO` whose reserved flags are set

**Body:**

`Info::try_from(CK_INFO)` returns `InvalidValue` when `flags` is not zero, so
`Pkcs11::get_library_info` fails for a module that sets any of them, and the caller gets
neither the module's name nor the PKCS#11 version it implements.

PKCS#11 (v3.1 §3.1, `CK_INFO`) describes `flags` as "bit flags reserved for future versions.
MUST be zero for this version". That binds the module, not the reader. A reader that refuses
the structure turns one wrong field into a failed call, and refuses a module implementing a
later version that gives the flags a meaning, the case the reservation is for. The rest of the
structure is still well formed.

The other info structures already read flags leniently: `SlotInfo`, `TokenInfo`, `SessionInfo`
and `MechanismInfo` take theirs with `from_bits_truncate` and drop the bits they do not know.
`Info` now ignores its reserved flags in the same way. `TryFrom` is kept, so the signature does
not change.

The unit test `reserved_flags_are_ignored` converts a `CK_INFO` with `flags = 0x1`.
