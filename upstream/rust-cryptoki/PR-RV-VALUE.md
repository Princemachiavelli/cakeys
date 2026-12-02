# Draft PR for parallaxsecond/rust-cryptoki: `RvError` back to its `CK_RV`, and its name

Status: **filed as a draft, parallaxsecond/rust-cryptoki#380** (branch
`Princemachiavelli:jhoffer/Add-RvError-to-CK_RV`): one commit, e0b72ec (2026-11-17, the
two-match first version and the table with the ten 3.x variants squashed), which is this patch,
rustfmt- and clippy-clean, on main as of 2e4ff5d (`rv.rs` and `rv_error.rs` as in 0.12.1). The
title and body below are the PR's, the commit message without its trailers.

- Worth landing upstream for its own sake: a caller that gets an `RvError` cannot recover the
  `CK_RV` value or the `CKR_*` name from cryptoki today, and the ten 3.x return values arrive as
  `UnknownErrorCode`. cakeys works around the first in its own code (review 2026-11-23 B-6:
  `cakeys_pkcs11::token`'s `rv_value` and `rv_name` read `p11-names`' table, in every build), so
  it no longer needs the patch itself. `nix/package-common.nix` still lists this file among the
  cryptoki patches, and `scripts/local-tests.sh` applies it from there. The patch line can go when
  nothing else wants the binding patched for it.
- Next: rebase onto main (for #388's CI fixes) and mark it ready for review.
- The patch: `0003-Add-RvError-to-CK_RV-and-its-name.patch`, against 0.12.1's
  `cryptoki/src/error/rv.rs` and `rv_error.rs`, paths relative to the crate as 0002's are. It
  turns upstream's one list (the `From<CK_RV> for Rv` match) into a `macro_rules!` table,
  `Variant => CKR_CONSTANT`, that generates that match, its inverse and `name` (`stringify!` of
  the constant): one list, so the three cannot disagree, and `rv.rs` grows by about 50 lines
  rather than two more 100-arm matches. The generated inverse match is exhaustive, so a new
  variant fails to compile until it has a row. `round_trip` passes against 0.12.1 (the crate's
  own unit tests, run without its dev-dependencies).
- It also adds the ten return values cryptoki-sys 0.5 defines but `RvError` had no variant for,
  all PKCS#11 3.x: `CKR_AEAD_DECRYPT_FAILED` (0x42) and `CKR_TOKEN_RESOURCE_EXCEEDED` through
  `CKR_PARAMETER_SET_NOT_SUPPORTED` (0x201–0x209). Until now they arrived as `UnknownErrorCode`.
  Their doc and `Display` text is the constant's name, as for `NewPinMode` and `NextOtp`,
  except `OperationCancelFailed`, which quotes PKCS#11 3.1 §5.1.6; 3.1 describes none of the
  others in §5.1 (v3.2's text not checked).
- A new variant of a public enum without `#[non_exhaustive]` is a breaking change in principle:
  a `match` naming every variant and no `_` stops compiling. In practice `RvError` has some
  ninety variants and its users match a few and fall through, so we expect no one to notice;
  the PR says so, and a 0.x minor release may break anyway. The one quiet change: a caller
  testing `UnknownErrorCode(0x208)` now gets `TokenNotInitialized`.
- Why not derive the name from the variant (`GeneralError` -> `CKR_GENERAL_ERROR`, what
  `derived_name` in cakeys does without the patch): it holds for every variant today
  (`names_agree`), but it gives an allocated `String`, holds only while every
  variant is named after its constant, and cannot give the value back; the table gives all three
  from the constant itself.

---

**Title:** Convert `RvError` back to `CK_RV`, name it, and add the 3.x return values

**Body:**

`Rv` converts from a `CK_RV` but not back, so a caller that wants a failed call's return value
or its `CKR_*` name has only `Debug` and `Display`.

The `From<CK_RV> for Rv` match becomes a `macro_rules!` table (`RvError` variant => `CKR_*`
constant) that also generates:

- `impl From<RvError> for CK_RV` and `impl From<Rv> for CK_RV`, the inverse;
  `VendorDefined` and `UnknownErrorCode` give back the value they carry.
- `RvError::name()`, the constant's name, `None` for a vendor-defined or unknown value.

One list, so the three cannot disagree, and the generated inverse match is exhaustive.

It also adds `RvError` variants for the ten return values `cryptoki-sys` defines but `RvError`
lacked, all PKCS#11 3.x: `CKR_AEAD_DECRYPT_FAILED` and `CKR_TOKEN_RESOURCE_EXCEEDED` through
`CKR_PARAMETER_SET_NOT_SUPPORTED`, which used to convert to `UnknownErrorCode`.

The test `round_trip` converts every value below 0x1000 and two vendor-defined ones to `Rv` and
back, and checks that exactly the named variants have a name.
