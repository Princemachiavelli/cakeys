# Draft PR for parallaxsecond/rust-cryptoki: keep unnamed `CKA_ALLOWED_MECHANISMS` entries

Status: **held, 2026-12-03, until the open rust-cryptoki PRs (#373, #376, #377, #380) are
reviewed.** Still needed: cakeys applies it as `nix/patches/cryptoki-allowed-mechanisms-unnamed.patch`.
Branch `jhoffer/Keep-unnamed-CKA_ALLOWED_MECHANISMS-entries` of Princemachiavelli/rust-cryptoki (pushed):
one commit, c421b19, on main as of 065d17d (committed 2026-12-02). The title and
body below are the commit message without its trailers.

- Prior art checked 2026-12-02 (`gh pr list` / `gh issue list`, "allowed mechanisms",
  "AllowedMechanisms", "MechanismType unknown", "try_from mechanism", "vendor mechanism"): #364
  (6cc2278, vendor values through `TryFrom`) and #368 (2416870, the attribute decoded as bytes)
  are merged, and neither keeps an unnamed standard value. Nothing open.
- Shape: not a further arm in `TryFrom` as 6cc2278 adds. A catch-all arm would make `TryFrom`
  total, and `get_mechanism_list` would then list the ~375 mechanisms its `filter_map(.ok())`
  now drops. 065d17d (log `error!` -> `debug!`, "it is expected that cryptoki does not support
  all possible mechanisms") and the #364 review ("afraid this would silently allow a lot of
  mechanisms") show upstream wants that refusal kept. So the change is local to the attribute
  decode, through a crate-private `MechanismType::from_raw`, the same name as the local patch.
- Found on the way: 12 mechanisms have a `MechanismType` constant but no `TryFrom` arm
  (`DES_KEY_GEN`, `DES2_KEY_GEN`, `DES_ECB`, `DES_CBC`, `DES_CBC_PAD`, `DES3_CBC`,
  `DES3_CBC_PAD`, `ECDSA_SHA224`, `SHA224`, `SHA224_RSA_PKCS`, `HASH_ML_DSA_SHAKE256`,
  `HASH_SLH_DSA_SHAKE256`), so `get_mechanism_list` drops them too. That would be a separate
  small PR (12 arms), not filed or prepared. **Parked 2026-12-03:** cakeys doesn't need it.
  Revisit after #376/#377 merge, since they edit the same `match`. Before drafting, check
  whether DES was left out on purpose.
- Checks (nixpkgs rustc/cargo, SoftHSM 2.7.0): `cargo fmt --all -- --check`,
  `cargo clippy --all-targets -- -D clippy::all -D clippy::cargo` and
  `RUSTDOCFLAGS=-Dwarnings cargo doc --document-private-items --no-deps` are clean;
  `cargo test -p cryptoki --lib` 17 passed; `cargo test --no-fail-fast` with
  `TEST_PKCS11_MODULE` = nixpkgs SoftHSM: `tests/allowed_mechanisms.rs` 6 passed (new test
  included; it fails without the fix, run on the other branch), everything else passes except two
  tests that fail the same way on both branches (which touch disjoint files), so they are not
  this change: `get_info_test` (asserts cryptoki version major 2 for SoftHSM, this SoftHSM reports
  3) and `aes_gcm_wycheproof` (3 valid vectors fail). Upstream CI installs Ubuntu's
  `libsofthsm2`.

Local equivalent: `nix/patches/cryptoki-allowed-mechanisms-unnamed.patch` (`from_raw` plus
`try_from(raw).unwrap_or(from_raw(raw))`; this PR drops the `try_from`, which gives the same value).
When a release has it, drop that patch and its line in `nix/package-common.nix`, and the
"fourth" sentence of the comment there.

---

**Title:** Keep `CKA_ALLOWED_MECHANISMS` entries cryptoki has no name for

**Body:**

Reading `CKA_ALLOWED_MECHANISMS` converts each entry with `MechanismType::try_from`, which
refuses a value that has no arm in its match, so one such entry fails the read of the whole
attribute with `NotSupported`. Since #364 vendor-defined values pass, but standard ones without
an arm do not: of the 464 mechanism values `cryptoki-sys` defines, 375 standard ones are refused.
363 have no `MechanismType` constant (`CKM_AES_CTS`, `CKM_AES_CMAC_GENERAL`, ...) and 12 have a
constant but no `TryFrom` arm (`CKM_DES3_CBC_PAD`, `CKM_DES_ECB`, `CKM_SHA224`,
`CKM_ECDSA_SHA224`, ...). A token that lists any of them on a key makes the key's
allowed mechanisms unreadable.

The attribute is data the token holds, not a mechanism the caller asks for, so the decode now
keeps every entry as its value through a new crate-private `MechanismType::from_raw`. A
`MechanismType` is only its value, so a named entry decodes as before, and an unnamed one
`Display`s as `unknown <hex>` and converts back to its `CK_MECHANISM_TYPE`. Writing the
attribute is unchanged.

`TryFrom<CK_MECHANISM_TYPE>` itself is left as it is: `get_mechanism_list` relies on it to
leave out the mechanisms cryptoki does not support (065d17d). No public API is added.

The test `unnamed_allowed_mechanisms_are_kept_as_their_values` decodes a raw attribute holding
`CKM_AES_CBC`, `CKM_DES3_CBC_PAD`, `CKM_AES_CTS` and a vendor value and gets all four back.
