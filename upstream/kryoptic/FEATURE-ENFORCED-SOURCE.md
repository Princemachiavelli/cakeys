# kryoptic: SO-gated CKA_TRUSTED and CKM_RSA_AES_KEY_WRAP, so a trusted RSA KEK can wrap keys out

**Status: reviewed 2026-12-03; waiting for latchset/kryoptic#623 to merge.** After it merges,
rebase onto main and ask again before opening as a draft. Implemented on the fork 2026-12-02. The branch
`jhoffer/enforced-source` on Princemachiavelli/kryoptic holds two commits on top of the gate-bug
fix ([ISSUE-TRUSTED-VIA-GENERATE.md](ISSUE-TRUSTED-VIA-GENERATE.md), branch
`jhoffer/trusted-via-generate`, commit `a28d6c3`):

- `d4ee07d` rsa_aes: implement CKM_RSA_AES_KEY_WRAP
- `3b128f7` token: let the SO set CKA_TRUSTED on a public or secret key

The feature depends on that fix: until it lands, a user can still make a trusted key through key
generation, so an SO-only `CKA_TRUSTED` would not mean much. Open the bug-fix PR first and this one
after it, or stacked on it.

## What cakeys needs

camigrate's strongest migration exposure, `enforced`, moves an extractable key out of a source
token wrapped under the destination's RSA transport key, and only under that key: the source key
carries `CKA_WRAP_WITH_TRUSTED = true`, and the source SO marks the imported transport public key
`CKA_TRUSTED`, so no session — not even one holding the user PIN — can wrap the key out under a
key of its own (docs/CAMIGRATE.md, phase 3b). The SO does this with `C_CreateObject` of a
wrap-only RSA public token object carrying `CKA_TRUSTED = true` (`create_trusted_copy`,
crates/pkcs11/src/token/mod.rs). The wrap itself is `CKM_RSA_AES_KEY_WRAP` with
`ulAESKeyBits = 256` (crates/camigrate/src/sealed.rs): RSA-OAEP of a fresh AES KEK, then AES-KWP
of the key material, which handles key material larger than the RSA modulus.

Today this works with **SoftHSM as the source**. kryoptic 1.5.x cannot be the source of an
`enforced` move, for two independent reasons, and the cakeys profile therefore records
`move.trusted-wrap = no` for it.

## The two gaps, and how the branch closes them

1. **No SO-gated way to mark a wrapping key `CKA_TRUSTED`.** On the key factories `CKA_TRUSTED` is
   `OAFlags::NeverSettable` (`src/object/key.rs`), so nobody could set it on create or on
   `C_SetAttributeValue`.

   *Fix (`3b128f7`, `src/token.rs`):* when the token is logged in as `CKU_SO`,
   `Token::create_object` and `Token::set_object_attrs` take `CKA_TRUSTED` out of the template for
   a public or secret key, run the rest through the factory's usual checks, and then apply the
   value. Everyone else, and every other object class, still gets the factory's refusal:
   `CKR_ATTRIBUTE_TYPE_INVALID` on create, `CKR_ATTRIBUTE_READ_ONLY` on set. Generation, unwrap
   and derive keep refusing `CKA_TRUSTED` for everyone (the bug fix). Other rules:
   - the SO may also clear the attribute;
   - a repeated `CKA_TRUSTED` in a template is `CKR_TEMPLATE_INCONSISTENT`;
   - a non-modifiable key stays `CKR_ACTION_PROHIBITED`;
   - the factories and their attribute flags are untouched.

   The path needs an SO that a PIN authenticates. A new `Storage::so_authenticates()` reports
   this; it defaults to `false` (fail-closed), and only `StdStorageFormat` (sqlite), which keeps an
   SO PIN, returns `true`. NSS has no SO PIN: it allows an SO login **without a PIN**, only to set
   the first user PIN. Without this check, anyone could log in as that "SO" before the user PIN is
   set and plant a trusted key. A mutation run showed the PIN-less SO creating one. So on nssdb
   `CKA_TRUSTED` stays unsettable for everyone, and `test_nssdb_init_token` asserts it.

   Certificates keep their current behaviour. See the follow-up below, which is a separate gap.

2. **`CKM_RSA_AES_KEY_WRAP` was not implemented in the module.** kryoptic registered
   `CKM_AES_KEY_WRAP_KWP` but no RSA-AES composite. (The Rust *binding* is a separate matter,
   rust-cryptoki #377; kryoptic uses its own bindgen bindings and needs nothing from it.)

   *Fix (`d4ee07d`, new `src/rsa_aes.rs`, registered when both the `rsa` and `aes` features are
   on):*
   - **Wrap:** make a temporary AES key of `ulAESKeyBits` (128, 192 or 256). Wrap it with
     `CKM_RSA_PKCS_OAEP` and `pOAEPParams`. Wrap the target under it with `CKM_AES_KEY_WRAP_KWP`
     (RFC 5649, default IV). Output the RSA part, then the KWP part.
   - **Unwrap:** split at the modulus length and reverse the two steps.
   - **Temporary key:** it lives in an object marked for zeroization.
   - **Sizes:** a size query or a short buffer is answered before anything is encrypted.
   - **Errors:** an OAEP failure, a temporary key of the wrong size and a KWP failure all return
     `CKR_WRAPPED_KEY_INVALID`.
   - **Reuse:** the mechanism calls `RsaPKCSOperation::wrap/unwrap` and
     `AesOperation::wrap/unwrap`, so a wrap-only RSA key (`CKA_ENCRYPT`/`CKA_DECRYPT` false)
     works. It is not in the FIPS indicator tables, and `fips::indicators::is_approved` returns
     `false` for a mechanism it does not list, so it reports as not approved. The branch was not
     built with the `fips` feature.

## Verification (2026-12-02, built from the branch: default features, system OpenSSL 3)

- **Unit tests:** seven new tests in `src/tests/rsa_aes.rs` and `src/tests/trusted.rs`, plus an
  assertion in `test_nssdb_init_token`.
  - The full lib suite passes on sqlite (235 tests, default features).
  - It also passes on nssdb, CI's other configuration (242 tests,
    `KRYOPTIC_TESTS_DEFAULT_DB=nssdb`, features `nssdb,standard,dynamic`).
  - The 32 ossl tests and the integration targets pass.
  - The first commit builds and passes on its own (231 tests at `d4ee07d`).
- **The gate tests check the gate:**
  - With the token changes reverted, the `trusted` tests fail.
  - With the `so_authenticates` check removed, `test_nssdb_init_token` fails, because the PIN-less
    SO gets `CKR_OK`.
- **No way around the SO's choice:** `test_trusted_keys_cannot_be_retargeted` checks that a user
  session, once the SO has trusted a key:
  - cannot change the trusted key's material (`CKA_MODULUS`, `CKA_PUBLIC_EXPONENT`, AES
    `CKA_VALUE`) by `C_SetAttributeValue` or `C_CopyObject`;
  - cannot clear `CKA_WRAP_WITH_TRUSTED` on the protected key, by either;
  - cannot make a trusted key by `C_UnwrapKey` or `C_DeriveKey`.

  Each gets `CKR_ATTRIBUTE_READ_ONLY`, except unwrap and derive, which get
  `CKR_ATTRIBUTE_TYPE_INVALID`. A user's plain copy of a trusted key keeps `CKA_TRUSTED`; it holds
  the same key material, so it widens nothing.
- **The format is checked, not only the roundtrip:**
  - `test_rsa_aes_key_wrap_secret` opens each blob a second way, using stand-alone
    `CKM_RSA_PKCS_OAEP` `C_Decrypt` on the first modulus-length bytes and stand-alone
    `CKM_AES_KEY_WRAP_KWP` `C_UnwrapKey` on the rest.
  - `test_wrap_with_trusted_rsa_aes` runs camigrate's `enforced` flow end to end:
    1. The SO creates the trusted wrap-only copy.
    2. The user's `CKA_WRAP_WITH_TRUSTED` key is refused under the user's own AES key and under
       the untrusted original.
    3. Under the trusted copy it moves, and the private half restores the same value.
- **Interop with SoftHSM 2.7.0, both directions:** see
  [xcheck-rsa-aes/](xcheck-rsa-aes/), with its recorded output in `run.txt`.
  - In direction A, kryoptic is the `enforced` source. Its SO marks a copy of SoftHSM's transport
    key trusted, and SoftHSM unwraps kryoptic's blobs of an AES-256 key and an RSA-2048 private
    key (PKCS#8).
  - In direction B, SoftHSM wraps and kryoptic unwraps.
  - All values match. The untrusted copy is refused with `CKR_WRAPPING_KEY_HANDLE_INVALID`.

Running it:

```text
nix build --impure -f upstream/kryoptic/xcheck-rsa-aes/env.nix -o result-xcheck
result-xcheck/run.sh <libkryoptic_pkcs11.so built from jhoffer/enforced-source>
```

## Findings along the way

- **SoftHSM 2.7.0's `CKM_RSA_AES_KEY_WRAP` ignores `pOAEPParams->hashAlg`.** It uses OAEP SHA-1
  whatever hash is asked for. This is a SoftHSM bug.
  - **Evidence** ([xcheck-rsa-aes/hash-probe.txt](xcheck-rsa-aes/hash-probe.txt)): a blob SoftHSM
    wraps with SHA-256 parameters is refused by kryoptic under those parameters
    (`CKR_WRAPPED_KEY_INVALID`), and unwraps correctly under SHA-1 parameters. SoftHSM unwraps its
    own SHA-256 blobs because it makes the same substitution on both sides.
  - **kryoptic follows the hash it is given:** its SHA-256 RSA part is opened by kryoptic's
    OpenSSL-backed stand-alone OAEP. So kryoptic and SoftHSM 2.7.0 interoperate on RSA-AES only
    with SHA-1.
  - **Already fixed on SoftHSM `main`** by softhsm/SoftHSMv2#833 (`de25233`, configurable OAEP
    parameters); there is no 2.7 maintenance branch. Against a `main` build (`8791ac1`), the
    same probe opens SoftHSM's SHA-256 blob under SHA-256 parameters and refuses it under SHA-1.
    Nothing to report upstream; it only matters to users still on 2.7.0.
  - **No effect on cakeys today:** the SoftHSM profile records plain OAEP SHA-256 as refused
    (`wrap.rsa-oaep.SHA-256 = no`, `CKR_ARGUMENTS_BAD`), so camigrate always picks SHA-1 for a pair
    that includes SoftHSM.
  - **Why it went unnoticed:** the profile lists `CKM_RSA_AES_KEY_WRAP` as "unprobed", and a probe
    that wraps and unwraps within one module would not catch this. A cross-module check would.
- **A user can set `CKA_TRUSTED` on a certificate with `C_SetAttributeValue`.** This is a separate
  gap from the wrapping one.
  - **Cause:** the certificate factory declares `CKA_TRUSTED` `Defval` only
    (`src/object/certs.rs`), and its create check refuses `true` "until we implement checking for
    SO auth". The set path has no matching check, so the generic `check_set_attributes` lets it
    through.
  - **Confirmed at runtime on the branch:** a USER session gets `CKR_OK` and the certificate then
    reads `CKA_TRUSTED = true`.
  - **Impact:** this concerns certificate trust (applications that take trusted certificates as
    anchors), not key wrapping, so this branch leaves it alone.
  - **Possible fix:** the same `so_trusted` path would close it if `CKO_CERTIFICATE` were added to
    its classes and `CKA_TRUSTED` were made `NeverSettable` on the certificate factory. It deserves
    its own issue and PR.

## PR draft (after the gate-bug PR)

**Title:** Allow the SO to set `CKA_TRUSTED` on wrapping keys, and implement
`CKM_RSA_AES_KEY_WRAP`

**Body:**

This lets a trusted RSA key wrap keys out of a token under PKCS#11's "wrap with trusted" policy.
That is the setup a backup or migration flow needs when a key marked `CKA_WRAP_WITH_TRUSTED` may
only leave under a transport key the SO has approved. The authenticated user then cannot export it
under a key of their own.

- **`token: let the SO set CKA_TRUSTED on a public or secret key`**
  - PKCS#11 reserves setting `CKA_TRUSTED = CK_TRUE` to the SO. When the SO is logged in,
    `C_CreateObject` and `C_SetAttributeValue` now accept `CKA_TRUSTED` on public and secret keys.
  - Everyone else still gets the existing refusal.
  - Only a storage backend whose SO has a PIN of its own takes this path (sqlite). On nssdb, whose
    SO logs in without a PIN, `CKA_TRUSTED` stays unsettable.
  - Builds on the gate-fix PR (#623), which closes generation, unwrap and derive for every user.
- **`rsa_aes: implement CKM_RSA_AES_KEY_WRAP`**
  - Implements the composite mechanism: RSA-OAEP of a temporary AES key, then AES-KWP (RFC 5649)
    of the key material. A trusted RSA key can then wrap private keys and other material larger
    than its modulus.
  - Tested against SoftHSM 2.7.0 in both directions with OAEP SHA-1. SoftHSM 2.7.0 ignores the
    requested hash for this mechanism. SoftHSM main honours it (softhsm/SoftHSMv2#833), and
    kryoptic opens its SHA-256 blobs.

**Tests:**
- New unit tests cover the SO and user paths on create and set, for token and session objects.
- The wrap tests check each AES size and an RSA private key.
- A decomposed check opens the blob with stand-alone OAEP and KWP.
- The parameter, key-type, length and tampering refusals are covered.
- An end-to-end wrap-with-trusted flow is included.
