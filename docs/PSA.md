# PSA Crypto: identity and a possible backend

Status: research, nothing is built. The PSA facts below come from the PSA Certified Crypto API
1.x and Mbed TLS as known on 2026-12-06. They were not checked against the current
specification text, so each one is to verify before any code depends on it.

[docs/archive/PRIOR-ART.md](archive/PRIOR-ART.md) (Parsec) already decided, on 2026-11-11, to
borrow PSA's terms (usage flags, permitted algorithms, "can do crypto") and its Rust crates, but
not to run cakeys through Parsec. This document asks a narrower question: could cakeys identify
keys that a PSA implementation holds, and does PSA's own object identity help?

## PSA's object identity

A PSA key is named by a 32-bit `psa_key_id_t`. A persistent key's ID is chosen by the
application (the user range is `PSA_KEY_ID_USER_MIN` to `PSA_KEY_ID_USER_MAX`, the vendor range
above it); in TF-M the ID is also scoped to an owner (a partition). A volatile key's ID is
assigned by the implementation. There is no label, no `CKA_ID`, and no call that returns a
fingerprint or a hash of a key.

The ID is a locator, not an identity. `psa_destroy_key` followed by `psa_import_key` under the
same ID replaces the material without a trace, which is the replacement that a CA-ID exists to
detect. So PSA does not give cakeys a more native identity, and the CA-ID is still needed.

It is a better locator than PKCS#11's:

- **One key per ID.** There is no duplicate `CKA_ID` and no reused label, so the duplicate check
  that the lock's `observed` records (LOCK.md) has nothing to find.
- **The policy cannot change.** Type, bits, lifetime, usage flags and the permitted algorithm
  are fixed when the key is made. Only `psa_copy_key` can narrow them, and it makes another key.
  Every policy field then behaves as the lock's `immutables` do: a different value means that
  the key was replaced, never drift to review.

## The identity schemes in PSA

| cakeys | PSA | Fit |
|---|---|---|
| direct (a hash of public material) | `psa_export_public_key` (an EC point, or an `RSAPublicKey`), made into the SPKI that `rfc7093m4` hashes | good |
| `hmac-*`, `cmac` commitments | `psa_mac_compute` | only the scheme of the key's permitted algorithm |
| `kcv-ecb` | `psa_cipher_encrypt` with `PSA_ALG_ECB_NO_PADDING` | only if ECB is the permitted algorithm |
| `kdf-hkdf` | `psa_key_derivation_*` with `PSA_ALG_HKDF`, the label as the salt, then `output_bytes` | good, for a key that may only derive |
| `kw` | none: no key-wrap operation in the 1.x API (to verify) | missing |
| pop-sign, pop-ecdh, pop-decrypt | `psa_sign_hash`, `psa_raw_key_agreement`, `psa_asymmetric_decrypt` | good |
| pop-unwrap, wrap-rebind | none (no wrapping) | missing |
| `CKA_LOCAL`, key attestation | none per key: PSA Initial Attestation covers the device, not one key | missing |
| finding objects, `gc` | none: no call lists keys, a key is opened by an ID already known | locator only |
| caprobe's scratch objects | volatile keys, which leave nothing behind | better than PKCS#11 |

**One algorithm per key** is the main constraint. A PSA key permits one algorithm (Mbed TLS adds
an enrollment algorithm, and a signature policy can use the wildcard `PSA_ALG_ANY_HASH`). A key
limited to HMAC-SHA-256 cannot compute an HMAC-SHA-512 or a KCV commitment. cakeys already has
this shape: the kmsp11 provider's keys are each bound to one algorithm (ARCHITECTURE.md,
"Providers"). A PSA key's commitments would be the schemes that its own algorithm allows, as a
bound key's are.

## Where a backend would go

PSA is not a `Provider`. Providers adjust how cakeys works with a PKCS#11 module over cryptoki
(ARCHITECTURE.md, "Providers"). PSA would be a second token layer beside `cakeys-pkcs11`:

- **A locator**, for example `psa:owner=…;id=0x…`.
- **The same `ids` schemes and bindings.** A PSA copy and a PKCS#11 copy of one key then share a
  CA-ID, and one lock can say that a key moved from an HSM into a device's PSA store is the same
  material. This is the gain.
- **Capability profiles from trials.** PSA has no mechanism list, so caprobe would try each
  algorithm on volatile keys.
- **camigrate through the host only.** `psa_export_key` needs the key's `PSA_KEY_USAGE_EXPORT`.
  With no wrapping, `sealed` and `enforced` have no PSA form.

## Where PSA keys live

- **Mbed TLS or TF-PSA-Crypto in process** (the `psa-crypto` crate) over its file key store. It
  is easy to test in the Nix builds, but rarely a production key store.
- **Parsec** (`parsec-client`). The 2026-11-11 decision rejected it, and Parsec has no secret
  keys.
- **TF-M and Zephyr devices**, over some RPC. That is where PSA keys matter, but cakeys would
  need a transport that it does not have: a larger change of scope.

## A first step, if any

A layer over the `psa-crypto` crate with only direct identity and pop-sign: the `public` and
`proof` assurances, and no new scheme. It would show whether one CA-ID spans a PKCS#11 token
and a PSA store before the one-algorithm constraint of secret keys is taken on.

## To verify

- Whether a later 1.x release (1.2, 1.3) added key wrapping, which would give `kw`, pop-unwrap
  and a `sealed` move.
- Whether `psa_key_derivation_output_bytes` is allowed for an HKDF secret given as a key with
  `PSA_KEY_USAGE_DERIVE` in every implementation of interest.
- The exact public key formats of `psa_export_public_key` for each key type cakeys locks.
- Whether any PSA implementation reports how a key was made (generated or imported).
