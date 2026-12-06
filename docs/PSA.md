# PSA Crypto: identity and a possible backend

Status: research, nothing is built. The key-wrapping, key-encapsulation and key-format facts
were checked against the PSA Certified Crypto API 1.4.1 text (and the 1.5.0 key-wrapping page,
which is the same) on 2026-12-06; they cite the specification's sections. The other PSA facts
come from the 1.x API and Mbed TLS as known then, and are to verify before code depends on
them.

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
| `kw` | `psa_wrap_key` with `PSA_ALG_KW` or `PSA_ALG_KWP` (1.4) | only if KW is the permitted algorithm |
| pop-sign, pop-ecdh, pop-decrypt | `psa_sign_hash`, `psa_raw_key_agreement`, `psa_asymmetric_decrypt` | good |
| pop-unwrap | `psa_unwrap_key` (1.4) | only under a block-cipher key: no asymmetric unwrap |
| wrap-rebind | `psa_wrap_key`, which needs `PSA_KEY_USAGE_EXPORT` on the key | the key is then also exportable in the clear |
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
- **camigrate: `sealed` is possible, `enforced` is not.** See "Key wrapping and moving keys".

## Key wrapping and moving keys

Version 1.4 added key wrapping (Crypto API §10.7; 1.5 changes nothing in it):

```c
psa_status_t psa_wrap_key(psa_key_id_t wrapping_key, psa_algorithm_t alg, psa_key_id_t key,
                          uint8_t *data, size_t data_size, size_t *data_length);
psa_status_t psa_unwrap_key(const psa_key_attributes_t *attributes, psa_key_id_t wrapping_key,
                            psa_algorithm_t alg, const uint8_t *data, size_t data_length,
                            psa_key_id_t *key);
```

- **Algorithms:** `PSA_ALG_KW` (RFC 3394) and `PSA_ALG_KWP` (RFC 5649) only, under an AES, ARIA,
  Camellia or SM4 key. There is no asymmetric wrap (no RSA-OAEP, no ECIES wrap).
- **Usage:** the wrapping key needs `PSA_KEY_USAGE_WRAP` (`PSA_KEY_USAGE_UNWRAP` to unwrap). The
  wrapped key "must permit the usage `PSA_KEY_USAGE_EXPORT`".
- **Payload:** the key "in the default export format", the bytes that `psa_export_key` returns.
  Schemes that define their own wrapped structure, such as PKCS#8 `EncryptedPrivateKeyInfo`, are
  "planned for a future version".
- **Implementations:** Nordic's nRF Connect SDK has both calls (its CRACEN driver, with an AES KW
  sample that can keep the wrapping key in the KMU). Not checked in Mbed TLS or TF-PSA-Crypto.

What this means for camigrate (CAMIGRATE.md):

- **No `enforced` move.** The `EXPORT` usage that wrapping requires also permits `psa_export_key`
  in the clear. PSA cannot say what PKCS#11's `CKA_EXTRACTABLE` with `CKA_SENSITIVE` says (it may
  leave wrapped, never bare), so a PSA source never enforces that a key leaves sealed.
- **A `sealed` move needs a shared wrapping key first.** Wrapping is symmetric, so the two tokens
  first agree on a key. Key encapsulation (1.3, §10.12) gives one: the target makes a key pair and
  publishes its public key, the source calls `psa_encapsulate` to it, and the target calls
  `psa_decapsulate` on the ciphertext. Both take attributes for the output key ("location,
  policy, and type are taken from `attributes`"). But an encapsulation outputs only
  `PSA_KEY_TYPE_DERIVE` or `PSA_KEY_TYPE_HMAC`, unless its secret is uniformly pseudorandom, and
  `PSA_ALG_ECIES_SEC1`'s is not ("must be used as an input to a key derivation operation"). So
  each side derives the AES wrapping key from the shared secret (`psa_key_derivation_output_key`,
  with `PSA_KEY_USAGE_WRAP` or `UNWRAP` and `PSA_ALG_KW` in its attributes), then the source wraps
  and the target unwraps. The key is never bare on the host. Whether ML-KEM (1.5) may output an
  AES key directly is not checked.
- **Between PSA and PKCS#11, symmetric keys only.** `PSA_ALG_KW` and `PSA_ALG_KWP` are PKCS#11's
  `CKM_AES_KEY_WRAP` and `CKM_AES_KEY_WRAP_KWP`, and an AES or HMAC key's export format is "the
  raw bytes of the key" (§9.3.2), which is what PKCS#11 wraps too. A private key is not: PSA
  wraps its export format, the content of `ECPrivateKey`'s `privateKey` (a big-endian scalar) for
  a Weierstrass curve, the RFC 7748 or RFC 8032 private key for Montgomery and Edwards curves
  (§9.5.2), and PKCS#1 `RSAPrivateKey` DER for RSA (§9.5.1), while PKCS#11 wraps a PKCS#8
  `PrivateKeyInfo`. Re-encoding one as the other needs the key in the clear, so a private key
  moves between the two only through the host.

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

- Which implementations cakeys would use (Mbed TLS, TF-PSA-Crypto, TF-M) have
  `psa_wrap_key` and `psa_unwrap_key` yet.
- Whether ML-KEM may output an AES key directly, without the derivation step.
- Whether `psa_key_derivation_output_bytes` is allowed for an HKDF secret given as a key with
  `PSA_KEY_USAGE_DERIVE` in every implementation of interest.
- The exact public key formats of `psa_export_public_key` for each key type cakeys locks.
- Whether any PSA implementation reports how a key was made (generated or imported).
