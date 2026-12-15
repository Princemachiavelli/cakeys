# caprobe: checking unverified rows on the host

Status:

- Tier 1 steps 1 to 3 are done. `host_commit` is public, `host_kcv` calls it, and
  `import_secret` checks every non-AES import and unwrapped copy against it. The 22 `import.*`
  and `unwrap.*` rows of SoftHSM 2.7 and kryoptic 1.5 are now `host`.
- Tier 1 step 4 is done. `commit_yes` imports a key with a known value
  (`Made::import_value`) and compares the module's commitment with `host_commit`. 51 `commit.*`
  rows of SoftHSM and kryoptic are now `host`, and none is a host no. Decided: the row still
  describes the generated key, whose checks (stable twice, distinct across two keys) run first;
  the imported key adds the host's check. Some kryoptic rows stay `unverified` (see below).
  `commit.kdf-hkdf`, which main added meanwhile, takes the same check: kryoptic's three rows
  are `host`.
- Tier 1 steps 5 to 7 are done. `CKM_ECDSA_SHA1` is checked with `sig::ecdsa_prehash` on the
  SHA-1 digest, zero-padded to the curve's digest length (the `ecdsa` crate refuses a 20-byte
  prehash on P-384 and P-521, and the padding leaves its value). `CKM_SHA1_RSA_PKCS` and
  `CKM_SHA1_RSA_PKCS_PSS` use `sig`'s generic verifiers with `sha1::Sha1`, instantiated only in
  caprobe. `CKM_RSA_X_509` is checked by RSAVP1 (`rsa_raw`, with the `rsa` crate's `hazmat`
  feature, enabled for caprobe only). The 12 `[untested]` entries of the three software
  profiles are gone. EdDSA on an Ed448 key is now the only signer without a host verifier.
- Tier 2 step 8 is done. Each mode variant carries its `HostMode`. After the round trip on the
  generated key, `crypt_row` imports a key with a known value, and `host_crypt` checks that the
  module's ciphertext equals `host_encrypt`'s and that the module decrypts the host's
  ciphertext. `host_encrypt` is pinned to the NIST SP 800-38A vectors. The 8 `crypt.CKM_AES_*`
  rows of SoftHSM and kryoptic are now `host`. A bound key (kmsp11) is not imported, so its
  rows stay `unverified`.
- Tier 2 step 9 is done. After the two-sided check on the token, `host_x25519` takes one side
  itself: the module derives with an ephemeral host point, and the host computes the secret
  from the module's point (`curve25519-dalek`, pinned to the RFC 7748 §6.1 vector). kryoptic's
  `derive.ecdh.CKK_EC_MONTGOMERY.curve25519` is now `host`. X448 has no host side yet.
- Tier 2 step 10 and Tier 3 are done (`probe/pq_host.rs`). ML-KEM: the host encapsulates to
  the module's public key, and the module must decapsulate the host's secret. ML-DSA and
  SLH-DSA: the host verifies the module's signature with `ml-dsa` and `slh-dsa`. Neither crate
  implements the pre-hashed variants, so `pq_host` builds `M' = 1 ‖ 0 ‖ OID ‖ PH(M)` (FIPS 204
  Algorithm 5, FIPS 205 Algorithm 23) and verifies it with the crate's internal verification.
  kryoptic's 19 rows (pure and pre-hashed ML-DSA-44 and SLH-DSA-SHA2-128s, and ML-KEM-512) are
  now `host`. kryoptic signs with an implementation independent of the RustCrypto crates, so
  this also checks the `M'` construction. SHAKE128 and SHAKE256 pre-hashes are not computed on
  the host. No row in this plan needed a second token.
- Remaining `unverified` rows after the software re-probe: SoftHSM 0, kryoptic 0. On kryoptic
  1.5.4, 13 stayed: every `commit.hmac-*` on hash-bound HMAC key types (`CKK_SHA*_HMAC`) whose
  length is not the hash's output length, since 1.5.4 generates such keys but refuses them in
  `C_CreateObject`. latchset/kryoptic#582 fixed that in 1.5.5, and the re-probe on 1.5.5 made
  all 13 `host`.
- The six hardware and cloud profiles were probed again, and `profiles/REPROBE.toml` is empty.
  Both aws-cloudhsm profiles have no `unverified` row left: every import, unwrap, commitment and
  AES mode row is the host's yes. The AMD fTPM and YubiKey lose their `[untested]` SHA-1 and raw
  RSA signers. kmsp11 is unchanged except for the refusals' `rv`, since its keys are bound and
  take none of these checks. No row on any device became a no.

## The problem

A probe row with `by = "unverified"` is a yes that rests on the module's word
([CAPROBE.md](CAPROBE.md#provenance), "Provenance"). The module returned `CKR_OK`, and every
check that the probe ran used this same module on both sides: a round trip, a commitment
computed twice, or an unwrap compared with the module's own commitment. camigrate plans with
such a yes and defers the rule `capability` to the run.

On `main` (06abd75), the committed profiles hold 182 unverified yes rows and 27 `[untested]`
entries with `why = "unverified"`:

| Family | Rows | Where the probe writes it |
|---|---|---|
| `commit.hmac-*`, `commit.cmac`, `commit.kcv-ecb`, `commit.kcv-ecb-dec`, `commit.kw` | 114 | `commit_row`, crates/caprobe/src/probe/secrets.rs |
| `crypt.CKM_AES_CBC`, `_CBC_PAD`, `_CTR`, `_GCM` | 20 | `crypt_row`, crates/caprobe/src/probe/secrets.rs |
| `import.*` (DES3, generic secret, HMAC key types) | 14 | `import_secret`, crates/caprobe/src/probe/moves.rs |
| `unwrap.*` (the same key types) | 14 | `import_secret` (crates/caprobe/src/probe/moves.rs) and `export_sealed` (crates/caprobe/src/probe/moves/sealed.rs) |
| `sign.CKM_ML_DSA`, `sign.CKM_SLH_DSA`, `sign.CKM_HASH_ML_DSA_*`, `sign.CKM_HASH_SLH_DSA_*` | 18 | `sign_rows`, crates/caprobe/src/probe/extras.rs |
| `encapsulate.CKP_ML_KEM_512` | 1 | `kem_row`, crates/caprobe/src/probe/extras.rs |
| `derive.ecdh.curve25519` | 1 | `montgomery_ecdh`, crates/caprobe/src/probe/extras.rs |
| `[untested]` `CKM_ECDSA_SHA1`, `CKM_SHA1_RSA_PKCS`, `CKM_SHA1_RSA_PKCS_PSS`, `CKM_RSA_X_509` | 27 | `Draft::finish`, crates/caprobe/src/probe/draft.rs |

The `kdf-commitment` branch adds `commit.kdf-hkdf` rows, which are unverified in the same way.

By profile: kryoptic 1.5 has 74, SoftHSM 2.7 has 40, aws-cloudhsm hsm2m has 33 (non-FIPS) and
29 (FIPS), and kmsp11 1.9 has 3 in each mode.

## The approach: an independent host implementation, not a second token

The comparison value comes from a RustCrypto implementation running on the host. It does not
come from a second PKCS#11 module such as SoftHSM or kryoptic:

- To produce a comparable value, a second token needs the same key, so the value has to be
  known and imported. Once the host knows the value, it can compute the answer itself.
- A second module is not independent: the trust only moves from one module to another.
- SoftHSM and kryoptic are probe targets with their own profiles. Making either one the
  reference for the others would tie every profile to that module's defects.

No row in the table above needs a second token. One group might, depending on what the
crates expose (see Tier 3).

## Tier 1: the host check exists in the tree; caprobe does not call it

`host_commit` in crates/pkcs11/src/ops/identity.rs computes every commitment kind that a token
computes: HMAC (SHA-1/224/256/384/512), AES CMAC, AES and DES3 KCV (encrypt and decrypt), AES
KW, and `kdf-hkdf`. The verbs use it for keys the host holds. It is private to that module.
`host_kcv` in crates/caprobe/src/probe/moves.rs is a second, AES-only copy of part of it.

1. **Expose `host_commit`.** Make it reachable from caprobe, for example as
   `cakeys_pkcs11::ops::host_commit` or by moving it to `cakeys-core` beside `Commit::input`.
   Replace `host_kcv` with it.
2. **`import.*` (14 rows).** `import_secret` imports a value that the probe chose, then
   checks only the module's commitment of it. Compare that commitment with
   `host_commit(c, value, &c.input(label, cfg))` and record `Checked::verified` when they match.
   A mismatch is a host `no` (`Draft::wrong`).
3. **`unwrap.*` (14 rows).** The unwrapped copy is compared with the imported key's commitment
   from the module (`same` in `import_secret`). Once step 2 has checked that commitment against
   the host value, the comparison is host-anchored, and the row can be `host`.
4. **`commit.*` (114 rows, plus `kdf-hkdf`).** `commit_row` makes its key with `create_secret`,
   which generates it on the token, so the host never learns the value. Change it to:
   - import a known random value (`C_CreateObject`) with the usage that the commitment needs;
   - compare the module's commitment with `host_commit`, giving a `host` yes;
   - keep the current checks on a generated key (stable twice, distinct across two keys) as a
     second step.

   Decided: the row still describes the generated key. The generated-key checks run first, and
   a failure there is still a no. The imported key adds the host's check: a match makes the yes
   `host`, and a mismatch is a host no. A module that refuses `C_CreateObject` for the key keeps
   the unverified yes.
5. **`[untested]` `CKM_ECDSA_SHA1` (6 entries).** `sig::ecdsa_prehash` already verifies a
   digest, and `sha1` is a caprobe dependency. Add a SHA-1 digest to the probe's signer table.
6. **`[untested]` `CKM_SHA1_RSA_PKCS`, `CKM_SHA1_RSA_PKCS_PSS` (14 entries).** The `rsa`
   crate verifies PKCS #1 v1.5 and PSS over `sha1::Sha1`.
7. **`[untested]` `CKM_RSA_X_509` (7 entries).** Check `s^e mod n` against the padded message
   with the `rsa` crate's primitives.

   For steps 5 to 7: if `sig` leaves SHA-1 out on purpose, keep these verifiers inside caprobe
   so that the verbs cannot use them. Raw RSA belongs in caprobe in any case.

## Tier 2: the crate exists; the probe needs a known key or a host side

8. **`crypt.CKM_AES_*` (20 rows).** `cbc`, `ctr` and `aes-gcm` are already in Cargo.lock
   (`aes-gcm` through tpm2-pkcs11). `crypt_row` round-trips on a generated key. Change it to
   import a known AES key, encrypt on the token, and compare with the host's ciphertext. Then
   decrypt a ciphertext made on the host, so that each direction is checked on its own. The
   parameter choices that `crypt_row` already walks (IV, counter bits, GCM tag length) carry
   over to the host side.
9. **`derive.ecdh.curve25519` (1 row).** Both key pairs are on the token today. Follow
   `pop::ecdh_challenge`: an ephemeral X25519 key on the host (`curve25519-dalek` is already
   in Cargo.lock; `x25519-dalek` wraps it), derive on the token toward the host's public
   point, and compare the derived values through a MAC.
10. **`encapsulate.CKP_ML_KEM_512` (1 row).** Add `ml-kem`. The host encapsulates to the
    token's public key, the token decapsulates, and the shared secrets are compared through a
    MAC. Checking the other direction too is cheap.

## Tier 3: post-quantum signatures

11. **`sign.CKM_ML_DSA`, `sign.CKM_SLH_DSA` (2 rows).** Add `ml-dsa` and `slh-dsa`, and verify
    the module's signature with them.
12. **`sign.CKM_HASH_ML_DSA_*`, `sign.CKM_HASH_SLH_DSA_*` (16 rows).** These need the
    pre-hash variants (HashML-DSA, HashSLH-DSA in FIPS 204 and 205) and SHA-3 (`sha3`). Check
    first whether the crates expose them. If they do not, the options are:
    - build the pre-hash message encoding (the domain separator, the hash OID and the digest)
      on top of the pure verifier. This is a small amount of code with known-answer vectors;
    - leave these 16 rows unverified;
    - only as a last resort, compare with a second module. That would be the one case in this
      plan that needs another token.

These crates are pre-1.0. Pin them, and test them against the NIST ACVP known-answer vectors
before using them as an oracle.

## What does not change

- The meaning of `by` and its validation (`By`, `Row::problem`) stay as they are.
- A module that cannot be checked on the host keeps its unverified yes. This plan adds checks;
  it does not turn any yes into a no.
- Hardware and cloud profiles are re-recorded on their schedule (T2). Until then they keep
  their unverified rows, and `profiles/REPROBE.toml` lists each one whose regeneration is owed.

## Order of work

1. Tier 1, steps 1 to 3 (`import.*`, `unwrap.*`): no new dependency or probe shape, and 28 rows.
2. Tier 1, step 4 (`commit.*`): the largest group (114 rows).
3. Tier 1, steps 5 to 7: 27 `[untested]` entries become measured rows.
4. Tier 2: `crypt.*`, then ECDH, then ML-KEM.
5. Tier 3, starting with checking what the post-quantum crates support.

After each step, regenerate the software-token profiles (SoftHSM, kryoptic) in the same pull
request, and add the hardware and cloud profiles to `profiles/REPROBE.toml`.
