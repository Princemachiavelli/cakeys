# PKCS#11 primitives that cakeys builds on its own

Status: plan, nothing is built. Decided (2026-12-06): P1 takes shape A, and P2 to P7 are taken
as proposed; the order is under "A prototype". Each gap below is measured against PKCS#11 3.2 (OASIS Standard,
03 June 2026), and the facts about 3.2 cite its sections; they were read from the specification
text on 2026-12-06. The proposed names are hypothetical and in vendor-defined space
(`CKM_VENDOR_DEFINED`, `CKA_VENDOR_DEFINED`), for a prototype; none is in any standard. PSA
Crypto is a reference only: [PSA.md](PSA.md) covers it.

cakeys establishes on the host what a token could state itself: what material an object holds,
which policy binds it, whether a copy is the same key, and whether a move kept the key sealed.
Most of that is built from primitives that were made for something else (a MAC over a label, a
signature over a challenge, `CKA_WRAP_WITH_TRUSTED`), plus the reviewed lock in place of a
trust root. This document lists what PKCS#11 would need for each idea to be native, and puts
each gap in one of three kinds:

- **missing:** 3.2 has nothing for it.
- **caller-driven:** 3.2 has the primitive, but the caller supplies what matters, so the token
  cannot enforce it.
- **uneven:** 3.2 has it, but tokens implement it unevenly or it is too weak for an identity.

## Summary

| # | Idea | cakeys today | Kind | Proposed primitive |
|---|---|---|---|---|
| P1 | A wrapped key carries its policy | checks the policy after import | caller-driven | a policy-bound wrap mechanism (shape A) |
| P2 | A copy keeps its provenance | a lock entry per realisation | missing | provenance through a policy-bound wrap |
| P3 | The source names its targets | `enforced`: `CKA_WRAP_WITH_TRUSTED` and the SO | caller-driven | a list of permitted wrapping keys on the key |
| P4 | The token vouches for a key | per-provider attestation | missing | a key attestation mechanism |
| P5 | Any key has a content identity | commitments chosen by usage | uneven | a commitment that needs no usage |
| P6 | A replaced object is noticed | the CA-ID and the immutables | uneven | `CKA_UNIQUE_ID`, as it is |
| P7 | A plan knows what will run | caprobe's profiles | missing | a template dry run |

P1 is the centerpiece. P2 to P4 build on its encoding of a policy.

## P1. A wrapped key carries its policy

**Today.** A wrapped key is its material only. The unwrapper chooses the new key's attributes
(`pTemplate`), and the unwrapping key's `CKA_UNWRAP_TEMPLATE` is "added to attributes of the key
to be unwrapped", failing with `CKR_TEMPLATE_INCONSISTENT` on a conflict (§5.18.4). Nothing ties
the source key's policy to the blob: a target can unwrap a source's sensitive, sign-only key as
extractable and able to decrypt. camigrate checks the result afterwards, with `import.identity`
and the lock's policy (CAMIGRATE.md), and its `CKA_UNWRAP_TEMPLATE` support is a todo.

**What 3.2 has (caller-driven).** `C_WrapKeyAuthenticated` and `C_UnwrapKeyAuthenticated`
(§5.18.6, §5.18.7) wrap with an AEAD mechanism (`CKM_AES_GCM` §6.13.3, `CKM_AES_CCM` §6.13.5).
`pAssociatedData` "specify the associated data for an AEAD mechanism": the caller supplies it on
both sides, and the specification relates it to neither the wrapped key's attributes nor the
unwrap template. A caller that puts the policy into the associated data authenticates it, but
the token does not hold the unwrap to it.

**Proposal.** The token computes the binding itself, from a canonical encoding of the wrapped
key's policy (below). Two shapes; both fit the existing functions' signatures, so each is a
mechanism, not a function.

- **A. A header and AEAD** (`CKM_VENDOR_POLICY_WRAP_GCM`, hypothetical; the shape of a TR-31 key
  block and of TPM2 duplication). Wrap: the token encodes the key's policy as a header `H`, and
  outputs `H ‖ IV ‖ AES-GCM(K, AAD = H ‖ caller AAD) ‖ tag`. Unwrap: the token parses `H`,
  computes the effective template (`CKA_UNWRAP_TEMPLATE` merged with `pTemplate`), and requires
  it to be at least as strict as `H`, else `CKR_TEMPLATE_INCONSISTENT`. The tag covers `H`, so a
  changed header fails the unwrap. "At least as strict" uses the rule cakeys already applies to
  provider hooks (ARCHITECTURE.md, "Providers"): a restriction may only become true and a
  permission only false.
- **B. The policy as a salt** (`CKM_VENDOR_POLICY_KWP`, hypothetical). The token derives
  `KEK' = HKDF(KEK, salt = SHA-256(canonical policy), info = mechanism)` and wraps with RFC 5649
  KWP under `KEK'`. Unwrap derives `KEK'` from the effective template's canonical policy, so any
  other policy derives another key and the integrity check of KWP fails. It works on hardware
  that has KW but no AEAD wrap, and carries no header. It allows only the equal policy, not a
  stricter one, and the unwrapper must know the exact policy in advance, which cakeys' lock
  records (`policy` and `immutables` of each realisation, LOCK.md).

**Decided: A.** A target may tighten the policy, and the policy is readable without a key. B is
not planned; it stays here as the option for hardware that has KW but no AEAD wrap, should
such a token need it.

**The canonical policy** is the hard part, shared by P1 to P4:

- **The attributes:** `CKA_CLASS`, `CKA_KEY_TYPE`, the size (`CKA_VALUE_LEN`, `CKA_MODULUS_BITS`
  or `CKA_EC_PARAMS`), every boolean that the class may carry (the closed world of
  nix/pkcs11/attributes.nix, as the lock records it), `CKA_ALLOWED_MECHANISMS`, and
  `CKA_WRAP_TEMPLATE`, `CKA_UNWRAP_TEMPLATE` and `CKA_DERIVE_TEMPLATE`, recursively. Not
  `CKA_LABEL` or `CKA_ID`: they locate, they are not policy.
- **Defaults** are resolved by the source token: every attribute is encoded with its value, so
  a token's defaults never differ between the ends.
- **The encoding:** sorted by attribute type, each as type, length and value, the values in
  their PKCS#11 byte form, with a version byte first.
- **Vendor attributes** are left out, unless the mechanism's parameters name them: a target
  cannot judge a vendor attribute that it does not know.
- **Whether a new usage counts as stricter** (for example `CKA_ALLOWED_MECHANISMS` narrowed) is
  to decide; only booleans have an order today.

**What it does not give.** It holds an honest target to the policy. It does not authenticate
the target (P4), stop the source from wrapping the key elsewhere (P3), or tell the target that
the key never left a token in the clear (P2).

**PSA.** `psa_unwrap_key` also takes the new key's attributes from the caller (PSA.md). PSA's
policy cannot change after creation, so binding it into the wrap would complete it; the 1.4 API
has only KW and KWP, the hardware of shape B.

## P2. A copy keeps its provenance

**Today.** The unwrapped key gets `CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE` false
(§5.18.4, §5.18.7) and `CKA_LOCAL` false (§5.18.4). A key moved sealed from one token to
another, never in the clear on a host, then looks the same as a key imported from a file.
cakeys keeps the history outside the token: each realisation is a lock entry with its binding
and immutables, and `camigrate` records how the key moved.

**Kind:** missing.

**Proposal.** The header of P1 also carries the source's immutables (`CKA_LOCAL`,
`CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`). The target may keep them true only if it can
check the header's origin: the header is signed by the source token's attestation key (P4), and
the wrapping key was one that the source accepted as a target (P3). New read-only attributes on
the copy would say so (`CKA_VENDOR_SEALED_LINEAGE`, hypothetical), so that the original
attributes keep their meaning.

**PSA.** No provenance attributes at all.

## P3. The source names its targets

**Today.** camigrate's `enforced` level uses `CKA_WRAP_WITH_TRUSTED`: the key "can only be
wrapped with a wrapping key that has `CKA_TRUSTED` set to `CK_TRUE`", it cannot be changed once
true, and only the SO may set `CKA_TRUSTED` (§4.2, footnotes 10 and 11). The SO marks the
target's transport key trusted once (`transport --trust-on`, CAMIGRATE.md D3).

**Kind:** caller-driven, by the SO. Any trusted key can wrap the key, not one target, and the
trust decision is the SO's, with nothing on the token to inform it.

**Proposal.** A read-only attribute on the key to wrap, set at creation
(`CKA_VENDOR_WRAP_TARGETS`, hypothetical): the SHA-256 of the canonical SPKI of each wrapping
key that may wrap it, the same hash as cakeys' `rfc7093m4`. `C_WrapKey` and
`C_WrapKeyAuthenticated` refuse any other wrapping key with `CKR_KEY_NOT_WRAPPABLE`. Like
`CKA_WRAP_WITH_TRUSTED`, it can be narrowed and never widened. The lock already names the
transport key by that hash, so cakeys would write the attribute from the lock.

**PSA.** No such attribute; any key with `PSA_KEY_USAGE_EXPORT` may be wrapped under any wrapping
key (PSA.md).

## P4. The token vouches for a key

**Today.** cakeys reads vendor attestations through providers: the YubiKey's PIV attestation
(ykcs11) and `TPM2_Certify` (tpm2-pkcs11), each its own format and roots. Where there is none,
the binding is a proof of possession (pop-sign and the others, LOCK.md), and the trust in a
transport key is the reviewed lock.

**Kind:** missing. 3.2 has no function or mechanism that signs a statement about a key.
`CKO_VALIDATION` objects "describe which third party validations the module conforms to"
(§4.15.2), a module's certification, and `CKO_TRUST` objects "bind trusted usages to individual
certificates" (§4.7.2). Neither speaks for a key.

**Proposal.** A signature mechanism (`CKM_VENDOR_KEY_ATTEST`, hypothetical) used with
`C_SignInit` on a token's attestation key, whose parameter is the handle of the key to attest,
and whose data is the caller's nonce. The token signs a statement that it builds itself: the
key's canonical SPKI, or its commitment (P5) for a secret key; its canonical policy (P1); its
immutables; `CKA_UNIQUE_ID`; the token's serial; the nonce. The attestation key's certificate
chain is a certificate object on the token. A portable format would replace the per-provider
schemes, and the same statement serves P2's header and P3's targets: a source would accept a
wrapping key as a target only with an attestation that its private half is non-extractable and
that its `CKA_UNWRAP_TEMPLATE` keeps what it unwraps sensitive.

**PSA.** PSA Initial Attestation covers the device and its firmware, not a key.

## P5. Any key has a content identity

**Today.** A secret key's identity is a commitment, and its scheme depends on the key's declared
usage (LOCK.md): `CKA_SIGN` gives `hmac-*` or `cmac`, `CKA_ENCRYPT` gives `kcv-ecb`, a key that
may only derive gives `kdf-hkdf`, and a key with none of these needs wrap-rebind through an
extractable copy. caprobe measures which of these each module computes.

**Kind:** uneven. What 3.2 has:

- `CKA_CHECK_VALUE` on a secret key: a key check value of three bytes, which "should not be
  usable to obtain any part of the key value" (§4.11). It is a checksum: too short to identify
  a key.
- `CKA_PUBLIC_CRC64_VALUE`: "The CRC-64-ECMA calculated over the public key object's
  `CKA_VALUE`" (§4.9, §4.10). Public material, and a CRC, not a hash.
- `C_DigestKey`: "continues a multiple-part message-digesting operation by digesting the value
  of a secret key" (§5.12.4). It needs no usage attribute, so `C_DigestInit`, `C_DigestUpdate`
  over a label, `C_DigestKey` and `C_DigestFinal` compute `SHA-256(label ‖ K)`: a commitment
  for any secret key. A token may refuse with `CKR_KEY_INDIGESTIBLE`, and whether tokens digest
  sensitive keys is not measured. cakeys does not call it.

**Proposal.** First, measure `C_DigestKey`: a caprobe row per key type, sensitive and not. If
modules digest sensitive keys, it is a commitment scheme that needs no usage, and it would
replace most of the choice by usage and wrap-rebind. If they do not, a mechanism made for it
(`CKM_VENDOR_KEY_COMMIT`, hypothetical): an HKDF over the key with the caller's label as the
salt and a fixed info of the class, key type and length, allowed on any secret key whatever its
usage attributes, and output only as bytes. Its output says nothing more than a commitment that
cakeys computes today, and its fixed domain keeps it from serving as a MAC or a cipher.

**PSA.** `psa_key_derivation_verify_bytes` and `psa_key_derivation_verify_key` (1.1, with
`PSA_KEY_USAGE_VERIFY_DERIVATION`) compare a derivation's output with an expected value, and
"the output is not visible to the caller". It is a precedent for checking a commitment on the
token without reading it out.

## P6. A replaced object is noticed

**Today.** A label or `CKA_ID` can be reused, so cakeys recomputes the CA-ID, and a lost
immutable means the object was replaced (LOCK.md, "Immutables").

**Kind:** uneven, and in part already native. `CKA_UNIQUE_ID` is generated by the token, "MUST
be unique across all objects visible to any particular session, and SHOULD be unique across all
objects created by the token", and cannot be set or changed (§4.4.1); an unwrapped key gets a
new one (§5.18.4). It does not identify material across tokens, which the CA-ID still does, but
on one token a changed `CKA_UNIQUE_ID` under the same locator shows a replacement even when the
material is the same. "Reinitializing the token ... MAY cause reuse" (§4.4.1).

**Proposal:** no new primitive. cakeys records `CKA_UNIQUE_ID` as an observation (it reads none
today), and caprobe measures which modules assign one.

**PSA.** The key ID is chosen by the application and reused after a destroy (PSA.md).

## P7. A plan knows what will run

**Today.** `C_GetMechanismInfo` reports a mechanism's flags and key sizes, but not whether a
template, a key type or a parameter will be accepted. caprobe exists for this: it tries each
operation on scratch objects and commits a profile, and a plan asks the provider about the same
templates before anything runs (ARCHITECTURE.md).

**Kind:** missing.

**Proposal.** A query (`C_VendorCheckTemplate`, hypothetical, a vendor function interface
through `C_GetInterface`): given a mechanism, a key or a template, and an operation, the token
says whether it would accept them, without creating an object. Many tokens decide this only by
trying, so a module may answer "unknown", and caprobe stays for those.

**PSA.** No query either; PSA.md proposes trials on volatile keys.

## A prototype

kryoptic is the target: it is in Rust, cakeys tests every build against it, and cakeys already
carries patches to the `cryptoki` crate (ARCHITECTURE.md, "cryptoki patches"). Every item is
taken; the order:

1. P5's measurement: a caprobe row for `C_DigestKey`, per key type, sensitive and not. No module
   change. If modules digest sensitive keys, it becomes a commitment scheme in cakeys; if not,
   `CKM_VENDOR_KEY_COMMIT` joins step 4.
2. P6's observation: record `CKA_UNIQUE_ID` in the lock's observed facts, and a caprobe row for
   whether a module assigns one. No module change.
3. P1 shape A in kryoptic: the canonical policy as its own crate (shared by steps 3 to 6), the
   mechanism, and camigrate's sealed move using it when both profiles list it.
4. P3, the list of wrap targets, written by cakeys from the lock's transport key hash; and
   `CKM_VENDOR_KEY_COMMIT` if step 1 needs it.
5. P4, key attestation, whose statement reuses the encoding of step 3, read by a provider like
   the existing attestation schemes.
6. P2, provenance through the header of step 3, which needs steps 3 to 5.
7. P7, the template dry run, as a vendor interface in kryoptic; caprobe keeps trials for modules
   that answer "unknown".

A proposal to the OASIS PKCS#11 TC would follow a working prototype, P1 first.

## To verify

- Whether `C_WrapKeyAuthenticated` is in any module that cakeys tests (the 3.2 function list
  is in profiles/baselines/pkcs11-3.2.toml; no module profile is checked here).
- Which modules digest a sensitive secret key with `C_DigestKey`.
- Which modules assign `CKA_UNIQUE_ID`.
- How the TC treats vendor attributes inside a key's templates, for the canonical policy.
