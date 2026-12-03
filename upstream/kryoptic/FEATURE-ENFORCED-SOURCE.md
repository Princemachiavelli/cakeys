# kryoptic: SO-gated CKA_TRUSTED and CKM_RSA_AES_KEY_WRAP, so a trusted RSA KEK can wrap keys out

**Status: feature request, not filed yet. Depends on the gate bug in
[ISSUE-TRUSTED-VIA-GENERATE.md](ISSUE-TRUSTED-VIA-GENERATE.md) being resolved, since the correct
fix for that bug is the same SO check this feature needs.**

## What cakeys needs

camigrate's strongest migration exposure, `enforced`, moves an extractable key out of a source
token wrapped under the destination's RSA transport key, and only under that key: the source key
carries `CKA_WRAP_WITH_TRUSTED = true`, and the source SO marks the imported transport public key
`CKA_TRUSTED`, so no session — not even one holding the user PIN — can wrap the key out under a
key of its own (docs/CAMIGRATE.md, phase 3b). The wrap itself is `CKM_RSA_AES_KEY_WRAP`
(RSA-OAEP of a fresh AES KEK, then AES-KWP of the key material), which handles key material larger
than the RSA modulus.

Today this works with **SoftHSM as the source** (SoftHSM can mark an RSA public key trusted and
offers `CKM_RSA_AES_KEY_WRAP`). kryoptic cannot be the source of an `enforced` move, for two
independent reasons, and the cakeys profile therefore records `move.trusted-wrap = no` for it.

## Two gaps

1. **No SO-gated way to mark a wrapping key `CKA_TRUSTED`.** On key factories `CKA_TRUSTED` is
   `OAFlags::NeverSettable` (`src/object/key.rs`), so the SO cannot set it on create; on
   certificates the create check rejects it outright "until we implement checking for SO auth"
   (`src/object/certs.rs`). The one path that currently lets a user set it — key generation — is
   the bug in the companion report, and must be *closed*, not relied on. What is missing is a
   path where the **SO** (logged in as `CKU_SO`) may set `CKA_TRUSTED = true` on a wrapping key
   and everyone else is refused.

2. **`CKM_RSA_AES_KEY_WRAP` is not implemented in the module.** kryoptic registers
   `CKM_AES_KEY_WRAP_KWP` (`src/aes.rs`) but no RSA-AES composite wrap; a search of `src/` for
   `RSA_AES_KEY_WRAP` finds only the binding constant. Without it an RSA transport key cannot wrap
   arbitrary key material out of kryoptic. This is the *module* side only: the Rust binding for
   the mechanism is already upstream (rust-cryptoki #377, approved), and SoftHSM already
   implements the mechanism, so camigrate calls it today with SoftHSM as the source. What is
   missing is kryoptic's own implementation of the mechanism.

## Why they go together

The right fix for the gate bug is a single SO-authorisation check on `CKA_TRUSTED` that applies to
every path — create, set, generate, unwrap. Once that exists, granting the SO the ability to set
`CKA_TRUSTED` on a wrapping key is a small extension of it rather than a new surface. Implementing
`CKM_RSA_AES_KEY_WRAP` is then what turns a trusted RSA key into a usable transport KEK. The two
together let kryoptic be an `enforced` source, matching SoftHSM, and let cakeys flip
`move.trusted-wrap` to `yes` for kryoptic.

## Scope note

This is additive and does not block anything in cakeys now: `enforced` already works with SoftHSM
as the source, and kryoptic remains a fine `enforced` *destination* (it holds the transport
private key and unwraps). The request is only about kryoptic being the *source*.

## Draft (file after the gate bug is accepted)

**Title:** Allow the SO to mark a wrapping key `CKA_TRUSTED`, and implement `CKM_RSA_AES_KEY_WRAP`

**Body:** Two related capabilities that together let a trusted RSA key wrap keys out of a token
under PKCS#11's "wrap with trusted" policy:

- a path for the SO (and only the SO) to set `CKA_TRUSTED = true` on a secret or public wrapping
  key — the same SO check that should gate `CKA_TRUSTED` everywhere once
  (see the generation-gate bug);
- an implementation of `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP-wrapped AES KEK + AES-KWP of the
  payload), so such an RSA key can wrap key material larger than its modulus. SoftHSM already
  implements this mechanism, so it is a known quantity to match.

Use case: a backup/migration flow where a key marked `CKA_WRAP_WITH_TRUSTED` may only be exported
under a transport key the SO has blessed, so the authenticated user cannot exfiltrate it under an
arbitrary KEK.
