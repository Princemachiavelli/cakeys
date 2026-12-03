# Draft PR for tpm2-software/tpm2-pkcs11: TPM attestation (CKM_TPM2_CERTIFY, attestation key, CKM_TPM2_ACTIVATE_CREDENTIAL)

Status: **held, 2026-12-03, until #962 and #953 merge.** Then rebase (#953 conflicts in
`encrypt.c`, `sign.c` and `tpm.c`; #954 and #936 in `sign.c`), add the open attestation requests
#280 and #852 to the PR text, and ask again before opening. Upstream master has merged nothing
since 2026-10-10.

Earlier status: draft, not filed. Branch `jhoffer_tpm2_attestation` of Princemachiavelli/tpm2-pkcs11 (pushed
2026-12-02): four commits on master `a5156c5`. Merges PR-CERTIFY.md, PR-AK.md and PR-ACT.md, which are
superseded: the series is one PR.

    db48618 test: tls-tests: let the client end the TLS session          (#962, unchanged)
    166e967 sign: add the vendor mechanism CKM_TPM2_CERTIFY               (was bc55809)
    d85863c key: add the attestation key as an object of the token       (was 405f5de)
    23a0618 key: add CKM_TPM2_ACTIVATE_CREDENTIAL, to chain an attestation key to the EK  (was 666fb69)

Before opening it:

- Commit 1 is #962's commit itself (same SHA), prepended as the maintainer suggested on #957, so the
  ubuntu-26.04 TLS job passes. When #962 merges, rebase on master and it drops out.
- Every commit is signed off (DCO). The three series commits keep their Co-Authored-By line; the PR
  body below carries no AI attribution lines.
- Upstream requires the PR to pass their CI. The checks below ran through nixpkgs' build
  environment with `--enable-unit --enable-integration` (swtpm), not their Docker image: on
  2026-12-02, `check.nix` in this directory (cakeys' nixpkgs pin, src = commit 23a0618,
  `pkcs11-tool.sh` and, with `enableCrypt = true`, `pkcs-crypt.int` re-enabled; nixpkgs drops both).
- Only swtpm ran this. The endorsement hierarchy of a real TPM may have an auth value (the
  activation is then `CKR_GENERAL_ERROR`, the EK attributes absent), and the EK public area is what
  its certificate is for only on a TPM that provisioned the default RSA 2048 EK; both are untested on
  hardware (docs/DEVELOPMENT.md "Hardware rules": ask before touching one).
- The FAPI backend is untested: every test ran on the esysdb backend. `token_load_object` is used as
  for any key, and the second HMAC session is the module's own, so nothing depends on the backend,
  but it has not been run.
- Untested: P-521 attestation keys (their `CKA_EC_POINT` depends on #957), any hardware.
- `CKA_TPM2_EK_PUB_BLOB` and `CKA_TPM2_EK_CERT` are stable hardware identifiers: they are on the
  attestation key's private object and `C_GetAttributeValue` refuses them without the user login
  (`CKR_ATTRIBUTE_SENSITIVE`, in `object_get_attributes`: the module hides private objects only from
  `C_FindObjects`, not by handle). Say if upstream wants it elsewhere.
- Cost: an RSA 2048 EK primary is made at every attestation key generation and every activation.
  Fast on swtpm, seconds or minutes on some hardware or OP-TEE fTPMs. Option, not done: use the
  persistent EK at `0x81010001` when its public area matches the template (read-only use).
- The three commits add CHANGELOG entries; PR.md (#957) left the CHANGELOG alone because entries
  appear to be added at release. Drop them if the maintainer asks.
- If the maintainer prefers separate PRs, the old per-commit drafts still apply (each on the one
  before it).

Why cakeys wants it: `tpm-certify` reads the module's private sqlite store (schema, YAML
attributes, the sealed wrapping key) to run `TPM2_Certify` itself (docs/OPEN.md, "TPM and
attestation"), and needs the TPM tools, a TCTI and tss-esapi to create and read the attestation
key. With the series the whole provider path is PKCS#11: create the key with `C_GenerateKeyPair`,
read its public key, call `CKM_TPM2_CERTIFY_OBJECT`; and `DESIGN.md`'s EK chain (EK -> AK via
MakeCredential/ActivateCredential, so `tpm-certify` proves "a genuine TPM", not only "the same TPM
as at first use") is PKCS#11 too: read `CKA_TPM2_EK_PUB_BLOB`, `CKA_TPM2_EK_CERT` and the key's
`CKA_TPM2_PUB_BLOB`, make the credential on the host (no TPM needed), have the module activate it,
and compare. The certificate's chain to the manufacturer CA stays the client's business
(docs/VENDOR.md, "What the client verifies"). It changes the lock's `attestation.root` (the pinned
public key is the token's attestation key, not a persistent handle's): re-lock after the switch.
The attested qualified signer is not checked on this path: a client cannot compute it, and the
pinned public key identifies the signer.

---

**Title:** Add TPM attestation: CKM_TPM2_CERTIFY, an attestation key object, CKM_TPM2_ACTIVATE_CREDENTIAL

**Body:**

A PKCS#11 client has no way to tell that an object of a tpm2-pkcs11 token is a key that sits in
this TPM, as opposed to whatever the module says it is, nor that the TPM is a genuine one. This
series adds that as three vendor additions, one commit each, each building on the one before:
`TPM2_Certify` of a token object; an attestation key that is itself an object of the token, so the
client needs no TPM access of its own; and `TPM2_ActivateCredential` on that key, to chain it to the
TPM's Endorsement Key certificate. `src/tpm2-pkcs11-vendor.h` (installed) fixes the interface, and
docs/VENDOR.md describes it and what the client verifies.

The first commit is #962's fix (`test: tls-tests: let the client end the TLS session`), prepended
as suggested on #957 so the ubuntu-26.04 job passes; it drops out when #962 merges.

## 1. sign: add the vendor mechanism CKM_TPM2_CERTIFY

`TPM2_Certify` answers "is this object a key of this TPM" with a statement the TPM signs, which the
client verifies without trusting the module.

`CKM_TPM2_CERTIFY` is used with `C_SignInit` / `C_Sign` on the key object to certify. Its parameter
names the signing key by its persistent TPM handle (an attestation key the caller created, with an
empty auth value; one with an auth value is `CKR_MECHANISM_PARAM_INVALID`); the data is the
qualifying data (a nonce of up to 64 bytes); the output is the marshaled `TPM2B_ATTEST` followed by
the `TPMT_SIGNATURE`. The client checks the signature under the signer's public key, the nonce, and
that the attested Name is the Name of the object's `CKA_TPM2_PUB_BLOB`.

- **Inside the module.** The logged-in session already has the object loaded and its auth unwrapped,
  so no secret leaves the module and the client needs no access to the store or the TPM.
- **No `CKA_SIGN` or `CKA_ALLOWED_MECHANISMS` check.** The mechanism signs nothing the key holder
  chose, and it certifies keys that can sign nothing (decrypt-only RSA, AES, HMAC). Tokens made by
  earlier versions list no such mechanism, so a check would make it useless on them.
- **A fixed output bound.** `C_Sign` with a `NULL` output returns `CK_TPM2_CERTIFY_MAX_LEN` (1024)
  without using the TPM, and a smaller buffer is `CKR_BUFFER_TOO_SMALL`.
- **A stable header.** `src/tpm2-pkcs11-vendor.h` is installed and fixes `CKA_TPM2_PUB_BLOB`, the new
  mechanism and its parameter. `attrs.h` said the `CKA_TPM2_*` values are not stable; the other four
  stay that way, undocumented.

Tests: `pkcs-certify.int` certifies EC, RSA, AES and HMAC keys (and one that needs a context
login), verifies each statement with OpenSSL (signature, nonce, Name), and checks the refusals (no
login, a verify operation, bad parameters, a signer that is no persistent signing key or has an
auth value, too long a nonce, a public key object), and an empty nonce. `create_pkcs_store.sh` makes
the signers.

### 2. key: add the attestation key as an object of the token

`CKM_TPM2_CERTIFY` names its signer by a persistent TPM handle: a key the caller made with the TPM
tools, which needs access to the TPM. This makes the attestation key an ordinary key pair of the
token, so a PKCS#11 client needs nothing else.

- `CKM_TPM2_AK_PAIR_GEN`, for `C_GenerateKeyPair`, takes no parameter and the EC key pair's
  templates. The TPM key is restricted, a signing key with ECDSA over the hash of its curve (P-256,
  P-384, P-521), `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`. The private key has `CKA_SIGN`
  false and an empty `CKA_ALLOWED_MECHANISMS`, so `C_SignInit` refuses it in the module instead of
  failing in the TPM, which asks a restricted key for a hashcheck ticket. A template asking for
  `CKA_SIGN`/`VERIFY`/`ENCRYPT`/`DECRYPT` true, or an extractable key, is
  `CKR_TEMPLATE_INCONSISTENT`.
- `CKM_TPM2_CERTIFY_OBJECT` is `CKM_TPM2_CERTIFY` with the signer named by object handle
  (`CK_TPM2_CERTIFY_OBJECT_PARAMS`). Only a key made by `CKM_TPM2_AK_PAIR_GEN` is accepted
  (`CKA_KEY_GEN_MECHANISM`): an ordinary key of the token does not sign statements about the TPM.
  The key's auth value is the module's, proved in an HMAC session of its own: the TPM takes no
  session twice in a command (`TPM_RC_HANDLE` for session 2), and a password session would put the
  auth value on the wire.

That the key is restricted is in the `TPMA_OBJECT` of its `CKA_TPM2_PUB_BLOB`, where a client that
trusts the key only if it is restricted checks it.

Tests: `pkcs-attest-key.int` generates attestation keys on P-256 and P-384, checks the attributes
and the TPM public area, certifies private (EC, RSA) and secret keys and verifies each statement
with OpenSSL (signature, nonce, Name), checks the refusals (a usage attribute, an extractable key,
an unsupported curve, a parameter; as signer an ordinary key, a public key, no object, the key
itself; a missing or short parameter, a verify operation, too long a nonce, no login), and that the
key survives `C_Finalize`/`C_Initialize` with its empty `CKA_ALLOWED_MECHANISMS`.

### 3. key: add CKM_TPM2_ACTIVATE_CREDENTIAL, to chain an attestation key to the EK

To show that the attestation key sits in the TPM whose Endorsement Key certificate the client
trusts, the client makes a credential with `TPM2_MakeCredential` for the EK's public key and the
key's Name; only a TPM that holds both can recover it with `TPM2_ActivateCredential`. This adds the
two things a PKCS#11 client lacks:

- `CKA_TPM2_EK_PUB_BLOB` on the attestation key's private object: the public area (a
  `TPM2B_PUBLIC`) of the default RSA 2048 EK of the TCG EK Credential Profile. It is what
  `tpm2_createek` makes, byte for byte (a test compares them), so the manufacturer's EK
  certificate is for it. It is absent if the endorsement hierarchy has an auth value when the key is
  made. `CKA_TPM2_EK_CERT` is the certificate in NV index `0x01C00002`, if the TPM has one. The EK
  identifies the TPM for good: both attributes are refused without the user login, and an
  attestation key must be a private object.
- `CKM_TPM2_ACTIVATE_CREDENTIAL`, for `C_DecryptInit` / `C_Decrypt` on that key: the input is the
  marshaled `TPM2B_ID_OBJECT` followed by the `TPM2B_ENCRYPTED_SECRET`, the output the credential.
  The module makes the EK for the command (it is a primary of the endorsement hierarchy, not a child
  of the token's primary, so it is not an object of the token), authorizes it with
  `PolicySecret(TPM_RH_ENDORSEMENT)`, and flushes it. Any key but an attestation key is
  `CKR_KEY_TYPE_INCONSISTENT`; a credential that does not parse, is damaged, or was made for another
  key or Name is `CKR_ENCRYPTED_DATA_INVALID`. As with any decryption a buffer too small keeps the
  operation; any other error ends it (the module otherwise leaves a decrypt operation active after
  an error, so this is only for this mechanism).

Tests: `pkcs-activate-credential.int` checks the EK against `tpm2_createek`'s and the certificate
against the NV index's (and that neither is readable after a logout), makes credentials of three
lengths with `TPM2_MakeCredential` and recovers them, and checks the size query and a buffer too
small, a credential for another attestation key (which that key activates), a damaged one, one
truncated, with a trailing byte, empty and too long, an ordinary key and a public key object, a
parameter, the encrypting side, and no login.

### Caveats

- Tested on swtpm only. On a real TPM the endorsement hierarchy may have an auth value (the
  activation is then `CKR_GENERAL_ERROR` and the EK attributes are absent), and `CKA_TPM2_EK_PUB_BLOB`
  matches the EK certificate only where the TPM provisioned the default RSA 2048 EK.
- Only the esysdb backend ran the tests, not FAPI.
- Each attestation key generation and each activation makes an RSA 2048 EK primary: fast on swtpm,
  slow on some hardware TPMs and fTPMs. Using the persistent EK at `0x81010001` when its public area
  matches would avoid that; not done here.
- P-521 attestation keys are untested; their `CKA_EC_POINT` needs #957.

### Testing

Through nixpkgs' tpm2-pkcs11 build environment (`--enable-unit --enable-integration`, swtpm), on
this branch: `# TOTAL: 33  # PASS: 31  # SKIP: 2  # FAIL: 0`. The six unit tests and all fifteen
`pkcs-*.int` tests pass, including the three new ones (`pkcs-certify.int`, `pkcs-attest-key.int`,
`pkcs-activate-credential.int`, which run on the esysdb backend), `pkcs-crypt.int` (the decrypt
path commit 3 touches), and the existing mechanism-list and sign/verify tests; `pkcs11-tool.sh`,
`tls-tests.sh`, `nss-tests.sh`, `python-pkcs11.sh` and the two FAPI scripts pass too. Not run: the
Java tests; `openssl.sh` and `pkcs11-dbup.sh` skip in that environment.
