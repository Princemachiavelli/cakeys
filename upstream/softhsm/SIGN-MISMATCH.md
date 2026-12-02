# SoftHSM: C_SignInit accepts a P-256 key for DSA/RSA/EdDSA mechanisms, then C_Sign crashes

**Verdict: reproduced on 2.7.0, already fixed on main, so there is nothing new to file.**

The fix is softhsm/SoftHSMv2 PR #854, "fix: check key type in C_SignInit/C_VerifyInit to
prevent crash". It was merged on 2026-03-23 as 5a3466f, after 2.7.0 (2026-01-20), and no
release contains it yet: `gh release list` shows 2.7.0 as the latest. On main 8791ac1
(2026-11-25), built from source, the same script gets `CKR_KEY_TYPE_INCONSISTENT` from every
mismatched `C_SignInit` and has no crash. No open or closed issue on this exists apart from the
PR. The nearest are #625 ("segfault on C_Sign", closed 2021, unrelated) and #852. #852 is a
crash in `C_SessionCancel` under pkcs11-provider, closed as resolved indirectly, and has a
different cause.

The OPEN.md "SoftHSM, to reproduce" crash is the same class. With a P-256 private key, **every
`CKM_DSA*` mechanism and `CKM_RSA_PKCS_PSS` segfault in `C_Sign`**, and `CKM_RSA_X_509` makes
SoftHSM call `exit(5)`. Each fails 10 times in 10, so the crash is deterministic, not a race.
The original mechanism is still not proven. Of these mechanisms, caprobe signs with
`CKM_RSA_PKCS_PSS` (with SHA-256/MGF1-SHA256/32 parameters,
`crates/caprobe/src/probe/asymmetric.rs:761`), and that crashes here 10 times in 10. caprobe has
no `CKM_DSA*` or `CKM_RSA_X_509` signing, and its `CKM_EDDSA` and other RSA mechanisms only get
`CKR_GENERAL_ERROR`. So `CKM_RSA_PKCS_PSS` under the shim's `use_label` is the likely cause of
the 2026-11-14 crash, but not a proven one.

## Reproduction

Files: `repro-sign-mismatch/sign_mismatch.c` (the PKCS#11 client),
`repro-sign-mismatch/repro.sh` (the driver), and `repro-sign-mismatch/softhsm-main.nix`
(SoftHSM main built like nixpkgs' 2.7.0).

```sh
cd softhsm-sign-mismatch
nix shell nixpkgs#softhsm nixpkgs#gcc nixpkgs#p11-kit.dev nixpkgs#pkg-config nixpkgs#ripgrep \
  -c ./repro.sh "" 10                         # nixpkgs' SoftHSM 2.7.0
nix build --impure -f softhsm-main.nix --no-link --print-out-paths   # main 8791ac1
nix shell ...same... -c ./repro.sh <main>/lib/softhsm/libsofthsm2.so 10
```

`repro.sh` makes a fresh token and generates a token P-256 key pair (`CKM_EC_KEY_PAIR_GEN`). It
lists every mechanism whose `C_GetMechanismInfo` has `CKF_SIGN`. For each mechanism, it runs a
new process 10 times, and each process does `C_Initialize`, login, `C_SignInit(mechanism, EC
private key)`, and, if that returns `CKR_OK`, `C_Sign` on 32 bytes into a 2048-byte buffer. The
PSS mechanisms get well-formed `CK_RSA_PKCS_PSS_PARAMS` (SHA-1/224/256/384/512 with the matching
MGF1 and salt length), so that a parameter check cannot hide the missing key-type check.

### 2.7.0 (nixpkgs, `repro-sign-mismatch/run-2.7.0.txt`)

`init` is `C_SignInit`'s return value and `sign` is `C_Sign`'s: 0x0 is CKR_OK, 0x5 is
CKR_GENERAL_ERROR, and 0x63 is CKR_KEY_TYPE_INCONSISTENT.

| Mechanisms | `C_SignInit` | `C_Sign` |
|---|---|---|
| `CKM_ECDSA`, `CKM_ECDSA_SHA1/224/256/384/512` (correct) | OK | OK, 64 bytes |
| **`CKM_DSA`, `CKM_DSA_SHA1/224/256/384/512`** | **OK** (wrong) | **SIGSEGV** (10/10 each) |
| **`CKM_RSA_PKCS_PSS`** | **OK** (wrong) | **SIGSEGV** (10/10) |
| **`CKM_RSA_X_509`** | **OK** (wrong) | **process exits with status 5** (10/10) |
| `CKM_RSA_PKCS`, `CKM_MD5/SHA1/SHA224/SHA256/SHA384/SHA512_RSA_PKCS`, `CKM_SHA1/224/256/384/512_RSA_PKCS_PSS`, `CKM_EDDSA` | OK (wrong) | CKR_GENERAL_ERROR |
| `CKM_*_HMAC`, `CKM_AES_CMAC`, `CKM_DES3_CMAC` | CKR_KEY_TYPE_INCONSISTENT (correct) | n/a |

Backtraces (gdb, 2.7.0, OpenSSL 3.5.9):

```text
CKM_DSA:          BN_is_odd <- BN_mod_exp <- OSSLDSAPrivateKey::createOSSLKey()
                  <- OSSLDSAPrivateKey::getOSSLKey() <- OSSLDSA::sign <- SoftHSM::C_Sign
CKM_RSA_PKCS_PSS: BN_num_bits <- ossl_rsa_padding_add_PKCS1_PSS_mgf1
                  <- RSA_padding_add_PKCS1_PSS_mgf1 <- OSSLRSA::sign <- SoftHSM::C_Sign
CKM_RSA_X_509:    exit <- FatalException <- C_Sign.cold      (exit status 5)
```

The MAC path (`MacSignInit`) already checked the key type in 2.7.0. The asymmetric path
(`AsymSignInit`) chose the algorithm from the mechanism alone and then read that algorithm's
attributes (DSA p/q/g, RSA modulus) from the EC key object. Those attributes are absent, so
OpenSSL received empty BIGNUMs. `AsymVerifyInit` has the same shape, and #854 fixes it too. The
script does not exercise verification.

### main 8791ac1 (`repro-sign-mismatch/run-main-8791ac1.txt`)

Every DSA, RSA, EdDSA, ML-DSA, SLH-DSA, HMAC and CMAC mechanism now gets
`CKR_KEY_TYPE_INCONSISTENT` at `C_SignInit`, and the ECDSA ones (SHA-3 variants included) sign.
The four `CKM_SHA3_*_RSA_PKCS_PSS` mechanisms, which main adds, return `CKR_ARGUMENTS_BAD`,
because the script gives no PSS parameters for SHA-3. The result for them does not depend on the
key type.

## What to do instead of an issue

- **cakeys**: OPEN.md's "SoftHSM, to reproduce" entry can be closed as "#854, fixed after
  2.7.0". If the probe should not crash on stock 2.7.0, either backport #854 as a fifth patch in
  `upstream/softhsm/` (as 0002/0003 backport #857/#897), or keep the probe from pairing a key
  with a mechanism of another key type.
- **Optional upstream comment**: there is no open thread to comment on, because #854 is merged.
  If one is wanted, the place is a release request, and the draft below would go there or into
  a new discussion. It is not filed.

> SoftHSM 2.7.0 crashes the calling process (SIGSEGV in `C_Sign`, or `exit(5)` from
> `FatalException`) when `C_SignInit` is given a key of another type than the mechanism's:
> for example, an EC P-256 private key with `CKM_DSA*`, `CKM_RSA_PKCS_PSS` or `CKM_RSA_X_509`.
>
> # 854 fixed this on main in March, and main 8791ac1 returns `CKR_KEY_TYPE_INCONSISTENT` for all
>
> of them. Any application that lets a caller choose the mechanism can be taken down by this,
> so a 2.7.1 with #854 (and #857/#897) would help distributions. Reproduction: a one-file C
> client that tries every `CKF_SIGN` mechanism with a P-256 key, one process per attempt.
