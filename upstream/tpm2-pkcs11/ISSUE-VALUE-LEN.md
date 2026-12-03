# tpm2-pkcs11: a secret key made by C_CreateObject has no CKA_VALUE_LEN

**Status: parked, 2026-12-03. Not filing.** cakeys does not use this fix (its vendored
tpm2-pkcs11 does not apply 0005). If the open, approved #953 merges, the defect remains only for
readable generic secrets. Those secrets are unusable anyway without `CKA_ALLOWED_MECHANISMS`
(#956). Look at this again only if that case comes to matter.

**Verdict: reproduced on 1.10.1 (nixpkgs) with swtpm. The cause is in master a5156c5, and a
small patch is attached and tested.** No issue or PR covers this. Searches for `CKA_VALUE_LEN`,
"C_CreateObject AES" and "secret key C_CreateObject" found only these neighbours:

- **#956** (open, AlexLaroche, 2026-11-10) reports that `C_CreateObject` stores a secret key
  without `CKA_ALLOWED_MECHANISMS`. It is the same function, `handle_secret_object()`, and the
  same class of defect (the function adds no key attributes), but a different attribute. Its
  option "refuse such templates" would make this issue moot.
- **#953** (open, approved, not merged, "Support PKCS#11 v3.0, v3.1 and v3.2") moves
  `C_CreateObject` of AES keys, and of generic secrets that are not readable, into the TPM
  (`key_import_secret` → `secret_key_attrs`), and that path adds `CKA_VALUE_LEN`. A generic
  secret with `CKA_EXTRACTABLE=true` or `CKA_SENSITIVE=false` "stays a plain object" made by
  `handle_secret_object()`, which #953 leaves unchanged, and so do the secret key types other
  than AES and HMAC. Reading the diff (#953 was not built), the defect survives #953 for those
  keys.
- #688 (open, "Support importing HMAC keys") is related only.

Filing choice: a new issue, given below, that cross-links #956 and #953. If the maintainers
prefer one thread for `handle_secret_object()`, the alternative is a comment on #956, also below.

---

## Issue draft

**Title:** C_CreateObject stores a secret key without CKA_VALUE_LEN (CKR_ATTRIBUTE_TYPE_INVALID on read)

### Summary

A `CKO_SECRET_KEY` (`CKK_AES` or `CKK_GENERIC_SECRET`) made by `C_CreateObject` has no
`CKA_VALUE_LEN`. `C_GetAttributeValue(CKA_VALUE_LEN)` returns `CKR_ATTRIBUTE_TYPE_INVALID` for
it. A key of the same kind made by `tpm2_ptool addkey` has the attribute (32 for AES-256).

PKCS#11 lists `CKA_VALUE_LEN` among the attributes of both key types. Its footnotes say it is not
given at creation, so the token must set it from `CKA_VALUE`. PKCS#11 v3.1 §6.10.2, Table 101
(AES Secret Key Object Attributes):

```text
CKA_VALUE1,4,6,7   Byte array Key value (16, 24, or 32 bytes)
CKA_VALUE_LEN2,3,6 CK_ULONG   Length in bytes of key value
```

§6.8.2, Table 99 (Generic Secret Key Object Attributes): `CKA_VALUE_LEN2,3 CK_ULONG Length in
bytes of key value`. §4.2, Table 11, footnote 2: "MUST not be specified when object is created
with C_CreateObject."

Clients that check a key's length before using it (key-wrap sizes, a policy on the key's
strength) cannot do so for imported keys, and they cannot tell a missing attribute from a key
type that has no length.

### Version

1.10.1 (nixpkgs), esysdb store, swtpm 0.10.1 behind tpm2-abrmd. The code is unchanged on master
a5156c5.

### Steps to reproduce

In an RW user session, call `C_CreateObject` with `CKA_CLASS=CKO_SECRET_KEY`,
`CKA_KEY_TYPE=CKK_AES` (or `CKK_GENERIC_SECRET`), `CKA_TOKEN=CK_FALSE` and `CKA_VALUE` = 32
random bytes. Then call `C_GetAttributeValue(CKA_VALUE_LEN)`.

A python-pkcs11 script that does this (`value_len.py`), and a driver that starts swtpm,
tpm2-abrmd and a store with token `repro` (`repro.sh`), give this output:

```text
CKK_AES: C_CreateObject CKR_OK; CKA_VALUE_LEN -> AttributeTypeInvalid () WRONG (expected 32)
CKK_GENERIC_SECRET: C_CreateObject CKR_OK; CKA_VALUE_LEN -> AttributeTypeInvalid () WRONG (expected 32)
CKK_GENERIC_SECRET, CKA_EXTRACTABLE=true CKA_SENSITIVE=false: C_CreateObject CKR_OK; CKA_VALUE_LEN -> AttributeTypeInvalid () WRONG (expected 32)
CKK_AES with CKA_VALUE_LEN=16 and a 32-byte CKA_VALUE: CKR_OK, CKA_VALUE_LEN -> 16
control control-aes (tpm2_ptool addkey, AES): CKA_VALUE_LEN -> 32
```

The fourth line shows a related problem. A template that does give `CKA_VALUE_LEN` (which
footnote 2 forbids) is stored as given, even when it disagrees with `CKA_VALUE`.

### Cause

`object_create()` passes `CKO_SECRET_KEY` to `handle_secret_object()` (src/lib/object.c,
around line 1107). That function only typifies the template and calls
`attr_common_add_storage()`, and nothing derives `CKA_VALUE_LEN` from `CKA_VALUE`. The tools
path sets the attribute (`tools/tpm2_pkcs11/objects.py`: `privattrs[CKA_VALUE_LEN] =
public_yaml_data['sym-keybits'] // 8`), which is why `tpm2_ptool addkey` keys have it.

### Suggested fix

In `handle_secret_object()`, after `attr_common_add_storage()`: if the template has
`CKA_VALUE` and no `CKA_VALUE_LEN`, add `CKA_VALUE_LEN` set to the length of `CKA_VALUE`. If the
template gives a `CKA_VALUE_LEN` that disagrees with `CKA_VALUE`, return
`CKR_TEMPLATE_INCONSISTENT`. A patch against master is attached. It is 26 added lines in one
function, applies cleanly to a5156c5, and was tested on 1.10.1, where all three keys above then
read 32 and the inconsistent template is refused. It accepts a matching `CKA_VALUE_LEN` rather
than refusing every template that gives the attribute, because some clients send it. If you
prefer the strict reading of footnote 2, the `else` branch can refuse it outright. The function
also does not reach #953's new TPM import path, so the patch is independent of that PR.

### Related

- #956: same function, `CKA_ALLOWED_MECHANISMS`.
- #953: its TPM import path for AES and HMAC keys sets `CKA_VALUE_LEN`, but readable generic
  secrets still go through `handle_secret_object()`.

---

## Alternative: comment on #956

> Same function, another missing attribute: `handle_secret_object()` also never sets
> `CKA_VALUE_LEN`. PKCS#11 lists it for AES (Table 101) and generic secret keys (Table 99), and
> footnote 2 says it is not given to `C_CreateObject`, so the token has to derive it from
> `CKA_VALUE`. On 1.10.1 with swtpm, `C_GetAttributeValue(CKA_VALUE_LEN)` returns
> `CKR_ATTRIBUTE_TYPE_INVALID` for AES and generic secret keys made this way, and a template
> with `CKA_VALUE_LEN=16` and a 32-byte `CKA_VALUE` is stored as 16. If the fix for this issue
> keeps `C_CreateObject` of secret keys (the second option), it could add
> `CKA_VALUE_LEN = len(CKA_VALUE)` in the same place. I have a small patch for that part if it
> helps. #953 sets it on its TPM import path, but a readable generic secret still goes through
> `handle_secret_object()`.

---

## Files

- `repro-value-len/repro.sh`: starts swtpm, D-Bus and tpm2-abrmd, then `tpm2_ptool init`,
  `addtoken` and `addkey` (the control), then runs `value_len.py`.
- `repro-value-len/value_len.py`: the PKCS#11 client (python-pkcs11).
- `0005-object-set-CKA_VALUE_LEN-of-a-created-secret-key.patch`: against master
  a5156c5 (`git apply --check` passes there). It also applies to 1.10.1.
- `repro-value-len/tpm2-pkcs11-patched.nix`: nixpkgs' 1.10.1 with the patch.
- `repro-value-len/run-1.10.1-stock.txt` and `run-1.10.1-patched.txt`: the outputs.

Run it with:

```sh
py=$(nix build --no-link --print-out-paths --impure --expr \
  '(import (builtins.getFlake "nixpkgs") {}).python3.withPackages (p: [p.python-pkcs11])')
nix shell nixpkgs#tpm2-pkcs11 nixpkgs#swtpm nixpkgs#tpm2-abrmd nixpkgs#tpm2-tools nixpkgs#dbus "$py" \
  -c ./repro-value-len/repro.sh "$(nix build --no-link --print-out-paths nixpkgs#tpm2-pkcs11.out)/lib/libtpm2_pkcs11.so"
```

Notes:

- FAPI warnings print at the top of each run, even with `TPM2_PKCS11_BACKEND=esysdb`. Their
  cause was not investigated. The esysdb token works regardless.
- Only the patch's own code path was tested. tpm2-pkcs11's unit and integration suites were not
  run on it (`doCheck = false`).
- The patch carries only a `Subject:` header, so it works with `git apply`. For `git am` or a
  PR, commit it with an author first.
- To attach upstream: `value_len.py`, the swtpm setup steps from `repro.sh`, and the patch.
