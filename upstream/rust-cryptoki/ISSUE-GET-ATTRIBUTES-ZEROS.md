# rust-cryptoki: get_attributes returns zeros for entries a module left untouched

**Verdict: reproduced on cryptoki 0.12.1 (ae5285f, the latest release), on 2e4ff5d (an older
main commit, which cakeys pins), and on main 065d17d (2026-12-02). Each was run over SoftHSM 2.7.0
behind a stand-in interposer that leaves the entries untouched. No existing issue or PR covers
it.**

Related threads, none of them about this case:

- #386 (open): `CK_UNAVAILABLE_INFORMATION` handling loses which attribute failed.
- #383 (open): pass 2 trusts a length larger than the buffer it supplied.
- #323 (closed): zero-length attributes with invalid pointers.
- #301 (closed, unmerged): handle an attribute size of -1.
- #341 (merged, "Accelerate fetching attributes from an object handle"): judging by its title,
  this is probably where the preallocated fixed-size buffers came from. The history was not
  checked.
- No open PR touches `object_management.rs`, apart from #373, which is cakeys' own HMAC
  key-type fix and unrelated.

The fix for #383 would not catch this, because an untouched entry's length is never larger than
its buffer.

**How it was reproduced.** p11-fault has no "untouched" mode yet. FAULT_SHIM.md lists
`untouched = true` under "Still to add", and `rg untouched crates/p11-fault/src` finds nothing.
So the defect is modelled by an 85-line C forwarder, `repro-untouched/untouched.c`.
For the attribute types in `$UNTOUCHED_TYPES`, it answers `CKR_ATTRIBUTE_TYPE_INVALID` and leaves
those template entries as the caller passed them. Every other entry is filled by SoftHSM.
p11-fault's existing `drop = true` rule, which sets `ulValueLen` to `CK_UNAVAILABLE_INFORMATION`
as the spec requires, serves as the conforming control (`.#p11-fault`, unmodified). Once
p11-fault gains `untouched = true`, case 2 below should be re-run through it before filing, as
OPEN.md asks.

---

## Issue draft

**Title:** `get_attributes` returns zeroed values for attributes a module answers with CKR_ATTRIBUTE_TYPE_INVALID but leaves untouched

### Summary

`Session::get_attributes` gives each fixed-size attribute a zeroed buffer of its size in pass 1
(`pValue` set, `ulValueLen = size`). If the module returns `CKR_ATTRIBUTE_TYPE_INVALID` without
setting that entry's `ulValueLen` to `CK_UNAVAILABLE_INFORMATION`, the entry still looks
satisfied: its pointer is set and its length fits the buffer. So it goes into `pass1_indices`,
and the zeros come back as a real value. The caller gets `Modifiable(false)`,
`Destroyable(false)`, or `KeyGenMechanism(CKM_RSA_PKCS_KEY_PAIR_GEN)` on an EC key, and has no
way to tell that the module never answered for them. A variable-size attribute left untouched
(`pValue` NULL, `ulValueLen` still 0) comes back as an empty value, for example `Label([])`.

Strictly, this is a module defect. PKCS#11 v3.1 §5.7.5, case 2: "if the specified value for the
object is invalid (the object does not possess such an attribute), then the ulValueLen field in
that triple is modified to hold the value CK_UNAVAILABLE_INFORMATION". The same section also
says that a call returning `CKR_ATTRIBUTE_TYPE_INVALID` "MUST nonetheless have processed every
attribute in the template". But such modules exist. In google/native-pkcs11 (main a4e80f3,
`native-pkcs11/src/lib.rs`, `C_GetAttributeValue`), an attribute type the crate does not know
fails `try_into()` and returns early through `?`. That entry, and every entry after it, keeps
whatever the caller passed in. Here the module's defect becomes a silent wrong value in a safe
API.
Booleans like `CKA_MODIFIABLE`, `CKA_DESTROYABLE` and `CKA_WRAP_WITH_TRUSTED` are exactly the
attributes where `false` is a meaningful, policy-relevant answer.

### Reproduction

The token is SoftHSM 2.7.0 with a P-256 key pair. A small interposer module forwards everything
to SoftHSM, but for `CKA_MODIFIABLE`, `CKA_COPYABLE`, `CKA_DESTROYABLE`, `CKA_KEY_GEN_MECHANISM`
and `CKA_WRAP_WITH_TRUSTED` it returns `CKR_ATTRIBUTE_TYPE_INVALID` and does not touch their
entries. This call on the private key gave identical results on cryptoki 0.12.1 (ae5285f),
2e4ff5d and main (065d17d):

```rust
session.get_attributes(key, &[Class, KeyType, Sign, Modifiable, Copyable, Destroyable,
                              KeyGenMechanism, WrapWithTrusted, Label])
```

The output below is verbatim from the probe on 0.12.1. `MechanismType { val: 4160 }` is
`CKM_EC_KEY_PAIR_GEN`, `val: 0` is `CKM_RSA_PKCS_KEY_PAIR_GEN`, and `Label([101, 99])` is
"ec". Case 1 is the truth. Case 2 is the untouched entries. Case 2b leaves only `CKA_LABEL`
untouched, a variable-size attribute. Case 3 answers the same five attributes as the spec says
(`ulValueLen = CK_UNAVAILABLE_INFORMATION`), and cryptoki correctly omits them:

```text
1. SoftHSM 2.7.0 directly:
  Class(ObjectClass { val: 3 })
  KeyType(KeyType { val: 3 })
  Sign(true)
  Modifiable(true)
  Copyable(true)
  Destroyable(true)
  KeyGenMechanism(MechanismType { val: 4160 })
  WrapWithTrusted(false)
  Label([101, 99])
  missing (reported unavailable): []
2. untouched (CKA_MODIFIABLE,CKA_COPYABLE,CKA_DESTROYABLE,CKA_KEY_GEN_MECHANISM,CKA_WRAP_WITH_TRUSTED left as passed, CKR_ATTRIBUTE_TYPE_INVALID):
  Class(ObjectClass { val: 3 })
  KeyType(KeyType { val: 3 })
  Sign(true)
  Modifiable(false)
  Copyable(false)
  Destroyable(false)
  KeyGenMechanism(MechanismType { val: 0 })
  WrapWithTrusted(false)
  Label([101, 99])
  missing (reported unavailable): []
2b. untouched CKA_LABEL only (a variable-size attribute):
  Class(ObjectClass { val: 3 })
  KeyType(KeyType { val: 3 })
  Sign(true)
  Modifiable(true)
  Copyable(true)
  Destroyable(true)
  KeyGenMechanism(MechanismType { val: 4160 })
  WrapWithTrusted(false)
  Label([])
  missing (reported unavailable): []
3. p11-fault drop = true (ulValueLen = CK_UNAVAILABLE_INFORMATION) on the same types:
  Class(ObjectClass { val: 3 })
  KeyType(KeyType { val: 3 })
  Sign(true)
  Label([101, 99])
  missing (reported unavailable): [Modifiable, Copyable, Destroyable, KeyGenMechanism, WrapWithTrusted]
```

The interposer (`untouched.c`, about 85 lines of C) and the probe (about 80 lines of Rust over
cryptoki) are attached. Case 3 uses a fault-injecting PKCS#11 shim that sets the length to
`CK_UNAVAILABLE_INFORMATION`. Any conforming module gives the same result.

### Where

`cryptoki/src/session/object_management.rs`, `get_attributes`, step 3. An entry with a non-null
`pValue` and `ulValueLen <= buffers[i].len()` is taken as satisfied, whatever the call's return
value was. For variable-size entries, pass 1 sends `ulValueLen = 0`, so an untouched entry reads
as a legitimate zero-length attribute ("even if ulValueLen is 0, we still need to fetch as 0
length attributes are legit").

### Possible fixes (defensive, the module is at fault)

1. **NULL-pointer entries: pre-set `ulValueLen = CK_UNAVAILABLE_INFORMATION` instead of 0.** With
   `pValue == NULL`, the input length has no meaning, and case 3 says the module overwrites it.
   So an entry the module never touches stays "unavailable". This costs nothing and fixes the
   variable-size case.
2. **Fixed-size entries: re-check only when pass 1 did not return `CKR_OK`.** With a buffer,
   `ulValueLen` must be the buffer size on input, so the same trick cannot be used in pass 1.
   When pass 1 returns `CKR_ATTRIBUTE_TYPE_INVALID` or `CKR_ATTRIBUTE_SENSITIVE`, the
   prefilled entries cannot be trusted from a non-conforming module. Re-query those entries with
   `pValue = NULL` and `ulValueLen = CK_UNAVAILABLE_INFORMATION`, and keep only those whose
   length the module then sets. For the fully conforming path (`CKR_OK`), the current single
   call is kept, and the extra call happens only in the error case.
3. A more robust but chattier variant: on a non-`CKR_OK` pass 1, fetch each attribute in its
   own `C_GetAttributeValue` call. Each return value is then unambiguous per attribute, which
   would also address #386, where the caller cannot tell which attribute failed.

A test could use a mock module (like the one in #383) that leaves an entry untouched and returns
`CKR_ATTRIBUTE_TYPE_INVALID`.

---

## Files

- `repro-untouched/untouched.c`: the interposer (`UNTOUCHED_MODULE`,
  `UNTOUCHED_TYPES`).
- `repro-untouched/probe/`: the Rust client. `run.sh` substitutes the cryptoki
  revision into its `Cargo.toml`.
- `repro-untouched/run.sh`: builds both, makes a SoftHSM token, and runs the
  cases. The fourth case (p11-fault `drop = true`) runs when the path of `libp11_fault.so` is
  given.
- `repro-untouched/run.txt`: the full output for the three revisions.

To attach upstream: `untouched.c`, `probe/` (Cargo.toml with a concrete rev, and main.rs), and
the output above. `run.sh` is cakeys-local, because it uses the p11-fault path.

```sh
fault=$(nix build --no-link --print-out-paths .#p11-fault)
nix shell nixpkgs#softhsm nixpkgs#gcc nixpkgs#cargo nixpkgs#rustc \
  -c ./repro-untouched/run.sh "$fault/lib/libp11_fault.so"
```

In cakeys, through native-pkcs11, this makes the observed policy record `CKA_MODIFIABLE`,
`CKA_COPYABLE`, `CKA_DESTROYABLE` and `CKA_WRAP_WITH_TRUSTED` as false, and
`CKA_KEY_GEN_MECHANISM` as `CKM_RSA_PKCS_KEY_PAIR_GEN` (OPEN.md, "rust-cryptoki, untouched
attributes read as zero"). The run here uses the interposer, not native-pkcs11 itself.

Aside, for a separate native-pkcs11 report (not verified by a run): in the same function, line
597 sets `attribute.ulValueLen = value.len()` before line 601 compares `ulValueLen` with
`value.len()`. So the `BufferTooSmall` branch can never fire, and a caller's buffer smaller
than the value is overrun by `copy_from_slice`.
