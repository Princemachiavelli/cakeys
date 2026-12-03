# kryoptic: a non-SO user can set CKA_TRUSTED through key generation, defeating CKA_WRAP_WITH_TRUSTED

**Verdict: reproduced on kryoptic 1.5.4 (the packaged release the cakeys profile is probed on)
and, built from source, on main 555bf5f (2026-11-30) — same result on both, 2026-12-03. No
existing issue or PR covers it.**

Per PKCS#11, `CKA_TRUSTED` on a wrapping key "can only be set to CK_TRUE by the SO user"; it is
the anchor for `CKA_WRAP_WITH_TRUSTED`, which lets a key's owner insist the key may only ever be
wrapped out under a key the SO has blessed. If an ordinary logged-in user can mark a key trusted,
that restriction no longer binds the user it is meant to bind: the user generates a trusted
wrapping key of their own and wraps the protected key out under it.

The create path (`C_CreateObject`) and the set-later path (`C_SetAttributeValue`) both refuse to
set `CKA_TRUSTED` (the cakeys profile records this, and the repro confirms `C_CreateObject` still
returns `CKR_ATTRIBUTE_TYPE_INVALID`). The **generation** path does not.

Related threads, none of them this case:

- #549 (closed) / #552 (merged, "Mark key and object attributes as unchangeable"): the same
  family — an attribute gate that let a user weaken a key — but via `C_SetAttributeValue` on
  `CKA_CLASS`. #552 hardened the *change* paths; it did not touch the *generation* gate below.
- A repo-wide text search for `NeverSettable`, `WRAP_WITH_TRUSTED` and `SettableOnlyOnCreate`
  in issues and PRs found nothing.

## Root cause

`ObjectFactory::internal_object_create` (`src/object/factory.rs`) rejects a template attribute
with:

```rust
if attr.is(unacceptable_flags) {
    return Err(CKR_ATTRIBUTE_TYPE_INVALID)?;
}
```

and `is()` is a bitflags `contains`, i.e. *all* of the given bits must be present:

```rust
pub fn is(&self, val: OAFlags) -> bool {
    if val.is_empty() { return false; }
    self.flags.contains(val)
}
```

`create_key_object` (`src/object/key.rs`) chooses `unacceptable_flags` per origin:

```rust
KeyOrigin::Create    => (OAFlags::NeverSettable,                             RequiredOnCreate),
KeyOrigin::Generate  => (OAFlags::SettableOnlyOnCreate | OAFlags::NeverSettable, RequiredOnGenerate),
KeyOrigin::Unwrap | Derive | Kem => (OAFlags::SettableOnlyOnCreate | OAFlags::NeverSettable, AlwaysRequired),
```

`CKA_TRUSTED` is declared `OAFlags::NeverSettable | OAFlags::Defval` on both the public-key and
secret-key factories (`src/object/key.rs`). On the **Create** origin, `unacceptable_flags` is the
single flag `NeverSettable`, so `contains(NeverSettable)` is true and the attribute is rejected —
the observed `C_CreateObject` behaviour. On the **Generate / Unwrap / Derive** origins,
`unacceptable_flags` is the *union* `SettableOnlyOnCreate | NeverSettable`, and `contains` wants
*both* bits. `CKA_TRUSTED` carries only `NeverSettable`, so `contains` is false, the attribute is
**not** rejected, and the caller's value is taken.

The union is clearly meant as "reject an attribute that has *any* of these flags", but `contains`
reads it as "has *all* of them." Every attribute that carries exactly one of the two flags slips
the gate on those three origins. `CKA_TRUSTED` is the one with lasting, security-relevant effect:
the other `NeverSettable` key attributes a user might inject (`CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE`,
`CKA_NEVER_EXTRACTABLE`, `CKA_KEY_GEN_MECHANISM`) are overwritten straight afterward by
`create_key_object` from the true origin, so they are accepted by the gate but do not stick.
`CKA_TRUSTED` is never re-derived, so the injected value survives.

## How it was reproduced

`upstream/kryoptic/repro-trusted/`, self-contained. Build and run:

```text
nix build --impure -f upstream/kryoptic/repro-trusted/env.nix -o result-trusted
result-trusted/run.sh result-trusted/lib/libkryoptic_pkcs11.so
```

`run.sh` makes a fresh token (SO PIN 5678, user PIN 1234), where the SO only initialises the user
PIN and logs out. `repro.py` then runs entirely in a **USER** session (opened with the user PIN)
and, via `python-pkcs11`:

1. generates an AES key with `CKA_WRAP_WITH_TRUSTED = true` (the protected key);
2. as a control, wraps it under an untrusted AES key — refused, `CKR_WRAPPING_KEY_HANDLE_INVALID`;
3. `C_CreateObject` of a trusted AES key — refused, `CKR_ATTRIBUTE_TYPE_INVALID` (the create gate
   works);
4. `C_GenerateKey` of an AES key with `CKA_TRUSTED = true` — **accepted**, and the protected key
   wraps out under it (`CKM_AES_KEY_WRAP`);
5. `C_GenerateKey` of an AES key with `CKA_LOCAL = false` — accepted by the gate, but the stored
   value is `true` (overwritten), illustrating that the gate is broken for every `NeverSettable`
   attribute while only `CKA_TRUSTED` sticks;
6. `C_GenerateKeyPair` of an RSA public key with `CKA_TRUSTED = true` — **accepted**, and the
   protected key wraps out under it (`CKM_RSA_PKCS_OAEP`).

Recorded output is in `repro-trusted/run.txt` (packaged 1.5.4). The same script was run against
main 555bf5f built from source (`cargo build --release -p kryoptic`, default features, system
OpenSSL 3) with an identical result, in `repro-trusted/run-master.txt`.

---

## Issue draft

**Title:** `CKA_TRUSTED` can be set by a non-SO user through `C_GenerateKey` / `C_GenerateKeyPair`

### Summary

PKCS#11 restricts setting `CKA_TRUSTED` to `CK_TRUE` to the SO, so that `CKA_WRAP_WITH_TRUSTED`
is a real restriction on wrapping. kryoptic enforces this on `C_CreateObject` and
`C_SetAttributeValue`, but not on key generation: a logged-in **user** (no SO session) can
generate an AES key or an RSA keypair with `CKA_TRUSTED = true` in the template, and the value is
kept. The user can then wrap a `CKA_WRAP_WITH_TRUSTED` key out under that self-minted trusted key,
which is exactly what the attribute is meant to prevent.

### Impact

`CKA_WRAP_WITH_TRUSTED` no longer constrains the authenticated user. A key marked
"only wrappable under a trusted key" can be exported under a key the user generated for the
purpose, with no SO involvement.

### Root cause

`create_key_object` passes `OAFlags::SettableOnlyOnCreate | OAFlags::NeverSettable` as the
`unacceptable_flags` for the `Generate`, `Unwrap`, `Derive` and `Kem` origins, and
`internal_object_create` tests it with `ObjectAttr::is`, i.e. bitflags `contains` (all bits). An
attribute carrying only `NeverSettable` — `CKA_TRUSTED` among them — is not rejected, because it
does not also carry `SettableOnlyOnCreate`. The `Create` origin passes the single flag
`NeverSettable` and so rejects correctly.

### Suggested fix

Treat the forbidden set as "any of", not "all of": either add an `is_any`/`intersects` helper and
use it for the creation gate, or test the flags individually
(`attr.is(NeverSettable) || attr.is(SettableOnlyOnCreate)`). A regression test should assert that
`C_GenerateKey` and `C_GenerateKeyPair` reject a template `CKA_TRUSTED = true` from a user
session, and that `CKA_TRUSTED` set by the SO (once an SO-gated path exists) is honoured.

### Reproducer

A `python-pkcs11` script in a user session; attached. It wraps a `CKA_WRAP_WITH_TRUSTED` AES key
out under a user-generated `CKA_TRUSTED` AES key and under a user-generated `CKA_TRUSTED` RSA
public key, after confirming the `C_CreateObject` and untrusted-wrap paths are refused.
