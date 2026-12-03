# kryoptic: a non-SO user can set CKA_TRUSTED on a certificate with C_SetAttributeValue

Status: **issue text drafted 2026-12-03, for review; not filed.** It is an issue only, with no fix
branch. cakeys does not depend on it, because cakeys does not use certificate trust. It was found
while doing [FEATURE-ENFORCED-SOURCE.md](FEATURE-ENFORCED-SOURCE.md). A fix there could reuse
that branch's SO path: add `CKO_CERTIFICATE` to `so_trusted`'s classes and make `CKA_TRUSTED`
`NeverSettable` on the certificate factory.

- **Reproduced:** on kryoptic 1.5.4 (nixpkgs) and on main `555bf5f` (built from source) with
  identical output: [repro-cert-trusted/run.txt](repro-cert-trusted/run.txt) and
  [run-main.txt](repro-cert-trusted/run-main.txt).
- **Prior art:** searched on 2026-12-03 for "CKA_TRUSTED", "trusted certificate" and "SO auth".
  The only hit is #372 (closed), about CKA_SENSITIVE/CKA_EXTRACTABLE, which is unrelated.
- **Related:** #623, the gate fix for key generation, unwrap and derive, is about keys, not
  certificates.
- **Run:**
  `nix build --impure -f upstream/kryoptic/repro-cert-trusted/env.nix -o result-cert && result-cert/run.sh result-cert/lib/libkryoptic_pkcs11.so`
  Pass a source build's `libkryoptic_pkcs11.so` instead to test main.

---

**Title:** A non-SO user can set CKA_TRUSTED = true on a certificate with C_SetAttributeValue

**Body:**

PKCS#11 3.1, section 4.6.3 (Certificate objects), says `CKA_TRUSTED` "can only be set to CK_TRUE
by the SO user". kryoptic enforces this on `C_CreateObject`: `basic_cert_object_create_checks` in
`src/object/certs.rs` returns `CKR_ATTRIBUTE_READ_ONLY` for `CKA_TRUSTED = true`, with the comment
"until we implement checking for SO auth". But the certificate factory declares `CKA_TRUSTED` as
`OAFlags::Defval` only, and the set path has no matching check. So a logged-in user can create the
certificate without `CKA_TRUSTED`, then set it to `true` with `C_SetAttributeValue`. The call
returns `CKR_OK`, and the stored certificate reads `CKA_TRUSTED = true` from then on, including in
new sessions.

An application that treats a token's trusted certificates as trust anchors then accepts a
certificate that the user, not the SO, chose.

Reproduced on 1.5.4 and on main 555bf5f, sqlite storage, user session only. The SO initialises
the token and the user PIN, then logs out.

```
FAIL  C_CreateObject: a certificate with CKA_TRUSTED = true, as the user (refused): AttributeReadOnly
OK    C_CreateObject: the same certificate without CKA_TRUSTED
  its CKA_TRUSTED = False
OK    C_SetAttributeValue: CKA_TRUSTED = true on it, as the user
  its CKA_TRUSTED = True
new session: CKA_TRUSTED = True
```

The reproducer is python-pkcs11 against a fresh token, with a throwaway self-signed certificate:

```python
cert = session.create_object({
    Attribute.CLASS: ObjectClass.CERTIFICATE,
    Attribute.CERTIFICATE_TYPE: CertificateType.X_509,
    Attribute.TOKEN: True, Attribute.LABEL: "plain",
    Attribute.SUBJECT: subject_der, Attribute.VALUE: cert_der,
})
cert[Attribute.TRUSTED] = True   # C_SetAttributeValue: CKR_OK
```

I expected `C_SetAttributeValue` to refuse `CKA_TRUSTED = true` outside an SO session, as
`C_CreateObject` does (`CKR_ATTRIBUTE_READ_ONLY`). Setting it back to `false` is harmless and
could stay allowed.
