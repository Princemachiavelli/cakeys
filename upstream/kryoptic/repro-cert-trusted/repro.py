# kryoptic: a USER session (no SO) sets CKA_TRUSTED = true on an X.509 certificate with
# C_SetAttributeValue, although C_CreateObject refuses the same value.
# Usage: python3 -I repro.py MODULE LABEL USERPIN CERT.der
import sys

import pkcs11
from asn1crypto import x509
from pkcs11 import Attribute, CertificateType, ObjectClass
from pkcs11.exceptions import PKCS11Error

lib = pkcs11.lib(sys.argv[1])
token = lib.get_token(token_label=sys.argv[2])
der = open(sys.argv[4], "rb").read()
subject = x509.Certificate.load(der).subject.dump()


def step(what, fn):
    try:
        r = fn()
        print(f"OK    {what}")
        return r
    except PKCS11Error as e:
        print(f"FAIL  {what}: {type(e).__name__}")
        return None


def cert_template(label, extra=None):
    t = {
        Attribute.CLASS: ObjectClass.CERTIFICATE,
        Attribute.CERTIFICATE_TYPE: CertificateType.X_509,
        Attribute.TOKEN: True,
        Attribute.LABEL: label,
        Attribute.SUBJECT: subject,
        Attribute.VALUE: der,
    }
    t.update(extra or {})
    return t


with token.open(user_pin=sys.argv[3], rw=True) as s:
    step("C_CreateObject: a certificate with CKA_TRUSTED = true, as the user (refused)",
         lambda: s.create_object(cert_template("trusted-at-create", {Attribute.TRUSTED: True})))

    cert = step("C_CreateObject: the same certificate without CKA_TRUSTED",
                lambda: s.create_object(cert_template("plain")))
    if cert is not None:
        print("  its CKA_TRUSTED =", cert[Attribute.TRUSTED])

        def set_trusted():
            cert[Attribute.TRUSTED] = True

        step("C_SetAttributeValue: CKA_TRUSTED = true on it, as the user", set_trusted)
        print("  its CKA_TRUSTED =", cert[Attribute.TRUSTED])

# A fresh session reads the stored value, not a cached one.
with token.open(user_pin=sys.argv[3]) as s:
    for c in s.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE, Attribute.LABEL: "plain"}):
        print("new session: CKA_TRUSTED =", c[Attribute.TRUSTED])
