# kryoptic: a USER session (no SO) makes a key with CKA_TRUSTED = true through key generation,
# then wraps a CKA_WRAP_WITH_TRUSTED key under it. Usage: python3 -I repro.py MODULE LABEL USERPIN
import sys

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, MGF, ObjectClass
from pkcs11.exceptions import PKCS11Error

lib = pkcs11.lib(sys.argv[1])
token = lib.get_token(token_label=sys.argv[2])


def step(what, fn):
    try:
        r = fn()
        print(f"OK    {what}")
        return r
    except PKCS11Error as e:
        print(f"FAIL  {what}: {type(e).__name__}")
        return None


with token.open(user_pin=sys.argv[3], rw=True) as s:
    secret = s.generate_key(KeyType.AES, 256, label="secret", template={
        Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: True,
        Attribute.WRAP_WITH_TRUSTED: True})
    print("secret: CKA_WRAP_WITH_TRUSTED =", secret[Attribute.WRAP_WITH_TRUSTED])

    plain = s.generate_key(KeyType.AES, 256, label="untrusted-kek",
                           template={Attribute.WRAP: True})
    step("control: wrap under an untrusted AES key (must fail)",
         lambda: plain.wrap_key(secret, mechanism=Mechanism.AES_KEY_WRAP))

    step("C_CreateObject: an AES key with CKA_TRUSTED = true",
         lambda: s.create_object({
             Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.KEY_TYPE: KeyType.AES,
             Attribute.VALUE: bytes(32), Attribute.WRAP: True, Attribute.TRUSTED: True}))

    kek = step("C_GenerateKey: an AES key with CKA_TRUSTED = true, as the user",
               lambda: s.generate_key(KeyType.AES, 256, label="user-trusted-kek", template={
                   Attribute.WRAP: True, Attribute.TRUSTED: True}))
    if kek is not None:
        print("  its CKA_TRUSTED =", kek[Attribute.TRUSTED])
        w = step("wrap the WRAP_WITH_TRUSTED secret under it (CKM_AES_KEY_WRAP)",
                 lambda: kek.wrap_key(secret, mechanism=Mechanism.AES_KEY_WRAP))
        if w is not None:
            print(f"  {len(w)} bytes of wrapped secret, under a key the user chose")

    # Not CKA_TRUSTED-specific: any NeverSettable attribute slips through generation the same
    # way. CKA_LOCAL = false on a generated key would falsely claim the key came from outside.
    loc = step("C_GenerateKey: a generated AES key with CKA_LOCAL = false (a provenance lie)",
               lambda: s.generate_key(KeyType.AES, 256, label="fake-local", template={
                   Attribute.LOCAL: False}))
    if loc is not None:
        print("  its CKA_LOCAL =", loc[Attribute.LOCAL], "(generation always sets this true)")

    pair = step("C_GenerateKeyPair: an RSA public key with CKA_TRUSTED = true, as the user",
                lambda: s.generate_keypair(KeyType.RSA, 2048, label="user-trusted-rsa",
                                           public_template={Attribute.WRAP: True,
                                                            Attribute.TRUSTED: True}))
    if pair is not None:
        pub = pair[0]
        print("  its CKA_TRUSTED =", pub[Attribute.TRUSTED])
        step("wrap the secret under it (CKM_RSA_PKCS_OAEP, SHA-1)",
             lambda: pub.wrap_key(secret, mechanism=Mechanism.RSA_PKCS_OAEP,
                                  mechanism_param=(Mechanism.SHA_1, MGF.SHA1, None)))
