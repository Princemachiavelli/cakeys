# CKM_RSA_AES_KEY_WRAP interop between two PKCS#11 modules, one module per process.
# Usage: python3 -I xcheck.py STEP MODULE TOKEN PIN DIR [HASH]
#   rsa-pair   make the RSA 2048 transport pair, write its public half to DIR
#   trust      as the SO (PIN is the SO PIN), create the trusted wrap-only copy of DIR's key
#   import     as the user, create an untrusted wrap-only copy of DIR's key
#   wrap       make an AES-256 key and an RSA private key, wrap both under the copy into DIR
#   unwrap     unwrap DIR's blobs with the transport private key and compare
import ctypes
import os
import sys

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, MGF, ObjectClass
from pkcs11.exceptions import PKCS11Error
from pkcs11.constants import DEFAULT

step, module, label, pin, d = sys.argv[1:6]
hashname = sys.argv[6] if len(sys.argv) > 6 else "sha256"

# python-pkcs11 has no RSA_AES_KEY_WRAP member; mint one with the PKCS#11 value.
RSA_AES = int.__new__(Mechanism, 0x1054)
RSA_AES._name_, RSA_AES._value_ = "RSA_AES_KEY_WRAP", 0x1054


class Oaep(ctypes.Structure):
    _fields_ = [("hashAlg", ctypes.c_ulong), ("mgf", ctypes.c_ulong), ("source", ctypes.c_ulong),
                ("pSourceData", ctypes.c_void_p), ("ulSourceDataLen", ctypes.c_ulong)]


class RsaAes(ctypes.Structure):
    _fields_ = [("ulAESKeyBits", ctypes.c_ulong), ("pOAEPParams", ctypes.c_void_p)]


HASHES = {"sha1": (Mechanism.SHA_1, MGF.SHA1), "sha256": (Mechanism.SHA256, MGF.SHA256)}
h, mgf = HASHES[hashname]
oaep = Oaep(int(h), int(mgf), 1, None, 0)  # CKZ_DATA_SPECIFIED, no label
param = bytes(RsaAes(256, ctypes.addressof(oaep)))  # oaep stays alive for the whole process

lib = pkcs11.lib(module)
token = lib.get_token(token_label=label)


def path(name):
    return os.path.join(d, name)


def put(name, data):
    with open(path(name), "wb") as f:
        f.write(data)


def get(name):
    with open(path(name), "rb") as f:
        return f.read()


def copy_template(trusted):
    t = {Attribute.CLASS: ObjectClass.PUBLIC_KEY, Attribute.KEY_TYPE: KeyType.RSA,
         Attribute.TOKEN: True, Attribute.PRIVATE: False,
         Attribute.MODULUS: get("modulus"), Attribute.PUBLIC_EXPONENT: get("exponent"),
         Attribute.WRAP: True, Attribute.ENCRYPT: False, Attribute.VERIFY: False,
         Attribute.LABEL: "transport-copy" if trusted else "transport-untrusted"}
    if trusted:
        t[Attribute.TRUSTED] = True
    return t


if step == "rsa-pair":
    with token.open(user_pin=pin, rw=True) as s:
        pub, _ = s.generate_keypair(KeyType.RSA, 2048, store=True, label="transport",
                                    public_template={Attribute.WRAP: True},
                                    private_template={Attribute.UNWRAP: True})
        put("modulus", pub[Attribute.MODULUS])
        put("exponent", pub[Attribute.PUBLIC_EXPONENT])
    print(f"{step}: ok")

elif step in ("trust", "import"):
    kw = {"so_pin": pin} if step == "trust" else {"user_pin": pin}
    with token.open(rw=True, **kw) as s:
        o = s.create_object(copy_template(step == "trust"))
        print(f"{step}: ok, CKA_TRUSTED = {o[Attribute.TRUSTED]}")

elif step == "wrap":
    with token.open(user_pin=pin, rw=True) as s:
        copy = s.get_key(object_class=ObjectClass.PUBLIC_KEY, label="transport-copy")
        value = os.urandom(32)
        constrained = {Attribute.EXTRACTABLE: True, Attribute.WRAP_WITH_TRUSTED: True}
        aes = s.create_object({Attribute.CLASS: ObjectClass.SECRET_KEY,
                               Attribute.KEY_TYPE: KeyType.AES, Attribute.VALUE: value,
                               Attribute.SENSITIVE: False, **constrained})
        rpub, rpriv = s.generate_keypair(KeyType.RSA, 2048, store=False,
                                         private_template={Attribute.SENSITIVE: True,
                                                           **constrained})
        put("aes-value", value)
        put("rsa-modulus", rpub[Attribute.MODULUS])
        put(f"aes-blob-{hashname}", copy.wrap_key(aes, mechanism=RSA_AES, mechanism_param=param))
        put(f"rsa-blob-{hashname}", copy.wrap_key(rpriv, mechanism=RSA_AES,
                                                   mechanism_param=param))
        n = len(get(f"aes-blob-{hashname}")), len(get(f"rsa-blob-{hashname}"))
        print(f"{step} {hashname}: ok, blob sizes {n}")

elif step == "wrap-refused":
    # The copy is untrusted here: a CKA_WRAP_WITH_TRUSTED key must not wrap under it.
    with token.open(user_pin=pin, rw=True) as s:
        copy = s.get_key(object_class=ObjectClass.PUBLIC_KEY, label="transport-untrusted")
        aes = s.generate_key(KeyType.AES, 256, store=False,
                             template={Attribute.EXTRACTABLE: True,
                                       Attribute.WRAP_WITH_TRUSTED: True})
        try:
            copy.wrap_key(aes, mechanism=RSA_AES, mechanism_param=param)
            print(f"{step}: FAIL, the untrusted copy wrapped a CKA_WRAP_WITH_TRUSTED key")
            sys.exit(1)
        except PKCS11Error as e:
            print(f"{step}: ok, refused with {type(e).__name__}")

elif step == "unwrap":
    with token.open(user_pin=pin, rw=True) as s:
        priv = s.get_key(object_class=ObjectClass.PRIVATE_KEY, label="transport")
        aes = priv.unwrap_key(ObjectClass.SECRET_KEY, KeyType.AES, get(f"aes-blob-{hashname}"),
                              mechanism=RSA_AES, mechanism_param=param, store=False,
                              template={Attribute.SENSITIVE: False,
                                        Attribute.EXTRACTABLE: True})
        rsa = priv.unwrap_key(ObjectClass.PRIVATE_KEY, KeyType.RSA, get(f"rsa-blob-{hashname}"),
                              mechanism=RSA_AES, mechanism_param=param, store=False,
                              template={Attribute.SIGN: True, Attribute.ENCRYPT: DEFAULT,
                                        Attribute.VERIFY: DEFAULT, Attribute.WRAP: DEFAULT})
        same_aes = aes[Attribute.VALUE] == get("aes-value")
        same_rsa = rsa[Attribute.MODULUS] == get("rsa-modulus")
        print(f"{step} {hashname}: AES value matches = {same_aes}, "
              f"RSA private key modulus matches = {same_rsa}")
        if not (same_aes and same_rsa):
            sys.exit(1)
else:
    sys.exit(f"unknown step {step}")
