#!/usr/bin/env python3
"""tpm2-pkcs11: CKA_VALUE_LEN of a secret key made by C_CreateObject.

    value_len.py <libtpm2_pkcs11.so> <token label> <user pin>

Creates an AES-256 key and a 32-byte generic secret key with C_CreateObject (a template with
CKA_VALUE and no CKA_VALUE_LEN, as PKCS#11 requires for C_CreateObject), then reads
CKA_VALUE_LEN of each with C_GetAttributeValue. Prints one line per key and exits 1 when any
key lacks CKA_VALUE_LEN or reports a value other than 32.
"""

import os
import sys

import pkcs11
from pkcs11 import Attribute, KeyType, ObjectClass
from pkcs11.exceptions import PKCS11Error

module, label, pin = sys.argv[1:4]
lib = pkcs11.lib(module)
print(f"module: {module} ({lib.manufacturer_id.strip()} {lib.library_description.strip()} {lib.library_version})")
token = lib.get_token(token_label=label)
session = token.open(user_pin=pin, rw=True)

failed = False
# The third case is a generic secret whose value can be read back: open PR #953 keeps that one a
# plain object made by handle_secret_object(), where the other two would move into the TPM.
readable = {Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: False}
for name, key_type, extra in [
    ("CKK_AES", KeyType.AES, {}),
    ("CKK_GENERIC_SECRET", KeyType.GENERIC_SECRET, {}),
    ("CKK_GENERIC_SECRET, CKA_EXTRACTABLE=true CKA_SENSITIVE=false", KeyType.GENERIC_SECRET, readable),
]:
    template = extra | {
        Attribute.CLASS: ObjectClass.SECRET_KEY,
        Attribute.KEY_TYPE: key_type,
        Attribute.TOKEN: False,
        Attribute.LABEL: f"value-len-{name}",
        Attribute.VALUE: os.urandom(32),
    }
    try:
        key = session.create_object(template)
    except PKCS11Error as e:
        print(f"{name}: C_CreateObject failed: {type(e).__name__}")
        failed = True
        continue
    for attribute in (Attribute.VALUE_LEN,):
        try:
            value = key[attribute]
            result = f"{value}"
            ok = value == 32
        except PKCS11Error as e:
            result = f"{type(e).__name__} ({e.__class__.__doc__ or ''})".strip()
            ok = False
    failed = failed or not ok
    print(f"{name}: C_CreateObject CKR_OK; CKA_VALUE_LEN -> {result} {'ok' if ok else 'WRONG (expected 32)'}")

# Not part of the defect (PKCS#11 says CKA_VALUE_LEN "must not be specified" to C_CreateObject):
# what the module does with a template that gives a CKA_VALUE_LEN which disagrees with CKA_VALUE.
try:
    key = session.create_object({
        Attribute.CLASS: ObjectClass.SECRET_KEY,
        Attribute.KEY_TYPE: KeyType.AES,
        Attribute.TOKEN: False,
        Attribute.VALUE: os.urandom(32),
        Attribute.VALUE_LEN: 16,
    })
    print(f"CKK_AES with CKA_VALUE_LEN=16 and a 32-byte CKA_VALUE: CKR_OK, CKA_VALUE_LEN -> {key[Attribute.VALUE_LEN]}")
except PKCS11Error as e:
    print(f"CKK_AES with CKA_VALUE_LEN=16 and a 32-byte CKA_VALUE: refused, {type(e).__name__}")

# The control: keys made by the token itself (`tpm2_ptool addkey`), named after the PIN.
for control in sys.argv[4:]:
    key = session.get_key(object_class=ObjectClass.SECRET_KEY, label=control)
    try:
        result = str(key[Attribute.VALUE_LEN])
    except PKCS11Error as e:
        result = type(e).__name__
    print(f"control {control} (tpm2_ptool addkey, {key.key_type.name}): CKA_VALUE_LEN -> {result}")

sys.exit(1 if failed else 0)
