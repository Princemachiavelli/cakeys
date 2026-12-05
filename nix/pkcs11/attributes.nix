# The boolean attributes of each object class (PKCS#11 3.2 §4): what a template or a policy may
# say true or false about an object of that class. `CKA_ALLOWED_MECHANISMS`, a list of CKM_*
# names, is the one non-boolean policy attribute, and key classes alone carry it. Read-only
# attributes the token sets (CKA_LOCAL, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE) are listed:
# they describe an observed object. Written from the specification by hand: the header does not
# say which class has which attribute. Pure data: no nixpkgs needed.
let
  storage = [
    "CKA_TOKEN"
    "CKA_PRIVATE"
    "CKA_MODIFIABLE"
    "CKA_COPYABLE"
    "CKA_DESTROYABLE"
  ];
  key = storage ++ [
    "CKA_DERIVE"
    "CKA_LOCAL"
  ];
  secretLike = key ++ [
    "CKA_SENSITIVE"
    "CKA_ENCRYPT"
    "CKA_DECRYPT"
    "CKA_SIGN"
    "CKA_VERIFY"
    "CKA_WRAP"
    "CKA_UNWRAP"
    "CKA_EXTRACTABLE"
    "CKA_ALWAYS_SENSITIVE"
    "CKA_NEVER_EXTRACTABLE"
    "CKA_WRAP_WITH_TRUSTED"
    "CKA_TRUSTED"
  ];
in
{
  boolean = {
    CKO_DATA = storage;
    CKO_CERTIFICATE = storage ++ [ "CKA_TRUSTED" ];
    CKO_PUBLIC_KEY = key ++ [
      "CKA_ENCRYPT"
      "CKA_VERIFY"
      "CKA_VERIFY_RECOVER"
      "CKA_WRAP"
      "CKA_TRUSTED"
      "CKA_ENCAPSULATE"
    ];
    CKO_PRIVATE_KEY = key ++ [
      "CKA_SENSITIVE"
      "CKA_DECRYPT"
      "CKA_SIGN"
      "CKA_SIGN_RECOVER"
      "CKA_UNWRAP"
      "CKA_EXTRACTABLE"
      "CKA_ALWAYS_SENSITIVE"
      "CKA_NEVER_EXTRACTABLE"
      "CKA_WRAP_WITH_TRUSTED"
      "CKA_ALWAYS_AUTHENTICATE"
      "CKA_DECAPSULATE"
    ];
    CKO_SECRET_KEY = secretLike;
    CKO_OTP_KEY = secretLike;
    CKO_HW_FEATURE = [
      "CKA_RESET_ON_INIT"
      "CKA_HAS_RESET"
    ];
    CKO_DOMAIN_PARAMETERS = storage ++ [ "CKA_LOCAL" ];
    CKO_MECHANISM = [ ];
    CKO_PROFILE = storage;
    CKO_VALIDATION = storage;
    CKO_TRUST = storage;
    CKO_VENDOR_DEFINED = storage;
  };

  # The classes that carry CKA_ALLOWED_MECHANISMS.
  allowedMechanisms = [
    "CKO_PUBLIC_KEY"
    "CKO_PRIVATE_KEY"
    "CKO_SECRET_KEY"
    "CKO_OTP_KEY"
  ];

}
