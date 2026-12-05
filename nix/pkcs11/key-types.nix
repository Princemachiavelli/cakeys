# Every PKCS#11 3.2 key type (the CKK_* names of the OASIS header, header.nix): the object
# classes it may be, and the type parameters (CKA_* attributes, as camelCase option names) that
# describe its material. An alias names the key type it stands for and has nothing else;
# checks.keys-toml requires an entry for every CKK_* name of the header, and an alias to share
# its target's value there. Pure data: no nixpkgs needed.
#
# Parameters, by the attribute they stand for:
#   modulusBits    CKA_MODULUS_BITS         publicExponent  CKA_PUBLIC_EXPONENT (an integer)
#   primeBits      CKA_PRIME_BITS           subprimeBits    CKA_SUBPRIME_BITS
#   valueBits      CKA_VALUE_BITS           valueLen        CKA_VALUE_LEN (bytes)
#   curve          CKA_EC_PARAMS, by name (curves.nix)
#   parameterSet   CKA_PARAMETER_SET: a CKP_* name (the header's, grouped by family) or, for
#                  XMSS/XMSS^MT, the integer OID of RFC 8391
#   hssLevels, hssLmsType, hssLmotsType     CKA_HSS_LEVELS, CKA_HSS_LMS_TYPE, CKA_HSS_LMOTS_TYPE
#   gostR3410Params, gostR3411Params, gost28147Params   CKA_GOST*_PARAMS, as dotted OIDs
#
# `domainParams`, on the key types that have domain parameter objects (CKO_DOMAIN_PARAMETERS), are
# the parameters such an object takes in place of `params`.
#
# `valueLen` constrains a secret key's length in bytes: { fixed = n; }, { oneOf = [ ... ]; } or
# { min = n; max = m; } (max optional). A type without it takes any length of at least one byte.
#
# Sources: the names and values are the header's. The classes, the parameters and the lengths
# are written from the PKCS#11 3.2 specification by hand, since the header does not say them, and
# no machine reads them back, except for the 11 key types that cakeys manages, whose files
# `cakeys validate` judges. A length is constrained only where the specification fixes it
# without doubt (AES, DES, ChaCha20, ...). Where it does not, the key type takes any length.
let
  asymmetric = [
    "CKO_PUBLIC_KEY"
    "CKO_PRIVATE_KEY"
  ];
  secret = [ "CKO_SECRET_KEY" ];
  otp = [ "CKO_OTP_KEY" ];
  # Domain parameter objects (CKO_DOMAIN_PARAMETERS) exist for these key types alone, with the
  # parameters the specification lists for them (`domainParams`), which differ from the keys'.
  withDomain =
    domainParams: t:
    t
    // {
      classes = t.classes ++ [ "CKO_DOMAIN_PARAMETERS" ];
      inherit domainParams;
    };

  pair = params: extra: { classes = asymmetric; } // { inherit params; } // extra;
  sym = valueLen: {
    classes = secret;
    params = [ "valueLen" ];
    inherit valueLen;
  };
  anyLen = sym { min = 1; };
  aesLike = sym {
    oneOf = [
      16
      24
      32
    ];
  };
in
{
  # ── Asymmetric: the halves of a key pair ──────────────────────────────────────────────
  CKK_RSA = pair [ "modulusBits" "publicExponent" ] { };
  CKK_DSA = withDomain [ "primeBits" ] (pair [ "primeBits" "subprimeBits" ] { });
  CKK_DH = withDomain [ "primeBits" ] (pair [ "primeBits" "valueBits" ] { });
  CKK_X9_42_DH = withDomain [ "primeBits" "subprimeBits" ] (pair [ "primeBits" "subprimeBits" ] { });
  CKK_KEA = pair [ "primeBits" "subprimeBits" ] { };
  CKK_EC = pair [ "curve" ] { curveFamily = "weierstrass"; };
  CKK_ECDSA.aliasOf = "CKK_EC";
  CKK_EC_EDWARDS = pair [ "curve" ] { curveFamily = "edwards"; };
  CKK_EC_MONTGOMERY = pair [ "curve" ] { curveFamily = "montgomery"; };
  CKK_GOSTR3410 = withDomain [ ] (pair [ "gostR3410Params" "gostR3411Params" ] { });
  CKK_ML_DSA = pair [ "parameterSet" ] { parameterSets = "mlDsa"; };
  CKK_ML_KEM = pair [ "parameterSet" ] { parameterSets = "mlKem"; };
  CKK_SLH_DSA = pair [ "parameterSet" ] { parameterSets = "slhDsa"; };
  CKK_HSS = pair [ "hssLevels" "hssLmsType" "hssLmotsType" ] { };
  CKK_XMSS = pair [ "parameterSet" ] { parameterSets = "integer"; };
  CKK_XMSSMT = pair [ "parameterSet" ] { parameterSets = "integer"; };

  # ── Secret keys ───────────────────────────────────────────────────────────────────────
  CKK_GENERIC_SECRET = anyLen;
  CKK_AES = aesLike;
  CKK_AES_XTS = sym {
    oneOf = [
      32
      64
    ];
  };
  CKK_ARIA = aesLike;
  CKK_CAMELLIA = aesLike;
  CKK_TWOFISH = anyLen;
  CKK_SEED = sym { fixed = 16; };
  CKK_DES = sym { fixed = 8; };
  CKK_DES2 = sym { fixed = 16; };
  CKK_DES3 = sym { fixed = 24; };
  CKK_CDMF = sym { fixed = 8; };
  CKK_IDEA = sym { fixed = 16; };
  CKK_BLOWFISH = anyLen;
  CKK_RC2 = sym {
    min = 1;
    max = 128;
  };
  CKK_RC4 = sym {
    min = 1;
    max = 256;
  };
  CKK_RC5 = sym {
    min = 1;
    max = 255;
  };
  CKK_CAST = sym {
    min = 1;
    max = 8;
  };
  CKK_CAST3 = sym {
    min = 1;
    max = 8;
  };
  CKK_CAST5 = sym {
    min = 1;
    max = 16;
  };
  CKK_CAST128.aliasOf = "CKK_CAST5";
  CKK_SKIPJACK = anyLen;
  CKK_BATON = anyLen;
  CKK_JUNIPER = anyLen;
  CKK_CHACHA20 = sym { fixed = 32; };
  CKK_POLY1305 = sym { fixed = 32; };
  CKK_SALSA20 = anyLen;
  CKK_GOST28147 =
    withDomain [ ] (sym {
      fixed = 32;
    })
    // {
      params = [
        "valueLen"
        "gost28147Params"
      ];
    };
  CKK_GOSTR3411 = withDomain [ ] anyLen;
  CKK_HKDF = anyLen;
  CKK_X2RATCHET = anyLen;
  # HMAC keys bound to one hash.
  CKK_MD5_HMAC = anyLen;
  CKK_RIPEMD128_HMAC = anyLen;
  CKK_RIPEMD160_HMAC = anyLen;
  CKK_SHA_1_HMAC = anyLen;
  CKK_SHA224_HMAC = anyLen;
  CKK_SHA256_HMAC = anyLen;
  CKK_SHA384_HMAC = anyLen;
  CKK_SHA512_HMAC = anyLen;
  CKK_SHA512_224_HMAC = anyLen;
  CKK_SHA512_256_HMAC = anyLen;
  CKK_SHA512_T_HMAC = anyLen;
  CKK_SHA3_224_HMAC = anyLen;
  CKK_SHA3_256_HMAC = anyLen;
  CKK_SHA3_384_HMAC = anyLen;
  CKK_SHA3_512_HMAC = anyLen;
  CKK_BLAKE2B_160_HMAC = anyLen;
  CKK_BLAKE2B_256_HMAC = anyLen;
  CKK_BLAKE2B_384_HMAC = anyLen;
  CKK_BLAKE2B_512_HMAC = anyLen;

  # ── One-time-password keys (CKO_OTP_KEY) ──────────────────────────────────────────────
  CKK_SECURID = {
    classes = otp;
    params = [ "valueLen" ];
  };
  CKK_HOTP = {
    classes = otp;
    params = [ "valueLen" ];
  };
  CKK_ACTI = {
    classes = otp;
    params = [ "valueLen" ];
  };

  # ── Vendor defined: any key class, parameters unchecked ───────────────────────────────
  CKK_VENDOR_DEFINED = {
    classes = asymmetric ++ secret ++ otp;
    params = null;
  };
}
