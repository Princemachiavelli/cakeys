# keys.toml written in Nix (nix/keys-toml.nix): every class and key type cakeys manages, every
# curve it takes, and each token, spec and origin setting once. checks.keys-toml renders it and
# runs `cakeys validate` on the file.
{ lib, ... }:
let
  ec = curve: {
    class = "CKO_PRIVATE_KEY";
    keyType = "CKK_EC";
    inherit curve;
  };
  secret = keyType: valueLen: {
    class = "CKO_SECRET_KEY";
    inherit keyType valueLen;
  };
  # One spec per object on softhsm, created there, with the usage its identity needs.
  created = object: attributes: {
    inherit object attributes;
    tokens.softhsm = {
      locator.CKA_LABEL = object;
      origin = "create";
    };
  };
  hmacs = [
    "CKK_SHA_1_HMAC"
    "CKK_SHA224_HMAC"
    "CKK_SHA256_HMAC"
    "CKK_SHA384_HMAC"
    "CKK_SHA512_HMAC"
  ];
  hmacName = kt: lib.toLower (lib.removePrefix "CKK_" kt);
in
{
  tokens = {
    softhsm = {
      module = "$SOFTHSM_MODULE";
      tokenLabel = "main";
      pinFile = "/var/lib/softhsm/pin";
      probe.scratch = true;
      migrate.transportWith = "transport";
    };
    tpm = {
      module = "/run/current-system/sw/lib/libtpm2_pkcs11.so";
      tokenLabel = "host";
      pinEnv = "TPM_PIN";
      provider = "tpm2-pkcs11";
      moduleProfile = "tpm2-pkcs11/1.10+swtpm";
      profiles = [ "swtpm" ];
      nix.systemFeature = "token-tpm";
      options = {
        tcti = "device:/dev/tpmrm0";
        akHandle = "0x81000016";
      };
    };
    yubikey = {
      tokenLabel = "YubiKey PIV #1";
      tokenSerial = "1";
      pinFile = "$PIV_PIN_FILE";
      soCredentialFile = "/run/secrets/piv-mgm";
      probe.scratchId = "17";
    };
  };

  objects = {
    rsa = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_RSA";
      modulusBits = 3072;
    };
    transport = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_RSA";
      modulusBits = 2048;
    };
    p256 = ec "P-256";
    p384 = ec "secp384r1";
    p521 = ec "secp521r1";
    k256 = ec "secp256k1";
    bp256 = ec "brainpoolP256r1";
    bp384 = ec "brainpoolP384r1";
    ed25519 = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_EC_EDWARDS";
      curve = "edwards25519";
    };
    ed448 = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_EC_EDWARDS";
      curve = "Ed448";
    };
    piv-pub = {
      class = "CKO_PUBLIC_KEY";
      keyType = "CKK_EC";
      curve = "secp256r1";
    };
    aes = secret "CKK_AES" 32;
    generic = secret "CKK_GENERIC_SECRET" 32;
    des3 = {
      class = "CKO_SECRET_KEY";
      keyType = "CKK_DES3";
    };
    web-tls = ec "secp256r1" // {
      migrate.file = "$WEB_TLS_KEY";
    };
    cert = {
      class = "CKO_CERTIFICATE";
      certificateType = "CKC_X_509";
    };
    note.class = "CKO_DATA";
  }
  // lib.genAttrs (map hmacName hmacs) (
    n: secret (lib.findFirst (kt: hmacName kt == n) null hmacs) 32
  );

  specs = {
    rsa = created "rsa" { CKA_SIGN = true; };
    transport =
      created "transport" {
        CKA_UNWRAP = true;
        CKA_EXTRACTABLE = false;
      }
      // {
        tokens.softhsm = {
          locator.CKA_LABEL = "transport";
          origin = "create";
          binding = "pop-unwrap";
        };
      };
    p256 =
      created "p256" {
        CKA_SIGN = true;
        CKA_SENSITIVE = true;
        CKA_EXTRACTABLE = false;
      }
      // {
        publicAttributes.CKA_VERIFY = true;
      };
    p384 = created "p384" { CKA_DERIVE = true; } // {
      tokens.softhsm = {
        locator.CKA_LABEL = "p384";
        origin = "create";
        binding = "pop-ecdh";
      };
    };
    p521 = created "p521" { CKA_SIGN = true; };
    k256 = created "k256" { CKA_SIGN = true; };
    bp256 = created "bp256" { CKA_SIGN = true; };
    bp384 = created "bp384" { CKA_SIGN = true; };
    ed25519 = created "ed25519" { CKA_SIGN = true; };
    # cakeys has no Ed448 verifier, so the pair opts out of the proof.
    ed448 = created "ed448" { CKA_SIGN = true; } // {
      tokens.softhsm = {
        locator.CKA_LABEL = "ed448";
        origin = "create";
        binding = "token-asserted";
      };
    };
    aes = created "aes" {
      CKA_SIGN = true;
      CKA_WRAP = true;
      CKA_EXTRACTABLE = false;
      CKA_ALLOWED_MECHANISMS = [
        "CKM_AES_CMAC"
        "CKM_AES_KEY_WRAP"
      ];
    };
    generic = created "generic" { CKA_SIGN = true; };
    des3 = created "des3" { CKA_ENCRYPT = true; };
    p256-tpm = {
      object = "p256";
      attributes.CKA_SIGN = true;
      migrate.noExport = true;
      tokens.tpm = {
        locator.CKA_LABEL = "p256";
        origin = "import";
        attestation = true;
      };
    };
    piv-signing = {
      object = "p256";
      tokens.yubikey = {
        locator.CKA_ID = "05";
        publicOnly = true;
      };
    };
    piv-pub = {
      object = "piv-pub";
      tokens.yubikey.locator.CKA_ID = "05";
    };
    web-tls = {
      object = "web-tls";
      attributes.CKA_SIGN = true;
      tokens.softhsm = {
        locator = {
          CKA_LABEL = "web-tls";
          CKA_ID = "0E";
        };
        origin = "file";
      };
    };
    cert.object = "cert";
    cert.tokens.yubikey.locator.CKA_LABEL = "X.509 Certificate for Retired Key 1";
    note = {
      object = "note";
      tokens.softhsm.locator.CKA_LABEL = "note";
    };
  }
  // lib.genAttrs (map hmacName hmacs) (n: created n { CKA_SIGN = true; });
}
