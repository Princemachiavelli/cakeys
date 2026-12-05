# every-type.nix's TPM token, and the spec that imports its P-256 key there: a module of its own,
# which checks.keys-toml adds where cakeys links the tpm2-pkcs11 provider (Linux; the darwin build
# refuses the provider).
{
  tokens = {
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
  };
  specs = {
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
  };
}
