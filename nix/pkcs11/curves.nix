# The named curves (crates/names/src/lib.rs `Curve`): the canonical name, which CKA_EC_PARAMS
# names and cakeys' keys.toml and lock write; the family, which fixes the key type
# (key-types.nix `curveFamily`); the name a message uses; other accepted names; and the OID.
# Pure data: no nixpkgs needed.
{
  secp256r1 = {
    family = "weierstrass";
    display = "P-256";
    aliases = [ "prime256v1" ];
    oid = "1.2.840.10045.3.1.7";
  };
  secp384r1 = {
    family = "weierstrass";
    display = "P-384";
    oid = "1.3.132.0.34";
  };
  secp521r1 = {
    family = "weierstrass";
    display = "P-521";
    oid = "1.3.132.0.35";
  };
  secp256k1 = {
    family = "weierstrass";
    display = "secp256k1";
    oid = "1.3.132.0.10";
  };
  brainpoolP256r1 = {
    family = "weierstrass";
    display = "brainpoolP256r1";
    oid = "1.3.36.3.3.2.8.1.1.7";
  };
  brainpoolP384r1 = {
    family = "weierstrass";
    display = "brainpoolP384r1";
    oid = "1.3.36.3.3.2.8.1.1.11";
  };
  edwards25519 = {
    family = "edwards";
    display = "Ed25519";
    oid = "1.3.101.112";
  };
  edwards448 = {
    family = "edwards";
    display = "Ed448";
    oid = "1.3.101.113";
  };
  curve25519 = {
    family = "montgomery";
    display = "X25519";
    oid = "1.3.101.110";
  };
  curve448 = {
    family = "montgomery";
    display = "X448";
    oid = "1.3.101.111";
  };
}
