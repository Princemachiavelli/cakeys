# Build: nix build --impure -f upstream/softhsm/repro-834-matrix/env.nix -o result-834; then
# repro-matrix.sh <label> result-834/<stock|exitfix|ctx>/lib/softhsm/libsofthsm2.so \
#   result-834/provider/lib/ossl-modules result-834/openssl/bin result-834/opensc/bin result-834/<build>/bin
# Everything the #834 reproductions need, from cakeys' locked nixpkgs:
#   stock   : nixpkgs' SoftHSM 2.7.0, unpatched
#   exitfix : 2.7.0 + 0002 (#857) + 0003 (#897, no crash at exit), NOT 0004 -- isolates the order effect
#   ctx     : 2.7.0 + 0002 + 0003 + 0004 (private OSSL_LIB_CTX)
let
  cakeys = builtins.getFlake "path:${toString ../../..}";
  pkgs = import cakeys.inputs.nixpkgs { system = "x86_64-linux"; };
  up = ../.;
  withPatches =
    name: ps:
    pkgs.softhsm.overrideAttrs (old: {
      pname = "softhsm-${name}";
      patches = (old.patches or [ ]) ++ ps;
    });
in
pkgs.linkFarm "softhsm834-env" {
  stock = pkgs.softhsm;
  exitfix = withPatches "exitfix" [
    (up + "/0002-backport-857-multipart-hashed-ECDSA.patch")
    (up + "/0003-backport-897-no-static-teardown.patch")
  ];
  ctx = withPatches "ctx" [
    (up + "/0002-backport-857-multipart-hashed-ECDSA.patch")
    (up + "/0003-backport-897-no-static-teardown.patch")
    (up + "/0004-private-OpenSSL-library-context.patch")
  ];
  provider = pkgs.pkcs11-provider;
  openssl = pkgs.lib.getBin pkgs.openssl;
  inherit (pkgs) opensc;
  inherit (pkgs) gdb;
}
