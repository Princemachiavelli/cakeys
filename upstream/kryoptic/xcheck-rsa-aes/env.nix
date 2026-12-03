# Build:  nix build --impure -f upstream/kryoptic/xcheck-rsa-aes/env.nix -o result-xcheck
# Run:    result-xcheck/run.sh <libkryoptic_pkcs11.so built from jhoffer/enforced-source>
#         result-xcheck/hash-probe.sh <same .so>
#
# SoftHSM 2.7.0, python-pkcs11 and pkcs11-tool from cakeys' locked nixpkgs, with the
# CKM_RSA_AES_KEY_WRAP interop scripts.
let
  cakeys = builtins.getFlake "path:${toString ../../..}";
  pkgs = import cakeys.inputs.nixpkgs { system = "x86_64-linux"; };
  python = pkgs.python3.withPackages (p: [ p.python-pkcs11 ]);
in
pkgs.linkFarm "kryoptic-xcheck-rsa-aes" {
  "run.sh" = ./run.sh;
  "hash-probe.sh" = ./hash-probe.sh;
  "xcheck.py" = ./xcheck.py;
  "bin/python3" = "${python}/bin/python3";
  "bin/pkcs11-tool" = "${pkgs.opensc}/bin/pkcs11-tool";
  "bin/softhsm2-util" = "${pkgs.softhsm}/bin/softhsm2-util";
  "lib/libsofthsm2.so" = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
}
