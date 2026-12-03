# Build:  nix build --impure -f upstream/kryoptic/repro-cert-trusted/env.nix -o result-cert
# Run:    result-cert/run.sh result-cert/lib/libkryoptic_pkcs11.so
#
# kryoptic and the tools the repro needs, from cakeys' locked nixpkgs (kryoptic 1.5.4). To run
# against a source build, pass that build's libkryoptic_pkcs11.so to run.sh instead.
let
  cakeys = builtins.getFlake "path:${toString ../../..}";
  pkgs = import cakeys.inputs.nixpkgs { system = "x86_64-linux"; };
  python = pkgs.python3.withPackages (p: [ p.python-pkcs11 p.asn1crypto ]);
in
pkgs.linkFarm "kryoptic-cert-trusted-env" {
  "run.sh" = ./run.sh;
  "repro.py" = ./repro.py;
  "lib/libkryoptic_pkcs11.so" = "${pkgs.kryoptic}/lib/libkryoptic_pkcs11.so";
  "bin/pkcs11-tool" = "${pkgs.opensc}/bin/pkcs11-tool";
  "bin/openssl" = "${pkgs.openssl.bin}/bin/openssl";
  "bin/python3" = "${python}/bin/python3";
}
