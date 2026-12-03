# Build:  nix build --impure -f upstream/kryoptic/repro-trusted/env.nix -o result-trusted
# Run:    result-trusted/run.sh result-trusted/lib/libkryoptic_pkcs11.so
#
# kryoptic and the tools the repro needs, from cakeys' locked nixpkgs: kryoptic 1.5.4, the
# version the profile is probed on. main (555bf5f, 2026-11-30) carries the identical gate in
# src/object/key.rs (create_key_object) and src/object/factory.rs (is()), so it is affected too;
# this env pins the version that was run.
let
  cakeys = builtins.getFlake "path:${toString ../../..}";
  pkgs = import cakeys.inputs.nixpkgs { system = "x86_64-linux"; };
  python = pkgs.python3.withPackages (p: [ p.python-pkcs11 ]);
in
pkgs.linkFarm "kryoptic-trusted-env" {
  "run.sh" = ./run.sh;
  "repro.py" = ./repro.py;
  "lib/libkryoptic_pkcs11.so" = "${pkgs.kryoptic}/lib/libkryoptic_pkcs11.so";
  "bin/pkcs11-tool" = "${pkgs.opensc}/bin/pkcs11-tool";
  "bin/python3" = "${python}/bin/python3";
}
