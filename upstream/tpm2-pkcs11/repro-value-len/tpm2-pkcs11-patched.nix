# nixpkgs' tpm2-pkcs11 (1.10.1) with 0005-object-set-CKA_VALUE_LEN-of-a-created-secret-key.patch.
#   nix build --impure -f tpm2-pkcs11-patched.nix
let
  pkgs = import (builtins.getFlake "nixpkgs") { };
in
pkgs.tpm2-pkcs11.overrideAttrs (old: {
  patches = (old.patches or [ ]) ++ [
    ../0005-object-set-CKA_VALUE_LEN-of-a-created-secret-key.patch
  ];
  doCheck = false;
})
