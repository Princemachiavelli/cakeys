# The files of the Nix library (nix/lib.nix and what it imports), together in one store path, for
# a consumer that evaluates the library outside this flake: the NixOS test's guest (nix/test.nix)
# and the demo (nix/demo.nix). lib.nix imports the others by relative path, so it cannot be copied
# alone.
{ lib }:
lib.fileset.toSource {
  root = ./.;
  fileset = lib.fileset.unions [
    ./lib.nix
    ./keyring.nix
    ./token-default.nix
    ./openssl-conf.nix
    ./read-toml.nix
    ./tools.nix
    ./token-env.sh
  ];
}
