# The cakeys demo (nix/demo.sh): `nix run .#demo` walks through it with pauses; `checks.demo`
# runs it straight through in the build sandbox, so a change in cakeys' behaviour fails the
# check instead of silently breaking the demo.
{
  pkgs,
  cakeys,
  # The newer kryoptic (pkgs.nix).
  kryoptic,
}:
let
  demo = pkgs.writeShellApplication {
    name = "cakeys-demo";
    runtimeInputs = with pkgs; [
      cakeys
      cakeys.camigrate
      softhsm
      opensc
      openssl
      jq
      # tomlq, jq over TOML: what the demo reads back from keys.lock.
      yq
      gawk
    ];
    runtimeEnv = {
      SOFTHSM_MODULE = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
      KRYOPTIC_MODULE = "${kryoptic}/lib/libkryoptic_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";
      CAKEYS_LIB = "${import ./lib-source.nix { inherit (pkgs) lib; }}/lib.nix";
      # nixpkgs' lib, which nix/lib.nix takes.
      CAKEYS_NIXPKGS_LIB = builtins.path {
        path = pkgs.path + "/lib";
        name = "nixpkgs-lib";
      };
      CAKEYS_TOKEN_ENV_SH = ./token-env.sh;
    };
    text = builtins.readFile ./demo.sh;
  };
in
{
  inherit demo;
  # Without nix-instantiate in the sandbox, act 2 skips the evaluation and keeps the check.
  check = pkgs.runCommand "cakeys-demo-check" { } ''
    set -o pipefail
    export HOME=$TMPDIR
    # The demo plays a developer at a terminal, who records the lock; inside a build cakeys
    # refuses lock writes (they would be lost). Its throwaway tokens are what the documented
    # switch is for (docs/FILE.md), as checks.examples uses it: not a detection trick.
    export CAKEYS_ALLOW_NIX_STORE_KEYS=1
    DEMO_PAUSE=0 ${pkgs.lib.getExe demo} 2>&1 | tee $out
  '';
}
