# SoftHSM at main 8791ac1 (2026-11-25), which has #854 (5a3466f), built like nixpkgs' 2.7.0.
#   nix build --impure -f softhsm-main.nix
let
  pkgs = import (builtins.getFlake "nixpkgs") { };
in
pkgs.softhsm.overrideAttrs (old: {
  version = "2.7.0-unstable-8791ac1";
  src = pkgs.fetchFromGitHub {
    owner = "softhsm";
    repo = "SoftHSMv2";
    rev = "8791ac1c497eb7e106b6a07a96954aca1184b137";
    hash = "sha256-/UzUJgE6ylRN51e+oCVhz3AkhFZJO/QZEsq1qSdmo+I=";
  };
  nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
    pkgs.autoreconfHook
    pkgs.pkg-config
  ];
  patches = [ ];
  doCheck = false;
})
