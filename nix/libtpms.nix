# libtpms at master HEAD (0.11.0 in development), past nixpkgs' snapshot of master
# (0.10.2-unstable-2026-05-06), under the swtpm of nix/swtpm.nix. As with swtpm, the 0.10.x
# releases (0.10.3, 2026-11-30) are backports on stable-0.10; master has been 0.11.0-dev since
# 2024-11. nixpkgs' one patch (2d9b00c, a GCC 15 stringop-overflow fix) is in HEAD. The flake's
# overlay puts it at pkgs.libtpms (flake.nix). Drop this when nixpkgs' snapshot has caught up,
# or 0.11.0 is out.
{
  fetchFromGitHub,
  libtpms,
}:
libtpms.overrideAttrs {
  version = "0.11.0-unstable-2026-12-04";
  src = fetchFromGitHub {
    owner = "stefanberger";
    repo = "libtpms";
    rev = "49284ed738df59ef25716a084d57e9d97c4a2702";
    hash = "sha256-C9huz5Hj9pKnAZsqPjcSI9q0/gYYvVcg4cC6Cgkn0rg=";
  };
  patches = [ ];
}
