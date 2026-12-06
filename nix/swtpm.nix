# swtpm at master HEAD (0.11.0 in development), past nixpkgs' snapshot of master
# (0.10.1-unstable-2026-05-21). Master has been 0.11.0-dev since 2024-12 and is unreleased; the
# 0.10.x releases since (0.10.2) are backports on stable-0.10, which lacks the fuse3 and OpenSSL
# work nixpkgs' package is written for. HEAD has the fixes 0.10.2 shipped
# (SWTPM_NVRAM_CheckHeader's length check, snprintf truncation; 2026-08), the snapshot does not.
# On the libtpms of nix/libtpms.nix, the same line (`libtpmsHead`). pkgs.nix hands it to what
# tests on it; no overlay, so nixpkgs' tpm2-tss, which tests on swtpm, stays cache.nixos.org's.
# Drop this when nixpkgs' snapshot has caught up, or 0.11.0 is out.
{
  fetchFromGitHub,
  swtpm,
  libtpmsHead,
}:
(swtpm.override { libtpms = libtpmsHead; }).overrideAttrs {
  version = "0.11.0-unstable-2026-12-04";
  patches = [ ];
  src = fetchFromGitHub {
    owner = "stefanberger";
    repo = "swtpm";
    rev = "90bf06667ef5de2446da604c08a8baa93f8824ed";
    hash = "sha256-5DeOZRIDvjhdP9d/7Ttp1sdYqxwQ03srswhAtC8A2gM=";
  };
}
