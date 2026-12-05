# The OASIS PKCS#11 headers that the flake's input pkcs11-oasis pins, fetched from the same
# revision with the same hash as flake.lock records, so the lock stays the one place the version
# is set. Without the flake (`import ./nix/pkcs11 { inherit lib; }`), this is the header's
# default. The fetch is fixed-output: it gives the same store path as the flake input.
let
  locked = (builtins.fromJSON (builtins.readFile ../../flake.lock)).nodes.pkcs11-oasis.locked;
in
builtins.fetchTarball {
  url = "https://github.com/${locked.owner}/${locked.repo}/archive/${locked.rev}.tar.gz";
  sha256 = locked.narHash;
}
