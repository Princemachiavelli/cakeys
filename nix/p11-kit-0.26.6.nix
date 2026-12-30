# p11-kit 0.26.6, beside nixpkgs' release, for the tests of two releases of one forwarder
# (profiles/layers/p11-kit-0.26.6.toml). It is nixpkgs' package with another source, and not an
# overlay, which would rebuild GnuTLS and all that uses it. When nixpkgs has 0.26.6
# (https://github.com/NixOS/nixpkgs/pull/587261), pin the older release here instead, so that both
# profiles stay tested.
{ p11-kit, fetchFromGitHub }:
p11-kit.overrideAttrs (_: {
  version = "0.26.6";
  src = fetchFromGitHub {
    owner = "p11-glue";
    repo = "p11-kit";
    tag = "0.26.6";
    hash = "sha256-klGDxSFZf5t2QsGbOuBvhuxCfcCWum2te686PQWZsLA=";
    fetchSubmodules = true;
  };
})
