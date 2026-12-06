# Formatters and linters for `nix fmt` (the flake's formatter) and `checks.formatting`.
{ pkgs, ... }:
let
  toml = (pkgs.formats.toml { }).generate;

  rumdlConfig = toml "rumdl.toml" {
    global.disable = [
      "MD013" # line length: prose wraps near 100 columns, tables and URLs do not
      "MD014" # `$` before commands: console blocks mix commands and their output
      "MD025" # several top-level headings: the archived prior-art excerpt is a set of documents in one file
      "MD036" # bold paragraph labels: the research notes use them as run-in headings
      "MD076" # one spacing for every item of a list: a long item takes a blank line, a short one does not
    ];
  };

  typosConfig = toml "typos.toml" {
    # Git commit hashes (`a110ba8a`): hex, not words. Base64 runs (a PEM body in a test): not
    # words either, and a "fix" inside one changes the bytes it decodes to.
    default.extend-ignore-re = [
      "\\b[0-9a-f]{7,40}\\b"
      "[A-Za-z0-9+/]{40,}={0,2}"
    ];
    default.extend-words = {
      # keep-sorted start
      COSE = "COSE"; # CBOR Object Signing and Encryption
      # OASIS header spellings kept as constant names: CKM_DSA_PROBABLISTIC_PARAMETER_GEN (an
      # alias cryptoki-sys defines), and the "Depricated" mark nix/pkcs11/header.nix reads.
      Depricated = "Depricated";
      EDE = "EDE"; # encrypt-decrypt-encrypt (triple DES, in PKCS#11 mechanism names)
      FO = "FO"; # fixed-output (derivation)
      GOST = "GOST"; # the Russian cipher and signature standards
      PARMS = "PARMS"; # TPM2 structure names (TPMS_*_PARMS)
      PROBABLISTIC = "PROBABLISTIC";
      fpr = "fpr"; # GnuPG's fingerprint record
      # keep-sorted end
    };
  };
in
{
  projectRootFile = "flake.nix";

  programs = {
    # keep-sorted start block=yes
    deadnix.enable = true;
    keep-sorted.enable = true;
    nixfmt.enable = true;
    rumdl-check.enable = true;
    rumdl-format.enable = true;
    rustfmt.enable = true; # settings in rustfmt.toml, shared with `cargo fmt` and editors
    shellcheck.enable = true;
    shfmt = {
      enable = true;
      # treefmt-nix's defaults until 2026-12 (tabs and no -s since): the scripts' layout.
      indent_size = 2;
      simplify = true;
    };
    statix.enable = true;
    taplo = {
      enable = true;
      # The width rustfmt.toml uses: dependency tables stay on one line.
      settings.formatting.column_width = 120;
    };
    typos = {
      enable = true;
      configFile = toString typosConfig;
    };
    # keep-sorted end
  };

  settings = {
    formatter = {
      # The Nix fixers rewrite code, so they run before nixfmt lays it out (lower runs first).
      deadnix.priority = 1;
      statix.priority = 2;
      nixfmt.priority = 3;
      # caprobe's output, byte for byte (`every_committed_profile_is_what_the_emitter_writes`):
      # a row past the column width stays on one line.
      taplo.excludes = [ "profiles/modules/*/*.toml" ];
      rumdl-check.options = [
        "--config"
        "${rumdlConfig}"
        "--no-cache"
      ];
      rumdl-format.options = [
        "--config"
        "${rumdlConfig}"
        "--no-cache"
      ];
    };
    global.excludes = [
      # Binary and key material, and exact upstream bytes: never rewritten.
      "*.der"
      "*.patch"
      "*.pem"
      # Encoder output byte for byte (crates/pkcs11/src/token/uri.rs writes it): random text.
      "crates/pkcs11/tests/data/uri-vectors.json"
      # Generated lock files.
      "*.lock"
    ];
  };
}
