# Pure-eval view of keys.toml + keys.lock (docs/CAKEYS.md, "Nix integration"). Takes nixpkgs'
# `lib`. mkKeys reads the files, and nix/keyring.nix builds the view from their data. keys.toml's
# names reach `check` unvalidated (this file reads it with fromTOML, never through cakeys' own
# loader), so every word of the command is shell-escaped.
{ lib }:
let
  readToml = import ./read-toml.nix { inherit lib; };
in
{
  /**
    mkKeys { config, lock ?, cakeys ?, modules ? { }, featurePrefix ? "token-", pkgs ? }
      -> { <object> = f; _tools; _keyring }

    One calling convention: every object is a function, and the call resolves the (spec, token)
    pair the arguments name — optional when the object has exactly one.

      keys.signing { }                         # one pair: no arguments needed
      keys.signing { token = "softhsm"; }      # several pairs: name the token
      keys.shared { token = "softhsm"; spec = "shared-sign"; }   # several specs on one token
      keys.signing-cert { scheme = "certhash"; }                # any call can also pin a scheme
      keys.signing { checkArgs = [ "--format" "pkcs11-provider-pem" ]; }   # and pass `check` flags

    The result is plain data, only what evaluation knows without the token:

      type           intrinsic type: the lock's canonical one once it pins the object, else
                     keys.toml's as written
      id.<scheme>    portable material CA-IDs the lock pins (id.rfc7093m4; `pubkeyhash` is an
                     input alias)
      spec / token   the resolved pair
      requiredSystemFeatures
                     the token's system feature (keys.toml `tokens.<t>.nix.systemFeature`, default
                     `<featurePrefix><t>`, as the NixOS module advertises it), as the list a
                     derivation's `requiredSystemFeatures` takes
      check          shell command for the pseudo-FOD pre-use check, printing the verified URI:
                     the only URI a consumer should use, never one read from the lock unchecked.
                     The resolved pair is passed explicitly, and `scheme` requires that
                     identity. Interpolates config, lock and module paths, so they become
                     inputs of the consuming derivation (recording a hash rebuilds it). The
                     call's `checkArgs` are appended as given: `cakeys check`'s own flags
                     (`--format pkcs11-provider-pem`, `--uri-module`, `--uri-pin source`, ...),
                     which `cakeys` validates. A `--uri-pin value` PIN is in whatever the output
                     reaches: the build log, a store path.

    `config` is keys.toml: a file that exists before any build (a path literal), or its data
    (keysToml.eval's `value`), which a build writes for `check` and the tools (given `pkgs`).
    `lock` is a file. Neither is ever a file a build writes: reading one would be
    import-from-derivation, so the call throws instead (nix/read-toml.nix).

    A call that does not name exactly one pair throws, listing the choices; so does a lock
    whose `version` this library does not read, and a `lock` path that does not exist (`null`
    is "nothing recorded yet").

    `modules.<token>` overrides the token's PKCS#11 module path (pass a store path so the
    module is available inside the build sandbox).

    `_tools` (given `pkgs` and `cakeys`) are the programs that provision the tokens
    (nix/tools.nix): cakeys, camigrate and caprobe on this config, and per token `create`,
    `lock`, `delete`, `check`, `import`, `transport` and `probe`. Their lock is
    `<config name>.lock` (`keys.lock` for a config given as data) in the directory they run in, or the tool's own `--lock`; never the
    `lock` given here, which is read from the store.

    `_keyring.<token>`: the token's specs and its SoftHSM test token (nix/keyring.nix;
    docs/CAKEYS.md, "A token's keyring").

    `_tools` and `_keyring` are named outside keys.toml's names (`[A-Za-z0-9][A-Za-z0-9_-]*`),
    so no object shadows them.
  */
  mkKeys =
    {
      config,
      lock ? null,
      cakeys ? null,
      modules ? { },
      featurePrefix ? "token-",
      pkgs ? null,
    }:
    let
      cfg = readToml.read "cakeys: mkKeys' config" config;
      # The file `check` and the tools name: keys.toml data is written by a build, and never
      # read back while Nix evaluates.
      configFile =
        if readToml.isData config then
          assert pkgs != null || throw "cakeys: mkKeys needs pkgs to write a config given as data";
          (pkgs.formats.toml { }).generate "keys.toml" config
        else
          config;
      # `null` is "nothing recorded yet"; a lock path that does not exist (mistyped, or in a git
      # flake not `git add`ed) is an error, not a silent first use. A lock a build writes is
      # refused before anything reads it.
      hasLock = lock != null;
      lk =
        if hasLock && !builtins.pathExists (readToml.file "cakeys: mkKeys' lock" lock) then
          throw "cakeys: lock ${toString lock} does not exist: pass `lock = null` until cakeys records one (in a git flake, `git add` it)"
        else if hasLock then
          let
            parsed = lib.importTOML lock;
          in
          if (parsed.version or null) == 1 then
            parsed
          else
            throw "cakeys: ${toString lock}: lock version ${
              builtins.toJSON (parsed.version or null)
            }; this library reads version 1"
        else
          { };
    in
    (import ./keyring.nix { inherit lib; }).make {
      config = configFile;
      inherit
        cfg
        cakeys
        modules
        featurePrefix
        pkgs
        ;
      lock = lk;
      lockFile = lock;
    };
}
