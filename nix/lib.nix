# Pure-eval view of keys.toml + keys.lock (docs/CAKEYS.md, "Nix integration"). Takes nixpkgs'
# `lib`. keys.toml's names reach `check` unvalidated (this file reads it with fromTOML, never
# through cakeys' own loader), so every word of the command is shell-escaped.
{ lib }:
let
  inherit (lib) optionalString escapeShellArg;
in
{
  /**
    mkKeys { config, lock ?, cakeys ?, modules ? { }, featurePrefix ? "token-", pkgs ? }
      -> { <object> = f; _tools }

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

    A call that does not name exactly one pair throws, listing the choices; so does a lock
    whose `version` this library does not read, and a `lock` path that does not exist (`null`
    is "nothing recorded yet").

    `modules.<token>` overrides the token's PKCS#11 module path (pass a store path so the
    module is available inside the build sandbox).

    `_tools` (given `pkgs` and `cakeys`) are the programs that provision the tokens
    (nix/tools.nix): cakeys, camigrate and caprobe on this config, and per token `create`,
    `lock`, `delete`, `check`, `import`, `transport` and `probe`. Their lock is
    `<config name>.lock` in the directory they run in, or the tool's own `--lock`; never the
    `lock` given here, which is read from the store. The name is outside keys.toml's names
    (`[A-Za-z0-9][A-Za-z0-9_-]*`), so no object shadows it.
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
      cfg = lib.importTOML config;
      # `null` is "nothing recorded yet"; a lock path that does not exist (mistyped, or in a git
      # flake not `git add`ed) is an error, not a silent first use.
      hasLock = lock != null;
      lk =
        if hasLock && !builtins.pathExists lock then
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
      specs = cfg.specs or { };
      tokens = cfg.tokens or { };

      featuresOf = t: [ (tokens.${t}.nix.systemFeature or "${featurePrefix}${t}") ];

      objectView =
        obj: type:
        let
          specNames = builtins.filter (s: specs.${s}.object == obj) (builtins.attrNames specs);
          allPairs = builtins.concatMap (
            s:
            map (t: {
              spec = s;
              token = t;
            }) (builtins.attrNames specs.${s}.tokens)
          ) specNames;
          show = p: "'${p.spec}' on '${p.token}'";
          fail = msg: throw "cakeys: object '${obj}': ${msg}";
          chosen =
            {
              token ? null,
              spec ? null,
              # The call's other arguments (`scheme`), already checked by its own pattern.
              ...
            }:
            let
              matching = builtins.filter (
                p: (token == null || p.token == token) && (spec == null || p.spec == spec)
              ) allPairs;
            in
            if matching == [ ] then
              fail (
                "no (spec, token) pair"
                + optionalString (token != null) " on token '${token}'"
                + optionalString (spec != null) " for spec '${spec}'"
                + (
                  if allPairs == [ ] then
                    "; the object is realised by no spec"
                  else
                    "; the object has " + lib.concatStringsSep ", " (map show allPairs)
                )
              )
            else if builtins.length matching > 1 then
              fail (
                "several (spec, token) pairs match; pass token and/or spec: "
                + lib.concatStringsSep ", " (map show matching)
              )
            else
              builtins.head matching;
        in
        args@{
          token ? null,
          spec ? null,
          # null: whatever the spec computes; else require that identity (e.g. "certhash").
          scheme ? null,
          # `cakeys check`'s own flags, appended as given: what it prints, and how.
          checkArgs ? [ ],
        }:
        let
          pick = chosen args;
          ids = lk.objects.${obj}.ids or { };
        in
        # seq pick: the call itself resolves the (spec, token) pair — missing or ambiguous throws
        # here, whether or not any attribute of the result is demanded. Everything is usable
        # before anything is recorded in the lock (the first-use pseudo-FOD flow): `id` is then
        # empty.
        builtins.seq pick {
          # The object's type: as the lock pins it, in canonical form (`curve = "secp256r1"`
          # whatever keys.toml spelled), once it does; before that, keys.toml's, without its
          # `migrate` table (camigrate's), which is no part of it.
          type = lk.objects.${obj}.type or (removeAttrs type [ "migrate" ]);
          inherit (pick) spec token;
          # `pubkeyhash` is an input alias of rfc7093m4 (the lock only uses the scheme name).
          id = ids // (if ids ? rfc7093m4 then { pubkeyhash = ids.rfc7093m4; } else { });
          requiredSystemFeatures = featuresOf pick.token;
          check =
            assert cakeys != null || throw "cakeys: mkKeys needs cakeys for check";
            lib.concatStringsSep " " (
              map escapeShellArg (
                [
                  "${cakeys}/bin/cakeys"
                  "--config"
                  "${config}"
                ]
                ++ (
                  # Forcing `lk` first: a missing lock throws its own message here too. With
                  # `lock = null`, nothing recorded yet: `--new-lock` reads the absent lock as empty,
                  # so the check is a first use (18) and never a missing lock (17).
                  if hasLock then
                    builtins.seq lk [
                      "--lock"
                      "${lock}"
                    ]
                  else
                    [ "--new-lock" ]
                )
                ++ builtins.concatLists (
                  builtins.attrValues (
                    builtins.mapAttrs (t: p: [
                      "--module"
                      "${t}=${p}"
                    ]) modules
                  )
                )
                ++ [
                  "check"
                  "${obj}${optionalString (scheme != null) ".id.${scheme}"}"
                  "--token"
                  pick.token
                  "--spec"
                  pick.spec
                ]
                ++ checkArgs
              )
            );
        };
    in
    builtins.mapAttrs objectView (cfg.objects or { })
    // {
      _tools = (import ./tools.nix { inherit lib; }).make {
        inherit
          pkgs
          cakeys
          config
          modules
          ;
        tokens = builtins.attrNames tokens;
      };
    };
}
