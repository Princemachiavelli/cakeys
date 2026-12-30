# The programs that provision a keys.toml's tokens: cakeys, camigrate and caprobe with the config
# fixed, as lib.cakeys.mkKeys' `_tools` and keysToml.eval's `tools` give them (docs/CAKEYS.md,
# "Provisioning from Nix"). Each wraps its tool: the config is CAKEYS_CONFIG, and the lock is
# CAKEYS_LOCK, by default `<config name>.lock` in the directory the program runs in, as cakeys
# names it beside a config of its own. A store path cannot hold the lock `create` and `lock`
# write. `--lock`, `CAKEYS_LOCK` and every other flag are the tool's own, after the program's
# arguments: `--lock` follows the verb, and `--module` comes before it here. A token's programs
# also export its `moduleEnvironment` and `nix.environment`.
{ lib }:
let
  inherit (lib) escapeShellArg escapeShellArgs;
  opensslConf = import ./openssl-conf.nix { inherit lib; };
  lockWrittenStatus = 22;
in
rec {
  /**
    lockName config -> "<name>.lock"

    The lock's file name for a config: cakeys' own default (the config path with `.lock` for its
    extension), from the config's file name without a store path's hash.
  */
  lockName =
    config:
    let
      file = baseNameOf (toString config);
      unhashed = builtins.match "[0-9a-df-np-sv-z]{32}-(.+)" file;
      name = if unhashed == null then file else builtins.head unhashed;
      stem = builtins.match "(.+)\\.[^.]*" name;
    in
    (if stem == null then name else builtins.head stem) + ".lock";

  /**
    exports environment -> shell

    One `export NAME=value` line for each variable, the value shell-escaped, after a directive
    that tells shellcheck a `$` in single quotes is meant.
  */
  exports =
    environment:
    lib.concatStrings (
      lib.mapAttrsToList (
        name: value: "# shellcheck disable=SC2016\nexport ${name}=${escapeShellArg value}\n"
      ) environment
    );

  /**
    tokenEnvironment token -> { NAME = value; }

    The variables a program that uses the token needs: those its module reads to find it
    (`moduleEnvironment`), and `nix.environment`. The first wins, as it does in cakeys: a program
    must use the token at the location that `check` verified.
  */
  tokenEnvironment = token: (token.nix.environment or { }) // (token.moduleEnvironment or { });

  /**
    make { pkgs, cakeys, config, tokens, cfg ? { }, modules ? { } }
      -> { cakeys, camigrate, caprobe, validate, gc, tokens.<t> }

    `config` is the keys.toml file, `tokens` its token names, `cfg` its data (for each token's
    `tokenEnvironment` and `opensslConf`), `modules.<token>` a module path passed as `--module`.
    Every attribute but `opensslConf` is a writeShellApplication, so `nix run` runs it:

      cakeys camigrate caprobe   the tool, any verb
      validate gc                cakeys' verbs over the whole file
      tokens.<t>.create lock delete check
                                 cakeys' verb with `--token <t>`: `create` and `check` take every
                                 object on <t> when none is named, `lock` and `delete` the ones named
      tokens.<t>.import transport
                                 camigrate's, onto (`--to`) or of (`--token`) <t>
      tokens.<t>.probe           caprobe's, with `--token <t>`
      tokens.<t>.createWritingLock lockWritingLock importWritingLock
                                 `create`, `lock` and `import` with `--new-lock`. They exit 0 when
                                 they wrote the lock (the tool exits 22), for a build that makes
                                 the lock. Any other status is the tool's own.
      tokens.<t>.opensslConf     the openssl.cnf file (nix/openssl-conf.nix) that loads
                                 pkcs11-provider for <t>; it needs the token's `module`
      tokens.<t>.writeLock LOCK  lockWritingLock of every object on <t> into the lock LOCK, a
                                 path made absolute: what a consumer of the token commits and
                                 passes as its keyring's lock

    The programs of a token (`tokens.<t>`, but `opensslConf`) export its `tokenEnvironment`.
    `cakeys` is the package: its `camigrate` and `caprobe` outputs are the other two tools.
  */
  make =
    {
      pkgs,
      cakeys,
      config,
      tokens,
      cfg ? { },
      modules ? { },
    }:
    assert pkgs != null || throw "cakeys: the tools need pkgs";
    assert cakeys != null || throw "cakeys: the tools need cakeys";
    let
      lock = lockName config;
      base = lib.removeSuffix ".lock" lock;
      moduleArgs = lib.mapAttrsToList (t: p: "--module=${t}=${p}") modules;
      environmentOf = t: tokenEnvironment (cfg.tokens.${t} or { });
      specs = cfg.specs or { };
      objectsOn =
        t:
        lib.unique (
          map (s: specs.${s}.object) (
            builtins.filter (s: specs.${s}.tokens ? ${t}) (builtins.attrNames specs)
          )
        );
      program =
        {
          name,
          bin,
          args,
          environment ? { },
          writingLock ? false,
        }:
        let
          command = "${escapeShellArgs ([ bin ] ++ moduleArgs ++ args)} \"$@\"";
          run =
            if writingLock then
              ''
                status=0
                ${command} --new-lock || status=$?
                if [ "$status" -eq ${toString lockWrittenStatus} ]; then
                  exit 0
                fi
                exit "$status"
              ''
            else
              "exec ${command}\n";
        in
        pkgs.writeShellApplication {
          name = "${base}-${name}";
          text = ''
            export CAKEYS_CONFIG=${escapeShellArg "${config}"}
            export CAKEYS_LOCK="''${CAKEYS_LOCK:-$PWD/${lock}}"
            ${exports environment}${run}'';
        };
      cakeysBin = "${cakeys}/bin/cakeys";
      camigrateBin = "${cakeys.camigrate}/bin/camigrate";
      caprobeBin = "${cakeys.caprobe}/bin/caprobe";
      tokenProgram =
        {
          token,
          name,
          bin,
          args,
          writingLock ? false,
        }:
        program {
          name = "${token}-${name}${lib.optionalString writingLock "-writing-lock"}";
          inherit bin args writingLock;
          environment = environmentOf token;
        };
      verb =
        name: token: writingLock:
        tokenProgram {
          inherit token name writingLock;
          bin = cakeysBin;
          args = [
            name
            "--token"
            token
          ];
        };
      importOnto =
        token: writingLock:
        tokenProgram {
          inherit token writingLock;
          name = "import";
          bin = camigrateBin;
          args = [
            "import"
            "--to"
            token
          ];
        };
      providerModule = "${pkgs.pkcs11-provider}/lib/ossl-modules/pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";
    in
    {
      cakeys = program {
        name = "cakeys";
        bin = cakeysBin;
        args = [ ];
      };
      camigrate = program {
        name = "camigrate";
        bin = camigrateBin;
        args = [ ];
      };
      caprobe = program {
        name = "caprobe";
        bin = caprobeBin;
        args = [ ];
      };
      validate = program {
        name = "validate";
        bin = cakeysBin;
        args = [ "validate" ];
      };
      gc = program {
        name = "gc";
        bin = cakeysBin;
        args = [ "gc" ];
      };
      tokens = lib.genAttrs tokens (t: {
        create = verb "create" t false;
        lock = verb "lock" t false;
        delete = verb "delete" t false;
        check = verb "check" t false;
        createWritingLock = verb "create" t true;
        lockWritingLock = verb "lock" t true;
        import = importOnto t false;
        importWritingLock = importOnto t true;
        transport = tokenProgram {
          token = t;
          name = "transport";
          bin = camigrateBin;
          args = [
            "transport"
            "--token"
            t
          ];
        };
        probe = tokenProgram {
          token = t;
          name = "probe";
          bin = caprobeBin;
          args = [
            "probe"
            "--token"
            t
          ];
        };
        writeLock = pkgs.writeShellApplication {
          name = "${base}-${t}-write-lock";
          runtimeInputs = [ pkgs.coreutils ];
          text = ''
            if [ "$#" -ne 1 ]; then
              echo "usage: ${base}-${t}-write-lock LOCK" >&2
              echo "LOCK is the keys.lock to write. Commit it, then pass it as the lock of the keyring." >&2
              exit 2
            fi
            CAKEYS_LOCK="$(realpath --canonicalize-missing "$1")"
            export CAKEYS_LOCK
            exec ${lib.getExe (verb "lock" t true)} ${escapeShellArgs (objectsOn t)}
          '';
        };
        opensslConf = pkgs.writeText "${base}-${t}-openssl.conf" (opensslConf {
          keys = cfg;
          token = t;
          provider = providerModule;
        });
      });
    };
}
