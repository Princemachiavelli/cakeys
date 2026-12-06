# The programs that provision a keys.toml's tokens: cakeys, camigrate and caprobe with the config
# fixed, as lib.mkKeys' `_tools` and keysToml.eval's `tools` give them (docs/CAKEYS.md,
# "Provisioning from Nix"). Each wraps its tool: the config is CAKEYS_CONFIG, and the lock is
# CAKEYS_LOCK, by default `<config name>.lock` in the directory the program runs in, as cakeys
# names it beside a config of its own. A store path cannot hold the lock `create` and `lock`
# write. `--lock`, `CAKEYS_LOCK` and every other flag are the tool's own, after the program's
# arguments: `--lock` follows the verb, and `--module` comes before it here.
{ lib }:
let
  inherit (lib) escapeShellArgs;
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
    make { pkgs, cakeys, config, tokens, modules ? { } } -> { cakeys, camigrate, caprobe, validate, gc, tokens.<t> }

    `config` is the keys.toml file, `tokens` its token names, `modules.<token>` a module path
    passed as `--module`. Every attribute is a writeShellApplication, so `nix run` runs it:

      cakeys camigrate caprobe   the tool, any verb
      validate gc                cakeys' verbs over the whole file
      tokens.<t>.create lock delete check
                                 cakeys' verb with `--token <t>`: `create` and `check` take every
                                 object on <t> when none is named, `lock` and `delete` the ones named
      tokens.<t>.import transport
                                 camigrate's, onto (`--to`) or of (`--token`) <t>
      tokens.<t>.probe           caprobe's, with `--token <t>`

    `cakeys` is the package: its `camigrate` and `caprobe` outputs are the other two tools.
  */
  make =
    {
      pkgs,
      cakeys,
      config,
      tokens,
      modules ? { },
    }:
    assert pkgs != null || throw "cakeys: the tools need pkgs";
    assert cakeys != null || throw "cakeys: the tools need cakeys";
    let
      lock = lockName config;
      base = lib.removeSuffix ".lock" lock;
      # Before the verb, where the tools read `--module`.
      moduleArgs = lib.mapAttrsToList (t: p: "--module=${t}=${p}") modules;
      program =
        name: bin: args:
        pkgs.writeShellApplication {
          name = "${base}-${name}";
          text = ''
            export CAKEYS_CONFIG=${lib.escapeShellArg "${config}"}
            export CAKEYS_LOCK="''${CAKEYS_LOCK:-$PWD/${lock}}"
            exec ${escapeShellArgs ([ bin ] ++ moduleArgs ++ args)} "$@"
          '';
        };
      cakeysBin = "${cakeys}/bin/cakeys";
      camigrateBin = "${cakeys.camigrate}/bin/camigrate";
      caprobeBin = "${cakeys.caprobe}/bin/caprobe";
      verb =
        verb: t:
        program "${t}-${verb}" cakeysBin [
          verb
          "--token"
          t
        ];
    in
    {
      cakeys = program "cakeys" cakeysBin [ ];
      camigrate = program "camigrate" camigrateBin [ ];
      caprobe = program "caprobe" caprobeBin [ ];
      validate = program "validate" cakeysBin [ "validate" ];
      gc = program "gc" cakeysBin [ "gc" ];
      tokens = lib.genAttrs tokens (t: {
        create = verb "create" t;
        lock = verb "lock" t;
        delete = verb "delete" t;
        check = verb "check" t;
        import = program "${t}-import" camigrateBin [
          "import"
          "--to"
          t
        ];
        transport = program "${t}-transport" camigrateBin [
          "transport"
          "--token"
          t
        ];
        probe = program "${t}-probe" caprobeBin [
          "probe"
          "--token"
          t
        ];
      });
    };
}
