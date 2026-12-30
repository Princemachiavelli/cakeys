# What lib.cakeys.mkKeys and keysToml.eval return, from keys.toml's data: an object view per object, the
# provisioning programs (`_tools`, nix/tools.nix) and a keyring per token (`_keyring`), with its
# SoftHSM and kryoptic test tokens. mkKeys reads the files; keysToml.eval passes its rendered data
# and the file `format` writes.
{ lib }:
let
  inherit (lib) optionalString optionalAttrs escapeShellArg;
  opensslConf = import ./openssl-conf.nix { inherit lib; };
in
rec {
  /**
    make { cfg, config, lock ? { }, lockFile ? null, cakeys ? null, cakeysOf ? pkgs: pkgs.cakeys,
           modules ? { }, featurePrefix ? "token-", pkgs ? null, validate ? cfg: cfg }
      -> { <object> = f; _tools; _keyring }

    `cfg` is keys.toml's data and `config` the file `check` passes; `lock` is keys.lock's data
    and `lockFile` the file passed as `--lock`, which this never reads (`null`: `--new-lock`).
    `cakeysOf pkgs` is the cakeys a command runs when it is given a package set and no cakeys.
    `validate` returns keys.toml's data or throws: a software test token's config is validated after
    its `sources` are in it, so `cfg` itself may lack the `migrate.file` that a source gives.
    Pairs are read as cakeys expands them (nix/token-default.nix): keys.toml keeps a spec's
    `tokenDefault` and the tokens that place it as written.
  */
  make =
    args:
    makeExpanded (args // { cfg = (import ./token-default.nix { inherit lib; }).expand args.cfg; });

  # make, on data whose pairs are expanded.
  makeExpanded =
    args@{
      cfg,
      config,
      lock ? { },
      lockFile ? null,
      cakeys ? null,
      cakeysOf ?
        pkgs: pkgs.cakeys or (throw "cakeys: the package set has no cakeys; pass `cakeys` or `cakeysOf`"),
      modules ? { },
      featurePrefix ? "token-",
      pkgs ? null,
      validate ? cfg: cfg,
    }:
    let
      inherit (import ./tools.nix { inherit lib; }) exports tokenEnvironment;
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
          ids = lock.objects.${obj}.ids or { };
        in
        # seq pick: the call itself resolves the (spec, token) pair — missing or ambiguous throws
        # here, whether or not any attribute of the result is demanded. Everything is usable
        # before anything is recorded in the lock (the first-use pseudo-FOD flow): `id` is then
        # empty.
        builtins.seq pick {
          # The object's type: as the lock pins it, in canonical form (`curve = "secp256r1"`
          # whatever keys.toml spelled), once it does; before that, keys.toml's, without its
          # `migrate` table (camigrate's) and `privateKey`/`publicKey`, which are no part of it.
          type =
            lock.objects.${obj}.type or (removeAttrs type [
              "migrate"
              "privateKey"
              "publicKey"
            ]);
          inherit (pick) spec token;
          # `pubkeyhash` is an input alias of rfc7093m4 (the lock only uses the scheme name).
          # An object and the keys its `privateKey` and `publicKey` name (a certificate's keys, a
          # public key's private half) share an rfc7093m4 once the lock pins them
          # (`lock.same-key`); a lock edited to say otherwise throws here.
          id =
            let
              objects = cfg.objects or { };
              keysOf =
                o:
                lib.attrVals (builtins.filter (f: o ? ${f}) [
                  "privateKey"
                  "publicKey"
                ]) o;
              sameKey =
                keysOf type
                ++ builtins.filter (o: builtins.elem obj (keysOf objects.${o})) (builtins.attrNames objects);
              differ = builtins.filter (
                o: ids ? rfc7093m4 && (lock.objects.${o}.ids.rfc7093m4 or ids.rfc7093m4) != ids.rfc7093m4
              ) sameKey;
            in
            if differ != [ ] then
              fail "the lock pins another rfc7093m4 for ${lib.concatStringsSep ", " differ}, and keys.toml's `privateKey` or `publicKey` makes them one key (lock.same-key)"
            else
              ids // (if ids ? rfc7093m4 then { pubkeyhash = ids.rfc7093m4; } else { });
          requiredSystemFeatures = featuresOf pick.token;
          check =
            assert cakeys != null || throw "cakeys: check needs cakeys";
            lib.concatStringsSep " " (
              map escapeShellArg (
                [
                  "${cakeys}/bin/cakeys"
                  "--config"
                  "${config}"
                ]
                ++ (
                  # Forcing the lock first: mkKeys' missing lock throws its own message here too.
                  # Without one, nothing recorded yet: `--new-lock` reads the absent lock as empty,
                  # so the check is a first use (18) and never a missing lock (17).
                  if lockFile != null then
                    builtins.seq lock [
                      "--lock"
                      "${lockFile}"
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

      # The specs with a pair on token t, and the origin of a pair: certificates, public keys
      # and data objects are adopted unless the pair says otherwise, as cakeys reads it.
      specsOn = t: builtins.filter (s: specs.${s}.tokens ? ${t}) (builtins.attrNames specs);
      originOf = t: s: specs.${s}.tokens.${t}.origin or "adopt";

      environmentOf = t: tokenEnvironment tokens.${t};

      providerModuleOf =
        setupPkgs:
        "${setupPkgs.pkcs11-provider}/lib/ossl-modules/pkcs11${setupPkgs.stdenv.hostPlatform.extensions.sharedLibrary}";

      opensslConfOf =
        keys: t: setupPkgs:
        setupPkgs.writeText "cakeys-${t}-openssl.conf" (opensslConf {
          inherit keys;
          token = t;
          provider = providerModuleOf setupPkgs;
        });

      # Shell that exports OPENSSL_CONF (the openssl.cnf of setupPkgs' pkcs11-provider for token
      # t, when the token names its module) and the token's environment, whose own OPENSSL_CONF
      # wins.
      shellSetupOf =
        keys: t: environment: setupPkgs:
        exports (
          optionalAttrs ((keys.tokens.${t}.module or null) != null) {
            OPENSSL_CONF = "${opensslConfOf keys t setupPkgs}";
          }
          // environment
        );

      # The objects of token t, each as the one spec that realises it on t, plus the commands
      # that print its URI and PEM: executables of a package set, which run the check of that
      # set's cakeys. `specsFor cakeys` is the token's specs checked by that cakeys, `setup`
      # the shell a command runs first, and `environment` the variables it exports.
      objectViewsOf =
        t:
        {
          specsFor,
          setup ? "",
          environment ? environmentOf t,
        }:
        let
          specSet = specsFor cakeys;
          objectNames = lib.unique (map (s: specs.${s}.object) (specsOn t));
          specOf =
            set: object:
            let
              matching = builtins.filter (s: specs.${s}.object == object) (specsOn t);
            in
            if builtins.length matching == 1 then
              set.${builtins.head matching}
            else
              throw "cakeys: object '${object}' needs exactly one spec on token '${t}', found ${toString (builtins.length matching)}";
          command =
            object: purpose: checkArgs:
            {
              pkgs,
              cakeys ? cakeysOf pkgs,
            }:
            lib.getExe (
              pkgs.writeShellApplication {
                name = "cakeys-${t}-${object}-${purpose}";
                text = ''
                  ${setup}${exports environment}exec ${
                    (specOf (specsFor cakeys) object).checkWith { inherit checkArgs; }
                  }
                '';
              }
            );
        in
        lib.genAttrs objectNames (
          object:
          specOf specSet object
          // {
            uri = command object "uri" [
              "--uri-module"
              "--uri-pin"
              "source"
            ];
            uriWithoutQuery = command object "uri-without-query" [ ];
            pem = command object "pem" [
              "--format"
              "pkcs11-provider-pem"
              "--uri-pin"
              "source"
            ];
            value = command object "value" [
              "--format"
              "value-hex"
            ];
            certificate = command object "certificate" [
              "--format"
              "certificate-pem"
            ];
          }
        );

      keyringOf = t: {
        environment = environmentOf t;
        tokenLabel = tokens.${t}.tokenLabel or null;
        module = tokens.${t}.module or null;
        pinFile = tokens.${t}.pinFile or null;
        requiredSystemFeatures = featuresOf t;
        shellSetup = shellSetupOf cfg t (environmentOf t);
        objects = objectViewsOf t {
          specsFor = c: (keyringOf' c t).specs;
        };
        specNames = specsOn t;
        specs = lib.genAttrs (specsOn t) (
          s:
          let
            object = specs.${s}.object;
            pair = specs.${s}.tokens.${t};
            view =
              args:
              objectView object cfg.objects.${object} (
                {
                  token = t;
                  spec = s;
                }
                // args
              );
          in
          view { }
          // {
            inherit object;
            # The pair's check with `cakeys check`'s own flags (what it prints, and how), or
            # with another identity scheme: the object view's, on this token and spec.
            checkWith =
              {
                scheme ? null,
                checkArgs ? [ ],
              }:
              (view { inherit scheme checkArgs; }).check;
            locator = pair.locator or { };
            attributes = specs.${s}.attributes or { };
            origin = originOf t s;
          }
        );
        softhsm = softhsmToken t;
        kryoptic = kryopticToken t;
      };

      keyringOf' = c: t: (make (args // { cakeys = c; }))._keyring.${t};

      softhsmToken =
        t:
        {
          softhsm ? pkgs.softhsm,
          ...
        }@settings:
        softwareToken {
          name = "SoftHSM";
          module = "${softhsm}/lib/softhsm/libsofthsm2.so";
          tools = [ softhsm ];
          create = label: pin: ''
            softhsm_conf $out
            softhsm_init ${escapeShellArg label} ${escapeShellArg pin}
          '';
          stored = built: { tokenDir = "${built}/softhsm-tokens"; };
          place = built: dir: ''
            mkdir -p "${dir}/softhsm-tokens"
            cp -r ${built}/softhsm-tokens/. "${dir}/softhsm-tokens"
            chmod -R u+rwX "${dir}/softhsm-tokens"
            printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' \
              "${dir}/softhsm-tokens" > "${dir}/softhsm2.conf"
            export SOFTHSM2_CONF="${dir}/softhsm2.conf"
          '';
        } t (removeAttrs settings [ "softhsm" ]);

      # kryoptic keeps a token in one database, and its configuration lists one slot for each. So
      # each token has a database of its own name, and a slot after those that are there: several
      # tokens set up in one directory are all in the one KRYOPTIC_CONF, as SoftHSM's are in one
      # token directory.
      kryopticToken =
        t:
        {
          kryoptic ? pkgs.kryoptic,
          ...
        }@settings:
        softwareToken {
          name = "kryoptic";
          module = "${kryoptic}/lib/libkryoptic_pkcs11${pkgs.stdenv.hostPlatform.extensions.sharedLibrary}";
          tools = [ ];
          create = label: pin: ''
            kryoptic_conf $out
            kryoptic_init "$CAKEYS_TEST_MODULE" ${escapeShellArg label} ${escapeShellArg pin}
          '';
          stored = built: { tokenDatabase = "${built}/kryoptic.sql"; };
          place = built: dir: ''
            mkdir -p "${dir}"
            cp -f ${built}/kryoptic.sql "${dir}/kryoptic-${t}.sql"
            chmod u+rw "${dir}/kryoptic-${t}.sql"
            touch "${dir}/kryoptic.conf"
            if ! grep -qF "/kryoptic-${t}.sql\"" "${dir}/kryoptic.conf"; then
              printf '[[slots]]\nslot = %s\ndbtype = "sqlite"\ndbargs = "%s"\n' \
                "$(($(grep -c '^slot = ' "${dir}/kryoptic.conf" || true) + 1))" \
                "${dir}/kryoptic-${t}.sql" >> "${dir}/kryoptic.conf"
            fi
            export KRYOPTIC_CONF="${dir}/kryoptic.conf"
          '';
        } t (removeAttrs settings [ "kryoptic" ]);

      # A software token in the store holding token t's objects, made in one build, for tests:
      # its keys are born in the build, so anything that can read the store has them. The first
      # argument is the module's part: its `name`, its `module` file, the `tools` of its build,
      # `create label pin` (shell that makes an empty token in $out, with token-env.sh's
      # functions), `stored built` (the attributes that name the built token's files) and
      # `place built dir` (shell that copies the token to a writable DIR and exports the variable
      # that leads the module to it).
      softwareToken =
        {
          name,
          module,
          tools,
          create,
          stored,
          place,
        }:
        t:
        {
          setup ? "",
          # The user PIN: a consumer that has its own (a test's fixed PIN) needs the token on it.
          pin ? "1234",
          # The source of each `file` object, by object: a store path, `{ text }` or `{ hex }`
          # (plain hexadecimal, decoded to bytes), written to the store as the object's
          # `migrate.file`.
          sources ? { },
          # The variables the keyring's shellSetup and commands export, as a token's
          # `nix.environment`: the real token's environment names the device, so it goes.
          environment ? { },
        }:
        assert pkgs != null || throw "cakeys: the ${name} token needs pkgs";
        assert cakeys != null || throw "cakeys: the ${name} token needs cakeys";
        assert
          builtins.all (o: (cfg.objects or { }) ? ${o}) (builtins.attrNames sources)
          || throw "cakeys: the ${name} token '${t}': sources name no object: ${
            lib.concatStringsSep ", " (
              builtins.filter (o: !((cfg.objects or { }) ? ${o})) (builtins.attrNames sources)
            )
          }";
        let
          tok = tokens.${t};
          label = tok.tokenLabel or t;
          prefix = "cakeys-${lib.toLower name}-${t}";
          withOrigin = o: builtins.filter (s: originOf t s == o) (specsOn t);
          objectsOf = ss: lib.unique (map (s: specs.${s}.object) ss);
          imported = withOrigin "import";
          # The PIN as a file: a URI's pin-source names a file (pkcs11-provider reads no other),
          # and a test PIN is no secret.
          pinFile = pkgs.writeText "${prefix}-pin" pin;
          # keys.toml with token t on this module, its PIN in pinFile. The token's
          # other settings name the real device (its module and where that finds it, its provider and
          # profiles, its serial, its PIN and SO credential), so they go.
          sourceFileOf =
            object: source:
            if builtins.isAttrs source && source ? text then
              pkgs.writeText "${prefix}-${object}" source.text
            else if builtins.isAttrs source && source ? hex then
              pkgs.runCommand "${prefix}-${object}" { nativeBuildInputs = [ pkgs.xxd ]; } ''
                printf %s ${escapeShellArg source.hex} | xxd -revert -plain > "$out"
              ''
            else
              source;
          testCfg = cfg // {
            objects = builtins.mapAttrs (
              object: o:
              o
              // optionalAttrs (sources ? ${object}) {
                migrate = (o.migrate or { }) // {
                  file = "${sourceFileOf object sources.${object}}";
                };
              }
            ) (cfg.objects or { });
            tokens = tokens // {
              ${t} =
                removeAttrs tok [
                  "module"
                  "moduleEnvironment"
                  "pinFile"
                  "pinEnv"
                  "soCredentialFile"
                  "soCredentialEnv"
                  "provider"
                  "moduleProfile"
                  "profiles"
                  "options"
                  "tokenSerial"
                  "nix"
                ]
                // {
                  tokenLabel = label;
                  inherit module;
                  pinFile = "${pinFile}";
                }
                // optionalAttrs (environment != { }) { nix = { inherit environment; }; };
            };
          };
          file = (pkgs.formats.toml { }).generate "keys.toml" (validate testCfg);
          built =
            pkgs.runCommand prefix
              {
                nativeBuildInputs = tools ++ [ pkgs.opensc ];
              }
              ''
                source ${./token-env.sh}
                mkdir -p $out
                export CAKEYS_TEST_MODULE=${module} CAKEYS_TEST_TOKEN=${escapeShellArg label}
                ${create label pin}
                cp ${file} $out/keys.toml
                # The lock is written inside the build.
                export CAKEYS_CONFIG=$out/keys.toml CAKEYS_LOCK=$out/keys.lock \
                  CAKEYS_ALLOW_NIX_STORE_KEYS=1 CAKEYS_TEST_PIN=${escapeShellArg pin}
                # A run that wrote the lock exits 22.
                wrote() { "$@" --new-lock >/dev/null || [ $? = 22 ]; }
                ${optionalString (withOrigin "create" != [ ]) ''
                  wrote ${cakeys}/bin/cakeys create --token ${escapeShellArg t}
                ''}
                ${optionalString (withOrigin "file" != [ ]) ''
                  wrote ${cakeys.camigrate}/bin/camigrate import --to ${escapeShellArg t} --allow-host-plaintext
                ''}
                ${setup}
                ${optionalString (withOrigin "adopt" != [ ]) ''
                  wrote ${cakeys}/bin/cakeys lock ${lib.escapeShellArgs (objectsOf (withOrigin "adopt"))} --token ${escapeShellArg t}
                ''}
                ${cakeys}/bin/cakeys check --token ${escapeShellArg t} --new-lock >/dev/null
              '';
          # Shell that makes a writable copy of the token in DIR, and sets the module's variable
          # (SOFTHSM2_CONF, KRYOPTIC_CONF), the PIN and CAKEYS_ALLOW_NIX_STORE_KEYS for the
          # keyring's checks. DIR is shell, put inside double quotes (`$PWD`). It sources nothing,
          # so shellcheck reads it.
          tokenSetup =
            dir:
            place built dir
            + ''
              export CAKEYS_TEST_PIN=${escapeShellArg pin} CAKEYS_ALLOW_NIX_STORE_KEYS=1
            '';
          # The token's keyring on the built config and lock, its checks run by `checker`: the
          # token is built once, and a consumer on another package set checks it with its own
          # cakeys, without reading the built lock while evaluating.
          keyringCheckedBy =
            checker:
            let
              keyring =
                (make {
                  cfg = testCfg;
                  config = "${built}/keys.toml";
                  lockFile = "${built}/keys.lock";
                  cakeys = checker;
                  inherit pkgs featurePrefix;
                })._keyring.${t};
            in
            removeAttrs keyring [
              "softhsm"
              "kryoptic"
            ]
            // stored built
            // {
              # The token is in the store: a consumer needs no builder's system feature.
              specs = builtins.mapAttrs (_: v: v // { requiredSystemFeatures = [ ]; }) keyring.specs;
              objects = objectViewsOf t {
                specsFor = c: (keyringCheckedBy c).specs;
                inherit environment;
                setup = ''
                  export CAKEYS_ALLOW_NIX_STORE_KEYS=1
                '';
              };
              config = "${built}/keys.toml";
              lock = "${built}/keys.lock";
              inherit pinFile module;
              tokenLabel = label;
              opensslConf = opensslConfOf testCfg t pkgs;
              inherit tokenSetup;
              requiredSystemFeatures = [ ];
              # tokenSetup in the working directory, then the keyring's own shellSetup.
              shellSetup = setupPkgs: tokenSetup "$PWD" + shellSetupOf testCfg t environment setupPkgs;
              checkedBy = keyringCheckedBy;
            };
        in
        if imported != [ ] then
          throw "cakeys: the ${name} token '${t}': ${
            lib.concatMapStringsSep ", " (s: "'${s}'") imported
          } say origin = \"import\", material from another token, which one build cannot hold"
        else
          keyringCheckedBy cakeys;
    in
    builtins.mapAttrs objectView (cfg.objects or { })
    // {
      _tools = (import ./tools.nix { inherit lib; }).make {
        inherit
          pkgs
          cakeys
          config
          cfg
          modules
          ;
        tokens = builtins.attrNames tokens;
      };
      _keyring = lib.genAttrs (builtins.attrNames tokens) keyringOf;
    };
}
