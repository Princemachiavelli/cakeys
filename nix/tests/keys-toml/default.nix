# checks.keys-toml: nix/pkcs11 and nix/keys-toml.nix.
#
#   - the names read from the OASIS header agree with crates/p11-names (every class, key type,
#     attribute and mechanism), their values are the header's, and every key type is described;
#   - every key type has a consistent example object, and each kind of inconsistency is caught;
#   - URIs escape as cakeys' own do, and every URI a lock in the repo records is built again
#     from its keys.toml; a URI whose id a build writes is built without evaluating that build
#     (no IFD), and equals the one with the id written inline;
#   - every keys.toml in the repo (examples, CLI fixtures, docs/CONFIG.md's example) evaluates
#     through the schema and renders back to the same data;
#   - keys.toml written in Nix (every-type.nix) renders to a file `cakeys validate` accepts;
#   - properties over random inputs from `seed`, the URI vectors of cakeys' encoder, and random
#     keys.toml through `cakeys validate` (properties.nix; `passthru.withSeed` runs another
#     seed). `passthru.tests` are the eval-time tests alone, which `cargo xtask nix-mutants`
#     runs against each mutant of the library.
#
# The eval-time tests run while the check's derivation is instantiated; failures are listed in
# its build log, not thrown.
{
  pkgs,
  cakeys,
  pkcs11,
  # The library opted in to `uri` (allowUncheckedUri), and as it comes.
  keysToml,
  defaultKeysToml,
  # The token the OpenSSL test signs on (checks.nix passes the patched SoftHSM).
  softhsmPackage ? pkgs.softhsm,
  # The kryoptic of the keyring's kryoptic token (checks.nix passes the newer one).
  kryopticPackage ? pkgs.kryoptic,
  # The random inputs' seed (properties.nix); `passthru.withSeed` runs the check with another.
  seed ? "keys-toml",
}@args:
let
  inherit (pkgs) lib;
  root = ../../..;
  readToml = import ../../read-toml.nix { inherit lib; };

  # A test passes when its expression is true; a throw is a failure too.
  run =
    name: e:
    let
      r = builtins.tryEval (builtins.deepSeq e e);
    in
    {
      inherit name;
      ok = r.success && r.value == true;
      threw = !r.success;
    };
  fails = e: !(builtins.tryEval (builtins.deepSeq e e)).success;
  # The errors an expression has, as one string for matching.
  errorsOf = modules: lib.concatStringsSep "\n" (keysToml.eval { inherit modules; }).errors;
  hasError = needle: modules: lib.hasInfix needle (errorsOf modules);

  # ── URIs with values from derivations ────────────────────────────────────────────────
  unbuildable = pkgs.runCommand "pkcs11-unbuildable" { } "exit 1";
  idFromBuild = pkgs.runCommand "pkcs11-id" { } "echo 0a1Bff > $out";
  uriArgs = id: {
    token.label = "my token";
    object = {
      label = "k";
      class = "CKO_PRIVATE_KEY";
    }
    // id;
    query.modulePath = "/lib/m.so";
  };

  # ── The tables against crates/p11-names ──────────────────────────────────────────────

  rustSource = lib.splitString "\n" (builtins.readFile (root + "/crates/p11-names/src/lib.rs"));
  rustList =
    name:
    let
      isHeader =
        l:
        let
          t = lib.trim l;
        in
        lib.hasSuffix " =" t && (lib.hasPrefix "${name}: " t || lib.hasPrefix "pub ${name}: " t);
      start = lib.lists.findFirstIndex isHeader null rustSource;
      rest = lib.drop (start + 1) rustSource;
      len = lib.lists.findFirstIndex (l: l == ");") null rest;
    in
    builtins.filter (l: l != "" && !lib.hasPrefix "//" l) (
      map (l: lib.removeSuffix "," (lib.trim l)) (lib.take len rest)
    );
  # The same set of names; p11-names orders them by its own sections.
  sameNames =
    table: name: lib.sort lib.lessThan (rustList name) == lib.sort lib.lessThan pkcs11.names.${table};

  # ── Example objects for every key type ───────────────────────────────────────────────

  curveOfFamily =
    family:
    lib.findFirst (c: pkcs11.curves.${c}.family == family) null (builtins.attrNames pkcs11.curves);
  sampleParam =
    info: p:
    {
      modulusBits = 2048;
      publicExponent = 65537;
      primeBits = 2048;
      subprimeBits = 256;
      valueBits = 256;
      curve = curveOfFamily info.curveFamily;
      parameterSet =
        if info.parameterSets == "integer" then
          1
        else
          builtins.head pkcs11.parameterSets.${info.parameterSets};
      valueLen =
        let
          c = info.valueLen or { min = 1; };
        in
        c.fixed or (if c ? oneOf then builtins.head c.oneOf else c.min);
      hssLevels = 1;
      hssLmsType = 5;
      hssLmotsType = 4;
      gostR3410Params = "1.2.643.2.2.35.1";
      gostR3411Params = "1.2.643.2.2.30.1";
      gost28147Params = "1.2.643.2.2.31.1";
    }
    .${p};
  sample =
    kt:
    let
      info = pkcs11.keyTypes.${kt};
    in
    {
      class = builtins.head info.classes;
      keyType = kt;
    }
    // lib.genAttrs (if info.params == null then [ ] else info.params) (sampleParam info);

  # ── Every keys.toml in the repo ──────────────────────────────────────────────────────

  configDoc =
    let
      afterFence = builtins.elemAt (lib.splitString "```toml\n" (
        builtins.readFile (root + "/docs/CONFIG.md")
      )) 1;
    in
    builtins.head (lib.splitString "\n```" afterFence);
  repoConfigs = {
    "docs/CONFIG.md" = builtins.fromTOML configDoc;
  }
  // lib.listToAttrs (
    map
      (f: {
        name = f;
        value = lib.importTOML (root + "/${f}");
      })
      (
        [ "examples/yubikey-secureboot.toml" ]
        ++ map (d: "examples/${d}/keys.toml") (
          builtins.attrNames (
            lib.filterAttrs (
              d: t: t == "directory" && builtins.pathExists (root + "/examples/${d}/keys.toml")
            ) (builtins.readDir (root + "/examples"))
          )
        )
        ++ map (f: "crates/cli/tests/fixtures/${f}") (
          builtins.attrNames (
            lib.filterAttrs (f: _: lib.hasSuffix ".toml" f) (
              builtins.readDir (root + "/crates/cli/tests/fixtures")
            )
          )
        )
      )
  );
  # Names cakeys refuses (17): this fixture tests that mkKeys quotes them.
  refusedConfigs = [ "crates/cli/tests/fixtures/odd-names.toml" ];
  # keys.toml files with the lock recorded from them.
  lockedConfigs = [
    "crates/cli/tests/fixtures/keys"
    "crates/cli/tests/fixtures/gate"
    "examples/yubikey-secureboot"
  ];

  roundTrips =
    name: data:
    let
      e = keysToml.eval { modules = [ data ]; };
    in
    keysToml.render e.config == data
    && (if builtins.elem name refusedConfigs then e.errors != [ ] else e.errors == [ ]);

  # ── Minimal valid pieces for the negative cases ──────────────────────────────────────

  # A locator from files a build writes (`{ file = ...; }`): the schema writes their store paths,
  # and cakeys reads them when it loads keys.toml.
  labelFromBuild = pkgs.runCommand "keys-toml-label" { } "echo 'from a build' > $out";
  fileLocated =
    locator:
    keysToml.eval {
      modules = valid ++ [
        {
          specs.s.attributes.CKA_SIGN = true;
          specs.s.tokens.softhsm.locator = lib.mkForce locator;
        }
      ];
    };

  softhsm.tokens.softhsm.tokenLabel = "main";
  key = extra: {
    objects.k = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_EC";
      curve = "secp256r1";
    }
    // extra;
  };
  spec = extra: {
    specs.s = {
      object = "k";
      tokens.softhsm = {
        locator.CKA_LABEL = "k";
        origin = "create";
      };
    }
    // extra;
  };
  valid = [
    softhsm
    (key { })
    (spec { })
  ];

  tests = [
    # The header's values.
    (run "values are the header's" (
      pkcs11.values.CKK_EC == 3
      && pkcs11.values.CKK_ECDSA == 3
      && pkcs11.values.CKA_ALLOWED_MECHANISMS == 1073743360
      && pkcs11.values.CKK_VENDOR_DEFINED == 2147483648
      && pkcs11.values.CKU_USER == 1
      && pkcs11.values.CKA_SUB_PRIME_BITS == pkcs11.values.CKA_SUBPRIME_BITS
      && pkcs11.values.CKM_PBE_SHA1_DES3_EDE_CBC == 936
      && !(pkcs11.values ? CKM_PBE_SHA1_DES3_EDGE_CBC)
      && pkcs11.aliasOf.CKM_DSA_PROBABLISTIC_PARAMETER_GEN == "CKM_DSA_PROBABILISTIC_PARAMETER_GEN"
      && builtins.elem "CKM_DSA_PROBABLISTIC_PARAMETER_GEN" pkcs11.deprecated
    ))
    (run "every name of a kind has a value" (
      lib.all (kind: lib.all (n: pkcs11.values ? ${n}) pkcs11.names.${kind}) (
        builtins.attrNames pkcs11.names
      )
    ))
    (run "nameOf prefers the target to an alias" (
      pkcs11.nameOf "keyTypes" 3 == "CKK_EC"
      && pkcs11.nameOf "attributes" pkcs11.values.CKA_SUBPRIME_BITS == "CKA_SUBPRIME_BITS"
      && pkcs11.nameOf "mechanisms" 4294967295 == null
    ))
    (run "array attributes are the templates and CKA_ALLOWED_MECHANISMS" (
      lib.sort lib.lessThan pkcs11.arrayAttributes == [
        "CKA_ALLOWED_MECHANISMS"
        "CKA_DERIVE_TEMPLATE"
        "CKA_UNWRAP_TEMPLATE"
        "CKA_WRAP_TEMPLATE"
      ]
    ))
    (run "parameter sets come from the header" (
      builtins.mapAttrs (_: builtins.length) pkcs11.parameterSets == {
        mlDsa = 3;
        mlKem = 3;
        slhDsa = 12;
      }
    ))
    (run "the header marks deprecated and historical constants" (
      builtins.elem "CKK_ECDSA" pkcs11.deprecated && builtins.elem "CKK_CAST128" pkcs11.historical
    ))
    (run "key type aliases are the header's same values" (
      lib.all (kt: pkcs11.values.${kt} == pkcs11.values.${pkcs11.keyTypes.${kt}.aliasOf}) (
        builtins.filter (kt: pkcs11.keyTypes.${kt} ? aliasOf) pkcs11.names.keyTypes
      )
    ))

    # URIs: cakeys' own test vectors (crates/pkcs11/src/token/uri.rs) and every lock's.
    (run "a URI escapes as cakeys does" (
      pkcs11.uri.build {
        token = {
          label = "kmtest";
          serial = "7c1ab3d4e5f60718";
        };
        object = {
          label = "ec-lifecycle";
          class = "CKO_PRIVATE_KEY";
        };
        query = {
          modulePath = "/odd dir/m;1.so";
          pinSource = "file:/run/km/pin";
          pinValue = "12;34";
        };
      }
      == "pkcs11:token=kmtest;serial=7c1ab3d4e5f60718;object=ec-lifecycle;type=private?module-path=/odd%20dir/m%3B1.so&pin-source=file:/run/km/pin&pin-value=12%3B34"
    ))
    (run "UTF-8 escapes byte by byte and reads back" (
      pkcs11.uri.escapePath "é/😀" == "%C3%A9%2F%F0%9F%98%80"
      && pkcs11.uri.unescape (pkcs11.uri.escapePath "é/😀 ;x") == "é/😀 ;x"
    ))
    (run "a class without an RFC 7512 type throws" (
      fails (pkcs11.uri.build { object.class = "CKO_HW_FEATURE"; })
    ))
    (run "uriOf adds the module and the PIN source on request" (
      pkcs11.uriOf {
        token = {
          tokenLabel = "main";
          module = "/lib/m.so";
          pinEnv = "PIN";
        };
        object = {
          class = "CKO_SECRET_KEY";
          locator.CKA_ID = "0a";
        };
        modulePath = true;
        pinSource = true;
      } == "pkcs11:token=main;id=%0A;type=secret-key?module-path=/lib/m.so&pin-source=env:PIN"
      && fails (
        pkcs11.uriOf {
          token = {
            tokenLabel = "main";
            module = "$MODULE";
          };
          object.class = "CKO_DATA";
          modulePath = true;
        }
      )
      && fails (
        pkcs11.uriOf {
          token.tokenLabel = "main";
          object = {
            class = "CKO_SECRET_KEY";
            locator.CKA_LABEL.file = "/run/label";
          };
        }
      )
      && fails (
        pkcs11.uriOf {
          token.tokenLabel = "main";
          object = {
            class = "CKO_SECRET_KEY";
            locator.CKA_ID.file = "/run/id";
          };
        }
      )
    ))
    (run "locatorOptions and objectOnTokenOptions narrow classes and allow file-backed locators" (
      let
        evalWith =
          options: value:
          (lib.evalModules {
            modules = [
              {
                options.x = lib.mkOption {
                  type = lib.types.submodule { inherit options; };
                };
                config.x = value;
              }
            ];
          }).config.x;
        literalOpts = pkcs11.locatorOptions { };
        fileOpts = pkcs11.locatorOptions { allowFile = true; };
        narrowedOpts = pkcs11.objectOnTokenOptions {
          classes = [
            "CKO_SECRET_KEY"
            "CKO_PUBLIC_KEY"
          ];
          allowFileLocator = true;
        };
        narrowed = pkcs11.render (
          evalWith narrowedOpts {
            class = "CKO_SECRET_KEY";
            keyType = "CKK_GENERIC_SECRET";
            valueLen = 32;
            locator = {
              CKA_LABEL.file = "${unbuildable}/label";
              CKA_ID.file = "${unbuildable}/id";
            };
            attributes.CKA_DERIVE = true;
          }
        );
      in
      (evalWith fileOpts {
        CKA_LABEL.file = "/run/label";
        CKA_ID = "0a0b";
      }).CKA_LABEL.file == "/run/label"
      &&
        fails
          (evalWith literalOpts {
            CKA_LABEL.file = "/run/label";
          }).CKA_LABEL
      && narrowed.class == "CKO_SECRET_KEY"
      && narrowed.locator.CKA_LABEL.file == "${unbuildable}/label"
      && narrowed.locator.CKA_ID.file == "${unbuildable}/id"
      && narrowed.attributes.CKA_DERIVE
      &&
        fails
          (evalWith narrowedOpts {
            class = "CKO_PRIVATE_KEY";
          }).class
      &&
        fails
          (evalWith (pkcs11.objectOnTokenOptions { }) {
            class = "CKO_SECRET_KEY";
            locator.CKA_LABEL.file = "/run/label";
          }).locator.CKA_LABEL
    ))
    # Values from derivations. `unbuildable` fails to build, so an evaluation that read it (IFD)
    # would abort this check's instantiation; these tests only evaluate.
    (run "an id from a build is not read to evaluate the URI's derivation" (
      lib.hasSuffix ".drv"
        (pkcs11.uri.buildFile pkgs.runCommand (uriArgs {
          idFile = unbuildable;
        })).drvPath
    ))
    (run "a store path needs no build to evaluate a URI, and its string depends on it" (
      let
        s = pkcs11.uri.build { query.modulePath = "${unbuildable}/lib/m.so"; };
      in
      s == "pkcs11:?module-path=${unbuildable}/lib/m.so"
      && builtins.getContext s ? ${builtins.unsafeDiscardStringContext unbuildable.drvPath}
    ))
    (run "uri and opensslConf refuse a keys.toml or lock a build writes, and read none (no IFD)" (
      let
        fixture = root + "/crates/cli/tests/fixtures/keys.toml";
        uriOf =
          keys: lock:
          keysToml.uri {
            inherit keys lock;
            spec = "signing-soft";
            token = "softhsm";
          };
        confOf =
          keys:
          keysToml.opensslConf {
            inherit keys;
            token = "softhsm";
            provider = "/p/pkcs11.so";
          };
      in
      fails (uriOf unbuildable null)
      && fails (uriOf "${unbuildable}/keys.toml" null)
      && fails (uriOf fixture unbuildable)
      && fails (confOf unbuildable)
      && fails (confOf "${unbuildable}")
      # A source in the store is no build's output, and is read. The test asks the predicate
      # rather than reading `"${fixture}"`: an eval-only run (`nix flake check --no-build`)
      # copies no source into the store, so a read of one fails there.
      && !readToml.fromBuild fixture
      && !readToml.fromBuild "${fixture}"
      && readToml.fromBuild unbuildable
      && readToml.fromBuild "${unbuildable}/keys.toml"
      && readToml.isData { }
      && !readToml.isData unbuildable
    ))
    (run "uri is an eval error unless the library opts in (allowUncheckedUri)" (
      let
        args = {
          keys = root + "/crates/cli/tests/fixtures/keys.toml";
          spec = "signing-soft";
          token = "softhsm";
        };
      in
      fails (defaultKeysToml.uri args) && lib.hasPrefix "pkcs11:" (keysToml.uri args)
    ))
    (run "a locator field may be a file a build writes, named and never read" (
      let
        e = fileLocated {
          CKA_LABEL.file = unbuildable;
          CKA_ID.file = "$ID_FILE";
        };
      in
      e.errors == [ ]
      &&
        e.value.specs.s.tokens.softhsm.locator == {
          CKA_LABEL.file = "${unbuildable}";
          CKA_ID.file = "$ID_FILE";
        }
      # Its URI is only the one `check` prints, opted in or not.
      && fails (
        keysToml.uri {
          keys = e.value;
          spec = "s";
          token = "softhsm";
        }
      )
      && fails (fileLocated { CKA_ID = "zz"; }).value
      && fails (fileLocated { CKA_ID.path = "/x"; }).value
      && fails (fileLocated { CKA_ID.file = 1; }).value
    ))
    (run "build refuses an id file, and an object takes an id or an id file" (
      fails (
        pkcs11.uri.build (uriArgs {
          idFile = idFromBuild;
        })
      )
      && fails (
        pkcs11.uri.render (uriArgs {
          id = "0a";
          idFile = idFromBuild;
        })
      )
    ))
    (run "an id and an id file are refused together whether class or type is given" (
      fails (
        pkcs11.uri.render {
          object = {
            type = "private";
            id = "0a";
            idFile = idFromBuild;
          };
        }
      )
    ))
    (run "the PIN source is pinEnv before pinFile, as cakeys' pin_ref" (
      pkcs11.uriOf {
        token = {
          tokenLabel = "t";
          pinEnv = "PIN";
          pinFile = "/run/pin";
        };
        object.class = "CKO_DATA";
        pinSource = true;
      } == "pkcs11:token=t;type=data?pin-source=env:PIN"
      # A relative pinFile is cakeys' to resolve only when no pinEnv is set.
      &&
        keysToml.uri {
          keys = {
            tokens.t = {
              tokenLabel = "t";
              pinEnv = "PIN";
              pinFile = "pin";
            };
            objects.o.class = "CKO_DATA";
            specs.s = {
              object = "o";
              tokens.t.locator.CKA_LABEL = "d";
            };
          };
          spec = "s";
          token = "t";
          pinSource = true;
        } == "pkcs11:token=t;object=d;type=data?pin-source=env:PIN"
    ))
    # The header parser, on headers of its own: files, as a `builtins.toFile` path read back is
    # "not valid" on CI's Determinate Nix (nix/tests/lib.nix).
    (run "the header parser reads indented defines and a comment's first word" (
      let
        h = import ../../pkcs11/header.nix {
          inherit lib;
          header = ./headers/readable.h;
        };
      in
      h.values == {
        CKM_A = 1;
        CKM_B = 1;
        CKM_C = 7;
      }
      && h.deprecated == [ "CKM_B" ]
      && h.historical == [ "CKM_C" ]
    ))
    (run "the header parser refuses a define it cannot read" (
      fails
        (import ../../pkcs11/header.nix {
          inherit lib;
          header = ./headers/unreadable.h;
        }).names
    ))
    # The provisioning programs (nix/tools.nix), on a stand-in package: built, they run below.
    (run "a lock is named as cakeys names it, without a store path's hash" (
      let
        n = (import ../../tools.nix { inherit lib; }).lockName;
      in
      n "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-keys.toml" == "keys.lock"
      && n ./provision.toml == "provision.lock"
      && n "a.b.toml" == "a.b.lock"
      && n "keys" == "keys.lock"
      && n ".hidden" == ".hidden.lock"
    ))
    (run "the tools are per token, and mkKeys' beside the objects" (
      let
        evaluated = (toolsWith standIn).eval.tools;
        mk = (toolsWith standIn).mkKeys;
      in
      builtins.attrNames evaluated.tokens == [ "t" ]
      &&
        builtins.attrNames evaluated.tokens.t == [
          "check"
          "create"
          "createWritingLock"
          "delete"
          "import"
          "importWritingLock"
          "lock"
          "lockWritingLock"
          "opensslConf"
          "probe"
          "transport"
          "writeLock"
        ]
      && evaluated.tokens.t.create.name == "keys-t-create"
      && evaluated.tokens.t.writeLock.name == "keys-t-write-lock"
      &&
        builtins.attrNames mk == [
          "_keyring"
          "_tools"
          "k"
        ]
      && mk._tools.validate.name == "provision-validate"
    ))
    (run "the tools need pkgs and cakeys" (
      fails (keysToml.eval { modules = [ (lib.importTOML ./provision.toml) ]; }).tools
      && fails (toolsWith null).mkKeys._tools
    ))
    # The keyring (nix/keyring.nix): each token's pairs, by spec, from mkKeys and from eval alike.
    (run "a token's keyring lists its specs with their locator, attributes and origin" (
      let
        item = {
          object = "k";
          spec = "k";
          token = "t";
          locator.CKA_LABEL = "k";
          attributes.CKA_SIGN = true;
          origin = "create";
        };
        shown = r: builtins.intersectAttrs item r.t.specs.k;
      in
      (toolsWith standIn).mkKeys._keyring.t.specNames == [ "k" ]
      && (toolsWith standIn).eval.keyring.t.specNames == [ "k" ]
      && shown (toolsWith standIn).mkKeys._keyring == item
      && shown (toolsWith standIn).eval.keyring == item
    ))
    (run "a keyring's check is the object view's, on the token and spec" (
      let
        mk = (toolsWith standIn).mkKeys;
      in
      mk._keyring.t.specs.k.check == (mk.k {
        token = "t";
        spec = "k";
      }).check
      && lib.hasInfix "check k --token t --spec k" mk._keyring.t.specs.k.check
      && lib.hasSuffix "check k.id.certhash --token t --spec k --uri-pin source" (
        mk._keyring.t.specs.k.checkWith {
          scheme = "certhash";
          checkArgs = [
            "--uri-pin"
            "source"
          ];
        }
      )
    ))
    (run "a keyring's objects are the one spec of each object, with the commands of a package set" (
      let
        mk = (toolsWith standIn).mkKeys;
        object = mk._keyring.t.objects.k;
        twoSpecs =
          (keysToml.eval {
            modules = [
              {
                tokens.t.tokenLabel = "t";
                objects.k = {
                  class = "CKO_DATA";
                };
                specs.a = {
                  object = "k";
                  tokens.t.locator.CKA_LABEL = "a";
                };
                specs.b = {
                  object = "k";
                  tokens.t.locator.CKA_LABEL = "b";
                };
              }
            ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.t.objects;
      in
      builtins.attrNames mk._keyring.t.objects == [ "k" ]
      && object.spec == "k"
      && object.check == mk._keyring.t.specs.k.check
      && object.origin == "create"
      && lib.hasSuffix "-t-k-uri" (
        object.uri {
          inherit pkgs;
          cakeys = standIn;
        }
      )
      && lib.hasSuffix "-t-k-pem" (
        object.pem {
          inherit pkgs;
          cakeys = standIn;
        }
      )
      && lib.hasSuffix "-t-k-value" (
        object.value {
          inherit pkgs;
          cakeys = standIn;
        }
      )
      && lib.hasSuffix "-t-k-certificate" (
        object.certificate {
          inherit pkgs;
          cakeys = standIn;
        }
      )
      && lib.hasSuffix "-t-k-uri" (
        object.uri {
          pkgs = pkgs // {
            cakeys = standIn;
          };
        }
      )
      && fails (object.uri { inherit pkgs; })
      && lib.hasSuffix "-t-k-uri" (
        (keysToml.eval {
          modules = [ (lib.importTOML ./provision.toml) ];
          pkgs = withStandInCakeys;
          cakeysOf = p: p.standInCakeys;
        }).keyring.t.objects.k.uri
          { pkgs = withStandInCakeys; }
      )
      # eval's own cakeys, which its checks run, is cakeysOf's of pkgs; without pkgs, a check
      # has none.
      &&
        lib.hasPrefix "/cakeys/bin/cakeys "
          (keysToml.eval {
            modules = [ (lib.importTOML ./provision.toml) ];
            pkgs = withStandInCakeys;
            cakeysOf = p: p.standInCakeys;
          }).keyring.t.specs.k.check
      &&
        fails
          (keysToml.eval { modules = [ (lib.importTOML ./provision.toml) ]; }).keyring.t.specs.k.check
      &&
        object.uriWithoutQuery {
          inherit pkgs;
          cakeys = standIn;
        } != object.uri {
          inherit pkgs;
          cakeys = standIn;
        }
      && fails twoSpecs.k
    ))
    (run "a token's environment is the keyring's, and its tools' programs export it" (
      (toolsWith standIn).mkKeys._keyring.t.environment == {
        TOOLS_TEST_ENV = "two words";
        TOOLS_TEST_OTHER = "$x'y";
      }
      &&
        (import ../../tools.nix { inherit lib; }).exports {
          A = "a b";
          B = "$c";
        } == "# shellcheck disable=SC2016\nexport A='a b'\n# shellcheck disable=SC2016\nexport B='$c'\n"
    ))
    (run "a token's moduleEnvironment is exported too, and wins over nix.environment" (
      let
        evaluated = keysToml.eval {
          modules = [
            softhsmKeys
            {
              tokens.hsm = {
                moduleEnvironment.SOFTHSM2_CONF = "/srv/a.conf";
                nix.environment = {
                  SOFTHSM2_CONF = "/srv/b.conf";
                  OTHER = "o";
                };
              };
            }
          ];
          inherit pkgs;
          cakeys = standIn;
        };
      in
      evaluated.keyring.hsm.environment == {
        SOFTHSM2_CONF = "/srv/a.conf";
        OTHER = "o";
      }
      &&
        (import ../../tools.nix { inherit lib; }).tokenEnvironment {
          moduleEnvironment.A = "a";
        } == {
          A = "a";
        }
      && !lib.hasInfix "/srv/" ((evaluated.keyring.hsm.softhsm { }).shellSetup pkgs)
    ))
    (run "moduleEnvironment holds literal values, and no file token has one" (
      let
        withEnv = env: [
          {
            tokens.t = {
              tokenLabel = "t";
              moduleEnvironment = env;
            };
          }
        ];
      in
      errorsOf (withEnv {
        A = "/a";
      }) == ""
      && hasError "its values are literal" (withEnv {
        A = "$HOME";
      })
      && hasError "is no environment variable" (withEnv {
        "A=B" = "v";
      })
      && hasError "is no environment variable" (withEnv {
        "" = "v";
      })
      && hasError "so moduleEnvironment does not apply" [
        {
          tokens.t = {
            directory = "/d";
            moduleEnvironment.A = "a";
          };
        }
      ]
    ))
    (run "a kryoptic keyring is the SoftHSM one's counterpart, on kryoptic's module and database" (
      let
        inherit
          (keysToml.eval {
            modules = [
              softhsmKeys
              { tokens.hsm.nix.environment.REAL_DEVICE = "/dev/hsm"; }
            ];
            inherit pkgs;
            cakeys = standIn;
          })
          keyring
          ;
        token = keyring.hsm.kryoptic {
          kryoptic = "/kryoptic";
          pin = "4321";
          environment.TEST_TOKEN_LABEL = "hsm #1";
        };
        setup = token.tokenSetup "$PWD";
      in
      keysToml.types.keyring.check token
      && keysToml.types.keyringObject.check token.objects.made
      && lib.hasPrefix "/kryoptic/lib/libkryoptic_pkcs11." token.module
      && token.tokenLabel == "hsm #1"
      && token.environment == { TEST_TOKEN_LABEL = "hsm #1"; }
      && token.requiredSystemFeatures == [ ]
      && !(token ? tokenDir)
      && lib.hasSuffix "/kryoptic.sql" token.tokenDatabase
      && !lib.hasInfix "source " setup
      && lib.hasInfix "KRYOPTIC_CONF=\"$PWD/kryoptic.conf\"" setup
      && lib.hasInfix "CAKEYS_TEST_PIN=4321" setup
      && lib.hasPrefix setup (token.shellSetup pkgs)
      && !lib.hasInfix "REAL_DEVICE" (token.shellSetup pkgs)
      && fails (keyring.hsm.kryoptic { sources.absent.text = "x"; }).config
    ))
    (run "the keyring option types take eval's keyring, its SoftHSM token and their objects" (
      let
        evaluated = keysToml.eval {
          modules = [ softhsmKeys ];
          inherit pkgs;
          cakeys = standIn;
        };
        keyring = evaluated.keyring.hsm;
        token = keyring.softhsm { };
      in
      keysToml.types.keyring.check keyring
      && keysToml.types.keyring.check token
      && keysToml.types.keyringObject.check keyring.objects.made
      && keysToml.types.keyringObject.check token.objects.made
      && !keysToml.types.keyring.check { objects = { }; }
      && !keysToml.types.keyring.check { shellSetup = _: ""; }
      && !keysToml.types.keyringObject.check { uri = _: ""; }
      && !keysToml.types.keyring.check keyring.objects.made
      && !keysToml.types.keyringObject.check keyring.specs.made.locator
    ))
    (run "a keyring names its token, and its shellSetup exports OPENSSL_CONF and then the environment" (
      let
        keyring = (toolsWith standIn).eval.keyring.t;
        setup = keyring.shellSetup pkgs;
        ownConf =
          (keysToml.eval {
            modules = [
              (lib.importTOML ./provision.toml)
              { tokens.t.nix.environment.OPENSSL_CONF = "/own.cnf"; }
            ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.t.shellSetup
            pkgs;
        withoutModule =
          (keysToml.eval {
            modules = [ { tokens.m.tokenLabel = "m"; } ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.m;
      in
      keyring.tokenLabel == "tools #1"
      && keyring.module == "$TOOLS_TEST_MODULE"
      && keyring.pinFile == "$TOOLS_TEST_PIN"
      && keyring.requiredSystemFeatures == [ "token-t" ]
      && lib.hasPrefix "# shellcheck disable=SC2016\nexport OPENSSL_CONF=/nix/store/" setup
      && lib.hasSuffix ((import ../../tools.nix { inherit lib; }).exports keyring.environment) setup
      && lib.hasInfix "export OPENSSL_CONF=/own.cnf\n" ownConf
      && !lib.hasInfix "-openssl.conf" ownConf
      && withoutModule.module == null
      && !lib.hasInfix "OPENSSL_CONF" (withoutModule.shellSetup pkgs)
    ))
    (run "a SoftHSM keyring's shellSetup sets the token up, and exports its own environment only" (
      let
        token =
          (keysToml.eval {
            modules = [
              softhsmKeys
              { tokens.hsm.nix.environment.REAL_DEVICE = "/dev/hsm"; }
            ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.hsm.softhsm
            { environment.TEST_TOKEN_LABEL = "hsm #1"; };
        setup = token.shellSetup pkgs;
      in
      lib.hasPrefix (token.tokenSetup "$PWD") setup
      && lib.hasInfix "export OPENSSL_CONF=" setup
      && lib.hasInfix "export TEST_TOKEN_LABEL='hsm #1'" setup
      && !lib.hasInfix "REAL_DEVICE" setup
      && token.environment == { TEST_TOKEN_LABEL = "hsm #1"; }
      && token.requiredSystemFeatures == [ ]
    ))
    (run "shortName strips the prefix of a formal name and lowercases the rest" (
      pkcs11.shortName "CKK_GENERIC_SECRET" == "generic_secret"
      && pkcs11.shortName "CKA_SIGN" == "sign"
      && pkcs11.shortName "CKO_PRIVATE_KEY" == "private_key"
      && pkcs11.shortName "CKM_SHA256_HMAC" == "sha256_hmac"
      && fails (pkcs11.shortName "generic_secret")
      && fails (pkcs11.shortName "CKK_")
      && lib.all (n: pkcs11.fromShortName "keyTypes" (pkcs11.shortName n) == n) (
        lib.filter (n: !(pkcs11.aliasOf ? ${n})) pkcs11.names.keyTypes
      )
      && pkcs11.fromShortName "keyTypes" "ec" == "CKK_EC"
      && pkcs11.fromShortName "classes" "secret_key" == "CKO_SECRET_KEY"
      && fails (pkcs11.fromShortName "keyTypes" "nothing")
    ))
    (run "a SoftHSM token's setup shell sources nothing, and names its module and label" (
      let
        token =
          (keysToml.eval {
            modules = [ softhsmKeys ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.hsm.softhsm
            { };
      in
      !lib.hasInfix "source " (token.tokenSetup "$PWD")
      && lib.hasInfix "SOFTHSM2_CONF=\"$PWD/softhsm2.conf\"" (token.tokenSetup "$PWD")
      && token.tokenLabel == "hsm #1"
      && lib.hasSuffix "/lib/softhsm/libsofthsm2.so" token.module
      &&
        builtins.attrNames token.objects == [
          "adopted"
          "filed"
          "made"
          "note"
        ]
    ))
    (run "a SoftHSM token's source is the migrate.file a file pair needs" (
      let
        keys = {
          modules = [
            {
              tokens.hsm.tokenLabel = "hsm";
              objects.k = {
                class = "CKO_SECRET_KEY";
                keyType = "CKK_AES";
                valueLen = 32;
              };
              specs.k = {
                object = "k";
                tokens.hsm = {
                  locator.CKA_LABEL = "k";
                  origin = "file";
                };
              };
            }
          ];
          inherit pkgs;
          cakeys = standIn;
        };
        softhsmWith = sources: (keysToml.eval keys).keyring.hsm.softhsm { inherit sources; };
      in
      fails (keysToml.eval keys).value
      && lib.hasSuffix "/keys.toml" (softhsmWith { k.hex = "00"; }).config
      && fails (softhsmWith { }).config
    ))
    (run "a SoftHSM token refuses a source for an object keys.toml lacks" (
      fails (
        (keysToml.eval {
          modules = [ softhsmKeys ];
          inherit pkgs;
          cakeys = standIn;
        }).keyring.hsm.softhsm
          { sources.absent.text = "x"; }
      )
    ))
    (run "a SoftHSM token keeps its PIN, and another cakeys checks it without a rebuild" (
      let
        token =
          (keysToml.eval {
            modules = [ softhsmKeys ];
            inherit pkgs;
            cakeys = standIn;
          }).keyring.hsm.softhsm
            { pin = "4321"; };
        other = token.checkedBy (standIn // { outPath = "/other-cakeys"; });
      in
      lib.hasInfix "CAKEYS_TEST_PIN=4321" (token.tokenSetup "$PWD")
      && lib.hasSuffix "-pin" token.pinFile
      && other.tokenDir == token.tokenDir
      && lib.hasPrefix "/other-cakeys/bin/cakeys " other.specs.made.check
      && other.specs.made.requiredSystemFeatures == [ ]
    ))
    (run "tokenDefault expands to the pairs cakeys expands it to (crates/core/tests/fixtures)" (
      let
        fixtures = root + "/crates/core/tests/fixtures";
        expanded = keysToml.expand (lib.importTOML (fixtures + "/token-default.toml"));
      in
      builtins.mapAttrs (_: s: s.tokens) expanded.specs
      == lib.importTOML (fixtures + "/token-default.pairs.toml")
    ))
    (run "a keys.toml with tokenDefault renders back to itself, and its config is the file's" (
      let
        data = lib.importTOML (root + "/crates/core/tests/fixtures/token-default.toml");
        e = keysToml.eval { modules = [ data ]; };
      in
      e.value == data && keysToml.render e.config == data
    ))
    (run "a host module adds tokens and createDefaults over token-free specs, and fills in a pair" (
      let
        shared = {
          objects.k = {
            class = "CKO_PRIVATE_KEY";
            keyType = "CKK_EC";
            curve = "secp256r1";
          };
          specs.k = {
            object = "k";
            attributes.CKA_SIGN = true;
            tokenDefault = {
              locator.CKA_LABEL = "k";
              origin = "import";
            };
          };
        };
        host = {
          tokens.a = {
            tokenLabel = "a";
            createDefaults = lib.mkDefault true;
          };
          tokens.b = {
            tokenLabel = "b";
            placeDefaults = true;
          };
          tokens.c.tokenLabel = "c";
          specs.k.tokens.c.origin = "adopt";
        };
        e = keysToml.eval {
          modules = [
            shared
            host
          ];
        };
        pairs = (keysToml.expand e.value).specs.k.tokens;
      in
      e.errors == [ ]
      && !(e.value.specs.k.tokens ? a)
      &&
        pairs == {
          a = {
            locator.CKA_LABEL = "k";
            origin = "create";
          };
          b = {
            locator.CKA_LABEL = "k";
            origin = "import";
          };
          c = {
            locator.CKA_LABEL = "k";
            origin = "adopt";
          };
        }
      && e.keyring.a.specs ? k
    ))
    (run "tokenDefault's rules: one createDefaults token, no file token, a locator somewhere" (
      let
        key = {
          objects.k = {
            class = "CKO_PRIVATE_KEY";
            keyType = "CKK_EC";
            curve = "secp256r1";
          };
          specs.k = {
            object = "k";
            tokenDefault.locator.CKA_LABEL = "k";
          };
        };
      in
      hasError "createDefaults on several tokens" [
        key
        {
          tokens.a = {
            tokenLabel = "a";
            createDefaults = true;
          };
          tokens.b = {
            tokenLabel = "b";
            createDefaults = true;
          };
        }
      ]
      && hasError "placeDefaults and createDefaults do not apply" [
        key
        {
          tokens.f = {
            directory = "/srv/keys";
            placeDefaults = true;
          };
        }
      ]
      && hasError "tokenDefault's locator names a file" [
        key
        { specs.k.tokenDefault.locator = lib.mkForce { fromFile = "k.pem"; }; }
      ]
      && hasError "a pair needs a locator" [
        {
          inherit (key) objects;
          tokens.t.tokenLabel = "t";
          specs.k = {
            object = "k";
            tokenDefault.origin = "adopt";
            tokens.t.binding = "pop-sign";
          };
        }
      ]
      && hasError "several pairs say origin = \"create\"" [
        key
        {
          specs.k.tokenDefault.origin = "create";
          tokens.a = {
            tokenLabel = "a";
            placeDefaults = true;
          };
          tokens.b = {
            tokenLabel = "b";
            placeDefaults = true;
          };
        }
      ]
    ))
    (run "a pair with no origin is adopted, and a token without pairs lists none" (
      let
        r =
          (keysToml.eval {
            modules = [
              {
                tokens.a.tokenLabel = "a";
                tokens.b.tokenLabel = "b";
                objects.c = {
                  class = "CKO_CERTIFICATE";
                  certificateType = "CKC_X_509";
                };
                specs.c = {
                  object = "c";
                  tokens.a.locator.CKA_LABEL = "c";
                };
              }
            ];
          }).keyring;
      in
      r.a.specs.c.origin == "adopt" && r.b.specNames == [ ]
    ))
    (run
      "privateKey and publicKey: key objects of their class, on a certificate or a public key, and the keyring throws on a lock of two keys"
      (
        let
          pub = {
            objects.p = {
              class = "CKO_PUBLIC_KEY";
              keyType = "CKK_EC";
              curve = "secp256r1";
            };
          };
          cert = extra: {
            objects.c = {
              class = "CKO_CERTIFICATE";
              certificateType = "CKC_X_509";
            }
            // extra;
            specs.c = {
              object = "c";
              tokens.softhsm.locator.CKA_LABEL = "c";
            };
          };
          both = valid ++ [
            pub
            (cert {
              privateKey = "k";
              publicKey = "p";
            })
          ];
          # keys.lock files in which k, p and c pin one key (`one`), or c or p another
          # (`cert-other`, `pub-other`); a lock written at eval time is no store path in a read-only
          # evaluation.
          lockOf = n: ./same-key + "/${n}.lock";
          keyring =
            lock:
            (keysToml.eval {
              modules = both;
              lock = lockOf lock;
              inherit pkgs;
              cakeys = standIn;
            }).keyring.softhsm.objects;
          withPub = extra: valid ++ [ pub ] ++ extra;
          # A public key that names its private half, and a lock that pins it to another key.
          halves = valid ++ [ (lib.recursiveUpdate pub { objects.p.privateKey = "k"; }) ];
          halvesKeyring =
            lock:
            (keysToml.eval {
              modules = halves;
              lock = lockOf lock;
              inherit pkgs;
              cakeys = standIn;
            }).keyring.softhsm.objects;
        in
        errorsOf both == ""
        && errorsOf (withPub [ (cert { publicKey = "p"; }) ]) == ""
        && (keysToml.eval { modules = both; }).value.objects.c.privateKey == "k"
        && (keysToml.eval { modules = both; }).value.objects.c.publicKey == "p"
        && hasError "privateKey = \"gone\" is not in [objects]" (withPub [
          (cert { privateKey = "gone"; })
        ])
        && hasError "publicKey = \"gone\" is not in [objects]" (withPub [ (cert { publicKey = "gone"; }) ])
        && hasError "privateKey = \"p\" is a CKO_PUBLIC_KEY, not a CKO_PRIVATE_KEY" (withPub [
          (cert { privateKey = "p"; })
        ])
        && hasError "publicKey = \"k\" is a CKO_PRIVATE_KEY, not a CKO_PUBLIC_KEY" (withPub [
          (cert { publicKey = "k"; })
        ])
        && hasError "and this is a CKO_DATA" (withPub [
          {
            objects.d = {
              class = "CKO_DATA";
              privateKey = "k";
            };
          }
        ])
        && hasError "and this is a CKO_DATA" (withPub [
          {
            objects.d = {
              class = "CKO_DATA";
              publicKey = "p";
            };
          }
        ])
        && (keyring "one").c.id.rfc7093m4 == "sha256-AAAA"
        &&
          (keyring "one").c.type == {
            class = "CKO_CERTIFICATE";
            certificateType = "CKC_X_509";
          }
        && (keyring "one").k.id.rfc7093m4 == "sha256-AAAA"
        && fails (keyring "cert-other").c.id
        && fails (keyring "cert-other").k.id
        && fails (keyring "pub-other").c.id
        && (keyring "pub-other").k.id.rfc7093m4 == "sha256-AAAA"
        && errorsOf halves == ""
        && (halvesKeyring "one").k.id.rfc7093m4 == "sha256-AAAA"
        && fails (halvesKeyring "pub-other").k.id
        && hasError "publicKey names the key of a certificate, and this is a CKO_PUBLIC_KEY" [
          softhsm
          (key { })
          (lib.recursiveUpdate pub { objects.p.publicKey = "p"; })
        ]
        &&
          hasError
            "privateKey names the key of a certificate or of a public key, and this is a CKO_PRIVATE_KEY"
            (valid ++ [ pub ] ++ [ { objects.k.privateKey = "k"; } ])
      )
    )
    (run "eval's keyring reads a lock: the ids, and `--lock` in the check" (
      let
        k =
          (keysToml.eval {
            modules = [ (lib.importTOML (root + "/crates/cli/tests/fixtures/keys.toml")) ];
            lock = root + "/crates/cli/tests/fixtures/keys.lock";
            inherit pkgs;
            cakeys = standIn;
          }).keyring;
        withIds = lib.filter (i: i.id != { }) (
          lib.concatMap (t: builtins.attrValues t.specs) (builtins.attrValues k)
        );
      in
      withIds != [ ] && lib.all (i: lib.hasInfix " --lock " i.check) withIds
    ))
    (run "a SoftHSM token refuses a pair imported from another token" (
      fails (
        (keysToml.eval {
          modules = [
            softhsmKeys
            {
              tokens.other.tokenLabel = "other";
              specs.made.tokens.other = {
                locator.CKA_LABEL = "made";
                origin = "import";
              };
            }
          ];
          inherit pkgs;
          cakeys = standIn;
        }).keyring.other.softhsm
          { }
      )
    ))
    (run "neither escaper keeps the id marker's character" (
      pkcs11.uri.escapePath "@" == "%40" && pkcs11.uri.escapeQuery "@" == "%40"
    ))
    # The tables.
    (run "without a header argument the library reads the one flake.lock pins" (
      let
        byDefault = import (root + "/nix/pkcs11") { inherit lib; };
      in
      byDefault.constants == pkcs11.constants && byDefault.values == pkcs11.values
    ))
    (run "profiles are the CKP_ names that are neither PBKDF2 PRFs nor parameter sets" (
      builtins.elem "CKP_BASELINE_PROVIDER" pkcs11.names.profiles
      && !builtins.elem "CKP_PKCS5_PBKD2_HMAC_SHA1" pkcs11.names.profiles
      && !builtins.elem "CKP_ML_DSA_44" pkcs11.names.profiles
    ))
    (run "isHexBytes takes whole bytes of hex only" (
      pkcs11.isHexBytes "0aFf" && !pkcs11.isHexBytes "0g" && !pkcs11.isHexBytes "abc"
    ))
    (run "nameOf falls back to a deprecated or historical name" (
      pkcs11.nameOf "keyTypes" pkcs11.values.CKK_KEA == "CKK_KEA"
    ))
    (run "hssLevels is 1 to 8" (
      let
        hss =
          n:
          (lib.evalModules {
            modules = [
              { options.obj = pkcs11.mkObjectOption { }; }
              {
                obj = sample "CKK_HSS" // {
                  hssLevels = n;
                };
              }
            ];
          }).config.obj;
      in
      !fails (hss 1) && !fails (hss 8) && fails (hss 0) && fails (hss 9)
    ))
    (run "a length error says the key type's lengths" (
      let
        lenError =
          kt: class: n:
          pkcs11.checkObject {
            inherit class;
            keyType = kt;
            valueLen = n;
          };
      in
      lenError "CKK_RC2" "CKO_SECRET_KEY" 129 == [ "valueLen 129 does not fit CKK_RC2 (1-128 bytes)" ]
      && lenError "CKK_RC2" "CKO_SECRET_KEY" 128 == [ ]
      &&
        lenError "CKK_AES" "CKO_SECRET_KEY" 17 == [ "valueLen 17 does not fit CKK_AES (16, 24, 32 bytes)" ]
      && lenError "CKK_SEED" "CKO_SECRET_KEY" 15 == [ "valueLen 15 does not fit CKK_SEED (16 bytes)" ]
      && lenError "CKK_HOTP" "CKO_OTP_KEY" 0 == [ "valueLen 0 does not fit CKK_HOTP (1 or more bytes)" ]
    ))
    (run "a parameter error says what the key type takes" (
      pkcs11.checkObject {
        class = "CKO_SECRET_KEY";
        keyType = "CKK_AES";
        valueLen = 16;
        curve = "secp256r1";
      } == [ "curve does not apply to CKK_AES (it takes valueLen)" ]
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_GOST28147";
          valueLen = 32;
        } == [ "valueLen does not apply to CKK_GOST28147" ]
    ))
    (run "checkObject names each misplaced field" (
      pkcs11.checkObject {
        class = "CKO_DATA";
        keyType = "CKK_AES";
      } == [
        "keyType applies to CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_SECRET_KEY, CKO_OTP_KEY, CKO_DOMAIN_PARAMETERS only"
        "CKK_AES is no CKO_DATA: it is a CKO_SECRET_KEY"
      ]
      &&
        pkcs11.checkObject {
          class = "CKO_DATA";
          certificateType = "CKC_X_509";
        } == [ "certificateType applies to certificates only" ]
      &&
        pkcs11.checkObject (sample "CKK_XMSS" // { parameterSet = "x"; }) == [
          "CKK_XMSS's parameterSet is an integer"
        ]
    ))
    (run "checkAttributes names each wrong attribute" (
      pkcs11.checkAttributes { class = "CKO_SECRET_KEY"; } { CKA_ALLOWED_MECHANISMS = "CKM_AES_GCM"; }
      == [
        "CKA_ALLOWED_MECHANISMS is a list of CKM_* names"
      ]
      &&
        pkcs11.checkAttributes { class = "CKO_SECRET_KEY"; } { CKA_NOPE = true; } == [
          "CKA_NOPE is no PKCS#11 attribute"
        ]
      &&
        pkcs11.checkAttributes { class = "CKO_SECRET_KEY"; } { CKA_SIGN = "yes"; } == [
          "CKA_SIGN is a boolean"
        ]
    ))
    (run "checkToken holds CK_TOKEN_INFO's sizes" (
      let
        x = n: lib.fixedWidthString n "x" "";
      in
      pkcs11.checkToken {
        tokenLabel = x 32;
        tokenManufacturer = x 32;
        tokenModel = x 16;
        tokenSerial = x 16;
      } == [ ]
      &&
        pkcs11.checkToken {
          tokenManufacturer = x 33;
          tokenModel = x 17;
          tokenSerial = x 17;
        } == [
          "tokenManufacturer is longer than CK_TOKEN_INFO's 32 bytes"
          "tokenModel is longer than CK_TOKEN_INFO's 16 bytes"
          "tokenSerial is longer than CK_TOKEN_INFO's 16 bytes"
        ]
    ))
    (run "tokenOptions gives the fields asked for" (
      builtins.attrNames (pkcs11.tokenOptions { fields = [ "tokenLabel" ]; }) == [ "tokenLabel" ]
    ))
    (run "render removes nulls inside lists" (
      pkcs11.render {
        a = [
          {
            b = null;
            c = 1;
          }
        ];
      } == {
        a = [ { c = 1; } ];
      }
    ))
    (run "uriOf has a PIN source only on request, and reads a pinFile alone" (
      let
        data =
          token: pinSource:
          pkcs11.uriOf {
            inherit token pinSource;
            object.class = "CKO_DATA";
          };
      in
      pkcs11.uriOf {
        token = {
          tokenLabel = "t";
          pinEnv = "P";
        };
        object.class = "CKO_DATA";
      } == "pkcs11:token=t;type=data"
      &&
        data {
          tokenLabel = "t";
          pinFile = "/run/pin";
        } true == "pkcs11:token=t;type=data?pin-source=file:/run/pin"
      && fails (data { tokenLabel = "t"; } true)
    ))
    (run "a slot id is written in decimal" (
      pkcs11.uri.build {
        slot.id = 3;
        token.label = "t";
      } == "pkcs11:slot-id=3;token=t"
    ))
    (run "buildFile hands the build the id file and a template with its marker" (
      let
        withId = pkcs11.uri.buildFile pkgs.runCommand (uriArgs {
          idFile = idFromBuild;
        });
        withoutId = pkcs11.uri.buildFile pkgs.runCommand (uriArgs { });
      in
      "${withId.idFile}" == "${idFromBuild}"
      && lib.hasInfix ";id=@id@;" withId.template
      && withoutId.idFile == ""
      && !lib.hasInfix "id=" withoutId.template
    ))
    (run "a known curve written as its OID is refused: cakeys reads a curve by name" (
      !hasError "cakeys reads a curve by name" [
        softhsm
        (key { curve = "nope"; })
        (spec { })
      ]
      && hasError "cakeys reads a curve by name" [
        softhsm
        (key { curve = pkcs11.curves.secp256r1.oid; })
        (spec { })
      ]
    ))
    (run "a certificate may declare CKA_TRUSTED" (
      errorsOf [
        softhsm
        {
          objects.k = {
            class = "CKO_CERTIFICATE";
            certificateType = "CKC_X_509";
          };
        }
        {
          specs.s = {
            object = "k";
            tokens.softhsm.locator.CKA_LABEL = "k";
            attributes.CKA_TRUSTED = true;
          };
        }
      ] == ""
    ))
    (run "a private key's publicAttributes are checked as a public key's" (
      errorsOf [
        softhsm
        (key { })
        (spec { publicAttributes.CKA_VERIFY = true; })
      ] == ""
      && hasError "publicAttributes: CKA_NOPE is no PKCS#11 attribute" [
        softhsm
        (key { })
        (spec { publicAttributes.CKA_NOPE = true; })
      ]
    ))
    (run "origin = \"create\" and publicOnly hold for their classes" (
      hasError "makes private and secret keys only" [
        softhsm
        { objects.k.class = "CKO_DATA"; }
        (spec { })
      ]
      && hasError "no binding beside it" [
        softhsm
        (key { })
        {
          specs.s = {
            object = "k";
            tokens.softhsm = {
              locator.CKA_LABEL = "k";
              publicOnly = true;
              binding = "pop-sign";
            };
          };
        }
      ]
    ))
    (run "a migrate.file object is created by no pair" (
      hasError "migrate.file is its birthplace" [
        softhsm
        (key { migrate.file = "/var/lib/k.pem"; })
        (spec { })
      ]
    ))
    (run "transportWith names a spec on its own token" (
      hasError "is not realised on this token" [
        softhsm
        {
          tokens.softhsm.migrate.transportWith = "s";
          tokens.other.tokenLabel = "other";
        }
        (key { })
        {
          specs.s = {
            object = "k";
            tokens.other = {
              locator.CKA_LABEL = "k";
              origin = "create";
            };
          };
        }
      ]
    ))
    (run "a token's label and serial fit CK_TOKEN_INFO" (
      errorsOf [ { tokens.softhsm.tokenLabel = lib.fixedWidthString 32 "x" ""; } ] == ""
      && hasError "tokens.softhsm: tokenLabel is longer than CK_TOKEN_INFO's 32 bytes" [
        { tokens.softhsm.tokenLabel = lib.fixedWidthString 33 "x" ""; }
      ]
      && hasError "tokenSerial is longer than CK_TOKEN_INFO's 16 bytes" [
        softhsm
        { tokens.softhsm.tokenSerial = lib.fixedWidthString 17 "s" ""; }
      ]
    ))
    (run "a file token's pairs are files it adopts, and its uri is the file" (
      let
        files.tokens.files = {
          directory = "/etc/cakeys/";
          hostPlaintext = true;
        };
        cert.objects.c = {
          class = "CKO_CERTIFICATE";
          certificateType = "CKC_X_509";
        };
        certOn = locator: extra: {
          specs.c = {
            object = "c";
            tokens.files = {
              inherit locator;
            }
            // extra;
          };
        };
        ok = [
          files
          cert
          (certOn { fromFile = "web.pem"; } { })
        ];
        v = (keysToml.eval { modules = ok; }).value;
        uri =
          extra:
          keysToml.uri (
            {
              keys = v;
              spec = "c";
              token = "files";
            }
            // extra
          );
        keyOn = token: {
          specs.s = {
            object = "k";
            attributes.CKA_SIGN = true;
            tokens.${token} = {
              locator.fromFile = "k.pem";
              origin = "adopt";
            };
          };
        };
      in
      errorsOf ok == ""
      && v.specs.c.tokens.files.locator == { fromFile = "web.pem"; }
      && v.tokens.files == files.tokens.files
      &&
        (keysToml.eval {
          pkgs = withStandInCakeys;
          modules = ok;
        }).keyring.files.specs.c.locator == {
          fromFile = "web.pem";
        }
      && uri { } == "/etc/cakeys/web.pem"
      && fails (uri {
        modulePath = true;
      })
      &&
        errorsOf [
          files
          (key { })
          (keyOn "files")
        ] == ""
      && hasError "set hostPlaintext = true" [
        { tokens.files.directory = "/d"; }
        (key { })
        (keyOn "files")
      ]
      && hasError "a file token's locator names a file" [
        files
        cert
        (certOn { CKA_LABEL = "c"; } { })
      ]
      && hasError "never both" [
        files
        cert
        (certOn {
          fromFile = "a";
          CKA_LABEL = "c";
        } { })
      ]
      && hasError "cakeys never writes a file token's files" [
        files
        cert
        (certOn { fromFile = "a"; } { origin = "import"; })
      ]
      && hasError "this token is a PKCS#11 token" [
        softhsm
        (key { })
        (keyOn "softhsm")
      ]
      && hasError "so tokenLabel does not apply" [
        {
          tokens.files = {
            directory = "/d";
            tokenLabel = "x";
          };
        }
      ]
      && hasError "tokenLabel is required" [ { tokens.t.module = "/m.so"; } ]
      && hasError "hostPlaintext is a file token's setting" [
        {
          tokens.t = {
            tokenLabel = "t";
            hostPlaintext = true;
          };
        }
      ]
      # Each of publicOnly, binding and attestation is refused alone.
      &&
        lib.all
          (
            extra:
            hasError "a file has none" [
              files
              (key { })
              {
                specs.s = {
                  object = "k";
                  attributes.CKA_SIGN = true;
                  tokens.files = {
                    locator.fromFile = "k.pem";
                    origin = "adopt";
                  }
                  // extra;
                };
              }
            ]
          )
          [
            { publicOnly = true; }
            { binding = "token-asserted"; }
            { attestation = true; }
          ]
      && hasError "a secret key stays on a PKCS#11 token" [
        files
        {
          objects.k = {
            class = "CKO_SECRET_KEY";
            keyType = "CKK_AES";
            valueLen = 32;
          };
        }
        (keyOn "files")
      ]
      && fails (
        keysToml.uri {
          keys = lib.recursiveUpdate v { tokens.files.directory = "$KEYS"; };
          spec = "c";
          token = "files";
        }
      )
    ))
    (run "a keys.toml with an error throws when its value is read" (
      fails
        (keysToml.eval {
          modules = [
            softhsm
            (key { curve = "X25519"; })
            (spec { })
          ];
        }).value
    ))
    (run "keysToml.uri refuses a relative pinFile without a pinEnv, and takes an absolute one" (
      let
        dataUri =
          pinFile:
          keysToml.uri {
            keys = {
              tokens.t = {
                tokenLabel = "t";
                inherit pinFile;
              };
              objects.o.class = "CKO_DATA";
              specs.s = {
                object = "o";
                tokens.t.locator.CKA_LABEL = "d";
              };
            };
            spec = "s";
            token = "t";
            pinSource = true;
          };
      in
      fails (dataUri "pin")
      && dataUri "/run/pin" == "pkcs11:token=t;object=d;type=data?pin-source=file:/run/pin"
    ))
    (run "keysToml.uri takes the token's serial, else one from another spec's lock entry" (
      let
        withSerial =
          tok:
          keysToml.uri {
            keys = {
              tokens.t = {
                tokenLabel = "t";
              }
              // tok;
              objects.o.class = "CKO_DATA";
              specs.s = {
                object = "o";
                tokens.t.locator.CKA_LABEL = "d";
              };
            };
            lock.realisations.other.t.observed.uri = "pkcs11:token=t;serial=S1;object=x;type=data";
            spec = "s";
            token = "t";
          };
      in
      withSerial { } == "pkcs11:token=t;serial=S1;object=d;type=data"
      && withSerial { tokenSerial = "S0"; } == "pkcs11:token=t;serial=S0;object=d;type=data"
    ))
    (run "opensslConf loads the token's module with its PIN file, after default" (
      let
        conf = keysToml.opensslConf {
          keys.tokens.t = {
            tokenLabel = "t";
            module = "/lib/m#.so";
            pinFile = "\${PIN_FILE}";
          };
          token = "t";
          provider = "/p/pkcs11.so";
          settings = {
            pkcs11-module-cache-pins = true;
            pkcs11-module-load-behavior = "early";
          };
        };
        lines = lib.splitString "\n" conf;
        at = l: lib.lists.findFirstIndex (x: x == l) null lines;
      in
      at "default = default_sect" < at "pkcs11 = pkcs11_sect"
      && lib.hasInfix ''
        [pkcs11_sect]
        module = /p/pkcs11.so
        pkcs11-module-path = /lib/m\#.so
        pkcs11-module-token-pin = file:''${ENV::PIN_FILE}
        pkcs11-module-cache-pins = true
        pkcs11-module-load-behavior = early
        activate = 1
      '' conf
    ))
    (run "opensslConf leaves a pinEnv to the URI, and refuses what it cannot write" (
      let
        conf =
          tok: settings:
          keysToml.opensslConf {
            keys.tokens.t = {
              tokenLabel = "t";
            }
            // tok;
            token = "t";
            provider = "/p/pkcs11.so";
            inherit settings;
          };
      in
      !lib.hasInfix "token-pin" (
        conf {
          module = "$M";
          pinEnv = "PIN";
          pinFile = "/run/pin";
        } { }
      )
      && lib.hasInfix "pkcs11-module-path = \${ENV::M}" (conf { module = "$M"; } { })
      # keys.toml as a file to read.
      && lib.hasInfix "pkcs11-module-path = /run/current-system/sw/lib/softhsm/libsofthsm2.so" (
        keysToml.opensslConf {
          keys = root + "/crates/cli/tests/fixtures/keys.toml";
          token = "softhsm";
          provider = "/p/pkcs11.so";
        }
      )
      && fails (conf { } { })
      && fails (
        conf {
          module = "/m.so";
          pinFile = "pin";
        } { }
      )
      && fails (conf { module = "$HOME/m.so"; } { })
      && fails (conf { module = "/m.so"; } { pkcs11-module-path = "/other.so"; })
      && fails (
        keysToml.opensslConf {
          keys = { };
          token = "t";
          provider = "/p";
        }
      )
    ))
    (run "classes match p11-names" (sameNames "classes" "CLASS"))
    (run "key types match p11-names" (sameNames "keyTypes" "KEY_TYPE"))
    (run "attributes match p11-names" (sameNames "attributes" "ATTRIBUTE"))
    (run "mechanisms match p11-names" (sameNames "mechanisms" "MECHANISM"))
    (run "every key type is described, and nothing else" (
      lib.sort lib.lessThan (builtins.attrNames pkcs11.keyTypes)
      == lib.sort lib.lessThan pkcs11.names.keyTypes
    ))
    (run "aliases name described key types" (
      lib.all (kt: pkcs11.keyTypes ? ${pkcs11.keyTypes.${kt}.aliasOf}) (
        builtins.filter (kt: pkcs11.keyTypes.${kt} ? aliasOf) pkcs11.names.keyTypes
      )
    ))
    (run "every boolean attribute is a PKCS#11 attribute of a class" (
      lib.all (
        c:
        builtins.elem c pkcs11.names.classes
        && lib.all (a: builtins.elem a pkcs11.names.attributes) pkcs11.booleanAttributes.${c}
      ) (builtins.attrNames pkcs11.booleanAttributes)
    ))
    (run "cakeys' key types and classes are PKCS#11's" (
      lib.all (kt: builtins.elem kt pkcs11.names.keyTypes) keysToml.keyTypes
      && lib.all (c: builtins.elem c pkcs11.names.classes) keysToml.classes
    ))

    # Every key type, consistent and not.
    (run "every key type has a consistent example" (
      lib.all (kt: pkcs11.checkObject (sample kt) == [ ]) pkcs11.canonicalKeyTypes
    ))
    (run "an alias checks as its key type" (
      pkcs11.checkObject {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_ECDSA";
        curve = "prime256v1";
      } == [ ]
    ))
    (run "a key class needs a key type" (pkcs11.checkObject { class = "CKO_SECRET_KEY"; } != [ ]))
    (run "domain parameters take the key types that have them, with their parameters" (
      pkcs11.checkObject {
        class = "CKO_DOMAIN_PARAMETERS";
        keyType = "CKK_DSA";
        primeBits = 2048;
      } == [ ]
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_X9_42_DH";
          primeBits = 2048;
          subprimeBits = 256;
        } == [ ]
      # DSA domain parameters list no CKA_SUBPRIME_BITS; GOST ones none of the key's parameters.
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_DSA";
          subprimeBits = 256;
        } != [ ]
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_GOST28147";
          valueLen = 32;
        } != [ ]
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_EC";
        } != [ ]
      && pkcs11.checkObject { class = "CKO_DOMAIN_PARAMETERS"; } != [ ]
      &&
        pkcs11.checkObject {
          class = "CKO_DOMAIN_PARAMETERS";
          keyType = "CKK_AES";
        } != [ ]
    ))
    (run "a data object takes no key type" (
      pkcs11.checkObject {
        class = "CKO_DATA";
        keyType = "CKK_AES";
      } != [ ]
    ))
    (run "an OTP key type is no secret key" (
      pkcs11.checkObject {
        class = "CKO_SECRET_KEY";
        keyType = "CKK_HOTP";
      } != [ ]
    ))
    (run "a parameter of another key type is refused" (
      pkcs11.checkObject (sample "CKK_EC" // { modulusBits = 2048; }) != [ ]
    ))
    (run "a curve of another family is refused" (
      pkcs11.checkObject (sample "CKK_EC_EDWARDS" // { curve = "X25519"; }) != [ ]
    ))
    (run "a parameter set of another family is refused" (
      pkcs11.checkObject (sample "CKK_ML_DSA" // { parameterSet = "CKP_ML_KEM_512"; }) != [ ]
    ))
    (run "a length the key type forbids is refused" (
      pkcs11.checkObject (sample "CKK_DES3" // { valueLen = 16; }) != [ ]
      && pkcs11.checkObject (sample "CKK_AES" // { valueLen = 20; }) != [ ]
    ))
    (run "a certificate needs a certificate type" (
      pkcs11.checkObject { class = "CKO_CERTIFICATE"; } != [ ]
    ))
    (run "attributes fit their class" (
      pkcs11.checkAttributes { class = "CKO_PUBLIC_KEY"; } { CKA_SIGN = true; } != [ ]
      && pkcs11.checkAttributes { class = "CKO_PRIVATE_KEY"; } { CKA_SIGN = true; } == [ ]
      && pkcs11.checkAttributes { class = "CKO_DATA"; } { CKA_ALLOWED_MECHANISMS = [ ]; } != [ ]
    ))

    # keys.toml.
    (run "the minimal config is valid" ((keysToml.eval { modules = valid; }).errors == [ ]))
    (run "a key type cakeys does not manage is refused" (
      fails
        (keysToml.eval {
          modules = [
            {
              objects.d = {
                class = "CKO_SECRET_KEY";
                keyType = "CKK_DES2";
              };
            }
          ];
        }).value
    ))
    (run "a Montgomery key is refused" (
      fails (keysToml.eval { modules = [ { objects.m = sample "CKK_EC_MONTGOMERY"; } ]; }).value
    ))
    (run "a curve of the wrong family is refused" (
      hasError "montgomery curve" [ (key { curve = "X25519"; }) ]
    ))
    (run "a certificate type other than X.509 is refused" (
      hasError "CKC_X_509 certificates only" [
        {
          objects.c = {
            class = "CKO_CERTIFICATE";
            certificateType = "CKC_WTLS";
          };
        }
      ]
    ))
    (run "a PIN file in the store is refused" (
      fails
        (keysToml.eval {
          modules = [
            {
              tokens.t = {
                tokenLabel = "t";
                pinFile = "${builtins.storeDir}/x-pin";
              };
            }
          ];
        }).value.tokens.t.pinFile
    ))
    (run "a PIN file as a Nix path is refused" (
      fails
        (keysToml.eval {
          modules = [
            {
              tokens.t = {
                tokenLabel = "t";
                pinFile = ./default.nix;
              };
            }
          ];
        }).value.tokens.t.pinFile
    ))
    (run "pop-sign-pin is the lock's, not keys.toml's" (
      fails
        (keysToml.eval {
          modules = valid ++ [ { specs.s.tokens.softhsm.binding = "pop-sign-pin"; } ];
        }).value
    ))
    (run "a spec of an unknown object is refused" (
      hasError "is not in [objects]" [
        softhsm
        (spec { object = "nope"; })
      ]
    ))
    (run "a spec on an unknown token is refused" (
      hasError "is not in [tokens]" [
        (key { })
        (spec { })
      ]
    ))
    (run "CKA_TOKEN is observed, never declared" (
      hasError "CKA_TOKEN" (valid ++ [ { specs.s.attributes.CKA_TOKEN = true; } ])
    ))
    (run "an unknown mechanism is refused" (
      hasError "CKM_NOPE" (valid ++ [ { specs.s.attributes.CKA_ALLOWED_MECHANISMS = [ "CKM_NOPE" ]; } ])
    ))
    (run "a private key needs an origin" (
      hasError "needs an origin" [
        softhsm
        (key { })
        {
          specs.s = {
            object = "k";
            tokens.softhsm.locator.CKA_LABEL = "k";
          };
        }
      ]
    ))
    (run "an object has one birthplace" (
      hasError "one birthplace" (
        valid
        ++ [
          {
            specs.s2 = {
              object = "k";
              tokens.softhsm = {
                locator.CKA_LABEL = "k2";
                origin = "create";
              };
            };
          }
        ]
      )
    ))
    (run "a locator names something" (
      hasError "CKA_LABEL and/or CKA_ID" [
        softhsm
        (key { })
        {
          specs.s = {
            object = "k";
            tokens.softhsm.origin = "adopt";
            tokens.softhsm.locator = { };
          };
        }
      ]
    ))
    (run "a transport key's spec exists" (
      hasError "transportWith" (valid ++ [ { tokens.softhsm.migrate.transportWith = "nope"; } ])
    ))
    (run "a name cakeys refuses is refused" (
      hasError "a name is" [ { tokens."a b".tokenLabel = "x"; } ]
    ))
    (run "a curve cakeys cannot read is refused" (
      hasError "cakeys reads a curve by name" [ (key { curve = "1.2.840.10045.3.1.7"; }) ]
      && hasError "cakeys reads a curve by name" [ (key { curve = "1.3.132.0.33"; }) ]
    ))

    # The composed token and object types of lib.pkcs11.
    (run "a token with consistent objects is valid" (
      let
        e = lib.evalModules {
          modules = [
            { options.token = pkcs11.mkTokenOption { }; }
            {
              token = {
                module = "/run/current-system/sw/lib/softhsm/libsofthsm2.so";
                tokenLabel = "main";
                objects.mldsa = sample "CKK_ML_DSA" // {
                  class = "CKO_PRIVATE_KEY";
                  locator.CKA_LABEL = "mldsa";
                  attributes.CKA_SIGN = true;
                };
                objects.aes = sample "CKK_AES" // {
                  locator.CKA_ID = "01";
                  attributes.CKA_ALLOWED_MECHANISMS = [ "CKM_AES_GCM" ];
                };
              };
            }
          ];
        };
      in
      e.config.token.objects.aes.valueLen == 16
    ))
    (run "a token's inconsistent object throws when read" (
      fails
        (lib.evalModules {
          modules = [
            { options.token = pkcs11.mkTokenOption { }; }
            {
              token = {
                tokenLabel = "main";
                objects.k = sample "CKK_EC" // {
                  class = "CKO_PRIVATE_KEY";
                  attributes.CKA_ENCRYPT = true;
                };
              };
            }
          ];
        }).config.token
    ))
    (run "checkToken reports CK_TOKEN_INFO sizes and objects" (
      let
        errors = pkcs11.checkToken {
          tokenLabel = lib.fixedWidthString 33 "x" "";
          objects.k = {
            class = "CKO_SECRET_KEY";
            keyType = "CKK_DES3";
            valueLen = 8;
            locator = { };
          };
        };
      in
      builtins.length errors == 3
    ))
    (run "an object option checks its object" (
      fails
        (lib.evalModules {
          modules = [
            { options.obj = pkcs11.mkObjectOption { }; }
            { obj.class = "CKO_PRIVATE_KEY"; }
          ];
        }).config.obj
    ))
    (run "a curve outside the table is written as its OID" (
      pkcs11.checkObject (sample "CKK_EC" // { curve = "1.3.132.0.33"; }) == [ ]
      && pkcs11.checkObject (sample "CKK_EC" // { curve = "P-224"; }) != [ ]
    ))
  ]
  ++ lib.mapAttrsToList (n: data: run "${n} round-trips" (roundTrips n data)) repoConfigs
  # Every URI a lock in the repo records, built again from its keys.toml (and the lock's serial).
  ++ lib.concatMap (
    base:
    let
      keys = root + "/${base}.toml";
      lock = lib.importTOML (root + "/${base}.lock");
    in
    lib.concatLists (
      lib.mapAttrsToList (
        spec: byToken:
        lib.mapAttrsToList (
          token: r:
          run "${base}.lock: ${spec} on ${token} builds its URI" (
            keysToml.uri {
              inherit
                keys
                lock
                spec
                token
                ;
            } == r.observed.uri
          )
        ) (lib.filterAttrs (_: r: r ? observed.uri) byToken)
      ) (lock.realisations or { })
    )
  ) lockedConfigs;

  # Random inputs and the Rust encoder's vectors (properties.nix).
  properties = import ./properties.nix {
    inherit
      lib
      pkgs
      pkcs11
      keysToml
      root
      seed
      ;
  };
  allTests = tests ++ properties.tests;

  # OpenSSL through opensslConf: a key that pkcs11-tool makes on a SoftHSM token, used by its
  # URI. The module and PIN file are `$NAME` references, which the build sets.
  opensslKeys = {
    tokens.t = {
      tokenLabel = "openssl #1";
      module = "$OPENSSL_TEST_MODULE";
      pinFile = "$OPENSSL_TEST_PIN";
    };
    objects.k = {
      class = "CKO_PRIVATE_KEY";
      keyType = "CKK_EC";
      curve = "secp256r1";
    };
    specs.k = {
      object = "k";
      tokens.t = {
        locator.CKA_LABEL = "k";
        origin = "create";
      };
    };
  };
  opensslConf = pkgs.writeText "openssl.cnf" (
    keysToml.opensslConf {
      keys = opensslKeys;
      token = "t";
      # The module's file name is the platform's (pkcs11.so, or pkcs11.dylib on darwin).
      provider = pkgs.runCommand "pkcs11-provider-module" { } ''
        ln -s ${pkgs.pkcs11-provider}/lib/ossl-modules/pkcs11.* $out
      '';
    }
  );
  opensslUri = keysToml.uri {
    keys = opensslKeys;
    spec = "k";
    token = "t";
  };
  # The provisioning programs on provision.toml: keysToml.eval's `tools` (as keys.toml) and
  # lib.cakeys.mkKeys' `_tools` (as provision.toml). The eval-time tests, which nix-mutants runs without
  # a cakeys package, give them a stand-in.
  toolsWith = c: {
    eval = keysToml.eval {
      modules = [ (lib.importTOML ./provision.toml) ];
      inherit pkgs;
      cakeys = c;
    };
    mkKeys = (import ../../lib.nix { inherit lib; }).mkKeys {
      config = ./provision.toml;
      inherit pkgs;
      cakeys = c;
    };
  };
  standIn = {
    outPath = "/cakeys";
    camigrate = "/camigrate";
    caprobe = "/caprobe";
  };
  tools = toolsWith cakeys;
  withStandInCakeys = pkgs // {
    standInCakeys = standIn;
  };
  # A token's SoftHSM test token (nix/keyring.nix), with one object of each origin it makes: a
  # key `create` makes, one camigrate imports from its file, and one `setup` puts there. The
  # token's settings name a real device, which the test token replaces.
  softhsmKeys =
    let
      ec = {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC";
        curve = "secp256r1";
      };
      pair = name: origin: {
        object = name;
        attributes.CKA_SIGN = true;
        tokens.hsm = {
          locator.CKA_LABEL = name;
          inherit origin;
        };
      };
    in
    {
      tokens.hsm = {
        tokenLabel = "hsm #1";
        tokenSerial = "0123456789abcdef";
        module = "/run/current-system/sw/lib/softhsm/libsofthsm2.so";
        pinFile = "/run/keys/hsm.pin";
      };
      objects = {
        made = ec;
        filed = ec // {
          migrate.file = "${root + "/crates/camigrate/tests/fixtures/keyfiles/p256.pkcs8.pem"}";
        };
        adopted = ec;
        note = {
          class = "CKO_DATA";
          migrate.file = "$NOTE_SOURCE";
        };
      };
      specs = {
        made = pair "made" "create";
        filed = pair "filed" "file";
        adopted = pair "adopted" "adopt";
        note = pair "note" "file" // {
          attributes.CKA_PRIVATE = false;
        };
      };
    };
  softwareTokenArgs = {
    sources.note.hex = "68656c6c6f0a";
    setup = ''
      pkcs11-tool --module "$CAKEYS_TEST_MODULE" --token-label "$CAKEYS_TEST_TOKEN" --login \
        --pin "$CAKEYS_TEST_PIN" --keypairgen --key-type EC:prime256v1 --label adopted >/dev/null
    '';
  };
  softwareKeyring =
    (keysToml.eval {
      modules = [ softhsmKeys ];
      inherit pkgs cakeys;
    }).keyring.hsm;
  softhsmToken = softwareKeyring.softhsm (softwareTokenArgs // { softhsm = softhsmPackage; });
  kryopticToken = softwareKeyring.kryoptic (softwareTokenArgs // { kryoptic = kryopticPackage; });
  # A second kryoptic token, with a PIN of its own.
  secondKryopticToken =
    (keysToml.eval {
      modules = [
        {
          tokens.second.tokenLabel = "second";
          objects.k = softhsmKeys.objects.made;
          specs.k = {
            object = "k";
            attributes.CKA_SIGN = true;
            tokens.second = {
              locator.CKA_LABEL = "k";
              origin = "create";
            };
          };
        }
      ];
      inherit pkgs cakeys;
    }).keyring.second.kryoptic
      {
        kryoptic = kryopticPackage;
        pin = "87654321";
      };
  # Two kryoptic tokens set up in one directory are both there, also when one is set up again.
  kryopticTogether = pkgs.runCommand "cakeys-kryoptic-tokens-together" { } ''
    ${kryopticToken.tokenSetup "$PWD"}
    ${secondKryopticToken.tokenSetup "$PWD"}
    ${kryopticToken.tokenSetup "$PWD"}
    ${kryopticToken.specs.made.check} >/dev/null
    ${secondKryopticToken.specs.k.check} >/dev/null
    echo "keys-toml: two kryoptic tokens check in one directory" | tee $out
  '';
  # A consumer of the built token: each spec's check, on a writable copy of it, requiring the
  # specs' features (none: the token is in the store).
  tokenChecked =
    token:
    pkgs.runCommand "cakeys-software-token-checked"
      {
        nativeBuildInputs = [ pkgs.opensc ];
        requiredSystemFeatures = lib.concatMap (s: token.specs.${s}.requiredSystemFeatures) token.specNames;
      }
      ''
        ${token.tokenSetup "$PWD"}
        ${lib.concatMapStringsSep "\n" (s: "${token.specs.${s}.check} >/dev/null") token.specNames}
        # A hex source is the object's bytes.
        test "$(pkcs11-tool --module ${token.module} --token-label ${lib.escapeShellArg token.tokenLabel} --read-object --type data --label note)" = hello
        # The object's commands run the check of the package set they are given.
        uri=$(${token.objects.made.uri { inherit pkgs cakeys; }})
        case $uri in
          pkcs11:*object=made*module-path=*pin-source=file:*) ;;
          *) echo "keys-toml: the object's uri command printed $uri"; exit 1 ;;
        esac
        pem=$(${token.objects.made.pem { inherit pkgs cakeys; }})
        case $pem in
          *"BEGIN PKCS#11 PROVIDER URI"*) ;;
          *) echo "keys-toml: the object's pem command printed $pem"; exit 1 ;;
        esac
        # The data object's value command prints the source's hex, verified, on one line.
        test "$(${token.objects.note.value { inherit pkgs cakeys; }})" = 68656c6c6f0a
        # A key has no value to print.
        if ${token.objects.made.value { inherit pkgs cakeys; }} >/dev/null 2>&1; then
          echo "keys-toml: the value command printed for a key"; exit 1
        fi
        # The test token's openssl.cnf loads its module with its PIN file.
        grep -q 'pkcs11-module-token-pin = file:${token.pinFile}' ${token.opensslConf}
        grep -q 'pkcs11-module-path = ${token.module}' ${token.opensslConf}
        echo "keys-toml: the token of ${token.module}: ${toString (builtins.length token.specNames)} specs check" | tee $out
      '';
  failed = builtins.filter (t: !t.ok) allTests;
  # The random configurations, for `cakeys validate`: one JSON file, made while Nix evaluates.
  randomConfigs = builtins.toFile "keys-toml-random-configs.json" (
    builtins.toJSON properties.configs
  );

  # A URI whose id a build writes, mixed case and with a trailing newline, and the same URI
  # with that id written in the configuration: the check's build compares them byte for byte.
  uriFromBuild = pkcs11.uri.buildFile pkgs.runCommand (uriArgs {
    idFile = idFromBuild;
  });
  uriFromConfig = pkgs.writeText "pkcs11-uri-expected" (
    pkcs11.uri.build (uriArgs {
      id = "0a1Bff";
    })
  );

  fileLocatedToml =
    (keysToml.format pkgs).generate "file-located.toml"
      (fileLocated {
        CKA_LABEL.file = labelFromBuild;
        CKA_ID.file = idFromBuild;
      }).config;
  everyType =
    (keysToml.format pkgs).generate "every-type.toml"
      (keysToml.eval {
        modules = [
          ./every-type.nix
          # cakeys links tpm2-pkcs11 on Linux only.
          (lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (import ./every-type-tpm.nix))
          # A profile directory beside the embedded profiles: empty, so it adds nothing.
          { profileDirs = [ "${pkgs.emptyDirectory}" ]; }
        ];
      }).config;
in
pkgs.runCommand "cakeys-keys-toml"
  {
    nativeBuildInputs = [
      cakeys
      pkgs.jq
      pkgs.remarshal
      softhsmPackage
      pkgs.opensc
      (lib.getBin pkgs.openssl)
    ];
    passthru = {
      withSeed = s: import ./. (args // { seed = s; });
      # The eval-time tests alone, without the build: what `cargo xtask nix-mutants` runs.
      tests = allTests;
    };
    # every-type.nix's `$NAME` references: validate resolves module and secret paths at load.
    SOFTHSM_MODULE = "/nonexistent/libsofthsm2.so";
    PIV_PIN_FILE = "/nonexistent/piv-pin";
    WEB_TLS_KEY = "/nonexistent/web-tls.pem";
    TPM_PIN = "0";
  }
  ''
    ${
      if failed == [ ] then
        ''echo "keys-toml: ${toString (builtins.length allTests)} eval tests passed (seed ${seed})"''
      else
        ''
          echo "keys-toml: ${toString (builtins.length failed)} of ${toString (builtins.length allTests)} eval tests failed:"
          ${lib.concatMapStringsSep "\n" (
            t: "echo ${lib.escapeShellArg "  - ${t.name}${lib.optionalString t.threw " (threw)"}"}"
          ) failed}
          exit 1
        ''
    }
    echo "keys-toml: a URI with a build's id: $(cat ${uriFromBuild})"
    cmp ${uriFromBuild} ${uriFromConfig}
    ${lib.concatMapStrings (c: ''
      cmp ${c.built} ${c.expected}
    '') properties.buildFileCases}
    echo "keys-toml: ${toString (builtins.length properties.buildFileCases)} random URIs with a build's id"

    echo "keys-toml: cakeys validate ${everyType}"
    cakeys --config ${everyType} --new-lock validate

    echo "keys-toml: cakeys validate ${fileLocatedToml}, whose locator two builds wrote"
    cakeys --config ${fileLocatedToml} --new-lock validate

    # The random configurations: cakeys takes every one the schema takes, and refuses every
    # single-fault one the schema refuses.
    toml() { jq "$1" ${randomConfigs} >c.json && json2toml -i c.json -o c.toml; }
    valid=$(jq '.valid | length' ${randomConfigs})
    for i in $(seq 0 $((valid - 1))); do
      toml ".valid[$i]"
      cakeys --config c.toml --new-lock validate >log 2>&1 || {
        echo "keys-toml: cakeys refused random configuration $i (seed ${seed}), which the schema takes:"
        cat c.toml log
        exit 1
      }
    done
    faulty=$(jq '.faulty | length' ${randomConfigs})
    for i in $(seq 0 $((faulty - 1))); do
      toml ".faulty[$i].config"
      if cakeys --config c.toml --new-lock validate >log 2>&1; then
        echo "keys-toml: cakeys took a configuration with a fault the schema refuses (seed ${seed}): $(jq -r ".faulty[$i].name" ${randomConfigs})"
        cat c.toml
        exit 1
      fi
    done
    echo "keys-toml: cakeys agrees with the schema on $valid random configurations and $faulty faults"

    # OpenSSL signs with the token's key by its URI, through opensslConf alone.
    source ${../../token-env.sh}
    softhsm_conf $PWD
    export OPENSSL_TEST_MODULE=${softhsmPackage}/lib/softhsm/libsofthsm2.so OPENSSL_TEST_PIN=$PWD/pin
    echo 1234 >$OPENSSL_TEST_PIN
    softhsm_init 'openssl #1'
    pkcs11-tool --module $OPENSSL_TEST_MODULE --token-label 'openssl #1' --login --pin 1234 \
      --keypairgen --key-type EC:prime256v1 --label k --id 01 >/dev/null
    echo hello >msg
    OPENSSL_CONF=${opensslConf} openssl pkeyutl -sign -digest sha256 -inkey ${lib.escapeShellArg opensslUri} -in msg -rawin -out sig
    OPENSSL_CONF=${opensslConf} openssl pkey -in ${lib.escapeShellArg opensslUri} -pubout -out pub.pem
    openssl pkeyutl -verify -digest sha256 -pubin -inkey pub.pem -in msg -rawin -sigfile sig
    echo "keys-toml: OpenSSL signed with ${opensslUri} through opensslConf"

    # The provisioning programs, on a token of their own: the lock is the config's name with
    # `.lock`, in the directory they run in, unless `--lock` (after the verb) names another.
    # Throwaway keys, so cakeys writes the lock inside the build.
    export CAKEYS_ALLOW_NIX_STORE_KEYS=1
    export TOOLS_TEST_MODULE=$OPENSSL_TEST_MODULE TOOLS_TEST_PIN=$OPENSSL_TEST_PIN
    softhsm_init 'tools #1'
    mkdir provision && cd provision
    # The exit code of a run: 17 refused, 22 wrote the lock.
    exits() { want=$1; shift; rc=0; "$@" >out 2>&1 || rc=$?; [ $rc = "$want" ] || { cat out; echo "keys-toml: $* exited $rc, not $want"; exit 1; }; }
    exits 17 ${lib.getExe tools.eval.tools.tokens.t.create}
    exits 22 ${lib.getExe tools.eval.tools.tokens.t.create} --new-lock
    test -s keys.lock
    ${lib.getExe tools.eval.tools.validate} >/dev/null
    test "$(${lib.getExe tools.eval.tools.tokens.t.check})" = "$TOOLS_TEST_MODULE"
    uri=$(${lib.getExe tools.eval.tools.tokens.t.check} k)
    case $uri in pkcs11:*object=k*) ;; *) echo "keys-toml: check printed $uri"; exit 1 ;; esac
    exits 22 ${lib.getExe tools.eval.tools.tokens.t.lock} k --lock other.lock --new-lock
    test -s other.lock
    exits 22 ${lib.getExe tools.mkKeys._tools.tokens.t.lock} k --new-lock
    test -s provision.lock
    ${lib.getExe tools.mkKeys._tools.tokens.t.check} >/dev/null
    # The lock-writing forms exit 0 where the verb exits 22, and keep every other status (17 for an
    # unknown object, 19 for a key that is already there).
    rm provision.lock
    exits 0 ${lib.getExe tools.mkKeys._tools.tokens.t.lockWritingLock} k
    test -s provision.lock
    rm provision.lock
    exits 17 ${lib.getExe tools.mkKeys._tools.tokens.t.createWritingLock} nothing
    exits 19 ${lib.getExe tools.mkKeys._tools.tokens.t.createWritingLock}
    # writeLock LOCK records every object of the token in LOCK, wherever it runs.
    exits 2 ${lib.getExe tools.eval.tools.tokens.t.writeLock}
    mkdir elsewhere
    (cd elsewhere && exits 0 ${lib.getExe tools.eval.tools.tokens.t.writeLock} ../written.lock)
    grep -q '^\[objects\.k[].]' written.lock
    ${lib.getExe tools.eval.tools.tokens.t.check} k --lock written.lock >/dev/null
    # A token's programs export its nix.environment; the program of the whole file does not.
    grep -q "^export TOOLS_TEST_ENV='two words'$" ${lib.getExe tools.eval.tools.tokens.t.check}
    grep -q "^export TOOLS_TEST_OTHER='\$x'.*y'$" ${lib.getExe tools.eval.tools.tokens.t.createWritingLock}
    ! grep -q TOOLS_TEST_ENV ${lib.getExe tools.eval.tools.validate}
    # The token's openssl.cnf names its module and PIN file as $NAME references.
    grep -q 'pkcs11-module-path = ''${ENV::TOOLS_TEST_MODULE}' ${tools.eval.tools.tokens.t.opensslConf}
    grep -q 'pkcs11-module-token-pin = file:''${ENV::TOOLS_TEST_PIN}' ${tools.eval.tools.tokens.t.opensslConf}
    echo "keys-toml: the provisioning programs created k, and checked it at $uri"
    cat ${tokenChecked softhsmToken} ${tokenChecked kryopticToken} ${kryopticTogether}
    touch $out
  ''
