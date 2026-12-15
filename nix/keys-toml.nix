# keys.toml as Nix (docs/CONFIG.md): a module-system schema built on the PKCS#11 types of
# nix/pkcs11, narrowed to what cakeys manages, and rendered back to the TOML cakeys reads. Every
# option keeps keys.toml's own name (camelCase, `CKA_LABEL`, kebab-case values), and every
# optional one defaults to null and drops out when rendered, so a keys.toml read with fromTOML is
# itself a definition of this schema and renders back to the same data.
#
#   keys = cakeys.lib.cakeys.keysToml.eval {
#     modules = [
#       (lib.importTOML ./keys.toml)          # an existing file, as a module
#       { objects.signing.curve = lib.mkForce "P-384"; }  # Nix definitions over it
#     ];
#   };
#   keys.value     # the keys.toml data; throws listing every inconsistency the checks find
#   keys.errors    # those inconsistencies, [ ] when there are none
#   (cakeys.lib.cakeys.keysToml.format pkgs).generate "keys.toml" keys.config   # the file
#
# The checks here are the cheap ones (names, references, classes, key types, attributes,
# origins); `cakeys validate` on the generated file (checks.keys-toml) stays the judge.
{
  lib,
  pkcs11,
  # The library's settings (cakeys.lib.cakeys.withConfig, which checks their names).
  settings ? { },
}:
let
  inherit (lib) mkOption types;
  readToml = import ./read-toml.nix { inherit lib; };

  # ── What cakeys manages (crates/core/src/types.rs, config/object.rs, attrs.rs) ───────

  classes = [
    "CKO_DATA"
    "CKO_CERTIFICATE"
    "CKO_PUBLIC_KEY"
    "CKO_PRIVATE_KEY"
    "CKO_SECRET_KEY"
  ];
  keyTypes = [
    "CKK_RSA"
    "CKK_EC"
    "CKK_EC_EDWARDS"
    "CKK_GENERIC_SECRET"
    "CKK_AES"
    "CKK_SHA_1_HMAC"
    "CKK_SHA224_HMAC"
    "CKK_SHA256_HMAC"
    "CKK_SHA384_HMAC"
    "CKK_SHA512_HMAC"
    "CKK_DES3"
  ];
  # The curves cakeys-core has a key type for: every Weierstrass and Edwards curve, not the
  # Montgomery ones (crates/names/src/lib.rs `Curve::in_core`).
  coreCurves = builtins.attrNames (lib.filterAttrs (_: c: c.family != "montgomery") pkcs11.curves);
  # The names keys.toml takes for them: canonical, display, and prime256v1, never an OID
  # (crates/core/src/id/spki.rs `from_cfg`).
  coreCurveNames = lib.concatMap (
    n:
    [
      n
      pkcs11.curves.${n}.display
    ]
    ++ (pkcs11.curves.${n}.aliases or [ ])
  ) coreCurves;
  # What a spec may declare (crates/core/src/attrs.rs `declarable`): never CKA_TOKEN, and a secret
  # key's CKA_SIGN_RECOVER and CKA_VERIFY_RECOVER too.
  common = [
    "CKA_PRIVATE"
    "CKA_MODIFIABLE"
    "CKA_COPYABLE"
    "CKA_DESTROYABLE"
  ];
  declarable = {
    CKO_PRIVATE_KEY = common ++ [
      "CKA_DERIVE"
      "CKA_SENSITIVE"
      "CKA_DECRYPT"
      "CKA_SIGN"
      "CKA_SIGN_RECOVER"
      "CKA_UNWRAP"
      "CKA_EXTRACTABLE"
      "CKA_WRAP_WITH_TRUSTED"
      "CKA_ALWAYS_AUTHENTICATE"
    ];
    CKO_PUBLIC_KEY = common ++ [
      "CKA_DERIVE"
      "CKA_ENCRYPT"
      "CKA_VERIFY"
      "CKA_VERIFY_RECOVER"
      "CKA_WRAP"
      "CKA_TRUSTED"
    ];
    CKO_SECRET_KEY = common ++ [
      "CKA_DERIVE"
      "CKA_SENSITIVE"
      "CKA_ENCRYPT"
      "CKA_DECRYPT"
      "CKA_SIGN"
      "CKA_SIGN_RECOVER"
      "CKA_VERIFY"
      "CKA_VERIFY_RECOVER"
      "CKA_WRAP"
      "CKA_UNWRAP"
      "CKA_EXTRACTABLE"
      "CKA_WRAP_WITH_TRUSTED"
      "CKA_TRUSTED"
    ];
    CKO_CERTIFICATE = common ++ [ "CKA_TRUSTED" ];
    CKO_DATA = common;
  };

  inherit (import ./token-default.nix { inherit lib; }) expand;

  # `[A-Za-z0-9][A-Za-z0-9_-]*` (crates/core/src/config/check.rs `is_name`).
  isName = n: builtins.match "[A-Za-z0-9][A-Za-z0-9_-]*" n != null;

  # ── Option helpers ───────────────────────────────────────────────────────────────────

  opt =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      inherit description;
    };
  # A file or a `$NAME`/`${NAME}` reference, as a string: a Nix path would be copied into the
  # store, where cakeys refuses every secret (17, docs/FILE.md).
  secretFile =
    what:
    opt (
      types.addCheck types.str (s: !lib.hasPrefix "${builtins.storeDir}/" s)
      // {
        description = "string outside ${builtins.storeDir}";
      }
    ) what;
  sub = options: types.submodule { inherit options; };

  # ── Tokens: [tokens.<name>] ──────────────────────────────────────────────────────────

  tokenOptions =
    pkcs11.tokenOptions {
      fields = [
        "module"
        "tokenLabel"
        "tokenSerial"
        "pinEnv"
      ];
    }
    // {
      # Optional here, unlike lib.pkcs11's: a file token has none (`check` refuses a PKCS#11 token
      # without one).
      tokenLabel = opt types.str "`CK_TOKEN_INFO.label`: selects the module's token. Every token but a file token has one.";
      directory = opt types.str "Makes this a file token (docs/FILE.md, \"File tokens\"): the directory, or `$NAME`, that holds its objects' files. It has no module, label or PIN.";
      hostPlaintext = opt types.bool "A file token's private files (a private key, a private data object) may be read as plaintext on the host.";
      placeDefaults = opt types.bool "Realise every spec that has a `tokenDefault` on this token, with that pair (docs/CONFIG.md, \"Token defaults\").";
      createDefaults = opt types.bool "Place the defaults, and create the keys among them here: a placed pair without an origin of its own says `create` when its object can be created. At most one token.";
      pinFile = secretFile "A file holding the user PIN, or `$NAME`. Without it and `pinEnv`, the token is used without a login.";
      provider = opt types.str "The provider or module profile family (`tpm2-pkcs11`, `softhsm`, ...); detected from `C_GetInfo` when unset.";
      moduleProfile = opt types.str "One module profile by full name (`aws-cloudhsm/5.18+hsm2m-non-fips`), for profiles that tie on `C_GetInfo`.";
      profiles = opt (types.listOf types.str) "Delta capability layers over the module profile, by name or family (`swtpm`).";
      soCredentialFile = secretFile "A file holding the Security Officer credential, or `$NAME`.";
      soCredentialEnv = opt types.str "An environment variable holding the Security Officer credential.";
      options = opt (types.attrsOf types.anything) "The provider's own settings (`[tokens.<t>.options]`; tpm2-pkcs11: `tcti`, `tpm2Store`, `akHandle`, `akLabel`, `ekCertificate`, `ekRoots`).";
      probe = opt (sub {
        scratch = opt types.bool "Marks the token as expendable for `caprobe probe --write-probes`.";
        scratchId = opt (types.strMatching "([0-9a-fA-F]{2})+") "The one `CKA_ID` (hex) the write probes may generate into.";
      }) "Settings only caprobe reads.";
      migrate = opt (sub {
        transportWith = opt types.str "The spec of this token's transport key (docs/CAMIGRATE.md D3).";
      }) "Settings only camigrate reads.";
      nix = opt (sub {
        systemFeature = opt types.str "The Nix system feature a build requires for this token (default `<featurePrefix><name>`).";
        environment = opt (types.attrsOf types.str) "Environment variables a build needs to reach this token (`P11_KIT_SERVER_ADDRESS`, a variable that names a PIN file); the tools and the keyring's commands export them.";
      }) "Settings only the Nix library reads.";
    };

  # ── Objects: [objects.<name>] ────────────────────────────────────────────────────────

  objectOptions =
    pkcs11.objectOptions {
      inherit classes keyTypes;
      params = [
        "curve"
        "valueLen"
        "modulusBits"
      ];
    }
    // {
      migrate = opt (sub {
        file = opt types.str "The file the object's material is born in (docs/FILE.md), or `$NAME`.";
        # Not a secretFile: CAKEYS_ALLOW_NIX_STORE_KEYS=1 lets disposable keys and their
        # passphrases be in the store (docs/FILE.md).
        passphraseFile = opt types.str "A file holding the key file's passphrase, or `$NAME`.";
        passphraseEnv = opt types.str "An environment variable holding the key file's passphrase.";
        encoding = opt (types.enum [
          "raw"
          "hex"
          "base64"
        ]) "How a secret key's file encodes its value.";
      }) "Settings only camigrate reads; not part of the object's type.";
      privateKey = opt types.str "For a certificate or a public key: the CKO_PRIVATE_KEY object of its public key; `lock` and `check` hold the two to one `rfc7093m4`. Not part of the object's type.";
      publicKey = opt types.str "For a certificate: the CKO_PUBLIC_KEY object it certifies; `lock` and `check` hold the two to one `rfc7093m4`. Not part of the object's type.";
    };

  # ── Specs: [specs.<name>] ────────────────────────────────────────────────────────────

  # A locator field's value in a file (crates/core/src/config/spec.rs, LocatorSource), which cakeys
  # reads when it loads keys.toml: a value a build produces, named by its store path. A path or a
  # derivation is written as its store path, and nothing here reads it (no IFD). A string is
  # written as given: a path on the host, or `$NAME`.
  valueInFile = types.submodule {
    options.file = mkOption {
      type = types.either types.path types.str;
      apply = x: "${x}";
      description = "The file that holds the value; one trailing newline is dropped.";
    };
  };

  # Every field is optional: a pair takes what it leaves out from its spec's `tokenDefault`, and
  # the checks require a locator once it is filled in.
  specTokenOptions = {
    # CKA_LABEL and CKA_ID as lib.pkcs11's locator has them, each a value or `{ file = ...; }`,
    # and on a file token the object's file instead.
    locator =
      opt
        (types.submodule {
          options = {
            CKA_LABEL = opt (types.either types.str valueInFile) "The object's `CKA_LABEL`, or `{ file = ...; }`.";
            CKA_ID = opt (types.either pkcs11.types.hex valueInFile) "The object's `CKA_ID` as hex, or `{ file = ...; }`.";
            fromFile = opt types.str "On a file token: the object's file, relative to its directory.";
          };
        })
        "Where the object is on this token: `CKA_LABEL`, `CKA_ID` (hex) or both, each a value or `{ file = ...; }`; on a file token, its `file`.";
    origin = opt (types.enum
      [
        "create"
        "import"
        "adopt"
        "file"
      ]
    ) "How the object gets onto this token. Required for private and secret keys, except `publicOnly`.";
    publicOnly = opt types.bool "Identify a private key through its public key object, without a login.";
    binding = opt (types.enum [
      "pop-sign"
      "pop-ecdh"
      "pop-decrypt"
      "pop-unwrap"
      "token-asserted"
    ]) "The proof of possession (docs/DESIGN.md §3.6).";
    attestation = opt types.bool "Opt in to the provider's attestation commitment (docs/DESIGN.md §3.7).";
  };

  specOptions = {
    object = mkOption {
      type = types.str;
      description = "The object (`[objects.<name>]`) this spec realises.";
    };
    attributes = opt pkcs11.types.attributes "The policy attributes the object must show.";
    publicAttributes = opt pkcs11.types.attributes "For private keys: the policy of the matching public key object.";
    migrate = opt (sub {
      noExport = opt types.bool "The object never leaves the tokens this spec realises it on.";
    }) "Settings only camigrate reads; not part of the spec digest.";
    tokenDefault = opt (sub specTokenOptions) "The pair on every token with `placeDefaults` or `createDefaults`, and the base of each pair in `tokens`, which replaces the fields it writes (docs/CONFIG.md, \"Token defaults\").";
    tokens = mkOption {
      type = types.attrsOf (sub specTokenOptions);
      default = { };
      description = "Where the object is realised, by token name.";
    };
  };

  # ── The whole file ───────────────────────────────────────────────────────────────────

  module = {
    options = {
      profileDirs = opt (types.listOf types.str) "Directories of module profiles to load beside the embedded ones.";
      tokens = mkOption {
        type = types.attrsOf (sub tokenOptions);
        default = { };
        description = "`[tokens.<name>]`: where each token is and how to log in.";
      };
      objects = mkOption {
        type = types.attrsOf (sub objectOptions);
        default = { };
        description = "`[objects.<name>]`: the material, by its intrinsic type.";
      };
      specs = mkOption {
        type = types.attrsOf (sub specOptions);
        default = { };
        description = "`[specs.<name>]`: one use of an object, and where it is on each token.";
      };
    };
  };

  /**
    render config -> keys.toml data

    The evaluated options as keys.toml data: nulls and `_module` removed (pkcs11.render), and the
    three tables and a spec's `tokens` left out when empty, as a file without them reads. A `tokenDefault` and the
    tokens that place it stay as written: cakeys expands them when it loads the file, and what
    reads pairs here reads them through `expand`.
  */
  render =
    cfg:
    let
      data = pkcs11.render cfg;
      # A spec that only gives a tokenDefault writes no tokens, and cakeys reads it so.
      withoutEmptyPairs =
        spec: if spec.tokens or null == { } then removeAttrs spec [ "tokens" ] else spec;
    in
    lib.filterAttrs
      (
        n: v:
        !(
          builtins.elem n [
            "tokens"
            "objects"
            "specs"
          ]
          && v == { }
        )
      )
      (
        data
        // lib.optionalAttrs (data ? specs) { specs = builtins.mapAttrs (_: withoutEmptyPairs) data.specs; }
      );

  # ── Checks over the rendered data ────────────────────────────────────────────────────

  check =
    value:
    let
      tokens = value.tokens or { };
      objects = value.objects or { };
      # The pairs as cakeys expands them; the shorthand's own rules are checked on `value`.
      specs = (expand value).specs or { };
      creators = builtins.attrNames (lib.filterAttrs (_: t: t.createDefaults or false) tokens);
      at = where: map (e: "${where}: ${e}");
      nameErrors =
        table: names:
        map (n: "${table}.${builtins.toJSON n}: a name is [A-Za-z0-9][A-Za-z0-9_-]*") (
          builtins.filter (n: !isName n) names
        );

      objectErrors =
        name: o:
        let
          curve = o.curve or null;
          canonical = pkcs11.canonicalCurve curve;
          # The fields that name the keys carrying an object's public key: the class each names,
          # and the classes that may name one (a certificate either, a public key its private half).
          namedKeys = [
            {
              field = "privateKey";
              want = "CKO_PRIVATE_KEY";
              of = "a certificate or of a public key";
              classes = [
                "CKO_CERTIFICATE"
                "CKO_PUBLIC_KEY"
              ];
            }
            {
              field = "publicKey";
              want = "CKO_PUBLIC_KEY";
              of = "a certificate";
              classes = [ "CKO_CERTIFICATE" ];
            }
          ];
        in
        at "objects.${name}" (
          pkcs11.checkObject o
          ++ lib.optional (
            curve != null && (canonical != null || pkcs11.isOid curve) && !builtins.elem curve coreCurveNames
          ) "curve ${curve}: cakeys reads a curve by name (${lib.concatStringsSep ", " coreCurveNames})"
          ++ lib.optional (
            (o.certificateType or "CKC_X_509") != "CKC_X_509"
          ) "certificateType ${o.certificateType}: cakeys manages CKC_X_509 certificates only"
          ++ lib.concatMap (
            {
              field,
              want,
              of,
              classes,
            }:
            lib.optionals (o ? ${field}) (
              let
                keyClass = objects.${o.${field}}.class or null;
                named = "${field} = ${builtins.toJSON o.${field}}";
              in
              lib.optional (
                !builtins.elem o.class classes
              ) "${field} names the key of ${of}, and this is a ${o.class}"
              ++ lib.optional (keyClass == null) "${named} is not in [objects]"
              ++ lib.optional (keyClass != null && keyClass != want) "${named} is a ${keyClass}, not a ${want}"
            )
          ) namedKeys
        );

      pairs = lib.concatLists (
        lib.mapAttrsToList (
          s: spec:
          lib.mapAttrsToList (t: p: {
            spec = s;
            token = t;
            inherit p;
            inherit (spec) object;
          }) (spec.tokens or { })
        ) specs
      );

      specErrors =
        name: spec:
        let
          o = objects.${spec.object} or null;
          class = o.class or null;
          attrs = spec.attributes or { };
          pubAttrs = spec.publicAttributes or { };
        in
        at "specs.${name}" (
          lib.optional (o == null) "object ${builtins.toJSON spec.object} is not in [objects]"
          ++ lib.optionals (o != null) (
            pkcs11.checkAttributes {
              inherit class;
              allowed = declarable.${class};
            } attrs
            ++ lib.optionals (pubAttrs != { }) (
              if class != "CKO_PRIVATE_KEY" then
                [ "publicAttributes apply to private keys only" ]
              else
                map (e: "publicAttributes: ${e}") (
                  pkcs11.checkAttributes {
                    class = "CKO_PUBLIC_KEY";
                    allowed = declarable.CKO_PUBLIC_KEY;
                  } pubAttrs
                )
            )
          )
          ++ lib.concatLists (lib.mapAttrsToList (pairErrors o) (spec.tokens or { }))
          ++
            lib.optional ((spec.tokenDefault.locator.fromFile or null) != null)
              "tokenDefault's locator names a file, which only a file token has, and a file token never places defaults"
        );

      pairErrors =
        o: t: p:
        let
          class = o.class or null;
          origin = p.origin or null;
          publicOnly = p.publicOnly or false;
          keyed = builtins.elem class [
            "CKO_PRIVATE_KEY"
            "CKO_SECRET_KEY"
          ];
          # A file token's pair names its file, which cakeys only reads (docs/FILE.md, "File tokens").
          onFiles = (tokens.${t}.directory or null) != null;
          file = p.locator.fromFile or null;
        in
        at "tokens.${t}" (
          lib.optional (!(tokens ? ${t})) "token ${builtins.toJSON t} is not in [tokens]"
          ++ (
            if !(p ? locator) then
              [ "a pair needs a locator, and neither the pair nor the spec's tokenDefault gives one" ]
            else if file == null then
              pkcs11.checkLocator p.locator
              ++ lib.optional onFiles "a file token's locator names a file: locator.fromFile"
            else
              lib.optional (
                !onFiles
              ) "locator.fromFile names a file, and this token is a PKCS#11 token (no directory)"
              ++ lib.optional (
                (p.locator.CKA_LABEL or null) != null || (p.locator.CKA_ID or null) != null
              ) "a locator names a file (fromFile) or a CKA_LABEL and/or CKA_ID, never both"
          )
          ++ lib.optionals onFiles (
            lib.optional (
              origin != null && origin != "adopt"
            ) "cakeys never writes a file token's files: origin = \"adopt\", or none for a public object"
            ++ lib.optional (
              publicOnly || (p.binding or null) != null || (p.attestation or false)
            ) "publicOnly, binding and attestation are what a PKCS#11 token shows, and a file has none"
            ++ lib.optional (
              class == "CKO_SECRET_KEY"
            ) "a secret key stays on a PKCS#11 token: a file token computes no commitment"
            ++ lib.optional (
              class == "CKO_PRIVATE_KEY" && !(tokens.${t}.hostPlaintext or false)
            ) "a private key's file is plaintext on the host: set hostPlaintext = true on the token"
          )
          ++ lib.optionals (o != null) (
            lib.optional (
              keyed && !publicOnly && origin == null
            ) "a ${class} needs an origin (create, import, file or adopt)"
            ++ lib.optional (publicOnly && class != "CKO_PRIVATE_KEY") "publicOnly identifies private keys only"
            ++ lib.optional (
              publicOnly && (p.binding or null) != null
            ) "publicOnly implies token-asserted: no binding beside it"
            ++ lib.optional (
              origin == "create" && (publicOnly || !keyed)
            ) "origin = \"create\" makes private and secret keys only, never a publicOnly adoption"
            ++ lib.optional (
              origin == "file" && (o.migrate.file or null) == null
            ) "origin = \"file\" needs the object's migrate.file"
          )
        );

      # One birthplace per object: at most one create pair, and none beside a migrate.file.
      birthErrors = lib.concatLists (
        lib.mapAttrsToList (
          name: o:
          let
            creates = builtins.filter (x: x.object == name && (x.p.origin or null) == "create") pairs;
            shown = lib.concatMapStringsSep ", " (x: "'${x.spec}' on '${x.token}'") creates;
          in
          lib.optional (
            builtins.length creates > 1
          ) "objects.${name}: several pairs say origin = \"create\" (${shown}); an object has one birthplace"
          ++
            lib.optional (creates != [ ] && (o.migrate.file or null) != null)
              "objects.${name}: migrate.file is its birthplace, so no pair may say origin = \"create\" (${shown})"
        ) objects
      );

      tokenErrors =
        name: tok:
        let
          tw = tok.migrate.transportWith or null;
          pkcs11Fields = builtins.filter (f: (tok.${f} or { }) != { } && (tok.${f} or { }) != [ ]) [
            "module"
            "provider"
            "moduleProfile"
            "profiles"
            "tokenLabel"
            "tokenSerial"
            "pinFile"
            "pinEnv"
            "soCredentialFile"
            "soCredentialEnv"
            "options"
            "probe"
          ];
        in
        at "tokens.${name}" (
          (
            if tok ? directory then
              lib.optional (pkcs11Fields != [ ])
                "a file token (directory) holds files, so ${lib.concatStringsSep ", " pkcs11Fields} does not apply"
              ++
                lib.optional ((tok.placeDefaults or false) || (tok.createDefaults or false))
                  "a file token's pairs name its files, so placeDefaults and createDefaults do not apply; list its pairs under each spec's tokens"
            else
              lib.optional (!(tok ? tokenLabel)) "tokenLabel is required (a file token has a directory instead)"
              ++ lib.optional (tok.hostPlaintext or false) "hostPlaintext is a file token's setting (directory)"
          )
          # CK_TOKEN_INFO's field sizes: a longer label or serial matches no token.
          ++ pkcs11.checkToken tok
          ++ lib.optional (
            tw != null && !(specs ? ${tw})
          ) "migrate.transportWith: spec ${builtins.toJSON tw} is not in [specs]"
          ++ lib.optional (
            tw != null && specs ? ${tw} && !(specs.${tw}.tokens ? ${name})
          ) "migrate.transportWith: spec ${tw} is not realised on this token"
        );
    in
    nameErrors "tokens" (builtins.attrNames tokens)
    ++ nameErrors "objects" (builtins.attrNames objects)
    ++ nameErrors "specs" (builtins.attrNames specs)
    ++ lib.concatLists (lib.mapAttrsToList tokenErrors tokens)
    ++ lib.concatLists (lib.mapAttrsToList objectErrors objects)
    ++ lib.concatLists (lib.mapAttrsToList specErrors specs)
    ++ birthErrors
    ++
      lib.optional (builtins.length creators > 1)
        "tokens.{${lib.concatStringsSep "," creators}}: createDefaults on several tokens would create each defaulted key on each; keep it on one";

  # The data, or a throw listing every error.
  checked =
    value:
    let
      errors = check value;
    in
    if errors == [ ] then
      value
    else
      throw "keys.toml:\n${lib.concatMapStringsSep "\n" (e: "  - ${e}") errors}";
in
{
  inherit
    module
    expand
    render
    check
    checked
    classes
    keyTypes
    coreCurves
    coreCurveNames
    declarable
    ;

  # The submodule type of a whole keys.toml, for an option (`services.<x>.keys`).
  type = types.submodule module;

  /**
    types.keyring, types.keyringObject

    Option types for what eval gives, for a module that takes a keyring and its objects as
    values (a signer's keyring and key): `keyring.<token>` or its `softhsm { }` (objects,
    requiredSystemFeatures and shellSetup), and one of its `objects.<object>` (a spec on the
    token, with its `uri` command). Neither copies the value; a definition must be one value.
  */
  types = {
    keyring = types.mkOptionType {
      name = "cakeysKeyring";
      description = "a cakeys keyring (keysToml.eval's keyring.<token>, or its softhsm)";
      descriptionClass = "noun";
      check =
        keyring:
        builtins.isAttrs keyring
        && !lib.isDerivation keyring
        && keyring ? objects
        && keyring ? requiredSystemFeatures
        && builtins.isFunction (keyring.shellSetup or null);
      merge = lib.mergeOneOption;
    };
    keyringObject = types.mkOptionType {
      name = "cakeysKeyringObject";
      description = "an object of a cakeys keyring (keyring.<token>.objects.<object>)";
      descriptionClass = "noun";
      check =
        object:
        builtins.isAttrs object
        && !lib.isDerivation object
        && object ? spec
        && builtins.isFunction (object.uri or null);
      merge = lib.mergeOneOption;
    };
  };

  /**
    eval { modules, specialArgs ? { }, pkgs ?, cakeysOf ? pkgs: pkgs.cakeys, cakeys ? cakeysOf pkgs,
           name ? "keys.toml", lock ? }
      -> { config, options, value, errors, tools, keyring }

    Evaluates keys.toml definitions: Nix modules, and keys.toml files read with lib.importTOML
    (an attribute set is a module). `value` is the keys.toml data and throws listing every error;
    `errors` lists them without throwing. `tools` and `keyring` are lib.cakeys.mkKeys' `_tools` and
    `_keyring` (nix/tools.nix, nix/keyring.nix), on the file `format` writes as `name` and on
    `lock` (keys.lock's path, read for the ids and passed to `check`; none: `--new-lock`).
    `cakeysOf` picks the cakeys of a package set: `cakeys` (the tools', and the keyring's
    checks') is the one of `pkgs`, and a keyring command given another package set and no
    cakeys runs that set's (`cakeysOf = p: p.my.cakeys;` for a cakeys under another name).
  */
  eval =
    {
      modules,
      specialArgs ? { },
      pkgs ? null,
      cakeysOf ?
        pkgs: pkgs.cakeys or (throw "cakeys: the package set has no cakeys; pass `cakeys` or `cakeysOf`"),
      # Without pkgs, cakeysOf's throw: only what runs cakeys reads it.
      cakeys ? cakeysOf pkgs,
      name ? "keys.toml",
      lock ? null,
    }:
    let
      evaluated = lib.evalModules {
        modules = [ module ] ++ modules;
        inherit specialArgs;
      };
      data = render evaluated.config;
      view = (import ./keyring.nix { inherit lib; }).make {
        cfg = data;
        validate = checked;
        config = (pkgs.formats.toml { }).generate name (checked data);
        lock = lib.optionalAttrs (lock != null) (lib.importTOML lock);
        lockFile = lock;
        inherit cakeys cakeysOf pkgs;
      };
    in
    {
      inherit (evaluated) config options;
      value = checked data;
      errors = check data;
      tools = view._tools;
      keyring = view._keyring;
    };

  /**
    format pkgs -> { type, generate }

    keys.toml in the shape of a `pkgs.formats` entry: `type` for an option, and
    `generate name config` the file, checked first (a throw lists every error).
  */
  format = pkgs: {
    type = types.submodule module;
    generate = name: cfg: (pkgs.formats.toml { }).generate name (checked (render cfg));
  };

  /**
    uri { keys, lock ? null, spec, token, modulePath ? false, pinSource ? false } -> "pkcs11:..."

    The RFC 7512 URI of a (spec, token) pair of keys.toml, as text built while Nix evaluates:
    the URI `cakeys check` prints for the pair, byte for byte (lib.pkcs11.uri). The string
    proves nothing: it says where the object should be, and only a check against the lock
    verifies that the object there is the one recorded. A consumer gets it through such a
    check (docs/CAKEYS.md, "keys.toml in Nix"). So `uri` throws unless the library opts in
    (cakeys.lib.cakeys.withConfig { allowUncheckedUri = true; }), and throws even then for a locator
    read from a file (`{ file = ...; }`), which only cakeys reads.

      keys   keys.toml: its data (`eval`'s `value`), or a path to read; never a file a build
             writes, which would be import-from-derivation (the call throws)
      lock   keys.lock, data or path: the token's serial number when keys.toml gives none,
             from the URI the lock observed for the pair or for another pair on the token.
             cakeys always writes the serial its token reports, so without either the string
             has no `serial` and differs from cakeys' own
      modulePath, pinSource   add `module-path` (the token's `module`) and `pin-source`
             (`file:` its pinFile, or `env:` its pinEnv), as `check --uri-module` and
             `--uri-pin source` do. Neither may be a `$NAME` reference, which only a run
             resolves; a pinFile must be absolute, as cakeys makes it.

    On a file token (docs/FILE.md, "File tokens") it is the pair's file under the token's
    directory, which is what `check` prints there. The directory may not be a `$NAME`
    reference, and neither query applies.
  */
  uri =
    {
      keys,
      lock ? null,
      spec,
      token,
      modulePath ? false,
      pinSource ? false,
    }:
    assert
      settings.allowUncheckedUri or false
      || throw "keysToml.uri: a URI built while Nix evaluates is unchecked: use the one `check` prints (lib.cakeys.mkKeys), or opt in with cakeys.lib.cakeys.withConfig { allowUncheckedUri = true; }";
    let
      fail = msg: throw "keysToml.uri: '${spec}' on '${token}': ${msg}";
      cfg = expand (readToml.read "keysToml.uri: keys" keys);
      lk = if lock == null then { } else readToml.read "keysToml.uri: lock" lock;
      s = cfg.specs.${spec} or (fail "no spec '${spec}' in keys.toml");
      pair = s.tokens.${token} or (fail "the spec is not realised on token '${token}'");
      tok = cfg.tokens.${token} or (fail "no token '${token}' in keys.toml");
      object = cfg.objects.${s.object} or (fail "no object '${s.object}' in keys.toml");
      # The lock's URIs on this token: this pair's first.
      lockUris = builtins.filter (u: u != null) (
        [ (lk.realisations.${spec}.${token}.observed.uri or null) ]
        ++ lib.mapAttrsToList (_: byToken: byToken.${token}.observed.uri or null) (lk.realisations or { })
      );
      serials = builtins.filter (x: x != null) (map (u: pkcs11.uri.attribute u "serial") lockUris);
      serial =
        if (tok.tokenSerial or null) != null then
          tok.tokenSerial
        else if serials != [ ] then
          builtins.head serials
        else
          null;
      pinFile = tok.pinFile or null;
      directory = tok.directory or null;
    in
    if directory != null then
      assert lib.hasPrefix "$" directory -> fail "directory ${directory} is resolved only by a run";
      assert modulePath || pinSource -> fail "a file token has no module and no PIN for a URI's query";
      "${lib.removeSuffix "/" directory}/${pair.locator.fromFile}"
    else
      assert
        pinSource
        && (tok.pinEnv or null) == null
        && pinFile != null
        && !lib.hasPrefix "$" pinFile
        && !lib.hasPrefix "/" pinFile
        -> fail "pinFile ${pinFile} is relative; cakeys makes it absolute against its working directory";
      assert
        builtins.all (f: !builtins.isAttrs (pair.locator.${f} or null)) [
          "CKA_LABEL"
          "CKA_ID"
        ]
        || fail "the locator is read from a file, which only cakeys reads: its URI is the one `check` prints";
      pkcs11.uriOf {
        token = tok // {
          tokenSerial = serial;
        };
        object = {
          inherit (object) class;
          inherit (pair) locator;
        };
        inherit modulePath pinSource;
      };

  /**
    opensslConf { keys, token, provider, settings ? { } } -> string

    An openssl.cnf that loads pkcs11-provider for one token of keys.toml (nix/openssl-conf.nix).
  */
  opensslConf = import ./openssl-conf.nix { inherit lib; };
}
