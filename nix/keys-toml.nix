# keys.toml as Nix (docs/CONFIG.md): a module-system schema built on the PKCS#11 types of
# nix/pkcs11, narrowed to what cakeys manages, and rendered back to the TOML cakeys reads. Every
# option keeps keys.toml's own name (camelCase, `CKA_LABEL`, kebab-case values), and every
# optional one defaults to null and drops out when rendered, so a keys.toml read with fromTOML is
# itself a definition of this schema and renders back to the same data.
#
#   keys = cakeys.lib.keysToml.eval {
#     modules = [
#       (lib.importTOML ./keys.toml)          # an existing file, as a module
#       { objects.signing.curve = lib.mkForce "P-384"; }  # Nix definitions over it
#     ];
#   };
#   keys.value     # the keys.toml data; throws listing every inconsistency the checks find
#   keys.errors    # those inconsistencies, [ ] when there are none
#   (cakeys.lib.keysToml.format pkgs).generate "keys.toml" keys.config   # the file
#
# The checks here are the cheap ones (names, references, classes, key types, attributes,
# origins); `cakeys validate` on the generated file (checks.keys-toml) stays the judge.
{ lib, pkcs11 }:
let
  inherit (lib) mkOption types;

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
  # (crates/core/src/id.rs `from_cfg`).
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
    };

  # ── Specs: [specs.<name>] ────────────────────────────────────────────────────────────

  specTokenOptions = {
    locator = mkOption {
      type = pkcs11.types.locator;
      description = "Where the object is on this token: `CKA_LABEL`, `CKA_ID` (hex) or both.";
    };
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
    tokens = mkOption {
      type = types.attrsOf (sub specTokenOptions);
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
    three tables left out when empty, as a file without them reads.
  */
  render =
    cfg:
    lib.filterAttrs (
      n: v:
      !(
        builtins.elem n [
          "tokens"
          "objects"
          "specs"
        ]
        && v == { }
      )
    ) (pkcs11.render cfg);

  # ── Checks over the rendered data ────────────────────────────────────────────────────

  check =
    value:
    let
      tokens = value.tokens or { };
      objects = value.objects or { };
      specs = value.specs or { };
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
        in
        at "objects.${name}" (
          pkcs11.checkObject o
          ++ lib.optional (
            curve != null && (canonical != null || pkcs11.isOid curve) && !builtins.elem curve coreCurveNames
          ) "curve ${curve}: cakeys reads a curve by name (${lib.concatStringsSep ", " coreCurveNames})"
          ++ lib.optional (
            (o.certificateType or "CKC_X_509") != "CKC_X_509"
          ) "certificateType ${o.certificateType}: cakeys manages CKC_X_509 certificates only"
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
        in
        at "tokens.${t}" (
          lib.optional (!(tokens ? ${t})) "token ${builtins.toJSON t} is not in [tokens]"
          ++ pkcs11.checkLocator p.locator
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
        in
        at "tokens.${name}" (
          # CK_TOKEN_INFO's field sizes: a longer label or serial matches no token.
          pkcs11.checkToken tok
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
    ++ birthErrors;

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
    eval { modules, specialArgs ? { }, pkgs ?, cakeys ?, name ? "keys.toml", lock ? }
      -> { config, options, value, errors, tools, keyring }

    Evaluates keys.toml definitions: Nix modules, and keys.toml files read with lib.importTOML
    (an attribute set is a module). `value` is the keys.toml data and throws listing every error;
    `errors` lists them without throwing. `tools` and `keyring` are lib.mkKeys' `_tools` and
    `_keyring` (nix/tools.nix, nix/keyring.nix), on the file `format` writes as `name` and on
    `lock` (keys.lock's path, read for the ids and passed to `check`; none: `--new-lock`).
  */
  eval =
    {
      modules,
      specialArgs ? { },
      pkgs ? null,
      cakeys ? null,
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
        cfg = checked data;
        config = (pkgs.formats.toml { }).generate name (checked data);
        lock = lib.optionalAttrs (lock != null) (lib.importTOML lock);
        lockFile = lock;
        inherit cakeys pkgs;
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
    check (docs/CAKEYS.md, "keys.toml in Nix").

      keys   keys.toml: its data (`eval`'s `value`), or a path to read
      lock   keys.lock, data or path: the token's serial number when keys.toml gives none,
             from the URI the lock observed for the pair or for another pair on the token.
             cakeys always writes the serial its token reports, so without either the string
             has no `serial` and differs from cakeys' own
      modulePath, pinSource   add `module-path` (the token's `module`) and `pin-source`
             (`file:` its pinFile, or `env:` its pinEnv), as `check --uri-module` and
             `--uri-pin source` do. Neither may be a `$NAME` reference, which only a run
             resolves; a pinFile must be absolute, as cakeys makes it.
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
    let
      read = x: if builtins.isAttrs x then x else lib.importTOML x;
      cfg = read keys;
      lk = if lock == null then { } else read lock;
      fail = msg: throw "keysToml.uri: '${spec}' on '${token}': ${msg}";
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
    in
    assert
      pinSource
      && (tok.pinEnv or null) == null
      && pinFile != null
      && !lib.hasPrefix "$" pinFile
      && !lib.hasPrefix "/" pinFile
      -> fail "pinFile ${pinFile} is relative; cakeys makes it absolute against its working directory";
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

    An openssl.cnf that loads pkcs11-provider for one token of keys.toml, after OpenSSL's
    `default` provider, so that a program linked to OpenSSL 3 uses the token's keys by their
    URIs (`uri`, or `cakeys check`'s) or by the key files `check --format pkcs11-provider-pem`
    writes. Write it to a file and point a service's `OPENSSL_CONF` at it; it replaces the
    system's openssl.cnf for that service.

      keys      keys.toml: its data (`eval`'s `value`), or a path to read
      token     the token's name in keys.toml; its `module` is `pkcs11-module-path`
      provider  pkcs11-provider's module: "${pkgs.pkcs11-provider}/lib/ossl-modules/pkcs11.so"
      settings  further `pkcs11-module-*` directives of provider-pkcs11(7), such as
                `pkcs11-module-load-behavior = "early"`; a boolean is written true or false

    The PIN: a pinFile is `pkcs11-module-token-pin = file:<pinFile>`, which reads the file's
    first line, as cakeys does. A pinEnv, which cakeys prefers to a pinFile, has no directive:
    the provider reads an environment PIN only from a URI's `pin-source=env:NAME`
    (`uri { pinSource = true; }`). A `$NAME` or `${NAME}` module or pinFile becomes
    `${ENV::NAME}`, which OpenSSL reads from the environment when it loads the file, as cakeys
    reads it when it runs. Without one of them set, OpenSSL refuses the file.
  */
  opensslConf =
    {
      keys,
      token,
      provider,
      settings ? { },
    }:
    let
      cfg = if builtins.isAttrs keys then keys else lib.importTOML keys;
      fail = msg: throw "keysToml.opensslConf: token '${token}': ${msg}";
      tok = cfg.tokens.${token} or (fail "no token '${token}' in keys.toml");
      # OpenSSL's configuration reads `\`, quotes, `#` and `$` specially; a backslash keeps each.
      escape = lib.replaceStrings [ "\\" "\"" "'" "#" "$" ] [ "\\\\" "\\\"" "\\'" "\\#" "\\$" ];
      # A path as cakeys reads it: `$NAME` or `${NAME}` from the environment, else literal.
      path =
        what: v:
        let
          ref = builtins.match "[$]([A-Za-z0-9_]+)" v;
          braced = builtins.match "[$][{]([A-Za-z0-9_]+)[}]" v;
        in
        if ref != null then
          "\${ENV::${builtins.head ref}}"
        else if braced != null then
          "\${ENV::${builtins.head braced}}"
        else if lib.hasPrefix "$" v then
          fail "${what} \"${v}\" is neither $NAME, \${NAME} nor a literal path"
        else
          escape v;
      module = tok.module or (fail "the token has no module");
      pinFile = tok.pinFile or null;
      pin =
        if (tok.pinEnv or null) != null || pinFile == null then
          [ ]
        else if !lib.hasPrefix "$" pinFile && !lib.hasPrefix "/" pinFile then
          fail "pinFile ${pinFile} is relative; cakeys makes it absolute against its working directory"
        else
          [ "pkcs11-module-token-pin = file:${path "pinFile" pinFile}" ];
      own = [
        "module"
        "pkcs11-module-path"
        "pkcs11-module-token-pin"
        "activate"
      ];
      setting =
        k: v:
        if builtins.elem k own then
          fail "settings.${k} is the token's own: keys.toml sets it"
        else
          "${k} = ${if builtins.isBool v then lib.boolToString v else escape (toString v)}";
    in
    lib.concatStringsSep "\n" (
      [
        "openssl_conf = openssl_init"
        ""
        "[openssl_init]"
        "providers = provider_sect"
        ""
        # `default` first: SoftHSM 2.7.0 deadlocks in C_Login with pkcs11 activated before it
        # (SoftHSMv2 #834).
        "[provider_sect]"
        "default = default_sect"
        "pkcs11 = pkcs11_sect"
        ""
        "[default_sect]"
        "activate = 1"
        ""
        "[pkcs11_sect]"
        "module = ${escape (toString provider)}"
        "pkcs11-module-path = ${path "module" module}"
      ]
      ++ pin
      ++ lib.mapAttrsToList setting settings
      ++ [
        "activate = 1"
        ""
      ]
    );
}
