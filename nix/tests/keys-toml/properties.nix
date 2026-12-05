# Property and differential tests of nix/pkcs11 and nix/keys-toml.nix, for checks.keys-toml.
#
#   - Random inputs from `seed`: every choice is a hash of the seed and the choice's own key, so
#     a seed is a reproducible run. A failing property names its seed and cases.
#   - The URI vectors that cakeys' own encoder writes (crates/pkcs11/tests/data/uri-vectors.json,
#     `nix_uri_vectors_are_what_this_encoder_writes`): texts that hold every byte a Nix string
#     can, random texts, ids and whole URIs. The file is the oracle for uri.nix's byte table.
#   - keys.toml: random configurations valid by construction, which the schema accepts and
#     (in the check's build) `cakeys validate` accepts too, and single-fault variants of rules
#     both implement, which both refuse. Neither side's rules are a subset of the other's, so
#     the agreement is checked on these two sets only.
{
  lib,
  pkgs,
  pkcs11,
  keysToml,
  root,
  seed,
}:
let
  inherit (pkcs11) uri;

  # ── Randomness ───────────────────────────────────────────────────────────────────────
  rand =
    key: n:
    lib.mod (lib.fromHexString (
      builtins.substring 0 12 (builtins.hashString "sha256" "${seed}/${key}")
    )) n;
  pick = key: l: builtins.elemAt l (rand key (builtins.length l));
  coin = key: rand key 2 == 0;
  # Whole characters of every UTF-8 length, the URI's separators among them.
  chars = [
    "a"
    "Z"
    "0"
    "9"
    "-"
    "."
    "_"
    "~"
    " "
    "/"
    ":"
    ";"
    "?"
    "&"
    "%"
    "="
    "@"
    "#"
    "'"
    "\""
    "\\"
    "\t"
    "é"
    "ß"
    "߿"
    "ࠀ"
    "€"
    "中"
    "😀"
    "𐀀"
  ];
  text =
    key: max:
    lib.concatStrings (lib.genList (i: pick "${key}/${toString i}" chars) (rand "${key}/n" (max + 1)));
  alnum = lib.stringToCharacters "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  word =
    key: min: max:
    lib.concatStrings (
      lib.genList (i: pick "${key}/${toString i}" alnum) (min + rand "${key}/n" (max - min + 1))
    );
  hexDigits = lib.stringToCharacters "0123456789abcdefABCDEF";
  hex =
    key: bytes: lib.concatStrings (lib.genList (i: pick "${key}/${toString i}" hexDigits) (2 * bytes));

  # ── Properties ───────────────────────────────────────────────────────────────────────
  # `n` cases of `f`, each true or a failure; a throw fails its case. The result is a test of
  # default.nix's shape, named with the failing cases and the seed.
  prop =
    name: n: f:
    let
      okCase =
        i:
        let
          r = builtins.tryEval (
            builtins.addErrorContext "while checking '${name}', case ${toString i}, seed ${seed}" (
              let
                v = f i;
              in
              builtins.deepSeq v v
            )
          );
        in
        r.success && r.value == true;
      failing = builtins.filter (i: !okCase i) (lib.genList lib.id n);
    in
    {
      name = "${name} (${toString n} cases, seed ${seed})${
        lib.optionalString (failing != [ ]) ": cases ${lib.concatMapStringsSep ", " toString failing} fail"
      }";
      ok = failing == [ ];
      threw = false;
    };

  pathShape = s: builtins.match "([A-Za-z0-9._~-]|%[0-9A-F]{2})*" s != null;
  queryShape = s: builtins.match "([A-Za-z0-9._~/:-]|%[0-9A-F]{2})*" s != null;

  # ── Objects ──────────────────────────────────────────────────────────────────────────
  curveNames = builtins.attrNames pkcs11.curves;
  # Every name a curve answers to.
  namesOfCurve =
    c:
    [
      c
      pkcs11.curves.${c}.display
      pkcs11.curves.${c}.oid
    ]
    ++ (pkcs11.curves.${c}.aliases or [ ]);
  # A value of each parameter that fits the key type `info` (and its class's parameter list).
  validParam =
    key: info: p:
    {
      modulusBits = pick key [
        2048
        3072
        4096
      ];
      publicExponent = 65537;
      primeBits = pick key [
        2048
        3072
      ];
      subprimeBits = pick key [
        224
        256
      ];
      valueBits = 256;
      curve = pick key (
        lib.concatMap namesOfCurve (
          builtins.filter (c: pkcs11.curves.${c}.family == info.curveFamily) curveNames
        )
      );
      parameterSet =
        if info.parameterSets == "integer" then
          1 + rand key 20
        else
          pick key pkcs11.parameterSets.${info.parameterSets};
      valueLen =
        let
          c = info.valueLen or { min = 1; };
        in
        c.fixed or (if c ? oneOf then pick key c.oneOf else c.min + rand key ((c.max or 64) - c.min + 1));
      hssLevels = 1 + rand key 8;
      hssLmsType = 1 + rand key 9;
      hssLmotsType = 1 + rand key 8;
      gostR3410Params = "1.2.643.2.2.35.1";
      gostR3411Params = "1.2.643.2.2.30.1";
      gost28147Params = "1.2.643.2.2.31.1";
    }
    .${p};
  # A value of each parameter's type, whatever the key type.
  anyParam =
    p:
    {
      curve = "secp256r1";
      parameterSet = "CKP_ML_DSA_44";
      gostR3410Params = "1.2.643.2.2.35.1";
      gostR3411Params = "1.2.643.2.2.30.1";
      gost28147Params = "1.2.643.2.2.31.1";
    }
    .${p} or 64;
  # The key types whose parameters are checked (not CKK_VENDOR_DEFINED), and every parameter.
  checkedKeyTypes = builtins.filter (
    kt: pkcs11.keyTypes.${kt}.params != null
  ) pkcs11.canonicalKeyTypes;
  keyParams = lib.unique (lib.concatMap (kt: pkcs11.keyTypes.${kt}.params) checkedKeyTypes);

  paramsOf =
    class: info: if class == "CKO_DOMAIN_PARAMETERS" then info.domainParams or [ ] else info.params;
  # A random object of `kt` that the specification allows: a class it may be, and some of that
  # class's parameters, each with a value that fits.
  validObject =
    key: kt:
    let
      info = pkcs11.keyTypes.${kt};
      class = pick "${key}/class" info.classes;
      params = builtins.filter (p: coin "${key}/has/${p}") (paramsOf class info);
    in
    {
      inherit class;
      keyType = kt;
    }
    // lib.genAttrs params (p: validParam "${key}/${p}" info p);

  # ── keys.toml ────────────────────────────────────────────────────────────────────────
  # Objects cakeys manages, with a spec usage its identity takes (as every-type.nix has them).
  templates = key: [
    {
      object = {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_RSA";
        modulusBits = pick "${key}/bits" [
          2048
          3072
          4096
        ];
      };
      attributes.CKA_SIGN = true;
    }
    {
      object = {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC";
        curve = pick "${key}/curve" [
          "P-256"
          "prime256v1"
          "secp384r1"
          "P-521"
          "secp256k1"
          "brainpoolP256r1"
          "brainpoolP384r1"
        ];
      };
      attributes.CKA_SIGN = true;
    }
    {
      object = {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC";
        curve = "P-384";
      };
      attributes.CKA_DERIVE = true;
      binding = "pop-ecdh";
    }
    {
      object = {
        class = "CKO_PRIVATE_KEY";
        keyType = "CKK_EC_EDWARDS";
        curve = pick "${key}/ed" [
          "edwards25519"
          "Ed25519"
        ];
      };
      attributes.CKA_SIGN = true;
    }
    {
      object = {
        class = "CKO_SECRET_KEY";
        keyType = "CKK_AES";
        valueLen = pick "${key}/len" [
          16
          24
          32
        ];
      };
      attributes.CKA_SIGN = true;
    }
    {
      object = {
        class = "CKO_SECRET_KEY";
        keyType = pick "${key}/hmac" [
          "CKK_GENERIC_SECRET"
          "CKK_SHA256_HMAC"
          "CKK_SHA512_HMAC"
        ];
        valueLen = 32;
      };
      attributes.CKA_SIGN = true;
    }
    { object.class = "CKO_DATA"; }
  ];
  # A keys.toml of one token and one to four objects, each realised there by one spec.
  validConfig =
    key:
    let
      token = pick "${key}/token" [
        "softhsm"
        "hsm-1"
        "t_2"
      ];
      count = 1 + rand "${key}/count" 4;
      entries = lib.genList (
        i:
        let
          k = "${key}/${toString i}";
          t = pick "${k}/template" (templates k);
          name = "o${toString i}-${word "${k}/name" 1 6}";
          # Unique on the token: the index ends every label.
          label = "${text "${k}/label" 10}${toString i}";
        in
        {
          inherit name;
          value = {
            inherit (t) object;
            spec = {
              object = name;
              tokens.${token} = {
                locator = {
                  CKA_LABEL = label;
                }
                // lib.optionalAttrs (coin "${k}/id") {
                  CKA_ID = "${hex "${k}/id" (1 + rand "${k}/idlen" 6)}${lib.fixedWidthString 2 "0" (toString i)}";
                };
              }
              # A data object is adopted: cakeys creates keys only.
              // lib.optionalAttrs (t.object.class != "CKO_DATA") { origin = "create"; }
              // lib.optionalAttrs (t ? binding) { inherit (t) binding; };
            }
            // lib.optionalAttrs (t ? attributes) { inherit (t) attributes; };
          };
        }
      ) count;
    in
    {
      tokens.${token} = {
        module = "$SOFTHSM_MODULE";
        # At most 8 characters of at most 4 bytes: within CK_TOKEN_INFO's 32.
        tokenLabel = "${text "${key}/tokenLabel" 7}t";
      }
      // lib.optionalAttrs (coin "${key}/serial") { tokenSerial = word "${key}/serial" 1 16; }
      // (
        if coin "${key}/pin" then
          { pinFile = "/var/lib/${word "${key}/pindir" 1 8}/pin"; }
        else
          { pinEnv = "PIN_${word "${key}/pinenv" 1 6}"; }
      );
      objects = lib.listToAttrs (map (e: lib.nameValuePair e.name e.value.object) entries);
      specs = lib.listToAttrs (map (e: lib.nameValuePair e.name e.value.spec) entries);
    };
  first = cfg: builtins.head (builtins.attrNames cfg.specs);
  tokenOf = cfg: builtins.head (builtins.attrNames cfg.tokens);
  # The first spec's object made a 32-byte AES signing key, and its pair on the token changed by `f`:
  # the base of the faults of key rules. With `f = lib.id` it is valid, and cakeys takes it.
  onKey =
    f: cfg:
    let
      s = first cfg;
      t = tokenOf cfg;
      spec = cfg.specs.${s};
    in
    cfg
    // {
      objects = cfg.objects // {
        ${spec.object} = {
          class = "CKO_SECRET_KEY";
          keyType = "CKK_AES";
          valueLen = 32;
        };
      };
      specs = cfg.specs // {
        ${s} = spec // {
          # A usage bit that commits the key: without one, cakeys refuses it as having no
          # re-verifiable identity.
          attributes.CKA_SIGN = true;
          tokens.${t} = f (removeAttrs spec.tokens.${t} [ "binding" ] // { origin = "create"; });
        };
      };
    };
  # One fault of a rule that both the schema and cakeys implement, on a valid configuration:
  # `says` is a phrase of the schema's error, or null where the option type throws.
  faults = {
    "a spec names no object" = {
      says = "is not in [objects]";
      f =
        cfg:
        lib.recursiveUpdate cfg {
          specs.${first cfg}.object = "absent";
        };
    };
    "a spec is on no token" = {
      says = "is not in [tokens]";
      f =
        cfg:
        let
          s = first cfg;
        in
        cfg
        // {
          specs = cfg.specs // {
            ${s} = cfg.specs.${s} // {
              tokens.absent = {
                locator.CKA_LABEL = "x";
                origin = "create";
              };
            };
          };
        };
    };
    "an EC key on an Edwards curve" = {
      says = "edwards25519";
      f =
        cfg:
        cfg
        // {
          objects = cfg.objects // {
            ${builtins.head (builtins.attrNames cfg.objects)} = {
              class = "CKO_PRIVATE_KEY";
              keyType = "CKK_EC";
              curve = "edwards25519";
            };
          };
        };
    };
    "an AES key of 17 bytes" = {
      says = "valueLen";
      f =
        cfg:
        cfg
        // {
          objects = cfg.objects // {
            ${builtins.head (builtins.attrNames cfg.objects)} = {
              class = "CKO_SECRET_KEY";
              keyType = "CKK_AES";
              valueLen = 17;
            };
          };
        };
    };
    "a PIN file in the store" = {
      says = null;
      f =
        cfg:
        cfg
        // {
          tokens = lib.mapAttrs (
            _: t: removeAttrs t [ "pinEnv" ] // { pinFile = "/nix/store/pin"; }
          ) cfg.tokens;
        };
    };
    "a token label over CK_TOKEN_INFO's 32 bytes" = {
      says = "tokenLabel is longer than CK_TOKEN_INFO's 32 bytes";
      f =
        cfg:
        lib.recursiveUpdate cfg {
          # 11 characters of 3 bytes each: 33 bytes.
          tokens.${tokenOf cfg}.tokenLabel = lib.concatStrings (lib.replicate 11 "€");
        };
    };
    "a key with no origin" = {
      says = "needs an origin";
      f = onKey (p: removeAttrs p [ "origin" ]);
    };
    "a publicOnly secret key" = {
      says = "publicOnly identifies private keys only";
      f = onKey (p: removeAttrs p [ "origin" ] // { publicOnly = true; });
    };
    "origin = \"file\" with no migrate.file" = {
      says = "needs the object's migrate.file";
      f = onKey (p: p // { origin = "file"; });
    };
    "publicAttributes on a secret key" = {
      says = "publicAttributes apply to private keys only";
      f =
        cfg:
        let
          c = onKey lib.id cfg;
        in
        lib.recursiveUpdate c { specs.${first c}.publicAttributes.CKA_VERIFY = true; };
    };
    "a key created by two specs" = {
      says = "an object has one birthplace";
      f =
        cfg:
        let
          c = onKey lib.id cfg;
          s = first c;
          t = tokenOf c;
        in
        lib.recursiveUpdate c {
          specs."${s}-again" = c.specs.${s} // {
            tokens.${t} = c.specs.${s}.tokens.${t} // {
              locator = {
                CKA_LABEL = "again";
              };
            };
          };
        };
    };
    "transportWith names no spec" = {
      says = "migrate.transportWith";
      f = cfg: lib.recursiveUpdate cfg { tokens.${tokenOf cfg}.migrate.transportWith = "absent"; };
    };
  };

  validConfigs =
    lib.genList (i: validConfig "config/${toString i}") 12
    # The key faults' base, without a fault.
    ++ lib.genList (i: onKey lib.id (validConfig "control/${toString i}")) 3;
  faultyConfigs = lib.concatLists (
    lib.imap0 (i: name: [
      {
        inherit name;
        inherit (faults.${name}) says;
        config = faults.${name}.f (validConfig "fault/${toString i}");
      }
    ]) (builtins.attrNames faults)
  );

  # ── The Rust encoder's vectors ───────────────────────────────────────────────────────
  vectors = lib.importJSON (root + "/crates/pkcs11/tests/data/uri-vectors.json");
  # Every byte value a path escape of the vectors writes as %XX.
  escapedBytes = lib.unique (
    lib.concatMap (
      e:
      map lib.fromHexString (
        lib.flatten (builtins.filter builtins.isList (builtins.split "%([0-9A-F]{2})" e.path))
      )
    ) vectors.escapes
  );
  # Every byte a Nix string can hold that a path escape escapes: all but 0x00, the unreserved
  # characters, and the bytes no UTF-8 has (0xC0, 0xC1, 0xF5-0xFF).
  escapable = lib.subtractLists (
    [
      192
      193
    ]
    ++ lib.range 245 255
    # A-Z, a-z, 0-9, - . _ ~
    ++ lib.range 65 90
    ++ lib.range 97 122
    ++ lib.range 48 57
    ++ [
      45
      46
      95
      126
    ]
  ) (lib.range 1 255);
in
{
  tests = [
    # URIs.
    (prop "a path or query escape has its shape, reads back, and differs only in / and :" 80 (
      i:
      let
        t = text "escape/${toString i}" 20;
        p = uri.escapePath t;
        q = uri.escapeQuery t;
      in
      pathShape p
      && queryShape q
      && uri.unescape p == t
      && uri.unescape q == t
      && builtins.replaceStrings [ "%2F" "%3A" ] [ "/" ":" ] p == q
    ))
    (prop "an id escapes every byte, upper case, and refuses half a byte" 40 (
      i:
      let
        h = hex "id/${toString i}" (rand "id/${toString i}/len" 12);
      in
      uri.escapeId h == lib.concatMapStrings (j: "%${lib.toUpper (builtins.substring (2 * j) 2 h)}") (
        lib.genList lib.id (builtins.stringLength h / 2)
      )
      && (builtins.tryEval (uri.escapeId "${h}0")).success == false
    ))
    (prop "a URI's attributes read back, in RFC 7512's order" 60 (
      i:
      let
        k = "uri/${toString i}";
        label = text "${k}/label" 10;
        serial = if coin "${k}/s" then null else word "${k}/serial" 1 12;
        object = if coin "${k}/o" then null else text "${k}/object" 10;
        u = uri.build {
          token = { inherit label serial; };
          object = {
            label = object;
            class = pick "${k}/class" (builtins.attrNames uri.typeOfClass);
          };
        };
        keys = map (a: builtins.head (lib.splitString "=" a)) (
          lib.splitString ";" (lib.removePrefix "pkcs11:" u)
        );
      in
      uri.attribute u "token" == label
      && uri.attribute u "serial" == serial
      && uri.attribute u "object" == object
      &&
        keys == builtins.filter (x: x != null) [
          "token"
          (if serial == null then null else "serial")
          (if object == null then null else "object")
          "type"
        ]
    ))
    (prop "the encoder's escapes are cakeys' (vectors)" (builtins.length vectors.escapes) (
      i:
      let
        e = builtins.elemAt vectors.escapes i;
      in
      uri.escapePath e.text == e.path && uri.escapeQuery e.text == e.query
    ))
    (prop "the encoder's ids are cakeys' (vectors)" (builtins.length vectors.ids) (
      i:
      let
        e = builtins.elemAt vectors.ids i;
      in
      uri.escapeId e.hex == e.id
    ))
    (prop "whole URIs are cakeys' (vectors)" (builtins.length vectors.uris) (
      i:
      let
        e = builtins.elemAt vectors.uris i;
      in
      uri.build {
        token = {
          inherit (e) label serial;
        };
        object = {
          label = e.object;
          inherit (e) id type;
        };
        query = {
          inherit (e) modulePath;
          pinSource =
            if e.pinEnv != null then
              "env:${e.pinEnv}"
            else if e.pinFile != null then
              "file:${e.pinFile}"
            else
              null;
        };
      } == e.uri
    ))
    {
      name = "the vectors cover every byte a path escape escapes (${toString (builtins.length vectors.escapes)} escapes, ${toString (builtins.length vectors.ids)} ids, ${toString (builtins.length vectors.uris)} URIs)";
      ok =
        builtins.length vectors.escapes >= 150
        && builtins.length vectors.ids >= 50
        && builtins.length vectors.uris >= 50
        && lib.subtractLists escapedBytes escapable == [ ];
      threw = false;
    }

    # Objects.
    (prop "an object of the option types gets a list of errors, never a throw" 120 (
      i:
      let
        k = "any/${toString i}";
        kt = if coin "${k}/kt" then null else pick "${k}/keyType" pkcs11.names.keyTypes;
        o = {
          class = pick "${k}/class" pkcs11.names.classes;
          keyType = kt;
        }
        // lib.genAttrs (builtins.filter (p: rand "${k}/${p}" 4 == 0) keyParams) anyParam;
      in
      builtins.all builtins.isString (pkcs11.checkObject o)
    ))
    (prop "an object the specification allows has no errors" 150 (
      i:
      let
        kt = pick "valid/${toString i}/kt" checkedKeyTypes;
      in
      pkcs11.checkObject (validObject "valid/${toString i}" kt) == [ ]
    ))
    (prop "a parameter of another key type is refused" 100 (
      i:
      let
        k = "foreign/${toString i}";
        kt = pick "${k}/kt" checkedKeyTypes;
        o = validObject k kt;
        foreign = builtins.filter (p: !builtins.elem p (paramsOf o.class pkcs11.keyTypes.${kt})) keyParams;
        p = pick "${k}/p" foreign;
      in
      foreign == [ ] || pkcs11.checkObject (o // { ${p} = anyParam p; }) != [ ]
    ))
    (prop "a key type in a class it is not is refused" 60 (
      i:
      let
        k = "class/${toString i}";
        kt = pick "${k}/kt" checkedKeyTypes;
        others = lib.subtractLists pkcs11.keyTypes.${kt}.classes (
          pkcs11.keyClasses ++ [ "CKO_DOMAIN_PARAMETERS" ]
        );
      in
      others == [ ]
      ||
        pkcs11.checkObject {
          class = pick "${k}/class" others;
          keyType = kt;
        } != [ ]
    ))
    (prop "a secret key of a length its key type does not take is refused" 60 (
      i:
      let
        k = "len/${toString i}";
        fixedTypes = builtins.filter (kt: pkcs11.keyTypes.${kt} ? valueLen.fixed) checkedKeyTypes;
        kt = pick "${k}/kt" fixedTypes;
      in
      pkcs11.checkObject {
        class = "CKO_SECRET_KEY";
        keyType = kt;
        valueLen = pkcs11.keyTypes.${kt}.valueLen.fixed + 1 + rand "${k}/d" 8;
      } != [ ]
    ))
    (prop "a curve of another family is refused" 40 (
      i:
      let
        k = "family/${toString i}";
        kt = pick "${k}/kt" [
          "CKK_EC"
          "CKK_EC_EDWARDS"
          "CKK_EC_MONTGOMERY"
        ];
        family = pkcs11.keyTypes.${kt}.curveFamily;
        curve = pick "${k}/curve" (builtins.filter (c: pkcs11.curves.${c}.family != family) curveNames);
      in
      pkcs11.checkObject {
        class = "CKO_PRIVATE_KEY";
        keyType = kt;
        inherit curve;
      } != [ ]
    ))

    # keys.toml.
    (prop "a random keys.toml the schema should take has no errors and evaluates to itself"
      (builtins.length validConfigs)
      (
        i:
        let
          e = keysToml.eval { modules = [ (builtins.elemAt validConfigs i) ]; };
          again = keysToml.eval { modules = [ e.value ]; };
        in
        e.errors == [ ] && again.errors == [ ] && again.value == e.value
      )
    )
    (prop "a single fault in a random keys.toml is the error of its rule"
      (builtins.length faultyConfigs)
      (
        i:
        let
          fault = builtins.elemAt faultyConfigs i;
          r = builtins.tryEval (builtins.deepSeq e e);
          e = (keysToml.eval { modules = [ fault.config ]; }).errors;
        in
        if fault.says == null then
          !r.success
        else
          r.success && builtins.any (lib.hasInfix fault.says) r.value
      )
    )
  ];

  # For the check's build: what `cakeys validate` must take, and what it must refuse.
  inherit validConfigs;

  # For the check's build: URIs whose id a build writes (in mixed case, with a newline or not),
  # each with the same URI built from the id written inline.
  buildFileCases = lib.genList (
    i:
    let
      k = "buildFile/${toString i}";
      id = hex "${k}/id" (1 + rand "${k}/len" 8);
      args = idAttrs: {
        token.label = text "${k}/label" 8;
        object = {
          label = text "${k}/object" 8;
          class = pick "${k}/class" (builtins.attrNames uri.typeOfClass);
        }
        // idAttrs;
        query.modulePath = "/${text "${k}/module" 8}";
      };
    in
    {
      built = uri.buildFile pkgs.runCommand (args {
        idFile = pkgs.writeText "pkcs11-id" "${id}${lib.optionalString (coin "${k}/nl") "\n"}";
      });
      expected = pkgs.writeText "pkcs11-uri-expected" (
        uri.build (args {
          inherit id;
        })
      );
    }
  ) 6;
  configs = {
    valid = map (c: (keysToml.eval { modules = [ c ]; }).value) validConfigs;
    faulty = faultyConfigs;
  };
}
