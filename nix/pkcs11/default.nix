# PKCS#11 for the Nix module system: the names and numeric values of the 3.2 constants, read
# from the OASIS header (header.nix); every key type with its parameters; object and token
# options to build submodules from; checks of what the option types alone cannot say (a
# parameter that does not fit the key type, a length the key type forbids); and RFC 7512 URIs
# (uri.nix). Nothing here knows cakeys: nix/keys-toml.nix builds keys.toml on it. Takes
# nixpkgs' `lib`, and optionally the header (`pkcs11t.h`) to read the constants from.
#
#   pkcs11 = import ./nix/pkcs11 { inherit lib; };   # the header flake.lock pins
#   options.obj = pkcs11.mkObjectOption { };   # checked when read
#   pkcs11.values.CKM_AES_GCM                  # 4183
#   pkcs11.uri.build { token.label = "main"; object = { label = "k"; class = "CKO_PRIVATE_KEY"; }; }
{
  lib,
  # pkcs11t.h of the OASIS PKCS#11 3.2 headers: by default the one the flake input pkcs11-oasis
  # pins (oasis.nix).
  header ? "${import ./oasis.nix}/published/3-02/pkcs11t.h",
}:
let
  inherit (lib) mkOption;

  parsedHeader = import ./header.nix { inherit lib header; };
  # The constants of each kind, in header order.
  names = {
    classes = parsedHeader.ofPrefix "CKO_";
    keyTypes = parsedHeader.ofPrefix "CKK_";
    attributes = parsedHeader.ofPrefix "CKA_";
    mechanisms = parsedHeader.ofPrefix "CKM_";
    certificateTypes = parsedHeader.ofPrefix "CKC_";
    returnValues = parsedHeader.ofPrefix "CKR_";
    userTypes = parsedHeader.ofPrefix "CKU_";
    hwFeatureTypes = parsedHeader.ofPrefix "CKH_";
    # CKP_ holds three kinds: profile IDs, PBKDF2 PRFs, and the parameter sets below.
    profiles = builtins.filter (n: !lib.hasPrefix "CKP_PKCS5" n && parameterSetFamily n == null) (
      parsedHeader.ofPrefix "CKP_"
    );
  };
  parameterSetFamily =
    n:
    if lib.hasPrefix "CKP_ML_DSA_" n then
      "mlDsa"
    else if lib.hasPrefix "CKP_ML_KEM_" n then
      "mlKem"
    else if lib.hasPrefix "CKP_SLH_DSA_" n then
      "slhDsa"
    else
      null;
  # CKA_PARAMETER_SET values by family.
  parameterSets = lib.groupBy parameterSetFamily (
    builtins.filter (n: parameterSetFamily n != null) (parsedHeader.ofPrefix "CKP_")
  );
  inherit (names) certificateTypes;
  keyTypes = import ./key-types.nix;
  curves = import ./curves.nix;
  attrTables = import ./attributes.nix;

  # ── Lookups ──────────────────────────────────────────────────────────────────────────

  canonicalKeyType = kt: keyTypes.${kt}.aliasOf or kt;
  keyTypeInfo = kt: keyTypes.${canonicalKeyType kt};
  keyClasses = attrTables.allowedMechanisms;
  isKeyClass = c: builtins.elem c keyClasses;
  # The classes with a CKA_KEY_TYPE: the keys, and domain parameters.
  typedClasses = keyClasses ++ [ "CKO_DOMAIN_PARAMETERS" ];

  # Every name a curve answers to: canonical, display, aliases, dotted OID.
  curveNamesOf =
    name: c:
    lib.unique (
      [
        name
        c.display
        c.oid
      ]
      ++ (c.aliases or [ ])
    );
  oidPattern = "[0-2](\\.(0|[1-9][0-9]*))+";
  isOid = s: builtins.isString s && builtins.match oidPattern s != null;
  # The canonical name of a curve written any accepted way, or null.
  canonicalCurve =
    written:
    lib.findFirst (name: builtins.elem written (curveNamesOf name curves.${name})) null (
      builtins.attrNames curves
    );
  curveFamilyKeyType = {
    weierstrass = "CKK_EC";
    edwards = "CKK_EC_EDWARDS";
    montgomery = "CKK_EC_MONTGOMERY";
  };

  hexBytes = "([0-9a-fA-F]{2})*";
  isHexBytes = s: builtins.match hexBytes s != null;

  showList = l: lib.concatMapStringsSep ", " toString l;

  # ── Type parameters (key-types.nix) ──────────────────────────────────────────────────

  param =
    type: description:
    mkOption {
      type = lib.types.nullOr type;
      default = null;
      inherit description;
    };
  oid = lib.types.strMatching oidPattern;
  paramOptions = {
    modulusBits = param lib.types.ints.positive "`CKA_MODULUS_BITS`: the size of an RSA modulus in bits.";
    publicExponent = param lib.types.ints.positive "`CKA_PUBLIC_EXPONENT` of an RSA key, as an integer.";
    primeBits = param lib.types.ints.positive "`CKA_PRIME_BITS`: the size of the prime p in bits (DSA, DH, X9.42 DH, KEA).";
    subprimeBits = param lib.types.ints.positive "`CKA_SUBPRIME_BITS`: the size of the subprime q in bits (DSA, X9.42 DH, KEA).";
    valueBits = param lib.types.ints.positive "`CKA_VALUE_BITS`: the size of a DH private value in bits.";
    valueLen = param lib.types.ints.unsigned "`CKA_VALUE_LEN`: the length of a secret key in bytes.";
    curve = param lib.types.str "`CKA_EC_PARAMS` by name (`secp256r1`, `P-256`, `edwards25519`, `X25519`, ...): the curve of an EC, Edwards or Montgomery key.";
    parameterSet = param (lib.types.either lib.types.str lib.types.int) "`CKA_PARAMETER_SET`: a `CKP_*` name for ML-DSA, ML-KEM and SLH-DSA, or the integer of an XMSS/XMSS^MT parameter set.";
    hssLevels = param (lib.types.ints.between 1 8) "`CKA_HSS_LEVELS`: the number of levels of an HSS key.";
    hssLmsType = param lib.types.ints.unsigned "`CKA_HSS_LMS_TYPE`: the LMS type of the top level.";
    hssLmotsType = param lib.types.ints.unsigned "`CKA_HSS_LMOTS_TYPE`: the LM-OTS type of the top level.";
    gostR3410Params = param oid "`CKA_GOSTR3410_PARAMS` as a dotted OID.";
    gostR3411Params = param oid "`CKA_GOSTR3411_PARAMS` as a dotted OID.";
    gost28147Params = param oid "`CKA_GOST28147_PARAMS` as a dotted OID.";
  };
  allParams = builtins.attrNames paramOptions;

  describeLen =
    c:
    if c ? fixed then
      "${toString c.fixed} bytes"
    else if c ? oneOf then
      "${lib.concatMapStringsSep ", " toString c.oneOf} bytes"
    else
      "${toString c.min}${if c ? max then "-${toString c.max}" else " or more"} bytes";
  lenFits =
    c: n:
    if c ? fixed then
      n == c.fixed
    else if c ? oneOf then
      builtins.elem n c.oneOf
    else
      n >= c.min && (!(c ? max) || n <= c.max);
in
rec {
  inherit
    names
    keyTypes
    curves
    parameterSets
    certificateTypes
    canonicalKeyType
    canonicalCurve
    isKeyClass
    isOid
    keyClasses
    ;
  # Every constant of the header with its numeric value (`values.CKK_EC == 3`), aliases
  # included; the names in header order; and an alias's target (`CKA_SUB_PRIME_BITS` ->
  # `CKA_SUBPRIME_BITS`).
  inherit (parsedHeader) values aliasOf;
  constants = parsedHeader.names;
  # The constants the header marks `/* Deprecated */` or `/* Historical */`.
  inherit (parsedHeader) deprecated historical;
  # The name of a value among one kind's names (`nameOf "keyTypes" 3 == "CKK_EC"`): the first in
  # header order among those the header marks neither deprecated nor historical (CKK_EC, not
  # CKK_ECDSA), never a name alias, else the first at all. Null for an unknown value.
  nameOf =
    kind: value:
    let
      candidates = builtins.filter (
        n: parsedHeader.values.${n} or null == value && !(parsedHeader.aliasOf ? ${n})
      ) names.${kind};
      current = builtins.filter (
        n: !builtins.elem n parsedHeader.deprecated && !builtins.elem n parsedHeader.historical
      ) candidates;
    in
    if current != [ ] then
      builtins.head current
    else if candidates != [ ] then
      builtins.head candidates
    else
      null;
  # A formal name as one lowercase word, for a tool's own spelling (`shortName "CKK_GENERIC_SECRET"
  # == "generic_secret"`, `"CKA_SIGN"` is `"sign"`): the `CK?_` prefix goes, and the rest is
  # lowercased. Different kinds can give one word (`CKA_ID`, `CKK_ID`), so a short name is
  # unambiguous only within one kind.
  shortName =
    name:
    let
      m = builtins.match "CK[A-Z]_([A-Z0-9_]+)" name;
    in
    if m == null then
      throw "pkcs11.shortName: '${name}' is no PKCS#11 formal name"
    else
      lib.toLower (builtins.head m);
  # The formal name of a short one among one kind's names (`fromShortName "keyTypes" "generic_secret"
  # == "CKK_GENERIC_SECRET"`): the first in header order, as `nameOf` does. It throws for no match.
  fromShortName =
    kind: short:
    let
      matching = builtins.filter (n: shortName n == short) names.${kind};
    in
    if matching == [ ] then
      throw "pkcs11.fromShortName: no ${kind} name is '${short}'"
    else
      builtins.head matching;
  # The attributes whose values are templates or arrays (CKF_ARRAY_ATTRIBUTE).
  arrayAttributes = builtins.filter (
    a: builtins.bitAnd (parsedHeader.values.${a} or 0) parsedHeader.values.CKF_ARRAY_ATTRIBUTE != 0
  ) names.attributes;
  # RFC 7512 URIs (uri.nix).
  uri = import ./uri.nix { inherit lib; };

  /**
    uriOf { token, object, modulePath ? false, pinSource ? false } -> "pkcs11:..."

    The URI of an object (`types.object`'s shape: `class`, `locator`) on a token
    (`types.token`'s: `tokenLabel`, `tokenSerial`, `tokenManufacturer`, `tokenModel`,
    `slotId`). `modulePath = true` adds the token's `module`; `pinSource = true` adds its
    `pinEnv` as `env:` (a pkcs11-provider extension) or else its `pinFile` as `file:`, as cakeys
    does. The module and the PIN file must be no `$NAME` reference, which only a run can
    resolve. A PIN value never
    comes from here: the configuration holds none.
  */
  uriOf =
    {
      token,
      object,
      modulePath ? false,
      pinSource ? false,
    }:
    let
      get = set: n: set.${n} or null;
      unresolved = s: lib.hasPrefix "$" s;
      need =
        what: v:
        if v == null then
          throw "pkcs11.uriOf: the token has no ${what}"
        else if unresolved v then
          throw "pkcs11.uriOf: ${what} ${v} is resolved only at run time"
        else
          v;
      literalLocator =
        field:
        let
          v = (get object "locator").${field} or null;
        in
        if builtins.isAttrs v then
          throw "pkcs11.uriOf: locator.${field} is read from a file and resolved only at run time"
        else
          v;
    in
    uri.build {
      slot.id = get token "slotId";
      token = {
        label = get token "tokenLabel";
        serial = get token "tokenSerial";
        manufacturer = get token "tokenManufacturer";
        model = get token "tokenModel";
      };
      object = {
        label = literalLocator "CKA_LABEL";
        id = literalLocator "CKA_ID";
        class = get object "class";
      };
      query = {
        modulePath = if modulePath then need "module" (get token "module") else null;
        pinSource =
          if !pinSource then
            null
          else if get token "pinEnv" != null then
            "env:${token.pinEnv}"
          else if get token "pinFile" != null then
            "file:${need "pinFile" token.pinFile}"
          else
            throw "pkcs11.uriOf: the token has no pinFile or pinEnv";
      };
    };
  # Boolean attributes by class (attributes.nix).
  booleanAttributes = attrTables.boolean;

  # The key types that are not aliases.
  canonicalKeyTypes = builtins.filter (kt: !(keyTypes.${kt} ? aliasOf)) names.keyTypes;

  # ── Option types ─────────────────────────────────────────────────────────────────────

  types = {
    objectClass = lib.types.enum names.classes;
    keyType = lib.types.enum names.keyTypes;
    certificateType = lib.types.enum certificateTypes;
    # The hex of whole bytes (a CKA_ID); empty is the ID of a real object.
    hex = lib.types.strMatching hexBytes;
    # `CKA_*` policy attributes: booleans, and CKA_ALLOWED_MECHANISMS as a list of CKM_* names.
    # Names and their fit to the class are checkAttributes'.
    attributes = lib.types.attrsOf (lib.types.either lib.types.bool (lib.types.listOf lib.types.str));
    # An object as a token holds it, and a token with its objects (objectOnTokenOptions,
    # tokenType below). Neither checks across fields: mkObjectOption and mkTokenOption do.
    object = objectType;
    token = tokenType;
    valueInFile = lib.types.submodule {
      options.file = mkOption {
        type = lib.types.either lib.types.path lib.types.str;
        apply = x: "${x}";
        description = "The file that holds the value; one trailing newline is dropped.";
      };
    };
    locator = lib.types.submodule {
      options = locatorOptions { };
    };
    fileLocator = lib.types.submodule {
      options = locatorOptions { allowFile = true; };
    };
  };

  locatorOptions =
    {
      allowFile ? false,
    }:
    let
      field = t: if allowFile then lib.types.either t types.valueInFile else t;
    in
    {
      CKA_LABEL = mkOption {
        type = lib.types.nullOr (field lib.types.str);
        default = null;
        description = "The object's `CKA_LABEL`.";
      };
      CKA_ID = mkOption {
        type = lib.types.nullOr (field (lib.types.strMatching hexBytes));
        default = null;
        description = "The object's `CKA_ID`, as hex.";
      };
    };

  # ── Option sets to build submodules from ─────────────────────────────────────────────

  /**
    objectOptions { classes ?, keyTypes ?, params ?, certificateTypes ? } -> options

    The options of an object type: `class`, `keyType`, `certificateType` and the type parameters
    in `params` (all of key-types.nix's by default), each null when unset. A layer narrows the
    classes, key types and parameters it supports; checkObject says which combinations fit.
  */
  objectOptions =
    {
      classes ? names.classes,
      keyTypes ? names.keyTypes,
      params ? allParams,
      certificateTypes ? names.certificateTypes,
    }:
    {
      class = mkOption {
        type = lib.types.enum classes;
        description = "The object class (`CKO_*`).";
      };
      keyType = mkOption {
        type = lib.types.nullOr (lib.types.enum keyTypes);
        default = null;
        description = "The key type (`CKK_*`), for keys and domain parameters only.";
      };
      certificateType = mkOption {
        type = lib.types.nullOr (lib.types.enum certificateTypes);
        default = null;
        description = "The certificate type (`CKC_*`), for certificates only.";
      };
    }
    // lib.genAttrs params (p: paramOptions.${p});

  /**
    tokenOptions { fields ? all } -> options

    How a token is reached: its module and the CK_TOKEN_INFO fields that select it, and where its
    user PIN comes from. Paths are strings, never Nix paths, so nothing is copied to the store (a
    PIN must not be there) and `$NAME` references pass through.
  */
  tokenOptions =
    {
      fields ? null,
    }:
    let
      opt =
        type: description:
        mkOption {
          type = lib.types.nullOr type;
          default = null;
          inherit description;
        };
      all = {
        module = opt lib.types.str "The PKCS#11 module to load: a path or a file name for the dynamic loader.";
        tokenLabel = mkOption {
          type = lib.types.str;
          description = "`CK_TOKEN_INFO.label`: selects the module's token.";
        };
        tokenSerial = opt lib.types.str "`CK_TOKEN_INFO.serialNumber`: tells tokens with one label apart.";
        tokenManufacturer = opt lib.types.str "`CK_TOKEN_INFO.manufacturerID`.";
        tokenModel = opt lib.types.str "`CK_TOKEN_INFO.model`.";
        slotId = opt lib.types.ints.unsigned "The `CK_SLOT_ID` of the token's slot.";
        pinFile = opt lib.types.str "A file holding the user PIN.";
        pinEnv = opt lib.types.str "An environment variable holding the user PIN.";
      };
    in
    if fields == null then all else lib.getAttrs fields all;

  # ── Composed: an object on a token, and a token with its objects ─────────────────────

  objectOnTokenOptions =
    {
      classes ? names.classes,
      keyTypes ? names.keyTypes,
      params ? allParams,
      certificateTypes ? names.certificateTypes,
      allowFileLocator ? false,
    }:
    objectOptions {
      inherit
        classes
        keyTypes
        params
        certificateTypes
        ;
    }
    // {
      locator = mkOption {
        type = lib.types.nullOr (if allowFileLocator then types.fileLocator else types.locator);
        default = null;
        description = "Where the object is on its token: `CKA_LABEL`, `CKA_ID` (hex) or both.";
      };
      attributes = mkOption {
        type = lib.types.nullOr types.attributes;
        default = null;
        description = "Policy attributes: booleans by `CKA_*` name, and `CKA_ALLOWED_MECHANISMS`.";
      };
    };
  objectType = lib.types.submodule { options = objectOnTokenOptions { }; };
  tokenType = lib.types.submodule {
    options = tokenOptions { } // {
      objects = mkOption {
        type = lib.types.attrsOf objectType;
        default = { };
        description = "The token's objects, by a name of the configuration's own.";
      };
    };
  };

  /**
    mkObjectOption / mkTokenOption { description ? "", ... } -> option

    An option of `types.object` or `types.token` whose value is checked when it is read: an
    inconsistent one throws, listing every error (checkObject, checkToken). Other mkOption
    arguments pass through.
  */
  mkObjectOption =
    args: mkOption ({ type = objectType; } // args // { apply = checked "object" checkObject; });
  mkTokenOption =
    args: mkOption ({ type = tokenType; } // args // { apply = checked "token" checkToken; });

  # The value, or a throw listing `check value`'s errors under `what`.
  checked =
    what: check: value:
    let
      errors = check (render value);
    in
    if errors == [ ] then
      value
    else
      throw "${what}:\n${lib.concatMapStringsSep "\n" (e: "  - ${e}") errors}";

  # ── Checks: what the option types cannot say alone ───────────────────────────────────

  /**
    checkToken token -> [ string ]

    The inconsistencies of a token (`types.token`): CK_TOKEN_INFO fields longer than their fixed
    size (label, manufacturerID 32 bytes; model, serialNumber 16), and each object's checkObject,
    checkLocator and checkAttributes errors under `objects.<name>`.
  */
  checkToken =
    token:
    let
      tooLong =
        field: size:
        let
          v = token.${field} or null;
        in
        lib.optional (
          v != null && builtins.stringLength v > size
        ) "${field} is longer than CK_TOKEN_INFO's ${toString size} bytes";
    in
    tooLong "tokenLabel" 32
    ++ tooLong "tokenManufacturer" 32
    ++ tooLong "tokenModel" 16
    ++ tooLong "tokenSerial" 16
    ++ lib.concatLists (
      lib.mapAttrsToList (
        name: o:
        map (e: "objects.${name}: ${e}") (
          checkObject o
          ++ lib.optionals ((o.locator or null) != null) (checkLocator o.locator)
          ++ lib.optionals ((o.attributes or null) != null && builtins.elem (o.class or null) names.classes) (
            checkAttributes { inherit (o) class; } o.attributes
          )
        )
      ) (token.objects or { })
    );

  /**
    checkObject obj -> [ string ]

    The inconsistencies of an object type (as objectOptions builds it, or plain data with absent
    fields): a key class without a key type, a key type of another class, a parameter the key
    type does not take, a curve of another family, a parameter set or a length the key type does
    not have.
  */
  checkObject =
    obj:
    let
      get = n: obj.${n} or null;
      class = get "class";
      kt = get "keyType";
      info = keyTypeInfo kt;
      certType = get "certificateType";
      setParams = builtins.filter (p: get p != null) allParams;
      curve = get "curve";
      canonical = canonicalCurve curve;
      ps = get "parameterSet";
      len = get "valueLen";
      # A domain parameter object takes its key type's domain parameters, not its key's.
      params = if class == "CKO_DOMAIN_PARAMETERS" then info.domainParams or [ ] else info.params;
      checkParams = params != null;
    in
    lib.optional (builtins.elem class typedClasses && kt == null) "a ${class} needs a keyType"
    ++ lib.optional (
      !builtins.elem class typedClasses && kt != null
    ) "keyType applies to ${showList typedClasses} only"
    ++ lib.optional (
      kt != null && !builtins.elem class info.classes
    ) "${kt} is no ${class}: it is a ${showList info.classes}"
    ++ lib.optional (
      class == "CKO_CERTIFICATE" && certType == null
    ) "a certificate needs a certificateType"
    ++ lib.optional (
      class != "CKO_CERTIFICATE" && certType != null
    ) "certificateType applies to certificates only"
    ++ (
      if kt == null then
        map (p: "${p} applies to objects with a keyType only") setParams
      else if !checkParams then
        [ ]
      else
        map (
          p:
          "${p} does not apply to ${kt}${lib.optionalString (params != [ ]) " (it takes ${showList params})"}"
        ) (builtins.filter (p: !builtins.elem p params) setParams)
    )
    ++ lib.optionals (kt != null && checkParams && curve != null && builtins.elem "curve" params) (
      if canonical == null then
        # A curve the table does not name is written as its dotted OID, and its family is unchecked.
        lib.optional (!isOid curve)
          "curve ${builtins.toJSON curve} is not a known curve (${showList (builtins.attrNames curves)}); write another curve as its dotted OID"
      else
        lib.optional (curves.${canonical}.family != info.curveFamily)
          "curve ${curve} is a ${curves.${canonical}.family} curve, a ${
            curveFamilyKeyType.${curves.${canonical}.family}
          } key's, not ${kt}'s"
    )
    ++ lib.optionals (kt != null && checkParams && ps != null && builtins.elem "parameterSet" params) (
      if info.parameterSets == "integer" then
        lib.optional (!builtins.isInt ps) "${kt}'s parameterSet is an integer"
      else
        lib.optional (!builtins.elem ps parameterSets.${info.parameterSets})
          "parameterSet ${builtins.toJSON ps} is not one of ${kt}'s (${
            showList parameterSets.${info.parameterSets}
          })"
    )
    ++ lib.optionals (kt != null && checkParams && len != null && builtins.elem "valueLen" params) (
      let
        c = info.valueLen or { min = 1; };
      in
      lib.optional (!lenFits c len) "valueLen ${toString len} does not fit ${kt} (${describeLen c})"
    );

  /**
    checkAttributes { class, allowed ? booleanAttributes.<class> } attrs -> [ string ]

    The inconsistencies of a set of policy attributes for an object of `class`: an attribute the
    class does not have (or that `allowed` leaves out), a boolean attribute with a list, and
    CKA_ALLOWED_MECHANISMS on a class without it or naming an unknown mechanism.
  */
  checkAttributes =
    {
      class,
      allowed ? attrTables.boolean.${class} or [ ],
    }:
    attrs:
    lib.concatLists (
      lib.mapAttrsToList (
        name: value:
        if name == "CKA_ALLOWED_MECHANISMS" then
          if !builtins.elem class keyClasses then
            [ "CKA_ALLOWED_MECHANISMS applies to keys only" ]
          else if !builtins.isList value then
            [ "CKA_ALLOWED_MECHANISMS is a list of CKM_* names" ]
          else
            map (m: "CKA_ALLOWED_MECHANISMS: ${builtins.toJSON m} is no PKCS#11 mechanism") (
              builtins.filter (m: !builtins.elem m names.mechanisms) value
            )
        else if !builtins.elem name names.attributes then
          [ "${name} is no PKCS#11 attribute" ]
        else if !builtins.elem name allowed then
          [ "${name} is no boolean attribute a ${class} may declare" ]
        else
          lib.optional (!builtins.isBool value) "${name} is a boolean"
      ) attrs
    );

  # A locator names CKA_LABEL, CKA_ID or both.
  checkLocator =
    l:
    lib.optional (
      (l.CKA_LABEL or null) == null && (l.CKA_ID or null) == null
    ) "a locator needs CKA_LABEL and/or CKA_ID";

  inherit isHexBytes;

  # ── Serialization ────────────────────────────────────────────────────────────────────

  /**
    render value -> value

    An evaluated option tree as plain data for a format (pkgs.formats.toml, builtins.toJSON):
    attributes that are null, and the module system's `_module`, removed at every depth. Options
    whose default is null therefore drop out unless set, so data read with fromTOML renders back
    to itself.
  */
  render =
    v:
    if builtins.isAttrs v && !lib.isDerivation v then
      builtins.mapAttrs (_: render) (lib.filterAttrs (n: x: x != null && n != "_module") v)
    else if builtins.isList v then
      map render v
    else
      v;
}
