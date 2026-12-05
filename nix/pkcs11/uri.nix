# RFC 7512 PKCS#11 URIs. `build` makes one as a Nix string from values known while Nix evaluates;
# `buildFile` makes one as a file in a build, for an id that only a build knows (no IFD). The
# encoding is cakeys' own (crates/pkcs11/src/token/uri.rs),
# byte for byte:
#
#   - a path attribute's value keeps the unreserved characters (A-Z a-z 0-9 - . _ ~) and escapes
#     every other byte as %XX, `/` too (RFC 7512 leaves it out of pk11-pchar);
#   - `id` escapes every byte;
#   - a query attribute's value also keeps `/` and `:`, so a path or `file:` stays readable;
#   - the path attributes come in one fixed order, token before serial before object before id
#     before type, and the query attributes module-name, module-path, pin-source, pin-value.
#
# Text is handled as bytes: a label in UTF-8 escapes each of its bytes. Takes nixpkgs' `lib`.
{ lib }:
let
  # ── Bytes ────────────────────────────────────────────────────────────────────────────
  # Nix has no byte type, so each one-byte string is made by cutting a character that JSON
  # decodes to UTF-8, and a table maps it to its value. 0x00 cannot be in a Nix string; 0xC0,
  # 0xC1 and 0xF5-0xFF never occur in UTF-8.

  hex2 = n: lib.fixedWidthString 2 "0" (lib.toHexString n);
  hex4 = n: lib.fixedWidthString 4 "0" (lib.toLower (lib.toHexString n));
  # The UTF-8 of one code point.
  utf8 =
    cp:
    let
      v = cp - 65536;
    in
    builtins.fromJSON (
      if cp < 65536 then
        ''"\u${hex4 cp}"''
      else
        ''"\u${hex4 (55296 + v / 1024)}\u${hex4 (56320 + lib.mod v 1024)}"''
    );
  byteAt = cp: i: builtins.substring i 1 (utf8 cp);
  byteTable =
    map (b: {
      inherit b;
      c = byteAt b 0;
    }) (lib.range 1 127)
    # 0x80-0xBF: the second byte of U+0080-U+00BF.
    ++ map (b: {
      inherit b;
      c = byteAt b 1;
    }) (lib.range 128 191)
    # 0xC2-0xDF: the lead byte of a two-byte character.
    ++ map (b: {
      inherit b;
      c = byteAt ((b - 192) * 64) 0;
    }) (lib.range 194 223)
    # 0xE0-0xEF: three bytes (E0 starts at U+0800).
    ++ map (b: {
      inherit b;
      c = byteAt ((b - 224) * 4096 + (if b == 224 then 2048 else 0)) 0;
    }) (lib.range 224 239)
    # 0xF0-0xF4: four bytes (F0 starts at U+10000).
    ++ map (b: {
      inherit b;
      c = byteAt ((b - 240) * 262144 + (if b == 240 then 65536 else 0)) 0;
    }) (lib.range 240 244);
  valueOfByte = lib.listToAttrs (map (x: lib.nameValuePair x.c x.b) byteTable);
  byteOfHex = lib.listToAttrs (map (x: lib.nameValuePair (hex2 x.b) x.c) byteTable);

  unreserved = c: builtins.match "[A-Za-z0-9._~-]" c != null;
  escapeWith =
    keep: s:
    lib.concatMapStrings (
      c:
      if keep c then
        c
      else
        "%${hex2 (valueOfByte.${c} or (throw "pkcs11.uri: a byte outside UTF-8 in ${builtins.toJSON s}"))}"
    ) (lib.stringToCharacters s);

  hexBytes = s: builtins.match "([0-9a-fA-F]{2})*" s != null;

  types = {
    CKO_PRIVATE_KEY = "private";
    CKO_PUBLIC_KEY = "public";
    CKO_SECRET_KEY = "secret-key";
    CKO_CERTIFICATE = "cert";
    CKO_DATA = "data";
  };
in
rec {
  /**
    escapePath / escapeQuery / escapeId

    A path attribute's value (unreserved kept), a query attribute's value (unreserved, `/` and
    `:` kept), and a CKA_ID given as hex (every byte escaped: "0e" -> "%0E").
  */
  escapePath = escapeWith unreserved;
  escapeQuery = escapeWith (c: unreserved c || c == "/" || c == ":");
  escapeId =
    hex:
    if !hexBytes hex then
      throw "pkcs11.uri: id ${builtins.toJSON hex} is not the hex of whole bytes"
    else
      lib.concatMapStrings (i: "%${lib.toUpper (builtins.substring (2 * i) 2 hex)}") (
        lib.range 0 (builtins.stringLength hex / 2 - 1)
      );

  /**
    unescape text -> text

    The bytes that %XX escapes stand for, for reading an attribute back out of a URI.
  */
  unescape =
    s:
    let
      parts = lib.splitString "%" s;
    in
    builtins.head parts
    + lib.concatMapStrings (
      p:
      let
        h = lib.toUpper (builtins.substring 0 2 p);
      in
      (byteOfHex.${h} or (throw "pkcs11.uri: %${h} in ${builtins.toJSON s} is no byte of UTF-8"))
      + builtins.substring 2 (-1) p
    ) (builtins.tail parts);

  # The RFC 7512 `type` of each object class that has one.
  typeOfClass = types;

  /**
    build { library ?, slot ?, token ?, object ?, query ? } -> "pkcs11:..."

      library = { manufacturer ?, description ?, version ? };   library-*
      slot    = { manufacturer ?, description ?, id ? };        slot-* (id: an integer)
      token   = { label ?, manufacturer ?, model ?, serial ? }; token, manufacturer, model, serial
      object  = { label ?, id ?, class ? | type ? };            object, id (hex), type
      query   = { moduleName ?, modulePath ?, pinSource ?, pinValue ? }

    Null and absent attributes are left out. `class` (CKO_*) gives `type`; a class with no RFC
    7512 type throws. A PIN value is in whatever the string reaches (the store, a log): prefer
    `pinSource` ("file:/run/...", or pkcs11-provider's "env:VAR").

    Every value is read while Nix evaluates. A value may be a store path (`modulePath =
    "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so"`): the string then carries that dependency, and
    nothing is built to evaluate it. An id that only a build knows goes through `buildFile`.
  */
  build =
    args:
    if (args.object.idFile or null) != null then
      throw "pkcs11.uri.build: object.idFile is a build output; use uri.buildFile"
    else
      render args;

  /**
    buildFile runCommand { library ?, slot ?, token ?, object ?, query ? } -> derivation

    `build`'s URI, written by a build to the file the derivation's output is (no newline). It
    takes `build`'s arguments and one more, `object.idFile`: a file (a derivation's output, a
    path) holding the id as hex, which the build reads, so evaluation never needs its content
    (no IFD). A trailing newline is ignored; any other byte but hex digits fails the build.
    Everything else is escaped while Nix evaluates, as `build` does. A consumer reads the file
    in its own build or at run time (`$(cat ${uriFile})`), never with `builtins.readFile`, which
    would build it to evaluate.
  */
  buildFile =
    runCommand: args:
    let
      idFile = args.object.idFile or null;
    in
    runCommand "pkcs11-uri"
      {
        template = render args;
        idFile = if idFile == null then "" else idFile;
        inherit idMarker;
      }
      ''
        uri=$template
        if [ -n "$idFile" ]; then
          id=$(cat "$idFile")
          if ! [[ $id =~ ^([0-9a-fA-F]{2})*$ ]]; then
            echo "pkcs11.uri.buildFile: $idFile does not hold the hex of whole bytes" >&2
            exit 1
          fi
          escaped=$(printf '%s' "$id" | sed 's/../%&/g' | tr 'a-f' 'A-F')
          uri=''${uri/"$idMarker"/$escaped}
        fi
        printf '%s' "$uri" > "$out"
      '';

  # Where `buildFile`'s build puts the id. `@` is no character that either escaper keeps, so the
  # marker cannot be in the escaped text around it.
  idMarker = "@id@";

  # `build` and `buildFile`'s template: `object.idFile`, when set, leaves the marker as the id.
  render =
    {
      library ? { },
      slot ? { },
      token ? { },
      object ? { },
      query ? { },
    }:
    let
      get = set: n: set.${n} or null;
      idFile = get object "idFile";
      class = get object "class";
      type =
        if get object "type" != null then
          object.type
        else if class == null then
          null
        else
          types.${class}
            or (throw "pkcs11.uri: ${class} has no RFC 7512 type (${lib.concatStringsSep ", " (builtins.attrNames types)})");
      path = builtins.filter (p: p.value != null) [
        {
          key = "library-manufacturer";
          value = get library "manufacturer";
        }
        {
          key = "library-description";
          value = get library "description";
        }
        {
          key = "library-version";
          value = get library "version";
        }
        {
          key = "slot-manufacturer";
          value = get slot "manufacturer";
        }
        {
          key = "slot-description";
          value = get slot "description";
        }
        {
          key = "slot-id";
          value = if get slot "id" == null then null else toString slot.id;
        }
        {
          key = "token";
          value = get token "label";
        }
        {
          key = "manufacturer";
          value = get token "manufacturer";
        }
        {
          key = "model";
          value = get token "model";
        }
        {
          key = "serial";
          value = get token "serial";
        }
        {
          key = "object";
          value = get object "label";
        }
        {
          key = "id";
          value = if idFile != null then idMarker else get object "id";
          show = if idFile != null then lib.id else escapeId;
        }
        {
          key = "type";
          value = type;
        }
      ];
      queryAttrs = builtins.filter (p: p.value != null) [
        {
          key = "module-name";
          value = get query "moduleName";
        }
        {
          key = "module-path";
          value = get query "modulePath";
        }
        {
          key = "pin-source";
          value = get query "pinSource";
        }
        {
          key = "pin-value";
          value = get query "pinValue";
        }
      ];
      showPath = p: "${p.key}=${(p.show or escapePath) p.value}";
      showQuery = p: "${p.key}=${escapeQuery p.value}";
    in
    assert
      get object "id" == null
      || idFile == null
      || throw "pkcs11.uri: object.id and object.idFile are both set";
    "pkcs11:"
    + lib.concatMapStringsSep ";" showPath path
    + lib.optionalString (queryAttrs != [ ]) "?${lib.concatMapStringsSep "&" showQuery queryAttrs}";

  /**
    attribute uri name -> text or null

    One path attribute of a URI, unescaped (`attribute "pkcs11:token=a%20b;serial=1" "serial"`
    is "1"), or null when the URI has none.
  */
  attribute =
    uri: name:
    let
      path = builtins.head (lib.splitString "?" (lib.removePrefix "pkcs11:" uri));
      found = lib.findFirst (lib.hasPrefix "${name}=") null (lib.splitString ";" path);
    in
    if found == null then null else unescape (lib.removePrefix "${name}=" found);
}
