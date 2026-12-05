# The constants of the OASIS PKCS#11 header (pkcs11t.h), parsed while Nix evaluates: every
# `#define CK<x>_<NAME> <value>` with its numeric value, so no list is written by hand. A value
# is a hex literal (`0x00000003UL`), another constant's name (an alias), or
# `(CKF_ARRAY_ATTRIBUTE|0x…)`. A trailing comment whose first word is Deprecated or Historical marks
# the constant ("Depricated" counted too). A constant defined twice keeps its first definition.
# A `CK<x>_` define in no such form throws, naming it.
# Takes nixpkgs' `lib` and the header's path.
{ lib, header }:
let
  lines = lib.splitString "\n" (builtins.readFile header);

  # Every `#define CK<x>_…` line, indented or not.
  defineLines = builtins.filter (
    l: builtins.match "[ \t]*#[ \t]*define[ \t]+CK[A-Z]_.*" l != null
  ) lines;
  # name, value text, and the first word of a trailing comment (null without one).
  parse =
    l:
    let
      m = builtins.match "[ \t]*#[ \t]*define[ \t]+(CK[A-Z]_[A-Za-z0-9_]+)[ \t]+([^/ \t]|[^/ \t][^/]*[^/ \t])[ \t]*(/\\*(.*)\\*/)?[ \t]*" l;
      word =
        if m == null || builtins.elemAt m 3 == null then
          null
        else
          builtins.match "[ \t]*([A-Za-z]+).*" (builtins.elemAt m 3);
    in
    if m == null then
      null
    else
      {
        name = builtins.elemAt m 0;
        text = builtins.elemAt m 1;
        note = if word == null then null else builtins.head word;
      };
  parsedLines = map (l: {
    inherit l;
    d = parse l;
  }) defineLines;
  parsed = map (p: p.d) (builtins.filter (p: p.d != null) parsedLines);

  # The first definition of each name (listToAttrs keeps a name's first), in header order.
  numbered = lib.imap0 (i: d: d // { inherit i; }) parsed;
  byName = lib.listToAttrs (map (d: lib.nameValuePair d.name d) numbered);
  defs = builtins.filter (d: byName.${d.name}.i == d.i) numbered;

  hexValue =
    t:
    let
      m = builtins.match "0[xX]([0-9A-Fa-f]+)[uUlL]*" t;
      dec = builtins.match "([0-9]+)[uUlL]*" t;
    in
    if m != null then
      lib.fromHexString (builtins.head m)
    else if dec != null then
      lib.toInt (builtins.head dec)
    else
      null;

  # The value of a definition's text: hex, (A|hex), or another name.
  valueOf =
    t:
    let
      hex = hexValue t;
      orForm = builtins.match "\\((CK[A-Z]_[A-Za-z0-9_]+)\\|(0[xX][0-9A-Fa-f]+[uUlL]*)\\)" t;
    in
    if hex != null then
      hex
    else if orForm != null then
      builtins.bitOr raw.${builtins.elemAt orForm 0} (hexValue (builtins.elemAt orForm 1))
    else if byName ? ${t} then
      raw.${t}
    else
      null;

  # Every definition's value (null where the text is not one of the three forms); an alias reads
  # its target here, so the keys never depend on the values.
  raw = lib.listToAttrs (map (d: lib.nameValuePair d.name (valueOf d.text)) defs);
  values = lib.filterAttrs (_: v: v != null) raw;

  # The names of one prefix, in header order.
  ofPrefix = prefix: map (d: d.name) (builtins.filter (d: lib.hasPrefix prefix d.name) defs);
  aliasOf = lib.listToAttrs (
    map (d: lib.nameValuePair d.name d.text) (builtins.filter (d: byName ? ${d.text}) defs)
  );

  # The defines read wrongly: a line not in the form, or a value that is none of the three.
  unread =
    map (p: p.l) (builtins.filter (p: p.d == null) parsedLines)
    ++ map (d: "${d.name} ${d.text}") (builtins.filter (d: raw.${d.name} == null) defs);
in
assert
  unread == [ ]
  || throw "pkcs11 header.nix: ${toString header}: defines it cannot read:\n  ${lib.concatStringsSep "\n  " unread}";
{
  inherit values aliasOf;
  # Every constant, in header order.
  names = map (d: d.name) defs;
  inherit ofPrefix;
  # 3.2 spells it "Depricated" once (CKM_DSA_PROBABLISTIC_PARAMETER_GEN).
  deprecated = map (d: d.name) (
    builtins.filter (d: d.note == "Deprecated" || d.note == "Depricated") defs
  );
  historical = map (d: d.name) (builtins.filter (d: d.note == "Historical") defs);
}
