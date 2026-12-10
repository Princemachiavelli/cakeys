# keys.toml and keys.lock as evaluation reads them (lib.cakeys.mkKeys, keysToml.uri, opensslConf): data
# (an attribute set), or a file that exists before any build (a path literal, a source in the
# store). A file a build writes is refused: reading it would be import-from-derivation, which
# cakeys never does. A config written in Nix is passed as its data (keysToml.eval's `value`).
{ lib }:
rec {
  /**
    fromBuild x -> bool

    Whether `x` names a file a build writes: a derivation, or a string whose context holds a
    derivation's output. A path literal, `"${./keys.toml}"` and `builtins.toFile` text are
    sources, which evaluation reads without building anything.
  */
  fromBuild =
    x:
    lib.isDerivation x
    || builtins.any (c: c ? outputs || c ? allOutputs) (
      builtins.attrValues (builtins.getContext (toString x))
    );

  /**
    isData x -> bool

    Whether `x` is keys.toml or keys.lock data rather than a file: an attribute set that is no
    path-like value (no `outPath`).
  */
  isData = x: builtins.isAttrs x && !(x ? outPath);

  /**
    file who x -> x

    `x`, a file evaluation may read; throws, naming `who`, on a file a build writes.
  */
  file =
    who: x:
    if fromBuild x then
      throw "${who}: ${toString x} is written by a build, and reading it while Nix evaluates would be import-from-derivation; pass the data instead (keysToml.eval's `value`)"
    else
      x;

  /**
    read who x -> attrs

    The data of `x`: `x` itself when it is data, else the file read with lib.importTOML, which
    `file` checks first.
  */
  read = who: x: if isData x then x else lib.importTOML (file who x);
}
