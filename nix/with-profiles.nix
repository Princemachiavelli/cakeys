# Bundle tool outputs and additional profile packages without recompiling the tools.
{
  runCommand,
  makeWrapper,
}:
{
  tools,
  profiles,
}:
runCommand "cakeys-with-profiles" { nativeBuildInputs = [ makeWrapper ]; } ''
  mkdir -p "$out/bin" "$out/share/cakeys/profiles"
  for tool in ${builtins.concatStringsSep " " (map toString tools)}; do
    for bin in "$tool"/bin/*; do
      [ -f "$bin" ] || continue
      name=''${bin##*/}
      [ ! -e "$out/bin/$name" ] || { echo "duplicate tool: $name" >&2; exit 1; }
      makeWrapper "$bin" "$out/bin/$name" --set CAKEYS_PROFILE_DIR "$out/share/cakeys/profiles"
    done
  done
  for package in ${builtins.concatStringsSep " " (map toString profiles)}; do
    dir="$package/share/cakeys/profiles"
    [ -d "$dir" ] || { echo "missing profiles: $dir" >&2; exit 1; }
    while IFS= read -r -d "" file; do
      relative=''${file#"$dir"/}
      target="$out/share/cakeys/profiles/$relative"
      [ ! -e "$target" ] || { echo "duplicate profile path: $relative" >&2; exit 1; }
      mkdir -p "''${target%/*}"
      ln -s "$file" "$target"
    done < <(find "$dir" -type f -name '*.toml' -print0)
  done
''
