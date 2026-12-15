#!/usr/bin/env bash
# Write the provenance record of an artifact that a run on hardware or in a cloud produced and no
# build re-derives (docs/CAPROBE.md, "Provenance"): <artifact>.provenance.json, an in-toto
# Statement whose subject is the artifact and whose predicate names the command, the commit, the
# date, the tools and the device.
#
#   scripts/provenance.sh <artifact> <device> <command>...
#
# <artifact> is the committed path, relative to the repository (profiles/modules/ykcs11/2.7.toml).
# The digest is of that file, or of PROVENANCE_FROM when the run wrote elsewhere (<artifact>.new).
# The tool versions are the checkout's: the Cargo workspace version of PROVENANCE_TOOL (caprobe by
# default; cakeys for a lock), the cryptoki that Cargo.lock pins, and the patches
# nix/package-common.nix applies to it. The commit is HEAD, with -dirty when the tracked files
# differ from it.
set -euo pipefail

[ $# -ge 3 ] || {
  echo "usage: $0 <artifact> <device> <command>..." >&2
  exit 2
}
repo=$(realpath "$(dirname "$(realpath "$0")")/..")
artifact=$1 device=$2
shift 2
digest=$(sha256sum "${PROVENANCE_FROM:-$repo/$artifact}" | cut -d' ' -f1)
commit=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" diff --quiet HEAD || commit=$commit-dirty
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml")
cryptoki=$(sed -n '/^name = "cryptoki"$/{n;s/^version = "\(.*\)"$/\1/p;}' "$repo/Cargo.lock")
rev=$(sed -n '/^name = "cryptoki"$/{n;n;s/^source = "git+.*#\([0-9a-f]\{7\}\).*/\1/p;}' "$repo/Cargo.lock")
patches=$(nix eval --json "$repo#cakeys.patchedCryptoki.patches" | jq -r '.[] | sub("^.*/[0-9a-z]{32}-"; "")')

jq -n --arg name "$artifact" --arg digest "$digest" --arg command "$*" --arg commit "$commit" \
  --arg date "$(date -u +%F)" --arg tool "${PROVENANCE_TOOL:-caprobe}" --arg version "$version" \
  --arg cryptoki "$cryptoki${rev:+ (rust-cryptoki $rev)}" --arg patches "$patches" --arg device "$device" '{
    _type: "https://in-toto.io/Statement/v1",
    subject: [{name: $name, digest: {sha256: $digest}}],
    predicateType: "https://github.com/Princemachiavelli/cakeys/blob/main/docs/CAPROBE.md#provenance",
    predicate: {
      command: $command,
      commit: $commit,
      date: $date,
      tool: {($tool): $version, cryptoki: $cryptoki, "cryptoki-patches": ($patches | split("\n"))},
      device: $device
    }
  }' >"$repo/$artifact.provenance.json"
echo "wrote $artifact.provenance.json"
