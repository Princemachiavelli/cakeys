#!/usr/bin/env bash
# Regenerate the OP-TEE PKCS#11 TA's module profile, profiles/modules/optee-pkcs11/4.7.toml
# (docs/PLAN.md B3): `packages.aarch64-linux.optee-profile` (nix/optee-profile.nix) boots TF-A,
# OP-TEE and Linux in QEMU and runs `caprobe regenerate` on the TA's token, and this script copies
# its result beside the committed file as <file>.new, or over it with CAKEYS_ACCEPT=1, as
# scripts/regen-profiles.sh does, and writes the provenance record (scripts/provenance.sh).
#
#   scripts/regen-optee-profile.sh [nix build flags...]
#
# Separate from scripts/regen-profiles.sh, as the cloud scripts are: the guest is TCG on every
# host (secure=on), so a run takes hours, and on an x86_64 host it goes to an aarch64-linux
# builder. The build is a derivation, so a second run with the same inputs is the cache's; pass
# --rebuild to probe again.
set -euo pipefail

repo=$(realpath "$(dirname "$(realpath "$0")")/..")
name=optee-pkcs11/4.7
file=profiles/modules/$name.toml
out=$(nix build --no-link --print-out-paths "$repo#packages.aarch64-linux.optee-profile" "$@")
rc=$(cat "$out/rc")
mkdir -p "$(dirname "$repo/$file")"

if [ -e "$repo/$file" ] && ! cmp -s "$out/$(basename "$file")" "$repo/$file" && [ -z "${CAKEYS_ACCEPT:-}" ]; then
  dest=$file.new
else
  dest=$file
fi
install -m 0644 "$out/$(basename "$file")" "$repo/$dest"
echo "$dest written (caprobe exit $rc)"

[ "$dest" = "$file" ] || export PROVENANCE_FROM=$repo/$dest
module=$(sed -n 's/^ *Library *\(.*\)$/\1/p' "$out/info" | head -n1)
bash "$repo/scripts/provenance.sh" "$file" \
  "OP-TEE 4.7.0 PKCS#11 TA (nixpkgs' opteeQemuAarch64, CFG_PKCS11_TA_HEAP_SIZE=1048576), token kmtest on slot 0, through libckteec ($module), QEMU virt secure=on cortex-a57 (TCG)" \
  "scripts/regen-optee-profile.sh: caprobe regenerate $name --token optee --accept in nix/optee-profile.nix's guest, probe = { scratch = true }"
[ "$rc" = 0 ] || exit "$rc"
