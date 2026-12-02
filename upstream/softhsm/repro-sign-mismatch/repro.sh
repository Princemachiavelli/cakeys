#!/usr/bin/env bash
# SoftHSM: C_SignInit with a P-256 private key and each signing mechanism the token lists, then
# C_Sign, one fresh process per attempt.
#
#   repro.sh [path/to/libsofthsm2.so] [repeats]
#
# Default module: nixpkgs' SoftHSM (2.7.0). Run inside
#   nix shell nixpkgs#softhsm nixpkgs#gcc nixpkgs#p11-kit.dev
# Prints one line per mechanism: the name, C_SignInit's return value, C_Sign's return value or
# the signal that ended the process, over every repeat.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
module=${1:-$(dirname "$(dirname "$(readlink -f "$(command -v softhsm2-util)")")")/lib/softhsm/libsofthsm2.so}
repeats=${2:-10}
header=$(pkg-config --variable=includedir p11-kit-1 2>/dev/null || true)
[[ -n $header ]] || header=$(nix build --no-link --print-out-paths nixpkgs#p11-kit.dev)/include
header=$header/p11-kit-1

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cc -O0 -g -Wall -I"$header" -o "$dir/sign_mismatch" "$here/sign_mismatch.c" -ldl

export SOFTHSM2_CONF=$dir/softhsm2.conf
mkdir "$dir/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' "$dir/tokens" >"$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label repro --pin 1234 --so-pin 5678 >/dev/null
"$dir/sign_mismatch" "$module" repro 1234 gen

name() { # CKM_ name of a mechanism number, from the header
  rg -o -i --no-filename "define (CKM_[A-Z0-9_]+) +\\((${1}|$(($1)))UL\\)" -r '$1' "$header/p11-kit/pkcs11.h" | head -1
}

echo "module: $module"
echo "repeats per mechanism: $repeats"
for mech in $("$dir/sign_mismatch" "$module" repro 1234 list); do
  declare -A seen=()
  for ((i = 0; i < repeats; i++)); do
    set +e
    out=$("$dir/sign_mismatch" "$module" repro 1234 one "$mech" 2>&1)
    status=$?
    set -e
    if ((status >= 128)); then
      out="${out%%$'\n'*} killed by signal $((status - 128)) ($(kill -l $((status - 128))))"
    elif ((status != 0)); then
      out="$out (exit $status)"
    fi
    out=${out//$'\n'/ }
    seen[$out]=$((${seen[$out]:-0} + 1))
  done
  for k in "${!seen[@]}"; do
    printf '%-28s %-8s %s  [%d/%d]\n' "$(name "$mech")" "$mech" "$k" "${seen[$k]}" "$repeats"
  done
  unset seen
done
