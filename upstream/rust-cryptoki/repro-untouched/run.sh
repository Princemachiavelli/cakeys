#!/usr/bin/env bash
# cryptoki get_attributes: untouched CKR_ATTRIBUTE_TYPE_INVALID entries read as zero.
#
#   run.sh [libp11_fault.so]
#
# Run inside: nix shell nixpkgs#softhsm nixpkgs#gcc nixpkgs#p11-kit.dev nixpkgs#cargo nixpkgs#rustc
# For each cryptoki revision (cakeys' pin 2e4ff5d, and main), runs the probe on one SoftHSM 2.7.0
# token three ways:
#   1. SoftHSM directly (the truth);
#   2. through untouched.c with CKA_MODIFIABLE, CKA_COPYABLE, CKA_DESTROYABLE,
#      CKA_KEY_GEN_MECHANISM and CKA_WRAP_WITH_TRUSTED treated as unknown and left untouched
#      (the module defect);
#   3. through p11-fault with `drop = true` on the same attributes, when its path is given
#      (the spec-conforming answer: ulValueLen = CK_UNAVAILABLE_INFORMATION).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
fault=${1:-}
softhsm=$(dirname "$(dirname "$(readlink -f "$(command -v softhsm2-util)")")")/lib/softhsm/libsofthsm2.so
header=$(nix build --no-link --print-out-paths nixpkgs#p11-kit.dev)/include/p11-kit-1
# cryptoki-0.12.1 (latest release), cakeys' pin (an older main commit), main on 2026-12-02.
read -r -a revs <<<"${REVS:-ae5285f13458f16aa1b83491bd4db00cf332820c 2e4ff5d717f46f90785496949c08599b589b8e32 065d17d458eb7111703d201bb47ce544d714d4ef}"
types=CKA_MODIFIABLE,CKA_COPYABLE,CKA_DESTROYABLE,CKA_KEY_GEN_MECHANISM,CKA_WRAP_WITH_TRUSTED
numbers=0x170,0x171,0x172,0x166,0x210

work=${WORK:-$(mktemp -d)}
cc -shared -fPIC -O1 -Wall -I"$header" -o "$work/libuntouched.so" "$here/untouched.c" -ldl

export SOFTHSM2_CONF=$work/softhsm2.conf
rm -rf "$work/tokens"
mkdir "$work/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' "$work/tokens" >"$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label repro --pin 1234 --so-pin 5678 >/dev/null

plan=$work/drop.toml
: >"$plan"
for t in ${types//,/ }; do
  printf '[[rule]]\nfn = "C_GetAttributeValue"\nof_label = "ec"\nattribute = "%s"\ndrop = true\n\n' "$t" >>"$plan"
done

for rev in "${revs[@]}"; do
  proj=$work/probe-${rev:0:7}
  rm -rf "$proj"
  cp -r "$here/probe" "$proj"
  sed -i "s/CRYPTOKI_REV/$rev/" "$proj/Cargo.toml"
  cargo build -q --release --manifest-path "$proj/Cargo.toml" --target-dir "$work/target-${rev:0:7}"
  bin=$work/target-${rev:0:7}/release/get-attributes-probe
  echo "### cryptoki ${rev:0:7}"
  echo "1. SoftHSM 2.7.0 directly:"
  "$bin" "$softhsm" repro 1234
  echo "2. untouched ($types left as passed, CKR_ATTRIBUTE_TYPE_INVALID):"
  UNTOUCHED_MODULE=$softhsm UNTOUCHED_TYPES=$numbers "$bin" "$work/libuntouched.so" repro 1234
  echo "2b. untouched CKA_LABEL only (a variable-size attribute):"
  UNTOUCHED_MODULE=$softhsm UNTOUCHED_TYPES=0x3 "$bin" "$work/libuntouched.so" repro 1234
  if [[ -n $fault ]]; then
    echo "3. p11-fault drop = true (ulValueLen = CK_UNAVAILABLE_INFORMATION) on the same types:"
    P11_FAULT_MODULE=$softhsm P11_FAULT_PLAN=$plan "$bin" "$fault" repro 1234
  fi
done
