#!/usr/bin/env bash
# Cross-version check: a lock recorded by one cakeys build must verify, compare and re-record
# byte-identically with another. The integration tests write their locks with the code under test,
# so they cannot see format drift; this can.
#
#   scripts/xversion.sh record <old-cakeys> <dir>   # fresh SoftHSM token, objects of every class, lock
#   scripts/xversion.sh check  <new-cakeys> <dir>   # check, compare-only lock, re-record, diff
#
# Both builds must speak today's keys.toml and command line (`origin`, `lock`, the object-first
# address; `--new-lock`, `lock --dry-run`, and the exit code that says the lock was written, with
# the exit-code table at the end of `--help`): builds from 2026-11-23 on. An older one is refused
# by its own errors, not shimmed.
#
# Needs softhsm2-util and pkcs11-tool on PATH (the dev shell has both).
set -euo pipefail

usage() {
  echo "usage: $0 record|check <cakeys> <dir>" >&2
  exit 2
}
[ $# -eq 3 ] || usage
mode=$1 bin=$(realpath "$2") dir=$3
[ -n "$dir" ] || usage
module=${XV_MODULE:-$(dirname "$(dirname "$(command -v softhsm2-util)")")/lib/softhsm/libsofthsm2.so}
fixtures=$(dirname "$(realpath "$0")")/../crates/cli/tests/fixtures
specs=(ec ecpub rsa ed aes hmac wrapped cert data)
export SOFTHSM2_CONF=$dir/softhsm2.conf

run() { "$bin" --config "$dir/keys.toml" --lock "$dir/keys.lock" "$@"; }

# The exit code that the table at the end of `$bin --help` lists with a meaning that starts with
# $1. The script reads the codes from the build under test, as nix/demo.sh reads them from
# cakeys, so that it keeps no copy of the table. It fails when the help lists no such code.
code_of() {
  local code
  code=$("$bin" --help | sed -n '/^Exit codes/,$ s/^ *\([0-9][0-9]*\)  \(.*\)$/\1 \2/p' |
    awk -v m="$1" '{ c = $1; sub(/^[0-9]+ /, "") } index($0, m) == 1 { print c }')
  if [ -z "$code" ]; then
    echo "xversion: $bin --help lists no exit code that means \"$1\"" >&2
    exit 1
  fi
  echo "$code"
}
ok=$(code_of "ok")
written=$(code_of "the lock was written:")

# A run that may write the lock: it is done when it exits with $ok (the lock unchanged) or with
# $written (the lock written). Any other exit code is a failure, which this returns.
recorded() {
  local rc=0
  run "$@" || rc=$?
  [ "$rc" = "$ok" ] || [ "$rc" = "$written" ] || return "$rc"
}

record() {
  # Only a directory this script made (it holds base.lock) or an empty one is replaced: a
  # mistyped <dir> is not deleted.
  if [ -d "$dir" ] && [ ! -e "$dir/base.lock" ] && [ -n "$(ls -A "$dir")" ]; then
    echo "xversion: $dir is not empty and holds no base.lock: not an earlier record, so not removed" >&2
    exit 1
  fi
  rm -rf "$dir" && mkdir -p "$dir/tokens"
  printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$dir/tokens" >"$SOFTHSM2_CONF"
  softhsm2-util --init-token --free --label xv --pin 1234 --so-pin 5678 >/dev/null
  printf 1234 >"$dir/pin"
  local p11=(pkcs11-tool --module "$module" --token-label xv --login --pin 1234)
  "${p11[@]}" --write-object "$fixtures/adopt-cert.der" --type cert --label cert >/dev/null
  printf 'xversion data' >"$dir/data.bin"
  "${p11[@]}" --write-object "$dir/data.bin" --type data --label data >/dev/null
  cat >"$dir/keys.toml" <<EOF
[tokens.soft]
module = "$module"
tokenLabel = "xv"
pinFile = "$dir/pin"

[objects.ec]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC"
curve = "P-256"
[objects.ecpub]
class = "CKO_PUBLIC_KEY"
keyType = "CKK_EC"
curve = "secp256r1"
[objects.rsa]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_RSA"
modulusBits = 2048
[objects.ed]
class = "CKO_PRIVATE_KEY"
keyType = "CKK_EC_EDWARDS"
curve = "edwards25519"
[objects.aes]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 32
[objects.hmac]
class = "CKO_SECRET_KEY"
keyType = "CKK_GENERIC_SECRET"
valueLen = 32
[objects.wrapped]
class = "CKO_SECRET_KEY"
keyType = "CKK_AES"
valueLen = 16
[objects.cert]
class = "CKO_CERTIFICATE"
certificateType = "CKC_X_509"
[objects.data]
class = "CKO_DATA"

[specs.ec]
object = "ec"
attributes = { CKA_SIGN = true, CKA_SENSITIVE = true, CKA_EXTRACTABLE = false }
publicAttributes = { CKA_VERIFY = true }
tokens.soft = { locator = { CKA_LABEL = "ec", CKA_ID = "0e" }, origin = "create" }
[specs.ecpub]
object = "ecpub"
tokens.soft = { locator = { CKA_LABEL = "ec" }, origin = "adopt" }
[specs.rsa]
object = "rsa"
attributes = { CKA_DECRYPT = true }
tokens.soft = { locator = { CKA_LABEL = "rsa" }, origin = "create", binding = "pop-decrypt" }
[specs.ed]
object = "ed"
attributes = { CKA_SIGN = true }
tokens.soft = { locator = { CKA_LABEL = "ed" }, origin = "create" }
[specs.aes]
object = "aes"
attributes = { CKA_SIGN = true, CKA_ENCRYPT = true, CKA_EXTRACTABLE = false, CKA_ALLOWED_MECHANISMS = ["CKM_AES_ECB", "CKM_AES_CMAC"] }
tokens.soft = { locator = { CKA_LABEL = "aes" }, origin = "create" }
[specs.hmac]
object = "hmac"
attributes = { CKA_SIGN = true }
tokens.soft = { locator = { CKA_LABEL = "hmac" }, origin = "create" }
[specs.wrapped]
object = "wrapped"
attributes = { CKA_EXTRACTABLE = true }
tokens.soft = { locator = { CKA_LABEL = "wrapped" }, origin = "create" }
[specs.cert]
object = "cert"
tokens.soft = { locator = { CKA_LABEL = "cert" }, origin = "adopt" }
[specs.data]
object = "data"
tokens.soft = { locator = { CKA_LABEL = "data" }, origin = "adopt" }
EOF
  recorded --new-lock create --token soft >/dev/null
  for s in "${specs[@]}"; do
    recorded lock --spec "$s" --token soft >/dev/null
    run resolve --spec "$s" --token soft >"$dir/resolve.$s.json"
  done
  cp "$dir/keys.lock" "$dir/base.lock"
  echo "recorded ${#specs[@]} specs with $bin into $dir/base.lock"
}

check() {
  local rc
  cp "$dir/base.lock" "$dir/keys.lock"
  local dry
  dry=$(code_of "dry run passed")
  for s in "${specs[@]}"; do
    run check --spec "$s" --token soft >/dev/null
    # A dry run that passed exits with its own code, never with $ok.
    rc=0
    run lock --spec "$s" --token soft --dry-run >/dev/null || rc=$?
    if [ "$rc" != "$dry" ]; then
      echo "comparing $s with the lock failed (exit $rc)" >&2
      exit 1
    fi
    run resolve --spec "$s" --token soft | diff -u "$dir/resolve.$s.json" - || {
      echo "resolve output of $s changed" >&2
      exit 1
    }
    # Re-recording must exit with $ok, which means that nothing changed. The code $written
    # would mean that this build writes the lock differently.
    rc=0
    run lock --spec "$s" --token soft >/dev/null || rc=$?
    if [ "$rc" != "$ok" ]; then
      echo "re-recording $s failed or changed the lock (exit $rc)" >&2
      exit 1
    fi
  done
  diff -u "$dir/base.lock" "$dir/keys.lock" || {
    echo "re-recording changed the lock" >&2
    exit 1
  }
  echo "ok: ${#specs[@]} specs verify, compare and re-record byte-identically with $bin"
}

case $mode in
record) record ;;
check) check ;;
*) usage ;;
esac
