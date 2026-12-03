#!/usr/bin/env bash
# Which OAEP hash does SoftHSM 2.7.0's CKM_RSA_AES_KEY_WRAP really use? SoftHSM wraps with
# SHA-256 parameters; kryoptic unwraps that blob with SHA-256 parameters and then with SHA-1
# parameters. Usage: hash-probe.sh <path to libkryoptic_pkcs11.so>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH=$here/bin:$PATH
kryo=$1
soft=$here/lib/libsofthsm2.so
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "%s"\n' "$work/k.sql" >"$work/k.conf"
export KRYOPTIC_CONF=$work/k.conf
pkcs11-tool --module "$kryo" --init-token --slot 1 --so-pin 5678 --label kryo >/dev/null
pkcs11-tool --module "$kryo" --token-label kryo --login --login-type so --so-pin 5678 \
  --init-pin --pin 1234 >/dev/null
mkdir "$work/softhsm" "$work/b"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work/softhsm" >"$work/s.conf"
export SOFTHSM2_CONF=$work/s.conf
softhsm2-util --init-token --free --label soft --so-pin 5678 --pin 1234 >/dev/null
x() { python3 -I "$here/xcheck.py" "$@"; }
x rsa-pair "$kryo" kryo 1234 "$work/b"
x trust "$soft" soft 5678 "$work/b"
x wrap "$soft" soft 1234 "$work/b" sha256
echo "-- kryoptic unwraps SoftHSM's blob with the SHA-256 parameters it was wrapped with:"
x unwrap "$kryo" kryo 1234 "$work/b" sha256 2>&1 | tail -1 || true
echo "-- and with SHA-1 parameters:"
cp "$work/b/aes-blob-sha256" "$work/b/aes-blob-sha1"
cp "$work/b/rsa-blob-sha256" "$work/b/rsa-blob-sha1"
x unwrap "$kryo" kryo 1234 "$work/b" sha1
