#!/usr/bin/env bash
# CKM_RSA_AES_KEY_WRAP interop: kryoptic (jhoffer/enforced-source) <-> SoftHSM 2.7.0, both ways.
# Usage: run.sh <path to libkryoptic_pkcs11.so>
# python3 (with python-pkcs11), pkcs11-tool and SoftHSM come from this script's own bin/ and lib/
# (env.nix). Each step runs in its own process, so each process loads one PKCS#11 module.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH=$here/bin:$PATH
kryo=$1
soft=$here/lib/libsofthsm2.so
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Two fresh tokens, SO PIN 5678 and user PIN 1234 on both.
printf '[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "%s"\n' "$work/k.sql" >"$work/k.conf"
export KRYOPTIC_CONF=$work/k.conf
pkcs11-tool --module "$kryo" --init-token --slot 1 --so-pin 5678 --label kryo >/dev/null
pkcs11-tool --module "$kryo" --token-label kryo --login --login-type so --so-pin 5678 \
  --init-pin --pin 1234 >/dev/null

mkdir "$work/softhsm"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$work/softhsm" >"$work/s.conf"
export SOFTHSM2_CONF=$work/s.conf
softhsm2-util --init-token --free --label soft --so-pin 5678 --pin 1234 >/dev/null

x() { python3 -I "$here/xcheck.py" "$@"; }

# Only OAEP SHA-1: SoftHSM 2.7.0's CKM_RSA_AES_KEY_WRAP uses SHA-1 whatever pOAEPParams asks
# for (hash-probe.sh), so a SHA-256 exchange with any correct implementation fails.

echo "== A: kryoptic is the enforced source, SoftHSM holds the transport key"
mkdir "$work/a"
x rsa-pair "$soft" soft 1234 "$work/a"
x import "$kryo" kryo 1234 "$work/a"
x wrap-refused "$kryo" kryo 1234 "$work/a"
x trust "$kryo" kryo 5678 "$work/a"
x wrap "$kryo" kryo 1234 "$work/a" sha1
x unwrap "$soft" soft 1234 "$work/a" sha1

echo "== B: SoftHSM wraps, kryoptic holds the transport key and unwraps"
mkdir "$work/b"
x rsa-pair "$kryo" kryo 1234 "$work/b"
x trust "$soft" soft 5678 "$work/b"
x wrap "$soft" soft 1234 "$work/b" sha1
x unwrap "$kryo" kryo 1234 "$work/b" sha1
echo "== all ok"
