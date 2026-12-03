#!/usr/bin/env bash
# A plain USER session marks a key CKA_TRUSTED through key generation and wraps a
# CKA_WRAP_WITH_TRUSTED key under it. Usage: run.sh <path to libkryoptic_pkcs11.so>
# pkcs11-tool and python3 (with python-pkcs11) are taken from this script's own bin/ (env.nix).
set -euo pipefail
d=$(dirname "$0")
export PATH=$d/bin:$PATH
module=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "%s"\n' "$work/k.sql" >"$work/k.conf"
export KRYOPTIC_CONF=$work/k.conf
# A fresh token: SO PIN 5678, user PIN 1234. The SO only initialises the PIN and logs out; the
# repro below runs in a USER session.
pkcs11-tool --module "$module" --init-token --slot 1 --so-pin 5678 --label repro >/dev/null
pkcs11-tool --module "$module" --token-label repro --login --login-type so --so-pin 5678 \
  --init-pin --pin 1234 >/dev/null
python3 -I "$d/repro.py" "$module" repro 1234
