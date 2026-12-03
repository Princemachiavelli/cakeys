#!/usr/bin/env bash
# A plain USER session sets CKA_TRUSTED = true on a certificate with C_SetAttributeValue.
# Usage: run.sh <path to libkryoptic_pkcs11.so>
# pkcs11-tool, openssl and python3 (with python-pkcs11) come from this script's own bin/ (env.nix).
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
# Any certificate will do; this one is self-signed and made on the spot.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=repro \
  -days 1 -keyout "$work/k.pem" -outform DER -out "$work/c.der" 2>/dev/null
python3 -I "$d/repro.py" "$module" repro 1234 "$work/c.der"
