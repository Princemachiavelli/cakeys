#!/usr/bin/env bash
# tpm2-pkcs11: CKA_VALUE_LEN of a secret key made by C_CreateObject, on swtpm.
#
#   repro.sh [libtpm2_pkcs11.so]
#
# Run inside:
#   nix shell nixpkgs#tpm2-pkcs11 nixpkgs#tpm2-pkcs11.out nixpkgs#swtpm nixpkgs#tpm2-abrmd \
#     nixpkgs#tpm2-tools nixpkgs#dbus 'nixpkgs#python3.withPackages(p: [p.python-pkcs11])'
# Starts swtpm + tpm2-abrmd on a private D-Bus, makes a store with token `repro` (user PIN 1234),
# adds an AES-256 key with tpm2_ptool as the control, then runs value_len.py.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
module=${1:-$(dirname "$(dirname "$(readlink -f "$(command -v tpm2_ptool)")")")/lib/libtpm2_pkcs11.so}
if [[ ! -e $module ]]; then
  module=$(nix build --no-link --print-out-paths nixpkgs#tpm2-pkcs11.out)/lib/libtpm2_pkcs11.so
fi

dir=$(mktemp -d)
cleanup() {
  for p in abrmd dbus swtpm; do [[ -f $dir/$p.pid ]] && kill "$(cat "$dir/$p.pid")" 2>/dev/null; done
  sleep 0.5
  rm -rf "$dir"
}
trap cleanup EXIT
mkdir "$dir/state" "$dir/store"
port=$((20000 + RANDOM % 20000))

swtpm socket --tpmstate dir="$dir/state" --tpm2 \
  --server type=tcp,port="$port" --ctrl type=tcp,port=$((port + 1)) \
  --flags not-need-init,startup-clear --daemon --pid file="$dir/swtpm.pid" --log file="$dir/swtpm.log"

conf="$(dirname "$(dirname "$(readlink -f "$(command -v dbus-daemon)")")")/share/dbus-1/session.conf"
dbus-daemon --config-file="$conf" --address="unix:abstract=tpm2-repro-$$" --fork \
  --print-address=3 --print-pid=4 3>"$dir/dbus.addr" 4>"$dir/dbus.pid" </dev/null >/dev/null 2>&1
DBUS_SESSION_BUS_ADDRESS=$(head -1 "$dir/dbus.addr")
export DBUS_SESSION_BUS_ADDRESS
tpm2-abrmd --session --tcti="swtpm:port=$port" --flush-all </dev/null >"$dir/abrmd.log" 2>&1 &
echo $! >"$dir/abrmd.pid"
tcti="$(dirname "$(dirname "$(command -v tpm2-abrmd)")")/lib/libtss2-tcti-tabrmd.so.0:bus_type=session"
export TPM2TOOLS_TCTI=$tcti TPM2_PKCS11_TCTI=$tcti TPM2_PKCS11_STORE=$dir/store TSS2_LOG=all+NONE TPM2_PKCS11_BACKEND=esysdb
for _ in $(seq 50); do
  timeout 2 tpm2_getcap properties-fixed >/dev/null 2>&1 && break
  sleep 0.1
done

tpm2_ptool init --path "$dir/store" >/dev/null
tpm2_ptool addtoken --pid=1 --label=repro --sopin=5678 --userpin=1234 --path "$dir/store" >/dev/null
tpm2_ptool addkey --label=repro --key-label=control-aes --userpin=1234 --algorithm=aes256 --path "$dir/store" >/dev/null

python3 "$here/value_len.py" "$module" repro 1234 control-aes
