#!/usr/bin/env bash
# SoftHSMv2 #834 provider-order matrix.
#   repro-matrix.sh <label> <libsofthsm2.so> <ossl-modules dir> <openssl bindir> <opensc bindir> <softhsm bindir> [timeout]
# For each OpenSSL configuration (an openssl.cnf; OPENSSL_CONF points at it), runs through
# pkcs11-provider over SoftHSM:
#   login  : openssl pkey -in <pkcs11 URI> -pubout          (C_Login, the #834 trace)
#   sign   : openssl dgst -sha256 -sign <URI>, then verified by a plain openssl (no providers)
#   derive : openssl pkeyutl -derive -inkey <URI> -peerkey <software P-256 key>   (ECDH)
# each under `timeout`, and prints one line per run:
#   <label> <config> <op> rc=<exit> verdict=<OK|HANG|SEGV|ABRT|EXIT-CRASH|FAIL>
# HANG = rc 124 (timeout: deadlock); SEGV = 139 (e.g. unbounded recursion); EXIT-CRASH = the
# output was written but the exit code is non-zero (#780, crash at exit on stock 2.7.0).
set -uo pipefail

label=$1 module=$2 provdir=$3 osslbin=$4 openscbin=$5 shbin=$6 tmo=${7:-15}
openssl=$osslbin/openssl
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export SOFTHSM2_CONF=$dir/softhsm2.conf
mkdir "$dir/tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$dir/tokens" >"$SOFTHSM2_CONF"
"$shbin/softhsm2-util" --init-token --free --label t834 --pin 1234 --so-pin 5678 >/dev/null
OPENSSL_CONF=/dev/null "$openscbin/pkcs11-tool" --module "$module" --token-label t834 --login --pin 1234 \
  --keypairgen --key-type EC:prime256v1 --id 01 --label k >/dev/null 2>&1
OPENSSL_CONF=/dev/null "$openssl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/peer.key" 2>/dev/null
OPENSSL_CONF=/dev/null "$openssl" pkey -in "$dir/peer.key" -pubout -out "$dir/peer.pub"
echo "signed through pkcs11-provider" >"$dir/data"

key='pkcs11:token=t834;object=k;type=private?pin-value=1234'

# mkconf <name> <provider order> <extra [pkcs11_sect] lines> <default_properties>
mkconf() {
  local f=$dir/$1.cnf order=$2 extra=$3 props=$4
  {
    echo 'openssl_conf = openssl_init'
    echo '[openssl_init]'
    echo 'providers = provider_sect'
    if [ -n "$props" ]; then echo 'alg_section = algorithm_sect'; fi
    echo '[provider_sect]'
    for p in $order; do echo "$p = ${p}_sect"; done
    echo '[default_sect]'
    echo 'activate = 1'
    echo '[base_sect]'
    echo 'activate = 1'
    echo '[pkcs11_sect]'
    echo "module = $provdir/pkcs11.so"
    echo "pkcs11-module-path = $module"
    if [ -n "$extra" ]; then printf '%b\n' "$extra"; fi
    echo 'activate = 1'
    if [ -n "$props" ]; then
      echo '[algorithm_sect]'
      echo "default_properties = $props"
    fi
  } >"$f"
  echo "$f"
}

verdict() { # rc, output-written
  local rc=$1 out=$2
  if [ "$rc" = 124 ]; then
    echo HANG
  elif [ "$out" = yes ] && [ "$rc" != 0 ]; then
    echo "EXIT-CRASH"
  elif [ "$rc" = 139 ]; then
    echo SEGV
  elif [ "$rc" = 134 ]; then
    echo ABRT
  elif [ "$rc" = 0 ] && [ "$out" = yes ]; then
    echo OK
  elif [ "$out" = yes ]; then
    echo EXIT-CRASH
  else echo FAIL; fi
}

report() { # config op rc out
  local v
  v=$(verdict "$3" "$4")
  printf '%-8s %-32s %-7s rc=%-3s verdict=%s\n' "$label" "$1" "$2" "$3" "$v"
  if [ "$v" = FAIL ]; then sed 's/^/             | /' "$dir/err" | head -3; fi
}

ossl() { # conf args...
  local conf=$1
  shift
  OPENSSL_CONF=$conf PKCS11_PROVIDER_MODULE=$module timeout "$tmo" "$openssl" "$@" >"$dir/out" 2>"$dir/err"
}

matrix() { # name conf
  local name=$1 conf=$2 rc out
  rm -f "$dir/pub.pem" "$dir/sig" "$dir/secret"

  rc=0
  ossl "$conf" pkey -in "$key" -pubout -out "$dir/pub.pem" || rc=$?
  out=no
  [ -s "$dir/pub.pem" ] && out=yes
  report "$name" login "$rc" "$out"

  rc=0
  ossl "$conf" dgst -sha256 -sign "$key" -out "$dir/sig" "$dir/data" || rc=$?
  out=no
  if [ -s "$dir/sig" ] && [ -s "$dir/pub.pem" ] &&
    OPENSSL_CONF=/dev/null "$openssl" dgst -sha256 -verify "$dir/pub.pem" -signature "$dir/sig" "$dir/data" >/dev/null 2>&1; then
    out=yes
  fi
  report "$name" sign "$rc" "$out"

  rc=0
  ossl "$conf" pkeyutl -derive -inkey "$key" -peerkey "$dir/peer.pub" -out "$dir/secret" || rc=$?
  out=no
  [ -s "$dir/secret" ] && out=yes
  report "$name" derive "$rc" "$out"
}

matrix "pkcs11,default" "$(mkconf a 'pkcs11 default' '' '')"
matrix "default,pkcs11" "$(mkconf b 'default pkcs11' '' '')"
matrix "default,pkcs11 load=early" "$(mkconf c 'default pkcs11' 'pkcs11-module-load-behavior = early' '')"
matrix "pkcs11,default,base" "$(mkconf g 'pkcs11 default base' '' '')"
matrix "pkcs11 only" "$(mkconf h 'pkcs11' '' '')"
matrix "default,pkcs11 dp=?pkcs11" "$(mkconf d 'default pkcs11' '' '?provider=pkcs11')"
matrix "default,pkcs11 dp=?pkcs11 blk=d" "$(mkconf e 'default pkcs11' 'pkcs11-module-block-operations = digest' '?provider=pkcs11')"
matrix "default,pkcs11 dp=?pkcs11 blk=dcs" "$(mkconf f 'default pkcs11' 'pkcs11-module-block-operations = digest cipher skeymgmt' '?provider=pkcs11')"
