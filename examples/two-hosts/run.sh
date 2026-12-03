#!/usr/bin/env bash
# examples/two-hosts/keys.toml played on two "hosts" that cannot reach each other's token: host
# A holds primary (SoftHSM), host B holds backup (kryoptic). Each host is a directory with its
# own copy of keys.toml and keys.lock, and only its own token's module and store in its
# environment. What crosses between them is the lock (each write, carried like a commit) and one
# bundle. Each step states the exit code it expects (examples/lib.sh): checks.examples runs it.
#
# Needs SOFTHSM_MODULE, KRYOPTIC_MODULE, and on PATH cakeys, camigrate, softhsm2-util and
# pkcs11-tool.
# shellcheck source=examples/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

echo 5678 >"$work/so-pin"
mkdir A B
# Each host's token, in a store only that host sees.
(cd A && softhsm_conf "$work/A" && softhsm_init secure-boot-primary)
(cd B && kryoptic_conf "$work/B" && kryoptic_init "$KRYOPTIC_MODULE" secure-boot-backup)
# The same keys.toml on both, written once, before anything exists.
install -m 644 "$examples/two-hosts/keys.toml" A/keys.toml
install -m 644 "$examples/two-hosts/keys.toml" B/keys.toml

# `on A cmd…`: cmd as host A sees the world: its directory, its keys.toml and keys.lock, its
# token's module and store, and no other.
on() {
  local host=$1
  shift
  (
    cd "$work/$host"
    unset SOFTHSM2_CONF KRYOPTIC_CONF PRIMARY_MODULE BACKUP_MODULE
    export CAKEYS_CONFIG=$work/$host/keys.toml EXAMPLE_PIN_FILE=$work/pin
    case $host in
    A) export SOFTHSM2_CONF=$work/A/softhsm2.conf PRIMARY_MODULE=$SOFTHSM_MODULE \
      EXAMPLE_SO_PIN_FILE=$work/so-pin ;;
    B) export KRYOPTIC_CONF=$work/B/kryoptic.conf BACKUP_MODULE=$KRYOPTIC_MODULE ;;
    esac
    "$@"
  )
}
# `carry X Y FILE`: FILE from host X to host Y (a commit and a pull, a USB stick: any channel).
carry() {
  cp "$work/$1/$3" "$work/$2/$3"
  echo "  (carried $3 from $1 to $2)"
}

# ── B: the transport key ──────────────────────────────────────────────────────────────────

# Every pair against its token's profiles, no token opened: the same answer on either host.
expect 0 on B cakeys --new-lock validate
# Made on backup, never to leave it; the lock records its identity and its public half. (lock 1)
expect 22 on B cakeys --new-lock create transport-backup --token backup
carry B A keys.lock

# ── A: trust it, then the keys ────────────────────────────────────────────────────────────

# primary's SO trusts the transport key, read from the lock and held to its pinned identity:
# nothing is fetched from B. From now on primary wraps a wrap-with-trusted key under this key
# and no other.
expect 0 on A camigrate transport --token backup --trust-on primary
# PK, KEK and db, born on primary and recorded. (lock 2)
expect 22 on A cakeys create --token primary
# A move in one step (`migrate`) plans every key ready from the lock alone, then fails to open
# backup, which it must write: 16. The move goes in two steps instead, export here, import on B.
expect 16 on A camigrate migrate --from primary --to backup
# The plan, then the bundle: each key wrapped to backup's transport key (planned from the
# lock's record of backup's mechanisms, as B is out of reach), `enforced`.
expect 0 on A camigrate export --from primary --to backup --dry-run
expect 0 on A camigrate export --from primary --to backup --out secure-boot.bundle
carry A B keys.lock
carry A B secure-boot.bundle

# ── B: the copies ─────────────────────────────────────────────────────────────────────────

# The bundle checked against the lock and the token, then imported: backup unwraps each key,
# proves it is the key the lock pins, and records its copy. (lock 3)
expect 0 on B camigrate import --to backup --in secure-boot.bundle --dry-run
expect 22 on B camigrate import --to backup --in secure-boot.bundle
carry B A keys.lock

# ── Both: checked ─────────────────────────────────────────────────────────────────────────

# Every pair on each host's token, against the one lock: identity, policy and possession.
expect 0 on A cakeys check --token primary
expect 0 on B cakeys check --token backup
cmp A/keys.lock B/keys.lock
cmp A/keys.toml B/keys.toml
echo "One keys.toml and one keys.lock on both hosts; each key's identity, the same on both tokens:"
awk '/^\[objects\.[a-z0-9-]+\.ids\]$/ {
  name = $0; sub(/^\[objects\./, "", name); sub(/\.ids\]$/, "", name)
  getline; printf "  %-17s %s\n", name, $0 }' A/keys.lock
