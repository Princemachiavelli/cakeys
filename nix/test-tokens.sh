#!/usr/bin/env bash
# A token set of its own for one test process (docs/DEVELOPMENT.md, "Testing"). The crane
# check phase runs every test binary through this script (cargo's target runner) under
# cargo-nextest, which starts one process per test: so each test gets a fresh SoftHSM token
# directory and kryoptic database copied from the templates the check phase initialised, and —
# for the suites that use them — its own `p11-kit server` and its own swtpm. Tests then run in
# parallel, and none sees what another left on a token.
#
#   test-tokens.sh <test binary> [args...]
#
# Needs $CAKEYS_TOKEN_TEMPLATE (softhsm-tokens/ and kryoptic.sql, nix/package-common.nix), or
# $CAKEYS_TPM_MODULE alone for a swtpm and no tokens; without either, and to list a binary's
# tests, the binary runs as it is. The token setup, the
# p11-kit and the TPM environments are the scripts $CAKEYS_TOKEN_ENV_SH, $CAKEYS_P11KIT_ENV_SH
# and $CAKEYS_TPM_ENV_SH name. A suite that uses p11-kit or the TPM is named in the lists below:
# there is no shared server or TPM to fall back on, so one left out fails.
set -euo pipefail

# The tools take their keys.toml and lock from these when no flag names them: a developer's own
# would have the suites write their real lock. Every test, any binary.
unset CAKEYS_CONFIG CAKEYS_LOCK

case " $* " in *" --list "*) exec "$@" ;; esac
# Without the token templates, the software TPM alone ($CAKEYS_TPM_MODULE: the unit tier of the
# mutation gate, nix/crane-mutants.nix), or nothing.
tokens=${CAKEYS_TOKEN_TEMPLATE:-}
[ -n "$tokens${CAKEYS_TPM_MODULE:-}" ] || exec "$@"

# The test binary's name without cargo's hash: which suite this is.
suite=$(basename "$1")
suite=${suite%-*}

# Pure unit and offline suites never open SoftHSM or kryoptic: skip mktemp and token copies
# (cakeys_tpm2_pkcs11 still enters below so its swtpm_* unit tests get a software TPM).
case $suite in
cakeys_aws_cloudhsm | cakeys_cli_common | cakeys_core | cakeys_kmsp11 | cakeys_names | cakeys_pkcs11 | cakeys_profile | cakeys_ykcs11 | camigrate | caprobe | p11_fault | p11_names | xtask | config_doc | exit_codes | fuzzing_surface | lock_mbt | properties | refusals | token_default | patched_cryptoki | answers | profile_dir | fault_matrix_lint | harness | offline | surface | supports | validate | cloud | ftpm)
  exec "$@"
  ;;
esac

# Short: a socket path has to fit in sun_path.
D=$(mktemp -d "${TMPDIR:-/tmp}/tok.XXXXXX")
cleanup() {
  [ ! -d "$D/p11" ] || bash "$CAKEYS_P11KIT_ENV_SH" down "$D/p11" || true
  [ ! -d "$D/tpm" ] || bash "$CAKEYS_TPM_ENV_SH" down "$D/tpm" || true
  rm -rf "$D"
}
trap cleanup EXIT

if [ -n "$tokens" ] && [ "$suite" != cakeys_tpm2_pkcs11 ]; then
  # shellcheck source=nix/token-env.sh
  . "${CAKEYS_TOKEN_ENV_SH:?the token setup, nix/token-env.sh}"
  cp -r "$CAKEYS_TOKEN_TEMPLATE/softhsm-tokens" "$D/softhsm-tokens"
  softhsm_conf "$D"
  cp "$CAKEYS_TOKEN_TEMPLATE/kryoptic.sql" "$D/kryoptic.sql"
  kryoptic_conf "$D"
fi

# Coverage (docs/PLAN.md A1): with $CAKEYS_TRACE_DIR, every module this test can load goes
# through a copy of p11-fault with a tag of its own (libp11_fault-<tag>.so reads only
# P11_FAULT_*_<TAG>), a pure forwarder that logs each call to <dir>/<suite>/<test>.jsonl. The
# copies are made once per run, and are copies: the loader takes two links to one file for one
# library, whose settings both would share. The tests that put their own p11-fault in front of a
# module run untraced: that shim's hooks call the module too, inside the tool's process, and the
# trace would count those calls as the tool's. This case is the one list of them;
# checks.source-lint (`cargo xtask tidy`, `untraced`) fails on one it does not name. The kryoptic
# probe is the other: it calls C_EncapsulateKey, a Cryptoki 3.2 function the shim's 2.40 function
# list does not forward, so traced it could not observe the row the profile has. So are the tests of
# one module at several locations: each copy of the shim would load the same module file.
test=unnamed prev=
for a in "$@"; do
  [ "$prev" != --exact ] || test=$a
  prev=$a
done
case $suite/$test in
fault/* | fault_matrix/* | library/one_*_module_serves_tokens_at_several_locations | p11kit/p11kit_each_token_has_its_own_socket | provider_contract/k5_a_destroy_the_module_did_not_do_keeps_the_lock | reference/kryoptic_committed_profile_is_what_the_probe_observes | kryoptic/wrap_rebind_unwraps_with_the_iv_that_the_module_made | tpm2_attest/tpm2_attestation_says_what_it_lacks | tpm2/tpm2_identity_failure_after_create_leaves_nothing | tpm2_vendor/tpm2_vendor_attestation_fault_matrix | tpm2_vendor/tpm2_vendor_attestation_needs_each_part_of_the_module | tpm2/a_failed_reopen_after_ptool_says_what_is_in_the_tpm) untraced=1 ;;
*) untraced= ;;
esac
if [ -n "${CAKEYS_TRACE_DIR:-}" ] && [ -z "$untraced" ]; then
  trace=$CAKEYS_TRACE_DIR/$suite/${test//::/.}.jsonl
  shim=$(dirname "$1")/libp11_fault.so
  [ -e "$shim" ] || {
    echo "test-tokens.sh: CAKEYS_TRACE_DIR, but no $shim" >&2
    exit 1
  }
  mkdir -p "$CAKEYS_TRACE_DIR/$suite" "$CAKEYS_TRACE_DIR/shims"
  for pair in softhsm:CAKEYS_TEST_MODULE kryoptic:CAKEYS_KRYOPTIC_MODULE tpm:CAKEYS_TPM_MODULE \
    p11kit:CAKEYS_P11KIT_CLIENT p11kit_0_26_6:CAKEYS_P11KIT_0_26_6_CLIENT; do
    tag=${pair%%:*} var=${pair#*:}
    [ -n "${!var:-}" ] || continue
    copy=$CAKEYS_TRACE_DIR/shims/libp11_fault-$tag.so
    [ -e "$copy" ] || { cp "$shim" "$copy.$$" && mv -f "$copy.$$" "$copy"; }
    export "P11_FAULT_MODULE_${tag^^}=${!var}" "P11_FAULT_TRACE_${tag^^}=$trace" "$var=$copy"
  done
fi
# tests/fault.rs runs a pass-through smoke test and fault cases, and tests/fault_matrix.rs its
# fault matrix, through p11-fault in front of this test's own SoftHSM token. CAKEYS_FAULT_REQUIRE
# is test_env's, not this arm's: a fault suite this name match misses fails rather than skipping.
# cli-common's tests/provider_contract.rs loads it in-process, under a plan it writes
# before the shim reads it: a file of this test's own directory.
case $suite in
fault | fault_matrix) export P11_FAULT_MODULE=$CAKEYS_TEST_MODULE ;;
provider_contract) export P11_FAULT_MODULE=$CAKEYS_TEST_MODULE P11_FAULT_PLAN=$D/p11-fault-plan.toml ;;
esac
# p11-kit forwards the SoftHSM token, so only with the token templates. ($tokens is an absolute
# path, so the pattern tests whether it is set, not its text.)
case ${tokens:+tokens}/$suite/$test in
tokens/p11kit/* | tokens/reference/* | tokens/references/* | tokens/moves/*)
  # The tests of the other p11-kit release have it on both sides.
  case $test in *0_26_6*) export CAKEYS_P11KIT_SERVER=$CAKEYS_P11KIT_0_26_6_SERVER ;; esac
  SOFTHSM_MODULE=$CAKEYS_TEST_MODULE bash "$CAKEYS_P11KIT_ENV_SH" up "$D/p11"
  # shellcheck source=/dev/null
  . "$D/p11/env"
  ;;
esac
# cakeys-tpm2-pkcs11's own tests that open the TPM are named swtpm_* (src/attest/swtpm.rs): each
# has a TPM of its own under nextest (the check phase, and the mutation gate's unit tier,
# nix/crane-mutants.nix). Under cargo test, which passes no test name, the library's tests share
# one, one at a time.
case $suite/$test in
tpm2/* | tpm2_attest/* | tpm2_vendor/* | references/* | moves/* | cakeys_tpm2_pkcs11/*::swtpm_* | cakeys_tpm2_pkcs11/unnamed)
  if [ -n "${CAKEYS_TPM_MODULE:-}" ]; then
    case $suite/$test in
    tpm2_attest/tpm2_the_salted_session_keeps_the_token_secrets_off_the_wire | tpm2_attest/unnamed)
      export CAKEYS_SWTPM_LOG_LEVEL=20
      ;;
    esac
    # A port pair of its own: nextest numbers the tests running at once, so its slot is free
    # within the run. Without nextest nothing numbers them: a random slot, and another one if that
    # pair turns out taken (a failed `up` stops what it started). After nextest's slot come random
    # ones too: the mutation gate's unit tier runs several nextest runs at once (its jobs), whose
    # slots start from 0 alike. CAKEYS_TPM_PORT_BASE moves the range, for two runs on one machine
    # (scripts/local-tests.sh).
    slots="${NEXTEST_TEST_GLOBAL_SLOT:-} $((RANDOM % 4000)) $((RANDOM % 4000)) $((RANDOM % 4000)) $((RANDOM % 4000))"
    up=
    for slot in $slots; do
      rm -rf "$D/tpm"
      if bash "$CAKEYS_TPM_ENV_SH" up "$D/tpm" $((${CAKEYS_TPM_PORT_BASE:-24000} + 2 * slot)); then
        up=1
        break
      fi
    done
    [ -n "$up" ] || {
      tail -n 20 "$D"/tpm/*.log >&2
      exit 1
    }
    # shellcheck source=/dev/null
    . "$D/tpm/env"
  fi
  ;;
esac

"$@"
