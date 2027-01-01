#!/usr/bin/env bash
# kms-init takes the replica count from the `kms-replicas` instance metadata
# and hands it to mero-kms as MERO_KMS_REPLICAS in cluster.env. This test
# executes the cluster-metadata block of the template against stub metadata:
#
#   * 1 to 15 with kms-peers -> written to cluster.env, leading zeros dropped
#   * a lone bootstrap replica without the key -> MERO_KMS_REPLICAS=1
#   * kms-peers without the key -> the boot stops
#   * more than 1 without kms-peers -> the boot stops
#   * anything but an integer 1 to 15 -> the boot stops
#
# Usage: scripts/ci/tests/kms-init-replicas-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TEMPLATE="${REPO_ROOT}/mero-tee/ansible/roles/mero-kms/templates/kms-init.sh.j2"

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ -r "$TEMPLATE" ]] || fail "cannot read ${TEMPLATE}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

block="$(awk '/^# --- Cluster metadata/{on=1} /^# --- Observability/{exit} on{print}' "$TEMPLATE")"
[[ "$block" == *'cluster.env'* ]] || fail "could not find the cluster-metadata block"

# boot NAME [KEY=VALUE...]: one boot with this instance metadata.
boot() {
  local name="$1" dir="$WORK/$1" kv
  shift
  mkdir -p "$dir/meta" "$dir/run"
  for kv in "$@"; do printf '%s' "${kv#*=}" >"$dir/meta/${kv%%=*}"; done
  cat >"$dir/run.sh" <<RUN
set -euo pipefail
log() { echo "\$*" >>"$dir/log"; }
fatal() { log "ERROR: \$*"; exit 1; }
get_meta() { cat "$dir/meta/\$1" 2>/dev/null || true; }
RUN_DIR="$dir/run"
${block}
RUN
  rc=0
  bash "$dir/run.sh" >/dev/null 2>&1 || rc=$?
}

# ok NAME WANT [KEY=VALUE...]: the boot succeeds with MERO_KMS_REPLICAS=WANT.
ok() {
  local name="$1" want="$2"
  shift 2
  boot "$name" "$@"
  [[ "$rc" == 0 ]] || fail "$name: boot failed: $(cat "$WORK/$name/log")"
  grep -qx "MERO_KMS_REPLICAS=${want}" "$WORK/$name/run/cluster.env" \
    || fail "$name: want MERO_KMS_REPLICAS=${want}: $(cat "$WORK/$name/run/cluster.env")"
}

# refused NAME [KEY=VALUE...]: the boot stops naming kms-replicas, no cluster.env.
refused() {
  local name="$1"
  shift
  boot "$name" "$@"
  [[ "$rc" != 0 ]] || fail "$name: the boot must stop"
  grep -q 'kms-replicas' "$WORK/$name/log" || fail "$name: the error must name kms-replicas: $(cat "$WORK/$name/log")"
  [[ ! -e "$WORK/$name/run/cluster.env" ]] || fail "$name: cluster.env was written"
}

PEERS=kms-peers=http://10.0.0.5:8080

ok five 5 "$PEERS" kms-replicas=5
ok one 1 "$PEERS" kms-replicas=1
ok max 15 "$PEERS" kms-replicas=15
ok padded 3 "$PEERS" kms-replicas=03
ok spaced 3 "$PEERS" "kms-replicas= 3
"
ok lone 1 kms-bootstrap=true
ok bootstrap-with-peers 3 kms-bootstrap=true "$PEERS" kms-replicas=3
ok lone-explicit 1 kms-bootstrap=true kms-replicas=1

refused missing "$PEERS"
refused word "$PEERS" kms-replicas=three
refused negative "$PEERS" kms-replicas=-1
refused zero "$PEERS" kms-replicas=0
refused zeros "$PEERS" kms-replicas=00
refused sixteen "$PEERS" kms-replicas=16
refused long "$PEERS" kms-replicas=005
refused decimal "$PEERS" kms-replicas=2.5
refused list "$PEERS" kms-replicas=3,5
refused interior-space "$PEERS" "kms-replicas=1 2"
refused no-peers kms-bootstrap=true kms-replicas=3
refused lone-invalid kms-bootstrap=true kms-replicas=99

echo "ok   kms-init writes MERO_KMS_REPLICAS from kms-replicas and refuses a missing or invalid value"
