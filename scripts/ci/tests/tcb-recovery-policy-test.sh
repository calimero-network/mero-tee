#!/usr/bin/env bash
# The signed policies carry TCB statuses `uptodate` only, unless the release
# carries `tcb_recovery_ack`. Runs the real KMS release assembly on fixtures:
# a normal release, an acknowledged recovery release, and the same widened
# lists without the acknowledgement, which must stop the release.
#
# Usage: scripts/ci/tests/tcb-recovery-policy-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ASSEMBLE="${REPO_ROOT}/scripts/release/kms/assemble-release-assets.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

VERSION=9.9.9
PROFILES=(debug debug-read-only locked-read-only)
failures=0

report() {
  if [[ "$1" == "$2" ]]; then echo "ok   $3: $2"; else echo "FAIL $3: $2, expected $1"; failures=$((failures + 1)); fi
}

hex() { printf "%02x" "$1" | head -c 2 | python3 -c 'import sys; print(sys.stdin.read() * 48)'; }

# kms_tcb / node_tcb: JSON lists; kms_ack / node_ack: JSON string or null.
fixtures() {
  local dir="$1" kms_tcb="$2" node_tcb="$3" kms_ack="$4" node_ack="$5" n=0
  mkdir -p "${dir}/artifacts" "${dir}/node-policy"
  echo bin > "${dir}/artifacts/mero-kms.tar.gz"
  local node='{"profiles": {}}'
  for p in "${PROFILES[@]}"; do
    n=$((n + 1))
    mkdir -p "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}"
    jq -n --argjson tcb "${kms_tcb}" --argjson ack "${kms_ack}" --arg a "$(hex $((n * 4 + 1)))" --arg b "$(hex $((n * 4 + 2)))" \
      '{policy: {allowed_tcb_statuses: $tcb, allowed_mrtd: [$a], allowed_rtmr0: [$a], allowed_rtmr1: [$a], allowed_rtmr2: [$a], allowed_rtmr3: [$b]}}
       | if $ack == null then . else .tcb_recovery_ack = $ack end' \
      > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/kms-measurements.json"
    jq -n --arg n "merotee-kms-${p}-${VERSION//./-}" --arg f "merotee-kms-${p}" \
      '{name: $n, family: $f, project: "proj", id: "1"}' > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/image.json"
    node="$(jq -n --argjson node "${node}" --arg p "${p}" --argjson tcb "${node_tcb}" --arg a "$(hex $((n * 4 + 3)))" --arg b "$(hex $((n * 4 + 4)))" \
      '$node | .profiles[$p] = {allowed_tcb_statuses: $tcb, allowed_mrtd: [$a], allowed_rtmr0: [$a], allowed_rtmr1: [$a], allowed_rtmr2: [$a], allowed_rtmr3: [$b]}')"
  done
  jq -n --argjson node "${node}" --argjson ack "${node_ack}" \
    '$node | if $ack == null then . else .tcb_recovery_ack = $ack end' > "${dir}/node-policy/published-mrtds.json"
}

assemble() {
  local name="$1" want="$2" dir="${TMP}/${1// /_}"
  shift 2
  fixtures "${dir}" "$@"
  local got=refused
  if (cd "${dir}" && GH_REPOSITORY=o/r GH_RUN_ID=1 GH_RUN_ATTEMPT=1 GH_WORKFLOW_NAME=w GH_REF_NAME=r \
      PREP_VERSION="${VERSION}" PREP_KMS_RELEASE_TAG="mero-kms-v${VERSION}" PREP_TARGET_COMMIT=abc \
      bash "${ASSEMBLE}" >/dev/null 2>&1); then
    got=accepted
  fi
  report "${want}" "${got}" "assemble: ${name}"
}

UP='["uptodate"]'
WIDE='["uptodate","outofdate"]'
ACK='"TCB recovery"'
assemble "a normal release" accepted "${UP}" "${UP}" null null
assemble "KMS list widened without acknowledgement" refused "${WIDE}" "${UP}" null null
assemble "node list widened without acknowledgement" refused "${UP}" "${WIDE}" null null
assemble "KMS list widened with its acknowledgement" accepted "${WIDE}" "${UP}" "${ACK}" null
assemble "node list widened with the node release's acknowledgement" accepted "${UP}" "${WIDE}" null "${ACK}"
assemble "KMS list with revoked and the acknowledgement" refused '["uptodate","revoked"]' "${UP}" "${ACK}" null
assemble "node list with another status and the acknowledgement" refused "${UP}" '["uptodate","swhardeningneeded"]' null "${ACK}"
assemble "KMS list widened with a whitespace-only acknowledgement" refused "${WIDE}" "${UP}" '"  "' null
assemble "KMS list widened with only the node's acknowledgement" refused "${WIDE}" "${UP}" null "${ACK}"

# The acknowledgement is carried into the signed policy; a normal release has none.
ack_of() { jq -c '.tcb_recovery_ack' "${TMP}/$1/release-assets/kms-attestation-policy.json"; }
report '"TCB recovery"' "$(ack_of KMS_list_widened_with_its_acknowledgement)" "the recovery policy carries the acknowledgement"
report null "$(ack_of a_normal_release)" "a normal policy carries none"

# The published policy is re-checked by the release verifier's shape check.
verify_shape() {
  local file="$1"
  jq -e -L "${REPO_ROOT}/scripts/release" 'include "tcb-policy";
    tcb_list_ok(.policy.kms_allowed_tcb_statuses; .tcb_recovery_ack) and
    tcb_list_ok(.policy.node_allowed_tcb_statuses; .tcb_recovery_ack)' "${file}" >/dev/null && echo accepted || echo refused
}
report accepted "$(verify_shape "${TMP}/a_normal_release/release-assets/kms-attestation-policy.json")" "verifier: a normal policy"
report accepted "$(verify_shape "${TMP}/KMS_list_widened_with_its_acknowledgement/release-assets/kms-attestation-policy.json")" "verifier: an acknowledged policy"
jq 'del(.tcb_recovery_ack)' "${TMP}/KMS_list_widened_with_its_acknowledgement/release-assets/kms-attestation-policy.json" > "${TMP}/stripped.json"
report refused "$(verify_shape "${TMP}/stripped.json")" "verifier: a widened policy with the acknowledgement stripped"

exit $((failures > 0))
