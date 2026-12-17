#!/usr/bin/env bash
# The signed policies carry TCB statuses `uptodate`, or `uptodate` and
# `outofdate`, and nothing else. Runs the real KMS release assembly on fixtures.
#
# Usage: scripts/ci/tests/tcb-allowlist-policy-test.sh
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

# kms_tcb / node_tcb: JSON lists.
fixtures() {
  local dir="$1" kms_tcb="$2" node_tcb="$3" n=0
  mkdir -p "${dir}/artifacts" "${dir}/node-policy"
  echo bin > "${dir}/artifacts/mero-kms.tar.gz"
  local node='{"profiles": {}}'
  for p in "${PROFILES[@]}"; do
    n=$((n + 1))
    mkdir -p "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}"
    jq -n --argjson tcb "${kms_tcb}" --arg a "$(hex $((n * 4 + 1)))" --arg b "$(hex $((n * 4 + 2)))" \
      '{policy: {allowed_tcb_statuses: $tcb, allowed_mrtd: [$a], allowed_rtmr0: [$a], allowed_rtmr1: [$a], allowed_rtmr2: [$a], allowed_rtmr3: [$b]}}' \
      > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/kms-measurements.json"
    jq -n --arg n "merotee-kms-${p}-${VERSION//./-}" --arg f "merotee-kms-${p}" \
      '{name: $n, family: $f, project: "proj", id: "1"}' > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/image.json"
    node="$(jq -n --argjson node "${node}" --arg p "${p}" --argjson tcb "${node_tcb}" --arg a "$(hex $((n * 4 + 3)))" --arg b "$(hex $((n * 4 + 4)))" \
      '$node | .profiles[$p] = {allowed_tcb_statuses: $tcb, allowed_mrtd: [$a], allowed_rtmr0: [$a], allowed_rtmr1: [$a], allowed_rtmr2: [$a], allowed_rtmr3: [$b]}')"
  done
  echo "${node}" > "${dir}/node-policy/published-mrtds.json"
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
BOTH='["uptodate","outofdate"]'
assemble "a strict release" accepted "${UP}" "${UP}"
assemble "KMS and node allow outofdate" accepted "${BOTH}" "${BOTH}"
assemble "outofdate alone" refused '["outofdate"]' "${UP}"
assemble "KMS list with revoked" refused '["uptodate","revoked"]' "${UP}"
assemble "node list with revoked beside outofdate" refused "${UP}" '["uptodate","outofdate","revoked"]'
assemble "node list with another status" refused "${UP}" '["uptodate","swhardeningneeded"]'

# The signed policy carries no acknowledgement field.
if jq -e 'has("tcb_recovery_ack")' "${TMP}/KMS_and_node_allow_outofdate/release-assets/kms-attestation-policy.json" >/dev/null; then
  report absent present "the policy has no acknowledgement field"
else
  report absent absent "the policy has no acknowledgement field"
fi

# The release verifier's rule sees the same lists.
verify_shape() {
  jq -e -L "${REPO_ROOT}/scripts/release" 'include "tcb-policy";
    tcb_list_ok(.policy.kms_allowed_tcb_statuses) and tcb_list_ok(.policy.node_allowed_tcb_statuses)' "$1" >/dev/null && echo accepted || echo refused
}
report accepted "$(verify_shape "${TMP}/a_strict_release/release-assets/kms-attestation-policy.json")" "verifier: a strict policy"
report accepted "$(verify_shape "${TMP}/KMS_and_node_allow_outofdate/release-assets/kms-attestation-policy.json")" "verifier: an outofdate policy"
jq '.policy.kms_allowed_tcb_statuses = ["uptodate","revoked"]' "${TMP}/a_strict_release/release-assets/kms-attestation-policy.json" > "${TMP}/bad.json"
report refused "$(verify_shape "${TMP}/bad.json")" "verifier: a policy listing revoked"

exit $((failures > 0))
