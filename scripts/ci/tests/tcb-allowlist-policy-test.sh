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

# kms_tcb / node_tcb: JSON lists. Each node profile lists one pair (a, a); each
# KMS probe measures (b, b) and carries one earlier pair (c, c).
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
    jq -n --arg c "$(hex $((n * 4 + 40)))" '[{mrtd: $c, rtmr0: $c}]' > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/peer-allowed-firmware.json"
    jq -n --arg n "merotee-kms-${p}-${VERSION//./-}" --arg f "merotee-kms-${p}" \
      '{name: $n, family: $f, project: "proj", id: "1"}' > "${dir}/probe-artifacts/kms-probe-${VERSION}-${p}/image.json"
    node="$(jq -n --argjson node "${node}" --arg p "${p}" --argjson tcb "${node_tcb}" --arg a "$(hex $((n * 4 + 3)))" --arg b "$(hex $((n * 4 + 4)))" \
      '$node | .profiles[$p] = {allowed_firmware: [{mrtd: $a, rtmr0: $a}], allowed_tcb_statuses: $tcb, allowed_mrtd: [$a], allowed_rtmr0: [$a], allowed_rtmr1: [$a], allowed_rtmr2: [$a], allowed_rtmr3: [$b]}')"
  done
  echo "${node}" > "${dir}/node-policy/published-mrtds.json"
}

assemble() {
  local name="$1" want="$2" kms_tcb="$3" node_tcb="$4" mutate="${5:-}" dir="${TMP}/${1// /_}"
  fixtures "${dir}" "${kms_tcb}" "${node_tcb}"
  if [[ -n "${mutate}" ]]; then (cd "${dir}" && bash -c "${mutate}"); fi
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

# Firmware pairs: the KMS list is the probe's pair, then the carried ones; the
# node list is the node release's. The legacy lists are what the pairs imply.
policy_file="${TMP}/a_strict_release/release-assets/kms-attestation-policy.locked-read-only.json"
report 2 "$(jq '.policy.kms_allowed_firmware | length' "${policy_file}")" "the KMS pairs are the fresh pair and the carried one"
report "$(hex 13)/$(hex 52)" "$(jq -r '.policy.kms_allowed_mrtd | join("/")' "${policy_file}")" "the KMS legacy MRTD list is the pairs' MRTDs, fresh first"
report "$(hex 15)" "$(jq -r '.policy.node_allowed_firmware[0].mrtd' "${policy_file}")" "the node pair is the node release's"
report "$(hex 15)" "$(jq -r '.policy.node_allowed_rtmr0 | join("/")' "${policy_file}")" "the node legacy RTMR0 list is the pair's"
assemble "a carried pair equal to the fresh one" accepted "${UP}" "${UP}" \
  "jq -n --arg b \"\$(jq -r '.policy.allowed_mrtd[0]' probe-artifacts/kms-probe-${VERSION}-locked-read-only/kms-measurements.json)\" '[{mrtd: \$b, rtmr0: \$b}]' > probe-artifacts/kms-probe-${VERSION}-locked-read-only/peer-allowed-firmware.json"
report 1 "$(jq '.policy.kms_allowed_firmware | length' "${TMP}/a_carried_pair_equal_to_the_fresh_one/release-assets/kms-attestation-policy.locked-read-only.json")" "a carried pair equal to the fresh one is listed once"
# The image bakes up to three carried pairs, so the list publishes all of them after the fresh one.
PEERS="probe-artifacts/kms-probe-${VERSION}-locked-read-only/peer-allowed-firmware.json"
peers_of() { jq -nc --arg a "$(hex "$1")" --arg b "$(hex "$2")" --arg c "$(hex "$3")" '[$a, $b, $c] | map({mrtd: ., rtmr0: .})'; }
mrtds_of() { jq -r '.policy.kms_allowed_firmware | map(.mrtd) | join("/")' "${TMP}/$1/release-assets/kms-attestation-policy.locked-read-only.json"; }
assemble "three carried pairs beside a new one" accepted "${UP}" "${UP}" "echo '$(peers_of 96 97 98)' > ${PEERS}"
report "$(hex 13)/$(hex 96)/$(hex 97)/$(hex 98)" "$(mrtds_of three_carried_pairs_beside_a_new_one)" "a new pair and three carried: all four are published, fresh first"
assemble "three carried pairs led by the fresh one" accepted "${UP}" "${UP}" "echo '$(peers_of 13 97 98)' > ${PEERS}"
report "$(hex 13)/$(hex 97)/$(hex 98)" "$(mrtds_of three_carried_pairs_led_by_the_fresh_one)" "fresh equal to the newest carried pair: three are listed"
assemble "no carried pairs" accepted "${UP}" "${UP}" "echo '[]' > probe-artifacts/kms-probe-${VERSION}-debug/peer-allowed-firmware.json"
report 1 "$(jq '.policy.kms_allowed_firmware | length' "${TMP}/no_carried_pairs/release-assets/kms-attestation-policy.debug.json")" "no carried pairs leaves the fresh pair"
assemble "a missing carried-pairs file" refused "${UP}" "${UP}" "rm probe-artifacts/kms-probe-${VERSION}-debug/peer-allowed-firmware.json"
assemble "a probe with no fresh RTMR0" refused "${UP}" "${UP}" \
  "jq 'del(.policy.allowed_rtmr0)' probe-artifacts/kms-probe-${VERSION}-debug/kms-measurements.json > m.json && mv m.json probe-artifacts/kms-probe-${VERSION}-debug/kms-measurements.json"
assemble "a malformed carried pair" refused "${UP}" "${UP}" "echo '[{\"mrtd\": \"abc\", \"rtmr0\": \"abc\"}]' > probe-artifacts/kms-probe-${VERSION}-debug/peer-allowed-firmware.json"
# A node release from before pairs has one MRTD and one RTMR0, as extract-node-allowlist.sh reads it.
node_edit() { printf "jq '%s' node-policy/published-mrtds.json > n.json && mv n.json node-policy/published-mrtds.json" "$1"; }
assemble "a node release without pairs" accepted "${UP}" "${UP}" "$(node_edit 'del(.profiles["debug"].allowed_firmware)')"
report "$(hex 7)/$(hex 7)" "$(jq -r '.policy.node_allowed_firmware | map(.mrtd + "/" + .rtmr0) | join(" ")' "${TMP}/a_node_release_without_pairs/release-assets/kms-attestation-policy.debug.json")" "its MRTD and RTMR0 become the pair"
assemble "a node release without pairs and two MRTDs" refused "${UP}" "${UP}" "$(node_edit '.profiles["debug"] |= (del(.allowed_firmware) | .allowed_mrtd += ["0"])')"
assemble "a node release with a null pair list" refused "${UP}" "${UP}" "$(node_edit '.profiles["debug"].allowed_firmware = null')"
assemble "a node release with a duplicate pair" refused "${UP}" "${UP}" "jq '.profiles[\"debug\"].allowed_firmware += .profiles[\"debug\"].allowed_firmware' node-policy/published-mrtds.json > n.json && mv n.json node-policy/published-mrtds.json"

# Retired pairs, from a copy of the scripts beside its own deny list.
cp -R "${REPO_ROOT}/scripts/release" "${TMP}/release"
ASSEMBLE="${TMP}/release/kms/assemble-release-assets.sh"
DENY="${TMP}/release/retired-firmware-pairs.json"
retired() { jq -nc --arg h "$(hex "$1")" '[{mrtd: $h, rtmr0: $h}]' >| "${DENY}"; }
# The locked-read-only KMS probe measures pair 13; its node release lists 15.
retired 13
assemble "a retired fresh KMS pair" refused "${UP}" "${UP}"
retired 15
assemble "a node release of only retired pairs" refused "${UP}" "${UP}"
assemble "a retired node pair beside another" accepted "${UP}" "${UP}" \
  "jq '.profiles[\"locked-read-only\"].allowed_firmware += [{mrtd: \"$(hex 99)\", rtmr0: \"$(hex 99)\"}]' node-policy/published-mrtds.json > n.json && mv n.json node-policy/published-mrtds.json"
report "$(hex 99)" "$(jq -r '.policy.node_allowed_firmware | map(.mrtd) | join("/")' "${TMP}/a_retired_node_pair_beside_another/release-assets/kms-attestation-policy.locked-read-only.json")" "the retired node pair is not published"
rm -f "${DENY}"
assemble "a missing deny list" refused "${UP}" "${UP}"
ASSEMBLE="${REPO_ROOT}/scripts/release/kms/assemble-release-assets.sh"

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
