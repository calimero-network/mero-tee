#!/usr/bin/env bash
# scripts/release/firmware-pairs.jq is the one definition of a valid firmware pair
# list, used by the release assembly and the release verifiers.
#
# Usage: scripts/ci/tests/firmware-pairs-jq-test.sh
# shellcheck disable=SC2016 # the single-quoted strings are jq programs
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
failures=0
A="$(printf 'ab%.0s' $(seq 48))"
B="$(printf 'cd%.0s' $(seq 48))"

# check <want true|false> <name> <filter> <json>
check() {
  local want="$1" name="$2" filter="$3" json="$4" got
  got="$(jq -L "${REPO_ROOT}/scripts/release" -r --arg a "${A}" --arg b "${B}" "include \"firmware-pairs\"; ${filter}" <<< "${json}" 2>/dev/null || echo error)"
  if [[ "${got}" == "${want}" ]]; then echo "ok   ${name}: ${got}"; else echo "FAIL ${name}: ${got}, expected ${want}"; failures=$((failures + 1)); fi
}

P='{"mrtd": $a, "rtmr0": $a}'
Q='{"mrtd": $b, "rtmr0": $a}'
jqin() { jq -nc --arg a "${A}" --arg b "${B}" "$1"; }

check true "one pair" 'firmware_pairs_ok' "$(jqin "[${P}]")"
check true "two pairs sharing an MRTD" 'firmware_pairs_ok' "$(jqin "[${P}, ${Q}]")"
check false "no pairs" 'firmware_pairs_ok' '[]'
check false "not a list" 'firmware_pairs_ok' "$(jqin "${P}")"
check false "a duplicate" 'firmware_pairs_ok' "$(jqin "[${P}, ${P}]")"
check false "a duplicate in another case" 'firmware_pairs_ok' "$(jqin "[${P}, {mrtd: (\$a | ascii_upcase), rtmr0: \$a}]")"
check false "a short value" 'firmware_pairs_ok' "$(jqin "[{mrtd: \$a[1:], rtmr0: \$a}]")"
check false "a trailing newline" 'firmware_pairs_ok' "$(jqin "[{mrtd: (\$a + \"\\n\"), rtmr0: \$a}]")"
check false "a missing key" 'firmware_pairs_ok' "$(jqin '[{mrtd: $a}]')"
check false "33 pairs" 'firmware_pairs_ok' "$(jqin '[range(33)] | map({mrtd: ($a[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $a})')"
check true "32 pairs" 'firmware_pairs_ok' "$(jqin '[range(32)] | map({mrtd: ($a[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $a})')"

PROFILE_OK="$(jqin "{allowed_firmware: [${P}, ${Q}], allowed_mrtd: [\$a, \$b], allowed_rtmr0: [\$a]}")"
check true "a profile whose legacy lists are derived" 'node_profile_firmware_ok' "${PROFILE_OK}"
check true "a profile from before pairs" 'node_profile_firmware_ok' "$(jqin '{allowed_mrtd: [$a], allowed_rtmr0: [$a]}')"
check false "a profile whose MRTD list disagrees" 'node_profile_firmware_ok' "$(jq -c '.allowed_mrtd = [.allowed_mrtd[0]]' <<< "${PROFILE_OK}")"
check false "a profile whose RTMR0 list disagrees" 'node_profile_firmware_ok' "$(jq -c --arg b "${B}" '.allowed_rtmr0 = [$b]' <<< "${PROFILE_OK}")"
check false "a profile with an empty pair list" 'node_profile_firmware_ok' "$(jq -c '.allowed_firmware = []' <<< "${PROFILE_OK}")"

POLICY_OK="$(jqin "{policy: {kms_allowed_firmware: [${P}], kms_allowed_mrtd: [\$a], kms_allowed_rtmr0: [\$a], node_allowed_firmware: [${P}, ${Q}], node_allowed_mrtd: [\$a, \$b], node_allowed_rtmr0: [\$a]}}")"
check true "a KMS policy whose legacy lists are derived" '.policy | kms_policy_firmware_ok' "${POLICY_OK}"
check true "a KMS policy from before pairs" '.policy | kms_policy_firmware_ok' "$(jqin '{policy: {kms_allowed_mrtd: [$a]}}')"
check false "a KMS policy with a bad node pair" '.policy | kms_policy_firmware_ok' "$(jq -c '.policy.node_allowed_firmware[0].mrtd = "abc"' <<< "${POLICY_OK}")"
check false "a KMS policy whose KMS legacy list disagrees" '.policy | kms_policy_firmware_ok' "$(jq -c --arg b "${B}" '.policy.kms_allowed_mrtd = [$b]' <<< "${POLICY_OK}")"

if [[ "${failures}" -gt 0 ]]; then echo "${failures} check(s) failed"; exit 1; fi
echo "All firmware pair rule checks passed"
