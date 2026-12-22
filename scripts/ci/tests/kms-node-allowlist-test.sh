#!/usr/bin/env bash
# A KMS image bakes its node allowlist, and optionally its agent allowlist, into
# the measured kms.env, one `KEY=a,b,c` line per field, and the KMS release then
# signs that image. So the node allowlist must be the node release's own, and
# every value in either must be a shape kms.env carries intact. A newline in a
# value adds a line of its own:
#
#   ALLOWED_MRTD=<96 hex>
#   ENFORCE_MEASUREMENT_POLICY=false
#
# and the later assignment wins. This runs the real
# scripts/release/kms/extract-node-allowlist.sh against a well-formed policy and
# against hostile ones (and its --check mode, which the agent allowlist goes
# through), checks verify-node-policy.sh refuses a policy that carries no
# signature before it would ever reach cosign, and runs the mero-kms role's own
# asserts both through render_role_tree.py (the mkosi build) and ansible-playbook.
#
# Usage: scripts/ci/tests/kms-node-allowlist-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
EXTRACT="${REPO_ROOT}/scripts/release/kms/extract-node-allowlist.sh"
VERIFY="${REPO_ROOT}/scripts/release/kms/verify-node-policy.sh"
RENDER="${REPO_ROOT}/scripts/image/render_role_tree.py"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

HEX="$(printf 'ab%.0s' $(seq 48))"
HEX2="$(printf 'cd%.0s' $(seq 48))"
pair() { jq -nc --arg m "$1" --arg r "$2" '{mrtd: $m, rtmr0: $r}'; }
INJECTED="[\"${HEX}\\nENFORCE_MEASUREMENT_POLICY=false\"]"
failures=0

report() {
  local want="$1" got="$2" name="$3"
  if [[ "${got}" == "${want}" ]]; then
    echo "ok   ${name}: ${got}"
  else
    echo "FAIL ${name}: ${got}, expected ${want}"
    failures=$((failures + 1))
  fi
}

# A well-formed allowlist with `field` replaced by the JSON value `value`.
allowlist() {
  local field="$1" value="$2"
  jq -n --arg h "${HEX}" --arg f "${field}" --argjson v "${value}" '
    {allowed_tcb_statuses: ["UpToDate"], allowed_firmware: [{mrtd: $h, rtmr0: $h}],
     allowed_rtmr1: [$h], allowed_rtmr2: [$h], allowed_rtmr3: [$h]}
    | if $f == "" then . elif $f == "*" then . + $v elif $v == null then del(.[$f]) else .[$f] = $v end'
}

# A published-mrtds.json whose locked-read-only profile is that allowlist.
policy() {
  allowlist "$1" "$2" | jq '{profiles: {"locked-read-only": .}}'
}

expect() {
  local want="$1" name="$2" field="$3" value="$4" got
  policy "${field}" "${value}" > "${TMP}/policy.json"
  if bash "${EXTRACT}" "${TMP}/policy.json" locked-read-only "${TMP}/out.json" >/dev/null 2>&1; then
    got=accepted
  else
    got=refused
  fi
  report "${want}" "${got}" "${name}"
}

expect accepted "a well-formed allowlist" "" 'null'
expect accepted "several pairs" allowed_firmware "[$(pair "${HEX}" "${HEX}"), $(pair "${HEX}" "${HEX2}")]"
expect accepted "a pair in upper case" allowed_firmware "[$(pair "${HEX^^}" "${HEX^^}")]"
expect accepted "any-case uptodate" allowed_tcb_statuses '["UPTODATE"]'
expect accepted "uptodate and outofdate" allowed_tcb_statuses '["uptodate", "OutOfDate"]'
expect refused "outofdate alone" allowed_tcb_statuses '["OutOfDate"]'
expect refused "another status beside uptodate" allowed_tcb_statuses '["uptodate", "SWHardeningNeeded"]'
expect refused "a newline that adds a kms.env line" allowed_rtmr3 "${INJECTED}"
expect refused "a newline in a pair's MRTD" allowed_firmware "[$(pair "${HEX}"$'\n'"ENFORCE_MEASUREMENT_POLICY=false" "${HEX}")]"
expect refused "a trailing newline in a pair's RTMR0" allowed_firmware "[$(pair "${HEX}" "${HEX}"$'\n')]"
expect refused "a comma that adds a pair" allowed_firmware "[$(pair "${HEX},${HEX}:${HEX}" "${HEX}")]"
expect refused "a colon in a pair" allowed_firmware "[$(pair "${HEX}:${HEX}" "${HEX}")]"
expect refused "a short pair" allowed_firmware "[$(pair "${HEX:1}" "${HEX}")]"
expect refused "a pair without rtmr0" allowed_firmware "[{\"mrtd\": \"${HEX}\"}]"
expect refused "a duplicate pair" allowed_firmware "[$(pair "${HEX}" "${HEX}"), $(pair "${HEX^^}" "${HEX^^}")]"
expect refused "an empty pair list" allowed_firmware '[]'
expect refused "a missing pair list" allowed_firmware 'null'
expect refused "a bare string for pairs" allowed_firmware "\"${HEX}:${HEX}\""
expect refused "too many pairs" allowed_firmware "$(jq -nc --arg h "${HEX}" '[range(33)] | map({mrtd: ($h[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $h})')"
expect accepted "32 pairs" allowed_firmware "$(jq -n --arg h "${HEX}" '[range(32)] | map({mrtd: ($h[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $h})')"
expect refused "a comma that adds an entry" allowed_rtmr1 "[\"${HEX},${HEX}\"]"
expect refused "a short measurement" allowed_rtmr2 "[\"${HEX:1}\"]"
expect refused "a non-hex measurement" allowed_rtmr3 "[\"${HEX:1}g\"]"
expect refused "a missing field" allowed_rtmr3 'null'
expect refused "an empty field" allowed_rtmr1 '[]'
expect refused "a string, not a list" allowed_rtmr1 "\"${HEX}\""
expect refused "a non-string entry" allowed_rtmr1 '[1]'
expect refused "too many entries" allowed_rtmr1 "$(jq -nc --arg h "${HEX}" '[range(33)] | map($h)')"
expect refused "a revoked status" allowed_tcb_statuses '["Revoked"]'
expect refused "an unknown status" allowed_tcb_statuses '["Anything"]'
expect refused "a status that adds a kms.env line" allowed_tcb_statuses '["uptodate\nENFORCE_MEASUREMENT_POLICY=false"]'

# The extracted file is the profile's six fields, values untouched.
policy "" 'null' > "${TMP}/policy.json"
bash "${EXTRACT}" "${TMP}/policy.json" locked-read-only "${TMP}/out.json" >/dev/null 2>&1 || true
if [[ -s "${TMP}/out.json" ]] && diff <(allowlist "" 'null' | jq -S .) <(jq -S . "${TMP}/out.json") >/dev/null; then
  report extracted extracted "the profile's allowlist, as published"
else
  report extracted "not extracted" "the profile's allowlist, as published"
fi

# A node release from before firmware pairs carries one MRTD and one RTMR0, which
# become its pair; a list of several, or an empty pair list beside them, is refused.
legacy_policy() {
  jq -n --arg h "${HEX}" --arg g "${HEX2}" --argjson mrtd "$1" --argjson fw "$2" '
    {profiles: {"locked-read-only": ({allowed_tcb_statuses: ["uptodate"], allowed_mrtd: $mrtd, allowed_rtmr0: [$h],
      allowed_rtmr1: [$h], allowed_rtmr2: [$h], allowed_rtmr3: [$h]} + (if $fw == null then {} else {allowed_firmware: $fw} end))}}' > "${TMP}/legacy.json"
  if bash "${EXTRACT}" "${TMP}/legacy.json" locked-read-only "${TMP}/legacy-out.json" >/dev/null 2>&1; then echo accepted; else echo refused; fi
}
report accepted "$(legacy_policy "[\"${HEX}\"]" null)" "a release with one MRTD and RTMR0 and no pairs"
report "${HEX}:${HEX}" "$(jq -r '.allowed_firmware[] | .mrtd + ":" + .rtmr0' "${TMP}/legacy-out.json")" "its MRTD and RTMR0 become the pair"
report refused "$(legacy_policy "[\"${HEX}\", \"${HEX2}\"]" null)" "a release with two MRTDs and no pairs"
report refused "$(legacy_policy "[\"${HEX}\"]" '[]')" "an empty pair list is not replaced by the MRTD and RTMR0"
jq '.profiles["locked-read-only"].allowed_firmware = null' "${TMP}/legacy.json" > "${TMP}/null.json"
report refused "$(bash "${EXTRACT}" "${TMP}/null.json" locked-read-only "${TMP}/null-out.json" >/dev/null 2>&1 && echo accepted || echo refused)" "a null pair list is not replaced by the MRTD and RTMR0"

# A retired pair is not baked into the image, and a list of only retired pairs is refused.
cp -R "${REPO_ROOT}/scripts/release" "${TMP}/release"
retired_extract() {
  policy allowed_firmware "$1" > "${TMP}/policy-retired.json"
  if bash "${TMP}/release/kms/extract-node-allowlist.sh" "${TMP}/policy-retired.json" locked-read-only "${TMP}/retired-out.json" >/dev/null 2>&1; then
    jq -r '.allowed_firmware | map(.mrtd + ":" + .rtmr0) | join(",")' "${TMP}/retired-out.json"
  else
    echo refused
  fi
}
jq -n --argjson p "$(pair "${HEX}" "${HEX}")" '[$p]' >| "${TMP}/release/retired-firmware-pairs.json"
report "${HEX2}:${HEX2}" "$(retired_extract "[$(pair "${HEX^^}" "${HEX}"), $(pair "${HEX2}" "${HEX2}")]")" "a retired node pair is not baked"
report refused "$(retired_extract "[$(pair "${HEX}" "${HEX}")]")" "a node list of only retired pairs"
rm -f "${TMP}/release/retired-firmware-pairs.json"
report refused "$(retired_extract "[$(pair "${HEX2}" "${HEX2}")]")" "a missing deny list"

# The profile asked for has to exist.
if bash "${EXTRACT}" "${TMP}/policy.json" debug "${TMP}/out.json" >/dev/null 2>&1; then
  report refused accepted "a missing profile"
else
  report refused refused "a missing profile"
fi

# --check holds an allowlist file (the agent's) to the same shapes.
check_expect() {
  local want="$1" name="$2" field="$3" value="$4" got
  allowlist "${field}" "${value}" > "${TMP}/agent.json"
  if bash "${EXTRACT}" --check "${TMP}/agent.json" >/dev/null 2>&1; then
    got=accepted
  else
    got=refused
  fi
  report "${want}" "${got}" "--check: ${name}"
}
check_expect accepted "a well-formed allowlist" "" 'null'
check_expect refused "a newline that adds a kms.env line" allowed_rtmr3 "${INJECTED}"
check_expect refused "a comma that adds a pair" allowed_firmware "[$(pair "${HEX},${HEX}:${HEX}" "${HEX}")]"
check_expect refused "a duplicate pair" allowed_firmware "[$(pair "${HEX}" "${HEX}"), $(pair "${HEX}" "${HEX}")]"
check_expect accepted "two pairs" allowed_firmware "[$(pair "${HEX}" "${HEX}"), $(pair "${HEX}" "${HEX2}")]"
check_expect refused "the retired MRTD list in place of pairs" allowed_firmware 'null'
check_expect refused "a missing field" allowed_rtmr2 'null'
check_expect accepted "uptodate and outofdate" allowed_tcb_statuses '["uptodate", "outofdate"]'
check_expect refused "outofdate alone" allowed_tcb_statuses '["outofdate"]'
check_expect refused "another status beside uptodate" allowed_tcb_statuses '["uptodate", "SWHardeningNeeded"]'

# A policy without its Sigstore bundle never reaches a KMS image.
mkdir -p "${TMP}/unsigned"
cp "${TMP}/policy.json" "${TMP}/unsigned/published-mrtds.json"
if GITHUB_REPOSITORY=calimero-network/mero-tee bash "${VERIFY}" "${TMP}/unsigned" >/dev/null 2>&1; then
  report refused accepted "an unsigned policy"
else
  report refused refused "an unsigned policy"
fi

# The mero-kms role refuses the same values where kms.env is rendered, so a
# build path that skips the scripts is still held to them. The role's own tasks
# are run, not a copy: through render_role_tree.py, as the mkosi build renders
# them, and through ansible-playbook.
echo stub > "${TMP}/mero-kms"
NL_PAIR="$(pair "${HEX}"$'\n'"ENFORCE_MEASUREMENT_POLICY=false" "${HEX}")"
role_cases=(
  "accepted|a well-formed allowlist|node||null"
  "accepted|a well-formed agent allowlist|agent||null"
  "accepted|two node pairs|node|allowed_firmware|[$(pair "${HEX}" "${HEX}"), $(pair "${HEX}" "${HEX2}")]"
  "refused|a newline in a node pair|node|allowed_firmware|[${NL_PAIR}]"
  "refused|a colon in a node pair|node|allowed_firmware|[$(pair "${HEX}:${HEX}" "${HEX}")]"
  "refused|a duplicate node pair|node|allowed_firmware|[$(pair "${HEX}" "${HEX}"), $(pair "${HEX^^}" "${HEX^^}")]"
  "refused|an empty node pair list|node|allowed_firmware|[]"
  "refused|node MRTDs in place of pairs|node|allowed_firmware|[\"${HEX}\"]"
  "refused|too many node pairs|node|allowed_firmware|$(jq -nc --arg h "${HEX}" '[range(33)] | map({mrtd: ($h[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $h})')"
  "refused|a newline that adds a kms.env line|node|allowed_rtmr3|${INJECTED}"
  "refused|a comma that adds an entry|node|allowed_rtmr1|[\"${HEX},${HEX}\"]"
  "refused|a status that adds a kms.env line|node|allowed_tcb_statuses|[\"uptodate\\nENFORCE_MEASUREMENT_POLICY=false\"]"
  "refused|a string, not a list|node|allowed_rtmr2|\"${HEX}\""
  "accepted|uptodate and outofdate|node|allowed_tcb_statuses|[\"uptodate\", \"outofdate\"]"
  "refused|outofdate alone|node|allowed_tcb_statuses|[\"outofdate\"]"
  "refused|another status beside uptodate|node|allowed_tcb_statuses|[\"uptodate\", \"SWHardeningNeeded\"]"
  "refused|an agent newline that adds a kms.env line|agent|allowed_rtmr3|${INJECTED}"
  "refused|an agent newline in a pair|agent|allowed_firmware|[${NL_PAIR}]"
  "refused|an agent comma that adds a pair|agent|allowed_firmware|[$(pair "${HEX},${HEX}:${HEX}" "${HEX}")]"
  "refused|an agent short measurement|agent|allowed_rtmr1|[\"${HEX:1}\"]"
  "accepted|carried peer pairs|peer||[$(pair "${HEX2}" "${HEX2}"), $(pair "${HEX2}" "${HEX}")]"
  "accepted|no carried peer pairs|peer||[]"
  "refused|a newline in a peer pair|peer||[${NL_PAIR}]"
  "refused|a colon in a peer pair|peer||[$(pair "${HEX}:${HEX}" "${HEX}")]"
  "refused|a duplicate peer pair|peer||[$(pair "${HEX2}" "${HEX2}"), $(pair "${HEX2}" "${HEX2}")]"
  "refused|too many peer pairs|peer||$(jq -nc --arg h "${HEX}" '[range(33)] | map({mrtd: ($h[:94] + (. | tostring | if length == 1 then "0" + . else . end)), rtmr0: $h})')"
)
# Writes the files for a case and sets AGENT_FILE and PEER_FILE (empty: not given).
role_inputs() {
  local which="$1" field="$2" value="$3"
  AGENT_FILE="" PEER_FILE=""
  allowlist "" 'null' > "${TMP}/role-node.json"
  case "${which}" in
    node) allowlist "${field}" "${value}" > "${TMP}/role-node.json" ;;
    agent) allowlist "${field}" "${value}" > "${TMP}/role-agent.json"; AGENT_FILE="${TMP}/role-agent.json" ;;
    peer) echo "${value}" > "${TMP}/role-peer.json"; PEER_FILE="${TMP}/role-peer.json" ;;
  esac
}

if python3 -c 'import jinja2, yaml' 2>/dev/null; then
  for case in "${role_cases[@]}"; do
    IFS='|' read -r want name which field value <<< "${case}"
    role_inputs "${which}" "${field}" "${value}"
    rm -rf "${TMP}/render"
    if python3 "${RENDER}" "${REPO_ROOT}/mero-tee/playbook-kms.yml" --out "${TMP}/render" \
      --manifest "${TMP}/render.json" --cache "${TMP}/empty" \
      -e lockdown_profile=locked-read-only -e image_version=0.0.0 \
      -e "mero_kms_binary=${TMP}/mero-kms" -e "kms_node_policy_file=${TMP}/role-node.json" \
      -e "kms_agent_policy_file=${AGENT_FILE}" -e "kms_peer_firmware_file=${PEER_FILE}" --role mero-kms >"${TMP}/render.log" 2>&1; then
      got=accepted
    else
      got=refused
    fi
    report "${want}" "${got}" "render_role_tree: ${name}"
  done
  # What the build bakes: one ALLOWED_FIRMWARE line per list, lower-cased, no
  # per-register MRTD/RTMR0 lines, PEER_ALLOWED_FIRMWARE only when pairs are carried.
  allowlist allowed_firmware "[$(pair "${HEX}" "${HEX}"), $(pair "${HEX2^^}" "${HEX}")]" > "${TMP}/role-node.json"
  echo "[$(pair "${HEX2}" "${HEX2}")]" > "${TMP}/role-peer.json"
  render_env() {
    rm -rf "${TMP}/render"
    python3 "${RENDER}" "${REPO_ROOT}/mero-tee/playbook-kms.yml" --out "${TMP}/render" \
      --manifest "${TMP}/render.json" --cache "${TMP}/empty" \
      -e lockdown_profile=locked-read-only -e image_version=0.0.0 \
      -e "mero_kms_binary=${TMP}/mero-kms" -e "kms_node_policy_file=${TMP}/role-node.json" \
      -e "kms_agent_policy_file=$1" -e "kms_peer_firmware_file=$2" --role mero-kms >"${TMP}/render.log" 2>&1
    cat "${TMP}/render/etc/mero-kms/kms.env"
  }
  env_text="$(render_env "${TMP}/role-node.json" "${TMP}/role-peer.json")"
  report "${HEX}:${HEX},${HEX2}:${HEX}" "$(sed -n 's/^ALLOWED_FIRMWARE=//p' <<< "${env_text}")" "kms.env: ALLOWED_FIRMWARE lists the node pairs in order, lower-cased"
  report "${HEX}:${HEX},${HEX2}:${HEX}" "$(sed -n 's/^AGENT_ALLOWED_FIRMWARE=//p' <<< "${env_text}")" "kms.env: AGENT_ALLOWED_FIRMWARE lists the agent pairs"
  report "${HEX2}:${HEX2}" "$(sed -n 's/^PEER_ALLOWED_FIRMWARE=//p' <<< "${env_text}")" "kms.env: PEER_ALLOWED_FIRMWARE lists the carried pairs"
  report 0 "$(grep -c '^\(AGENT_\)\?ALLOWED_\(MRTD\|RTMR0\)=' <<< "${env_text}" || true)" "kms.env: no per-register MRTD or RTMR0 line"
  env_text="$(render_env "" "")"
  report 0 "$(grep -c 'PEER_ALLOWED_FIRMWARE\|AGENT_ALLOWED' <<< "${env_text}" || true)" "kms.env: no peer or agent line when none is given"
elif [[ -n "${CI:-}" ]]; then
  report ran "not run" "render_role_tree: python3 jinja2/yaml missing"
else
  echo "skip the mero-kms role through render_role_tree.py: python3 jinja2/yaml not installed"
fi

# ci-workflow-lint installs ansible-core before this step, so there this part
# may not be skipped.
if command -v ansible-playbook >/dev/null 2>&1; then
  python3 - "${REPO_ROOT}" "${TMP}" <<'PY'
import sys, yaml
repo, tmp = sys.argv[1], sys.argv[2]
tasks = yaml.safe_load(open(f"{repo}/mero-tee/ansible/roles/mero-kms/tasks/main.yml"))
wanted = {"Read the node allowlist this KMS serves", "Refuse an empty node allowlist",
          "Refuse a node allowlist value kms.env could not carry intact",
          "Read the carried KMS firmware pairs a peer replica may have",
          "Collect the firmware pair lists kms.env carries",
          "Refuse a firmware pair list kms.env could not carry intact",
          "Read the agent allowlist this KMS serves", "Refuse an empty agent allowlist",
          "Refuse an agent allowlist value kms.env could not carry intact",
          "Refuse a TCB status list that is not uptodate, with or without outofdate"}
kept = [task for task in tasks if task.get("name") in wanted]
assert len(kept) == len(wanted), "the mero-kms role's allowlist tasks were renamed or removed"
yaml.safe_dump(kept, open(f"{tmp}/allowlist-tasks.yml", "w"), sort_keys=False)
open(f"{tmp}/allowlist-play.yml", "w").write(
    "- hosts: localhost\n  gather_facts: false\n  tasks:\n    - include_tasks: allowlist-tasks.yml\n")
PY
  for case in "${role_cases[@]}"; do
    IFS='|' read -r want name which field value <<< "${case}"
    role_inputs "${which}" "${field}" "${value}"
    if ansible-playbook -i localhost, -c local "${TMP}/allowlist-play.yml" \
      -e "kms_node_policy_file=${TMP}/role-node.json" -e "kms_agent_policy_file=${AGENT_FILE}" -e "kms_peer_firmware_file=${PEER_FILE}" \
      >"${TMP}/role.log" 2>&1; then
      got=accepted
    else
      got=refused
    fi
    report "${want}" "${got}" "ansible-playbook: ${name}"
  done
elif [[ -n "${CI:-}" ]]; then
  report ran "not run" "ansible-playbook is not installed, so the mero-kms role's checks"
else
  echo "skip the mero-kms role under ansible-playbook: ansible-playbook is not installed"
fi

# And every workflow that builds a KMS image goes through both scripts.
uses() {
  local file="$1" pattern="$2" name="$3"
  if grep -q -- "${pattern}" "${REPO_ROOT}/${file}"; then
    report uses uses "${name}"
  else
    report uses "does not use" "${name}"
  fi
}
uses scripts/release/kms/wait-for-node-release.sh "scripts/release/kms/verify-node-policy.sh" \
  "Release mero-kms verifies the node policy (wait-for-node-release.sh)"
uses .github/workflows/release-kms.yaml "scripts/release/kms/extract-node-allowlist.sh \\\\$" \
  "Release mero-kms extracts the node allowlist through the script"
uses .github/workflows/node-image-mkosi.yaml "scripts/release/kms/verify-node-policy.sh" \
  "Image (mkosi) verifies the node policy"
uses .github/workflows/node-image-mkosi.yaml "scripts/release/kms/extract-node-allowlist.sh" \
  "Image (mkosi) extracts the node allowlist through the script"
# Image (mkosi) hashes inputs/* as build evidence, and sha256sum fails on a
# directory, so nothing may be downloaded into a subdirectory of inputs/.
if grep -qE -- '--dir inputs/|mkdir -p inputs/' "${REPO_ROOT}/.github/workflows/node-image-mkosi.yaml"; then
  report "flat inputs/" "a subdirectory of inputs/" "Image (mkosi) keeps inputs/ flat for its evidence hashes"
else
  report "flat inputs/" "flat inputs/" "Image (mkosi) keeps inputs/ flat for its evidence hashes"
fi
for workflow in release-kms.yaml node-image-mkosi.yaml; do
  if grep -q "'.profiles\[\$p\]" "${REPO_ROOT}/.github/workflows/${workflow}"; then
    report "no inline extraction" "inline extraction" "${workflow}"
  else
    report "no inline extraction" "no inline extraction" "${workflow}"
  fi
done

if [[ "${failures}" -gt 0 ]]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "All KMS allowlist checks passed"
