#!/usr/bin/env bash
# The node release lists, per profile, this release's firmware pairs (without
# and with a backup disk) and the pairs carried from earlier signed releases, with the legacy MRTD and RTMR0
# lists derived from them. Runs the real assemble-published-mrtd-payload.sh on
# fixtures, with fake `gh`, `cosign` and `syft`; earlier releases have only the
# legacy single MRTD and RTMR0.
#
# Usage: scripts/ci/tests/node-published-firmware-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ASSEMBLE="${REPO_ROOT}/scripts/release/node-image-gcp/assemble-published-mrtd-payload.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
FAKE="${TMP}/fake"
STUBS="${TMP}/stubs"
PROFILES=(debug debug-read-only locked-read-only)
failures=0
mkdir -p "${FAKE}" "${STUBS}"

cat > "${STUBS}/gh" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "release list") { echo mero-tee-v9.9.9; ls -r "${FAKE}"; } | jq -R '{tagName: ., isDraft: false}' | jq -s . ;;
  "release view") ls "${FAKE}/$3" | jq -R . | jq -s '{assets: map({name: .})}' ;;
  "release download")
    tag="$3"; shift 3; dir=""; names=()
    while [[ $# -gt 0 ]]; do
      case "$1" in --dir) dir="$2" ;; --pattern) names+=("$2") ;; esac
      shift
    done
    for n in "${names[@]}"; do cp "${FAKE}/${tag}/${n}" "${dir}/${n}"; done ;;
  *) exit 99 ;;
esac
STUB
cat > "${STUBS}/cosign" <<'STUB'
#!/usr/bin/env bash
[[ -z "${COSIGN_FAIL:-}" ]]
STUB
cat > "${STUBS}/syft" <<'STUB'
#!/usr/bin/env bash
echo "{}" > "${3#spdx-json=}"
STUB
chmod +x "${STUBS}"/*

report() {
  if [[ "$1" == "$2" ]]; then echo "ok   $3: $2"; else echo "FAIL $3: $2, expected $1"; failures=$((failures + 1)); fi
}
hex() { python3 -c 'import sys; print(("%02x" % int(sys.argv[1])) * 48)' "$1"; }

# earlier <version> <mrtd n> <rtmr0 n>: a release with legacy lists only.
earlier() {
  mkdir -p "${FAKE}/mero-tee-v$1"
  jq -n --arg t "$1" --arg m "$(hex "$2")" --arg r "$(hex "$3")" '{tag: $t, role: "node", profiles: (["debug", "debug-read-only", "locked-read-only"] | map({(.): {allowed_mrtd: [$m], allowed_rtmr0: [$r]}}) | add)}' \
    > "${FAKE}/mero-tee-v$1/published-mrtds.json"
  echo bundle > "${FAKE}/mero-tee-v$1/published-mrtds.json.bundle.json"
}
earlier 9.9.8 1 2

# fixtures <dir> <mrtd n> <rtmr0 n>: the probe artifacts of release 9.9.9; RTMR0
# of the VM with a backup disk is n + 100.
fixtures() {
  local dir="$1" mrtd="$2" rtmr0="$3" n=0
  mkdir -p "${dir}/artifacts" "${dir}/mero-tee"
  echo '{"merodVersion": "1.0.0"}' > "${dir}/mero-tee/versions.json"
  for p in "${PROFILES[@]}"; do
    n=$((n + 1))
    jq -n --arg m "$(hex "${mrtd}")" '{mrtd: $m}' > "${dir}/artifacts/mrtd-${p}.json"
    jq -n --arg m "$(hex "${mrtd}")" '{external_verification: {status: "performed", mrtd: $m}}' > "${dir}/artifacts/profile-provenance-${p}.json"
    jq -n --arg m "$(hex "${mrtd}")" --arg r "$(hex "${rtmr0}")" --arg x "$(hex $((20 + n)))" \
      '{schema_version: 1, policy: {allowed_mrtd: [$m], allowed_rtmr0: [$r], allowed_rtmr1: [$x], allowed_rtmr2: [$x], allowed_rtmr3: [$x], allowed_tcb_statuses: ["uptodate"]}}' \
      > "${dir}/artifacts/measurement-policy-candidates-${p}.json"
    jq --arg r "$(hex $((rtmr0 + 100)))" '.policy.allowed_rtmr0 = [$r]' "${dir}/artifacts/measurement-policy-candidates-${p}.json" \
      > "${dir}/artifacts/measurement-policy-candidates-backup-disk-${p}.json"
    jq -n '{claim: {merodVersion: "1.0.0", merodSha256: ("ab" * 32)}}' > "${dir}/artifacts/release-attestation-${p}.json"
  done
}

assemble() {
  local name="$1" want="$2" mrtd="$3" rtmr0="$4" mutate="${5:-}" dir="${TMP}/${1// /_}" got=refused
  fixtures "${dir}" "${mrtd}" "${rtmr0}"
  if [[ -n "${mutate}" ]]; then (cd "${dir}" && bash -c "${mutate}"); fi
  if (cd "${dir}" && PATH="${STUBS}:${PATH}" FAKE="${FAKE}" RELEASE_VERSION=9.9.9 GITHUB_SHA=abc GITHUB_RUN_ID=1 \
      GITHUB_RUN_ATTEMPT=1 GITHUB_STEP_SUMMARY="${dir}/summary.md" GITHUB_REPOSITORY=calimero-network/mero-tee bash "${ASSEMBLE}" >"${dir}/log" 2>&1); then
    got=accepted
  fi
  [[ "${got}" == "${want}" ]] || tail -5 "${dir}/log"
  report "${want}" "${got}" "assemble: ${name}"
}

assemble "a new firmware beside the previous release's" accepted 3 4
published="${TMP}/a_new_firmware_beside_the_previous_release's/artifacts/published-mrtds.json"
for p in "${PROFILES[@]}"; do
  report "$(hex 3)/$(hex 4) $(hex 3)/$(hex 104) $(hex 1)/$(hex 2)" \
    "$(jq -r --arg p "${p}" '.profiles[$p].allowed_firmware | map(.mrtd + "/" + .rtmr0) | join(" ")' "${published}")" "${p}: the pair without a backup disk, the one with, then the carried one"
  report "$(hex 3)/$(hex 1)" "$(jq -r --arg p "${p}" '.profiles[$p].allowed_mrtd | join("/")' "${published}")" "${p}: allowed_mrtd derived from the pairs"
  report "$(hex 4)/$(hex 104)/$(hex 2)" "$(jq -r --arg p "${p}" '.profiles[$p].allowed_rtmr0 | join("/")' "${published}")" "${p}: allowed_rtmr0 derived from the pairs"
done

assemble "the previous release's own firmware" accepted 1 2
report 2 "$(jq '.profiles["debug"].allowed_firmware | length' "${TMP}/the_previous_release's_own_firmware/artifacts/published-mrtds.json")" "a carried pair equal to the fresh one is listed once"

COSIGN_FAIL=1 assemble "an earlier release that does not verify" refused 3 4

assemble "a probe pair that is not hex" refused 3 4 "jq '.policy.allowed_rtmr0 = [\"abc\"]' artifacts/measurement-policy-candidates-debug.json > c.json && mv c.json artifacts/measurement-policy-candidates-debug.json"

assemble "a probe with no RTMR0" refused 3 4 "jq 'del(.policy.allowed_rtmr0)' artifacts/measurement-policy-candidates-debug.json > c.json && mv c.json artifacts/measurement-policy-candidates-debug.json"

BACKUP=artifacts/measurement-policy-candidates-backup-disk-debug.json
# warned <case>: where that release says not to switch on a backup disk.
warned() {
  local dir="${TMP}/$1" where=()
  grep -q '^::warning::Do not switch on a backup disk .*(debug)' "${dir}/log" && where+=(log)
  grep -q '^> .*Do not switch on a backup disk .*(debug)' "${dir}/summary.md" && where+=(summary)
  grep -q '^> .*Do not switch on a backup disk .*(debug)' "${dir}/artifacts/release-notes.md" && where+=(notes)
  echo "${where[*]:-nowhere}"
}
report nowhere "$(warned "a_new_firmware_beside_the_previous_release's")" "no warning when both VMs ran on one firmware"
assemble "another MRTD with a backup disk" accepted 3 4 "jq '.policy.allowed_mrtd = [\"$(hex 9)\"]' ${BACKUP} > c.json && mv c.json ${BACKUP}"
report "log summary notes" "$(warned another_MRTD_with_a_backup_disk)" "two firmware versions are warned about"
assemble "no measurement with a backup disk" refused 3 4 "rm ${BACKUP}"
assemble "a backup-disk VM with no RTMR0" refused 3 4 "jq '.policy.allowed_rtmr0 = [\"\"]' ${BACKUP} > c.json && mv c.json ${BACKUP}"
for r in 1 2 3; do
  assemble "another RTMR${r} with a backup disk" refused 3 4 "jq '.policy.allowed_rtmr${r} = [\"$(hex 9)\"]' ${BACKUP} > c.json && mv c.json ${BACKUP}"
done
assemble "the same pair with a backup disk" accepted 3 4 "cp artifacts/measurement-policy-candidates-debug.json ${BACKUP}"
report 2 "$(jq '.profiles.debug.allowed_firmware | length' "${TMP}/the_same_pair_with_a_backup_disk/artifacts/published-mrtds.json")" "an equal pair with a backup disk is listed once"

earlier 9.9.7 5 6; earlier 9.9.6 7 8; earlier 9.9.5 9 10; earlier 9.9.4 11 12; earlier 9.9.3 13 14; earlier 9.9.2 15 16
assemble "seven earlier firmwares" accepted 3 4
report "$(hex 3) $(hex 3) $(hex 1) $(hex 5) $(hex 7) $(hex 9) $(hex 11) $(hex 13)" \
  "$(jq -r '.profiles.debug.allowed_firmware | map(.mrtd) | join(" ")' "${TMP}/seven_earlier_firmwares/artifacts/published-mrtds.json")" "a node list ends with eight: two fresh and six carried"

# The post-release check of a booted node against the published policy. Releases
# published before pairs have one MRTD and one RTMR0.
CHECK="${REPO_ROOT}/scripts/release/check-node-probe-published.py"
jq -n --arg m "$(hex 1)" --arg r "$(hex 2)" '{policy: {allowed_tcb_statuses: ["uptodate"], allowed_mrtd: [$m], allowed_rtmr0: [$r], allowed_rtmr1: [$m], allowed_rtmr2: [$m]}}' > "${TMP}/probe.json"
# check <want> <name> [jq edit of the debug profile of a legacy published release]
check() {
  local got=refused
  jq --arg m "$(hex 1)" --arg r "$(hex 2)" '{profiles: {debug: {allowed_tcb_statuses: ["uptodate"], allowed_mrtd: [$m], allowed_rtmr0: [$r], allowed_rtmr1: [$m], allowed_rtmr2: [$m]}}} | .profiles.debug |= ('"${3:-.}"')' <<< '{}' >| "${TMP}/published.json"
  python3 "${CHECK}" debug "${TMP}/probe.json" "${TMP}/published.json" >/dev/null 2>&1 && got=accepted
  report "$1" "${got}" "post-release check: $2"
}
# shellcheck disable=SC2016 # jq edits, not shell
{
check accepted "a release published before pairs"
check accepted "the probed pair listed" '.allowed_firmware = [{mrtd: $m, rtmr0: $r}]'
check refused "the probed pair not listed" '.allowed_firmware = [{mrtd: $r, rtmr0: $m}]'
check refused "an empty pair list" '.allowed_firmware = []'
check refused "a null pair list" '.allowed_firmware = null'
check refused "a short value in a pair" '.allowed_firmware = [{mrtd: $m, rtmr0: "ab"}]'
check refused "a pair without rtmr0" '.allowed_firmware = [{mrtd: $m}]'
check refused "no pairs and two MRTDs" '.allowed_mrtd += [$r]'
check refused "other measurements" '.allowed_rtmr1 = [$r]'
}

if [[ "${failures}" -gt 0 ]]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "All node firmware pair checks passed"
