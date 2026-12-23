#!/usr/bin/env bash
# The inference allowlist lists the pair its probe VM measured, unless that pair
# is retired. Runs the real run-inference-probe.sh from a copy of the scripts,
# with gcloud, curl and the two attestation helpers stubbed.
#
# Usage: scripts/ci/tests/inference-probe-retired-pair-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cp -R "${REPO_ROOT}/scripts" "${TMP}/scripts"
mkdir -p "${TMP}/bin"
HEX="$(printf 'ab%.0s' $(seq 48))"
OTHER="$(printf 'cd%.0s' $(seq 48))"
failures=0

printf '#!/usr/bin/env bash\nexit 0\n' > "${TMP}/bin/gcloud"
cat > "${TMP}/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo '{"measureOnly": true, "model": null, "configJson": ""}'
STUB
cat > "${TMP}/bin/python3" <<'STUB'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  [[ "$1" == --output-json ]] && jq -n --arg h "${HEX}" \
    '{policy: {allowed_tcb_statuses: ["uptodate"], allowed_mrtd: [$h], allowed_rtmr0: [$h], allowed_rtmr1: [$h], allowed_rtmr2: [$h], allowed_rtmr3: [$h]}}' > "$2"
  shift
done
STUB
chmod +x "${TMP}"/bin/*

# probe <retired list JSON>: accepted or refused.
probe() {
  echo "$1" >| "${TMP}/scripts/release/retired-firmware-pairs.json"
  if HEX="${HEX}" PATH="${TMP}/bin:${PATH}" IMAGE=i IMAGE_PROJECT=p PROFILE=debug PROBE_NAME=t VM_PROJECT=p VM_ZONE=z \
      VM_MACHINE_TYPE=a3 ITA_API_KEY=k OUT_DIR="${TMP}/out" GITHUB_STEP_SUMMARY="${TMP}/summary" \
      bash "${TMP}/scripts/release/inference/run-inference-probe.sh" >"${TMP}/log" 2>&1; then
    echo accepted
  else
    echo refused
  fi
}
report() {
  if [[ "$2" == "$1" ]]; then echo "ok   $3"; else echo "FAIL $3: got $2, expected $1"; tail -5 "${TMP}/log"; failures=$((failures + 1)); fi
}

report accepted "$(probe '[]')" "a measured pair that is not retired"
report refused "$(probe "[{\"mrtd\": \"${HEX}\", \"rtmr0\": \"${HEX}\"}]")" "a measured pair that is retired"
report absent "$([[ -e "${TMP}/out/inference-attestation-policy.debug.json" ]] && echo present || echo absent)" "no policy is left behind for a retired pair"
report accepted "$(probe "[{\"mrtd\": \"${HEX}\", \"rtmr0\": \"${OTHER}\"}]")" "another pair sharing its MRTD is retired"

exit $((failures > 0))
