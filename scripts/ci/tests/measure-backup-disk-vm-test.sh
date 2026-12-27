#!/usr/bin/env bash
# measure-backup-disk-vm.sh boots a VM with a data and a backup disk and leaves
# its measurements for the release only when every check of its quote passed.
# Runs the real script with a fake `gcloud` and fake helpers. Also checks the
# sweep and the release job delete the VM.
#
# Usage: scripts/ci/tests/measure-backup-disk-vm-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MEASURE="${REPO_ROOT}/scripts/release/node-image-gcp/measure-backup-disk-vm.sh"
SWEEP="${REPO_ROOT}/scripts/release/node-image-gcp/sweep-attestation-resources.sh"
WORKFLOW="${REPO_ROOT}/.github/workflows/release-node-image-gcp.yaml"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
mkdir -p "${TMP}/stubs"
failures=0

report() {
  if [[ "$1" == "$2" ]]; then echo "ok   $3"; else echo "FAIL $3: got $2, expected $1"; failures=$((failures + 1)); fi
}

cat > "${TMP}/stubs/gcloud" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "${LOG}"
case "$3" in
  create) [[ "${FAIL:-}" != create ]] || { echo "PERMISSION_DENIED" >&2; exit 1; } ;;
  describe) [[ "${FAIL:-}" == address ]] || echo 192.0.2.7 ;;
esac
STUB
cat > "${TMP}/stubs/python3" <<'STUB'
#!/usr/bin/env bash
helper="$(basename "$1" .py)"; shift
echo "${helper} $*" >> "${LOG}"
[[ "${FAIL:-}" != "${helper}" ]] || exit 1
arg() { local want="$1"; shift; while [[ $# -gt 0 ]]; do [[ "$1" == "${want}" ]] && { echo "$2"; return; }; shift; done; }
case "${helper}" in
  wait_for_http)
    url="$(arg --url "$@")"
    jq -n --arg n "${url##*nonce=}" '{nonce: $n, mock: false, quote: "cXVvdGU=", measurements: {mrtd: "aa"}, claim: {}}' > "$(arg --output-body "$@")" ;;
  verify_tdx_quote_ita) echo '{}' > "$(arg --output-dir "$@")/external-attestation-token-claims.json" ;;
  extract_tdx_policy_candidates) echo '{"policy": {"allowed_rtmr0": ["bb"]}}' > "$(arg --output-json "$@")" ;;
esac
STUB
chmod +x "${TMP}/stubs"/*

# measure <case>: runs the script with that part failing; prints published or refused.
measure() {
  local dir="${TMP}/$1"
  mkdir -p "${dir}"
  if ! env PATH="${TMP}/stubs:${PATH}" LOG="${dir}/gcloud.log" FAIL="$1" PROFILE=debug INSTANCE_NAME=vm VM_PROJECT=p VM_ZONE=z \
    VM_MACHINE_TYPE=m VM_SUBNETWORK=s FIREWALL_TAG=t IMAGE_NAME=i IMAGE_PROJECT=ip MEROD_VERSION=1 ADMIN_API_PORT=80 \
    ARTIFACTS_DIR="${dir}" COMPUTED_RTMRS=computed.json ITA_API_KEY="${KEY-key}" bash "${MEASURE}" > "${dir}/log" 2>&1; then
    [[ -e "${dir}/measurement-policy-candidates-backup-disk-debug.json" ]] && echo "refused, but left a result" || echo refused
    return
  fi
  jq -r '"published " + .policy.allowed_rtmr0[0]' "${dir}/measurement-policy-candidates-backup-disk-debug.json"
}

report "published bb" "$(measure none)" "a VM that passes every check leaves its measurements"
create="$(grep '^compute instances create' "${TMP}/none/gcloud.log")"
report "data backup" "$(grep -o 'device-name=[a-z]*' <<< "${create}" | cut -d= -f2 | xargs)" "the VM has a data and then a backup disk"
while read -r flags; do
  report yes "$(grep -Fq -- "${flags}" "${TMP}/none/gcloud.log" && echo yes || echo no)" "the VM and its quote get: ${flags}"
done <<'FLAGS'
backup-dir=/backup
ephemeral-store=true
--confidential-compute-type TDX
size=200GB,type=pd-balanced,device-name=data,auto-delete=yes
size=200GB,type=pd-balanced,device-name=backup,auto-delete=yes
--policy-must-match
--require-observed-allowed
compare computed.json
FLAGS

for part in create address wait_for_http verify_tdx_quote_ita extract_tdx_policy_candidates compute_rtmr; do
  report refused "$(measure "${part}")" "no measurements when this fails: ${part}"
done
report refused "$(KEY="" measure no-key)" "no measurements without a key to verify the quote with"

# The names resolve-image-vm-parameters.sh gives, matched by the sweep's own patterns.
# shellcheck disable=SC2016 # matched as written
sweep_regex() { sed -n "s/^$1=\"\(.*\)\"$/\1/p" "${SWEEP}" | sed 's/\${GITHUB_RUN_ID}/123/'; }
for name in tdx-locked-read-only-123-1 tdx-backup-disk-debug-123-1 tdx-backup-disk-locked-read-only-123-2; do
  for regex in run_prefix_regex stale_prefix_regex; do
    report yes "$(grep -Eq "$(sweep_regex "${regex}")" <<< "${name}" && echo yes || echo no)" "the sweep's ${regex} matches ${name}"
  done
done
report no "$(grep -Eq "$(sweep_regex run_prefix_regex)" <<< tdx-backup-disk-debug-124-1 && echo yes || echo no)" "another run's VM is not this run's"

# Without this the second VMs need quota beside the first ones.
measure_step="$(sed -n '/- name: Measure the image on a VM with a backup disk/,/- name: Build per-profile/p' "${WORKFLOW}")"
# shellcheck disable=SC2016 # matched as written
report "delete measure" "$(sed -n -e 's/.*gcloud compute instances \(delete\) "\${{ steps.params.outputs.instance_name }}".*/\1/p' \
  -e 's/.*bash .*\(measure\)-backup-disk-vm.sh/\1/p' <<< "${measure_step}" | xargs)" "the first VM is deleted before the second is created"

# The release job's own delete loop, run against the fake gcloud.
cleanup="$(sed -n '/- name: Cleanup ephemeral TDX VMs/,/- name: Delete branch build image/p' "${WORKFLOW}")"
report yes "$(grep -q 'if: .*always()' <<< "${cleanup}" && echo yes || echo no)" "the release job's clean-up always runs"
env PATH="${TMP}/stubs:${PATH}" LOG="${TMP}/cleanup.log" instance_name=first backup_disk_instance_name=second vm_project=p vm_zone=z \
  bash -c "$(sed -n '/for name in /,/^ *wait$/p' <<< "${cleanup}")"
report "first second" "$(sed -n 's/^compute instances delete \([a-z]*\) .*--delete-disks=all.*/\1/p' "${TMP}/cleanup.log" | sort | xargs)" "it deletes both VMs with their disks"

if [[ "${failures}" -gt 0 ]]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "All backup-disk measurement checks passed"
