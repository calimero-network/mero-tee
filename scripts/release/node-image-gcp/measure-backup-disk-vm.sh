#!/usr/bin/env bash
set -euo pipefail

# Measure the profile's image on a VM with a data and a backup disk. RTMR0
# covers the VM's disks, so a node with a backup disk has another one than the
# VM the release measures first. The quote passes the same checks as that VM's.
#
# Env: PROFILE, INSTANCE_NAME, VM_PROJECT, VM_ZONE, VM_MACHINE_TYPE,
#   VM_SUBNETWORK, FIREWALL_TAG, IMAGE_NAME, IMAGE_PROJECT, MEROD_VERSION,
#   ADMIN_API_PORT, ARTIFACTS_DIR, COMPUTED_RTMRS (the build's computed.json),
#   ITA_API_KEY, and optionally ITA_APPRAISAL_URL, ITA_POLICY_IDS,
#   ITA_POLICY_MUST_MATCH, ALLOW_OUTOFDATE.
# Writes ${ARTIFACTS_DIR}/measurement-policy-candidates-backup-disk-<profile>.json,
# only when every check passed; the release is not assembled without it.
# The caller deletes the VM, also when this fails.

ATTEST_TIMEOUT_SECONDS=450

for var in PROFILE INSTANCE_NAME VM_PROJECT VM_ZONE VM_MACHINE_TYPE VM_SUBNETWORK FIREWALL_TAG IMAGE_NAME \
  IMAGE_PROJECT MEROD_VERSION ADMIN_API_PORT ARTIFACTS_DIR COMPUTED_RTMRS ITA_API_KEY; do
  [[ -n "${!var:-}" ]] || { echo "::error::${var} is required"; exit 1; }
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
out="${ARTIFACTS_DIR}/backup-disk-${PROFILE}"
mkdir -p "${out}"

# shellcheck source=/dev/null
source "${repo_root}/scripts/ci/gcp_create_instance.sh"

# The disks in the order mdma attaches them. With `backup-dir` the image stops
# at boot unless the backup disk is there and mounts, so an answer proves it.
gcp_create_instance "${INSTANCE_NAME}" "${VM_PROJECT}" "${VM_ZONE}" \
  --machine-type "${VM_MACHINE_TYPE}" \
  --confidential-compute-type "TDX" \
  --maintenance-policy "TERMINATE" \
  --min-cpu-platform "Intel Sapphire Rapids" \
  --no-service-account \
  --no-scopes \
  --image "${IMAGE_NAME}" \
  --image-project "${IMAGE_PROJECT}" \
  --subnet "${VM_SUBNETWORK}" \
  --metadata "merod-version=${MEROD_VERSION},ephemeral-store=true,backup-dir=/backup" \
  --create-disk "size=200GB,type=pd-balanced,device-name=data,auto-delete=yes" \
  --create-disk "size=200GB,type=pd-balanced,device-name=backup,auto-delete=yes" \
  --tags "merotee,${FIREWALL_TAG}"

nat_ip="$(gcloud compute instances describe "${INSTANCE_NAME}" --project "${VM_PROJECT}" --zone "${VM_ZONE}" \
  --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
[[ -n "${nat_ip}" ]] || { echo "::error::the backup-disk VM has no external IP"; exit 1; }

if ! bash "${repo_root}/scripts/ci/probes/node_release_attestation.sh" \
  "http://${nat_ip}:${ADMIN_API_PORT}" "${out}" "${ATTEST_TIMEOUT_SECONDS}"; then
  gcloud compute instances get-serial-port-output "${INSTANCE_NAME}" \
    --project "${VM_PROJECT}" --zone "${VM_ZONE}" > "${out}/serial-port-1.log" 2>/dev/null || true
  tail -120 "${out}/serial-port-1.log" || true
  echo "::error::the ${PROFILE} image gave no release attestation on a VM with a backup disk"
  exit 1
fi

policy_flags=()
if [[ -n "${ITA_POLICY_IDS:-}" ]]; then policy_flags+=(--policy-ids "${ITA_POLICY_IDS}"); fi
if [[ "${ITA_POLICY_MUST_MATCH:-true}" == "true" ]]; then policy_flags+=(--policy-must-match); fi
python3 "${repo_root}/scripts/attestation/shared/verify_tdx_quote_ita.py" \
  --attest-response "${out}/tee-attest-response.json" \
  --tee-info "${out}/tee-info.json" \
  --output-dir "${out}" \
  --ita-url "${ITA_APPRAISAL_URL:-https://api.trustauthority.intel.com/appraisal/v2/attest}" \
  --ita-api-key "${ITA_API_KEY}" \
  "${policy_flags[@]}"

python3 "${repo_root}/scripts/attestation/shared/extract_tdx_policy_candidates.py" \
  --claims "${out}/external-attestation-token-claims.json" \
  --attest-response "${out}/tee-attest-response.json" \
  --output-json "${out}/measurement-policy-candidates.json" \
  --allow-missing-tcb \
  --require-observed-allowed

jq '(.data // .) | {quoteB64, eventLogB64}' "${out}/tee-attest-response.json" > "${out}/evidence.json"
python3 "${repo_root}/scripts/attestation/shared/compute_rtmr.py" compare "${COMPUTED_RTMRS}" "${out}/evidence.json"

cp "${out}/measurement-policy-candidates.json" \
  "${ARTIFACTS_DIR}/measurement-policy-candidates-backup-disk-${PROFILE}.json"
echo "Measured ${PROFILE} with a backup disk: RTMR0 $(jq -r '.policy.allowed_rtmr0[0]' "${out}/measurement-policy-candidates.json")"
