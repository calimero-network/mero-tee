#!/usr/bin/env bash
# Post-release: boot a fresh GCP TDX VM per node profile (debug, debug-read-only,
# locked-read-only), collect measurement-policy-candidates + node-client-verification,
# and assert probe measurements are covered by published-mrtds.json from the same
# GitHub release (subset checks; RTMR3 excluded from strict allowlist gate).
#
# Does NOT require mero-kms release assets: the KMS image is measured and its
# cluster exercised by Release mero-kms (release-kms.yaml).
#
# Required env:
#   GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT
#   E2E_TEE_TAG              e.g. mero-tee-v2.3.20
#   E2E_RELEASE_VERSION      e.g. 2.3.20 (for naming)
#   E2E_PROBE_WORKFLOW_REF   branch or tag for gh workflow run --ref
#   E2E_PROBE_EXPECTED_SHA   commit SHA child workflows must use
# Optional:
#   DEFAULT_NODE_VM_MACHINE_TYPE  (default c3-standard-4)
#   E2E_FAILURE_REASON_FILE       where a failure writes its reason code
#                                 (default e2e/failure-reason)
#
# A failure records why in E2E_FAILURE_REASON_FILE, one code that
# scripts/ci/report_post_release_failure.py reads: infrastructure codes
# (INSTANCE_CREATION_FAILED, ARTIFACT_DOWNLOAD_FAILED, PROBE_DISPATCH_FAILED,
# CI_CONFIGURATION) open no release issue; every other code, and a failure that
# recorded none, does.

set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY required}"
: "${GITHUB_RUN_ID:?GITHUB_RUN_ID required}"
: "${GITHUB_RUN_ATTEMPT:?GITHUB_RUN_ATTEMPT required}"
: "${E2E_TEE_TAG:?E2E_TEE_TAG required}"
: "${E2E_RELEASE_VERSION:?E2E_RELEASE_VERSION required}"
: "${E2E_PROBE_WORKFLOW_REF:?E2E_PROBE_WORKFLOW_REF required}"
: "${E2E_PROBE_EXPECTED_SHA:?E2E_PROBE_EXPECTED_SHA required}"

export GH_TOKEN

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

E2E_FAILURE_REASON_FILE="${E2E_FAILURE_REASON_FILE:-e2e/failure-reason}"
rm -f "${E2E_FAILURE_REASON_FILE}"

# Record why the run failed (see the header), then stop.
fail_with() {
  local reason="$1"
  shift
  mkdir -p "$(dirname "${E2E_FAILURE_REASON_FILE}")"
  printf '%s\n' "${reason}" > "${E2E_FAILURE_REASON_FILE}"
  echo "::error::[${reason}] $*"
  exit 1
}

# Why a failed child probe run failed, from the first step that failed in it.
# Only the steps that cannot say anything about the image are infrastructure.
probe_failure_reason() {
  local run_id="$1"
  local step
  step="$(gh run view "${run_id}" --repo "${GITHUB_REPOSITORY}" --json jobs \
    --jq '[.jobs[].steps[]? | select(.conclusion == "failure") | .name] | first // ""' 2>/dev/null || true)"
  probe_step_reason "${step}"
}

probe_step_reason() {
  case "$1" in
    "Create ephemeral TDX VM" | "Create ephemeral firewall rule for admin API")
      echo INSTANCE_CREATION_FAILED ;;
    "Validate required secrets and scripts" | "Determine GCP auth mode" \
      | "Authenticate to GCP via workload identity" | "Setup gcloud")
      echo CI_CONFIGURATION ;;
    "Wait for VM and its release attestation") echo HEALTH_TIMEOUT ;;
    "Verify client-side node quote checks (anti-fake)") echo ANTI_FAKE_CHECK_FAILED ;;
    "Verify quote externally and derive policy candidates") echo ITA_VERIFICATION_FAILURE ;;
    *) echo PROBE_FAILED ;;
  esac
}

if [[ "${1:-}" == "--probe-step-reason" ]]; then
  # For scripts/ci/tests/report-post-release-failure-test.sh.
  probe_step_reason "${2:-}"
  exit 0
fi

wait_for_release_tag() {
  local tag="$1"
  local attempts="${2:-36}"
  local delay_secs="${3:-10}"
  local attempt
  for attempt in $(seq 1 "${attempts}"); do
    echo "[mero-tee-node-e2e] release poll ${attempt}/${attempts} for ${tag}..."
    if gh release view "${tag}" --repo "${GITHUB_REPOSITORY}" >/dev/null 2>&1; then
      echo "[mero-tee-node-e2e] OK: found release ${tag}"
      return 0
    fi
    sleep "${delay_secs}"
  done
  echo "::error::Timed out waiting for GitHub release '${tag}'."
  return 1
}

wait_for_workflow_run() {
  local run_id="$1"
  local timeout_secs="$2"
  local label="$3"
  local repo="$4"
  local deadline=$(( $(date +%s) + timeout_secs ))
  local last_status=""
  local last_conclusion=""
  local last_heartbeat=0

  while (( $(date +%s) < deadline )); do
    local state
    state="$(gh run view "${run_id}" \
      --repo "${repo}" \
      --json status,conclusion,url \
      --jq '[.status, (.conclusion // ""), .url] | @tsv' 2>/dev/null || true)"
    if [[ -z "${state}" ]]; then
      sleep 10
      continue
    fi

    local status conclusion run_url
    IFS=$'\t' read -r status conclusion run_url <<< "${state}"
    if [[ "${status}" != "${last_status}" || "${conclusion}" != "${last_conclusion}" ]]; then
      echo "[mero-tee-node-e2e] ${label}: status=${status:-unknown} conclusion=${conclusion:-n/a} run=${run_url}"
      last_status="${status}"
      last_conclusion="${conclusion}"
    fi

    if [[ "${status}" == "completed" ]]; then
      [[ "${conclusion}" == "success" ]] && return 0
      return 1
    fi

    local now sec_left
    now="$(date +%s)"
    sec_left=$(( deadline - now ))
    if (( now - last_heartbeat >= 60 )); then
      echo "[mero-tee-node-e2e] ${label}: still running (status=${status:-unknown}, ~${sec_left}s left) run=${run_url}"
      last_heartbeat="${now}"
    fi
    sleep 10
  done

  echo "::error::Timed out after ${timeout_secs}s waiting for ${label} (run ${run_id})."
  return 1
}

if ! wait_for_release_tag "${E2E_TEE_TAG}" 36 10; then
  fail_with RELEASE_NOT_PUBLISHED "GitHub release '${E2E_TEE_TAG}' not found"
fi

mkdir -p e2e/node e2e/node-probe
for asset in published-mrtds.json release-provenance.json; do
  gh release download "${E2E_TEE_TAG}" \
    --repo "${GITHUB_REPOSITORY}" \
    --pattern "${asset}" \
    --dir e2e/node \
    || fail_with ARTIFACT_DOWNLOAD_FAILED "could not download ${asset} from ${E2E_TEE_TAG}"
done

node_release_provenance="e2e/node/release-provenance.json"
node_published_policy="e2e/node/published-mrtds.json"
if [[ ! -f "${node_release_provenance}" || ! -f "${node_published_policy}" ]]; then
  echo "::error::Missing release-provenance.json or published-mrtds.json from ${E2E_TEE_TAG}"
  exit 1
fi

version_slug="${E2E_RELEASE_VERSION//./-}"
node_vm_machine_type="${DEFAULT_NODE_VM_MACHINE_TYPE:-c3-standard-4}"
node_probe_run_urls=()

for profile in debug debug-read-only locked-read-only; do
  node_image_name="$(jq -r --arg profile "${profile}" '.profiles[$profile].image.name // empty' "${node_release_provenance}")"
  node_image_project="$(jq -r --arg profile "${profile}" '.profiles[$profile].image.project // empty' "${node_release_provenance}")"
  node_zone="$(jq -r --arg profile "${profile}" '.profiles[$profile].attestation_context.zone // empty' "${node_release_provenance}")"
  node_admin_port="$(python3 - "${node_release_provenance}" "${profile}" <<'PY'
import json
import pathlib
import sys
import urllib.parse

payload = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
profile = sys.argv[2]
base_url = (
    payload.get("profiles", {})
    .get(profile, {})
    .get("attestation_context", {})
    .get("base_url", "")
)
if not base_url:
    print("80")
    raise SystemExit(0)
parsed = urllib.parse.urlparse(base_url)
if parsed.port:
    print(str(parsed.port))
elif parsed.scheme == "https":
    print("443")
else:
    print("80")
PY
  )"

  if [[ -z "${node_image_name}" || -z "${node_image_project}" || -z "${node_zone}" ]]; then
    echo "::error::Node release provenance missing image metadata for profile '${profile}'"
    exit 1
  fi

  node_probe_label="mero-tee-e2e-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${profile}"
  expected_node_title="Node GCP staging probe (${node_probe_label})"
  node_deployment_name="tdx-e2e-${version_slug}-${profile}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
  node_dispatch_started_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  gh workflow run "node-image-gcp-staging-probe.yaml" \
    --repo "${GITHUB_REPOSITORY}" \
    --ref "${E2E_PROBE_WORKFLOW_REF}" \
    -f probe_label="${node_probe_label}" \
    -f deployment_name="${node_deployment_name}" \
    -f profile="${profile}" \
    -f image_name="${node_image_name}" \
    -f image_project="${node_image_project}" \
    -f vm_project="${node_image_project}" \
    -f vm_zone="${node_zone}" \
    -f vm_machine_type="${node_vm_machine_type}" \
    -f admin_api_port="${node_admin_port}" \
    || fail_with PROBE_DISPATCH_FAILED "could not dispatch the staging probe for profile '${profile}'"

  node_probe_run_id=""
  for attempt in $(seq 1 90); do
    echo "[mero-tee-node-e2e] resolving node-image-gcp-staging-probe run id (attempt ${attempt}/90, profile=${profile})..."
    node_probe_run_id="$(gh run list \
      --repo "${GITHUB_REPOSITORY}" \
      --workflow "node-image-gcp-staging-probe.yaml" \
      --event workflow_dispatch \
      --limit 10 \
      --json databaseId,createdAt,displayTitle \
      --jq '[.[] | select(.createdAt >= "'"${node_dispatch_started_at}"'" and .displayTitle == "'"${expected_node_title}"'")] | sort_by(.createdAt) | reverse | .[0].databaseId // empty' 2>/dev/null || true)"
    if [[ -z "${node_probe_run_id}" ]]; then
      node_probe_run_id="$(gh run list \
        --repo "${GITHUB_REPOSITORY}" \
        --workflow "node-image-gcp-staging-probe.yaml" \
        --event workflow_dispatch \
        --limit 10 \
        --json databaseId,createdAt \
        --jq '[.[] | select(.createdAt >= "'"${node_dispatch_started_at}"'")] | sort_by(.createdAt) | reverse | .[0].databaseId // empty' 2>/dev/null || true)"
    fi
    if [[ -n "${node_probe_run_id}" ]]; then
      break
    fi
    sleep 10
  done

  if [[ -z "${node_probe_run_id}" ]]; then
    fail_with PROBE_DISPATCH_FAILED "Could not resolve node-image-gcp-staging-probe workflow run ID for profile '${profile}'"
  fi

  node_probe_run_head_sha="$(gh run view "${node_probe_run_id}" --repo "${GITHUB_REPOSITORY}" --json headSha --jq '.headSha // empty')"
  if [[ -z "${node_probe_run_head_sha}" ]]; then
    echo "::error::Could not read head SHA for node probe run ${node_probe_run_id}"
    exit 1
  fi
  if [[ "${node_probe_run_head_sha}" != "${E2E_PROBE_EXPECTED_SHA}" ]]; then
    fail_with PROBE_SHA_MISMATCH "Node probe run ${node_probe_run_id} used unexpected head SHA ${node_probe_run_head_sha}; expected ${E2E_PROBE_EXPECTED_SHA}."
  fi

  node_probe_run_url="https://github.com/${GITHUB_REPOSITORY}/actions/runs/${node_probe_run_id}"
  if ! wait_for_workflow_run "${node_probe_run_id}" 2700 "Node probe profile=${profile}" "${GITHUB_REPOSITORY}"; then
    node_probe_status="$(gh run view "${node_probe_run_id}" --repo "${GITHUB_REPOSITORY}" \
      --json status --jq '.status' 2>/dev/null || true)"
    if [[ "${node_probe_status}" == "completed" ]]; then
      fail_with "$(probe_failure_reason "${node_probe_run_id}")" \
        "node probe run ${node_probe_run_id} failed (${node_probe_run_url})"
    fi
    fail_with PROBE_TIMEOUT "Timed out waiting for node probe run ${node_probe_run_id} (${node_probe_run_url})"
  fi
  node_probe_run_urls+=("${node_probe_run_url}")

  node_artifact_name="$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${node_probe_run_id}/artifacts" \
    --jq '.artifacts | map(select(.expired == false and (.name | startswith("node-gcp-staging-probe-")))) | sort_by(.created_at) | reverse | .[0].name // ""')"
  if [[ -z "${node_artifact_name}" ]]; then
    echo "::error::No non-expired node probe artifact found for run ${node_probe_run_id}"
    exit 1
  fi

  node_probe_dir="e2e/node-probe/${profile}"
  mkdir -p "${node_probe_dir}"
  gh run download "${node_probe_run_id}" \
    --repo "${GITHUB_REPOSITORY}" \
    --name "${node_artifact_name}" \
    --dir "${node_probe_dir}" \
    || fail_with ARTIFACT_DOWNLOAD_FAILED "could not download ${node_artifact_name} from run ${node_probe_run_id}"

  node_probe_candidates_file="$(python3 - "${node_probe_dir}" <<'PY'
import pathlib
import sys
base = pathlib.Path(sys.argv[1])
matches = sorted(base.rglob("measurement-policy-candidates.json"))
print(matches[0] if matches else "")
PY
  )"
  if [[ -z "${node_probe_candidates_file}" ]]; then
    echo "::error::Could not locate measurement-policy-candidates.json for node profile '${profile}'"
    exit 1
  fi

  cp "${node_probe_candidates_file}" "e2e/node/measurement-policy-candidates-${profile}.json"

  node_client_verification_file="$(python3 - "${node_probe_dir}" <<'PY'
import pathlib
import sys
base = pathlib.Path(sys.argv[1])
matches = sorted(base.rglob("node-client-verification.json"))
print(matches[0] if matches else "")
PY
  )"
  if [[ -z "${node_client_verification_file}" ]]; then
    echo "::error::Could not locate node-client-verification.json for node profile '${profile}'"
    exit 1
  fi
  cp "${node_client_verification_file}" "e2e/node/node-client-verification-${profile}.json"

  python3 - "${profile}" "${node_probe_candidates_file}" "${node_published_policy}" <<'PY' \
    || fail_with MEASUREMENT_MISMATCH "node probe measurements do not match published-mrtds.json for profile=${profile}"
import json
import pathlib
import sys

profile = sys.argv[1]
probe_file = pathlib.Path(sys.argv[2])
published_file = pathlib.Path(sys.argv[3])


def normalize(values):
    out = []
    for value in values:
        if isinstance(value, str):
            candidate = value.strip().lower().removeprefix("0x")
            if candidate:
                out.append(candidate)
    return out


probe_payload = json.loads(probe_file.read_text(encoding="utf-8"))
probe_policy = probe_payload.get("policy", {})
published_payload = json.loads(published_file.read_text(encoding="utf-8"))
published_profile = published_payload.get("profiles", {}).get(profile, {})

keys = [
    "allowed_tcb_statuses",
    "allowed_mrtd",
    "allowed_rtmr0",
    "allowed_rtmr1",
    "allowed_rtmr2",
]
for key in keys:
    probe_values = set(normalize(probe_policy.get(key, [])))
    published_values = set(normalize(published_profile.get(key, [])))
    if not probe_values:
        raise SystemExit(f"[mero-tee-node-e2e] ERROR: missing node probe values for {profile}.{key}")
    if not published_values:
        raise SystemExit(f"[mero-tee-node-e2e] ERROR: missing published node policy values for {profile}.{key}")
    if probe_values != published_values:
        raise SystemExit(
            f"[mero-tee-node-e2e] ERROR: node probe measurements do not exactly match published policy "
            f"for profile={profile} key={key}\n"
            f"  probe:     {sorted(probe_values)}\n"
            f"  published: {sorted(published_values)}"
        )
print(f"[mero-tee-node-e2e] OK: probed node measurements exactly match published policy for profile={profile}")
PY

  python3 scripts/ci/probes/assert_node_anti_fake.py \
    --profile "${profile}" \
    --input "${node_client_verification_file}" \
    --log-prefix mero-tee-node-e2e \
    || fail_with ANTI_FAKE_CHECK_FAILED "client-side quote checks failed for profile=${profile}"

done

echo "[mero-tee-node-e2e] All profiles passed."
printf '%s\n' "${node_probe_run_urls[@]}"
