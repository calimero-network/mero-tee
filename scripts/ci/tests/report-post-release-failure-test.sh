#!/usr/bin/env bash
#
# A post-release probe that fails on infrastructure (GCP would not create the
# VM, GitHub refused a download with "Egress is over the account limit") says
# nothing about the published release, so it must not open a release issue.
# A failure with a release reason, an unknown one or none must still be filed:
# a misclassified finding must not go quiet. Runs report_post_release_failure.py
# against a local stand-in for the GitHub API, and checks the e2e script maps
# the child probe's failed step to the right reason.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

python3 - "$ROOT" <<'PY'
import http.server
import json
import os
import subprocess
import sys
import threading

root = sys.argv[1]
script = os.path.join(root, "scripts/ci/report_post_release_failure.py")
failures = []


class Api(http.server.BaseHTTPRequestHandler):
    issues = []  # open issues the stand-in lists
    calls = []   # (method, path) seen

    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Api.calls.append(("GET", self.path))
        self._send(200, Api.issues)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        Api.calls.append(("POST", self.path, payload))
        self._send(201, {"number": 7, "html_url": "http://x/7"})


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
threading.Thread(target=server.serve_forever, daemon=True).start()
api = f"http://127.0.0.1:{server.server_address[1]}"


def report(reason, existing=None):
    Api.issues = existing or []
    Api.calls = []
    args = [
        sys.executable, script, "--repo", "o/r", "--version", "2.3.1",
        "--tag", "mero-tee-v2.3.1", "--workflow", "Post-release", "--job", "verify",
        "--run-url", "http://run", "--api-root", api,
    ]
    if reason is not None:
        args += ["--reason", reason]
    out = subprocess.run(args, env={**os.environ, "GH_TOKEN": "t"},
                         capture_output=True, text=True, check=True).stdout
    posts = [c for c in Api.calls if c[0] == "POST"]
    return out, posts


def opened_issue(posts):
    return [p for p in posts if p[1].endswith("/issues")]


def commented(posts):
    return [p for p in posts if p[1].endswith("/comments")]


# Infrastructure: no issue, and the run says why.
for reason in ["INSTANCE_CREATION_FAILED", "ARTIFACT_DOWNLOAD_FAILED",
               "PROBE_DISPATCH_FAILED", "CI_CONFIGURATION", "artifact_download_failed"]:
    out, posts = report(reason)
    if opened_issue(posts):
        failures.append(f"{reason}: opened a release issue for an infrastructure failure")
    if "infrastructure" not in out:
        failures.append(f"{reason}: did not say it was infrastructure: {out!r}")

# Release reasons, unknown codes and no reason at all: filed, naming the reason.
for reason in ["MEASUREMENT_MISMATCH", "ITA_VERIFICATION_FAILURE", "ANTI_FAKE_CHECK_FAILED",
               "PROBE_FAILED", "SOMETHING_NEW", "", None]:
    out, posts = report(reason)
    issues = opened_issue(posts)
    if len(issues) != 1:
        failures.append(f"{reason!r}: expected one issue, got {posts}")
        continue
    want = (reason or "UNKNOWN").upper()
    if f"`{want}`" not in issues[0][2]["body"]:
        failures.append(f"{reason!r}: the issue does not name the reason {want}")

# An issue already open for the release: an infrastructure failure only notes
# itself there, and still opens nothing.
marker = "<!-- post-release-probe-failure:Post-release:2.3.1 -->"
existing = [{"number": 3, "body": marker, "html_url": "http://x/3"}]
_, posts = report("INSTANCE_CREATION_FAILED", existing)
if opened_issue(posts) or len(commented(posts)) != 1 \
        or "infrastructure" not in commented(posts)[0][2]["body"]:
    failures.append(f"infra failure with an open issue: expected one infrastructure comment, got {posts}")
_, posts = report("MEASUREMENT_MISMATCH", existing)
if opened_issue(posts) or len(commented(posts)) != 1 \
        or "MEASUREMENT_MISMATCH" not in commented(posts)[0][2]["body"]:
    failures.append(f"release failure with an open issue: expected one comment naming it, got {posts}")

server.shutdown()
if failures:
    print("\n".join(f"FAIL: {f}" for f in failures))
    sys.exit(1)
print("ok   report_post_release_failure.py files release reasons and not infrastructure ones")
PY

# The child probe's failed step decides the reason.
e2e="${ROOT}/scripts/release/e2e-mero-tee-node-post-release.sh"
check_step() {
  local step="$1" want="$2" got
  got="$(GH_TOKEN=t GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 \
    E2E_TEE_TAG=t E2E_RELEASE_VERSION=1 E2E_PROBE_WORKFLOW_REF=r E2E_PROBE_EXPECTED_SHA=s \
    E2E_FAILURE_REASON_FILE="$(mktemp -u)" bash "${e2e}" --probe-step-reason "${step}")"
  [[ "${got}" == "${want}" ]] || { echo "FAIL: step '${step}' -> ${got}, want ${want}"; exit 1; }
}
check_step "Create ephemeral TDX VM" INSTANCE_CREATION_FAILED
check_step "Authenticate to GCP via workload identity" CI_CONFIGURATION
check_step "Verify quote externally and derive policy candidates" ITA_VERIFICATION_FAILURE
check_step "Verify client-side node quote checks (anti-fake)" ANTI_FAKE_CHECK_FAILED
check_step "Wait for VM and its release attestation" HEALTH_TIMEOUT
check_step "Collect attestation artifacts" PROBE_FAILED
check_step "" PROBE_FAILED
echo "ok   the e2e script maps the child probe's failed step to its reason"
