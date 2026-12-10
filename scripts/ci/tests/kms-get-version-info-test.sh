#!/usr/bin/env bash
# scripts/release/kms/get-version-info.sh publishes a master push's KMS release
# unless it is already published: no release and a failed run's draft publish.
#
# Usage: scripts/ci/tests/kms-get-version-info-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
tool="${REPO_ROOT}/scripts/release/kms/get-version-info.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

# A gh that answers `release view --json isDraft` from STUB_RELEASE:
# missing (no release), true (a draft) or false (published).
mkdir -p "${work}/bin"
cat > "${work}/bin/gh" <<'STUB'
#!/usr/bin/env bash
[[ "${STUB_RELEASE}" == missing ]] && exit 1
echo "${STUB_RELEASE}"
STUB
chmod +x "${work}/bin/gh"

# publish RELEASE REF : prints publish_release for a push to REF.
publish() {
  : > "${work}/out"
  (cd "${REPO_ROOT}" && PATH="${work}/bin:${PATH}" STUB_RELEASE="$1" GH_REF="$2" \
    GITHUB_EVENT_NAME=push GITHUB_SHA=abc GITHUB_REPOSITORY=o/r GITHUB_OUTPUT="${work}/out" \
    "${tool}" >/dev/null)
  sed -n 's/^publish_release=//p' "${work}/out"
}

[[ "$(publish missing refs/heads/master)" == true ]] || fail "no release: should publish"
[[ "$(publish true refs/heads/master)" == true ]] || fail "a draft: should publish over it"
[[ "$(publish false refs/heads/master)" == false ]] || fail "published: should not publish again"
[[ "$(publish missing refs/heads/feature)" == false ]] || fail "a branch: should never publish"
echo "kms-get-version-info-test: OK"
