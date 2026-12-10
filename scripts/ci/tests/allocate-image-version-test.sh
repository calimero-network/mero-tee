#!/usr/bin/env bash
# scripts/release/node-image-gcp/allocate-image-version.sh decides whether a
# release may publish versions.json's imageVersion. Check each rule against a
# fixed tag list, without the network (ALLOC_TAGS_FILE, ALLOC_DRY_RUN).
#
# Usage: scripts/ci/tests/allocate-image-version-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
tool="${REPO_ROOT}/scripts/release/node-image-gcp/allocate-image-version.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

here=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
other=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

# run VERSION TAGS... : prints the outputs, or fails with the refusal.
run() {
  local version="$1"
  shift
  mkdir -p "${work}/repo/mero-tee"
  printf '{"imageVersion": "%s"}\n' "${version}" > "${work}/repo/mero-tee/versions.json"
  printf '%s\n' "$@" > "${work}/tags"
  : > "${work}/out"
  (cd "${work}/repo" && GITHUB_REF="${GITHUB_REF:-}" GITHUB_REPOSITORY=o/r GITHUB_SHA="${here}" GITHUB_OUTPUT="${work}/out" \
    ALLOC_TAGS_FILE="${work}/tags" ALLOC_DRY_RUN=1 "${tool}" >"${work}/log" 2>&1)
}

published=("2.3.169 ${other}" "mero-tee-v2.3.169 ${other}" "mero-kms-v2.3.169 ${other}")

run 2.3.170 "${published[@]}" || fail "the next number was refused: $(cat "${work}/log")"
grep -qx 'image_version=2.3.170' "${work}/out" || fail "no image_version output"
grep -qx 'allocation=reserved' "${work}/out" || fail "the next number was not reserved"

run 2.4.0 "${published[@]}" || fail "a higher minor was refused"

run 2.3.170 "${published[@]}" "2.3.170 ${here}" || fail "a re-run of the reserving commit was refused"
grep -qx 'allocation=reused' "${work}/out" || fail "a re-run did not reuse its reservation"

if run 2.3.170 "${published[@]}" "2.3.170 ${other}"; then fail "a number reserved by another commit was taken"; fi
grep -q 'Set imageVersion (and mero-kms/Cargo.toml) to 2.3.171' "${work}/log" || fail "the refusal does not name the next free number: $(cat "${work}/log")"

if run 2.3.169 "${published[@]}"; then fail "a published number was taken again"; fi
if run 2.3.170 "${published[@]}" "2.3.170 ${here}" "mero-tee-v2.3.170 ${here}"; then
  fail "a re-run replaced a published node release"
fi
if run 2.3.168 "${published[@]}"; then fail "a number below the highest was taken"; fi
# A number another family took counts, a candidate's too.
if run 2.3.170 "mero-kms-v2.3.171 ${other}"; then fail "a number below a KMS release was taken"; fi
if run 2.3.170 "mero-kms-v2.3.170 ${other}"; then fail "a number with a KMS release was taken"; fi
if run 2.3 "${published[@]}"; then fail "a malformed imageVersion was accepted"; fi
# Tags outside the families do not count.
run 2.3.170 "${published[@]}" "v9.9.9 ${other}" "node-image-gcp-v9.9.9 ${other}" || fail "a foreign tag counted"
run 1.0.0 || fail "the first number with no tags was refused"
# Only master and release/X.Y allocate.
GITHUB_REF=refs/heads/release/1.0 run 2.3.170 "${published[@]}" || fail "release/1.0 was refused"
if GITHUB_REF=refs/heads/feature/x run 2.3.170 "${published[@]}"; then fail "a feature branch allocated a number"; fi
if GITHUB_REF=refs/heads/release/next run 2.3.170 "${published[@]}"; then fail "release/next allocated a number"; fi

echo "allocate-image-version: all checks passed"
