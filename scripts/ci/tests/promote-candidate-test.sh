#!/usr/bin/env bash
# scripts/release/promote/promote-candidate.sh against a fake `gh`: a promotion
# only flips flags. Each candidate release gets one PATCH carrying exactly
# `prerelease=false` and an explicit `make_latest` (true only for the umbrella,
# and only when LATEST=true). Nothing is uploaded, deleted or re-tagged, and a
# release that is already a release is left alone.
#
# Usage: scripts/ci/tests/promote-candidate-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${REPO_ROOT}/scripts/release/promote/promote-candidate.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
# released: tags that are releases already; calls: every write.
set -euo pipefail
S="${FAKE_GH_STATE:?}"
[[ "$1" == api ]] || { echo "fake gh: unexpected $*" >&2; exit 2; }
if [[ "$2" == -X ]]; then
  echo "${*:2}" >>"$S/calls"
  exit 0
fi
tag="${2##*/}"
jq="${*: -1}"
case "${jq}" in
  *assets*) echo "${tag} a.json 10 sha256:00" ;;
  .prerelease) if grep -qx "${tag}" "$S/released"; then echo false; else echo true; fi ;;
  .id) echo "id-${tag}" ;;
  *) echo "fake gh: unexpected $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$WORK/bin/gh"

run() { # latest
  S="$WORK/state-$1"
  mkdir -p "$S"
  : >"$S/calls"
  [[ -f "$S/released" ]] || : >"$S/released"
  PATH="$WORK/bin:$PATH" FAKE_GH_STATE="$S" GITHUB_REPOSITORY=o/r VERSION=2.3.170 LATEST="$1" \
    GITHUB_STEP_SUMMARY=/dev/null bash "$SCRIPT" >"$S/out" 2>&1 || fail "the promotion failed: $(cat "$S/out")"
}

run true
[[ "$(wc -l <"$S/calls" | tr -d ' ')" == 3 ]] || fail "want 3 writes: $(cat "$S/calls")"
grep -qx -- '-X PATCH repos/o/r/releases/id-mero-tee-v2.3.170 -F prerelease=false -f make_latest=false --jq .*' "$S/calls" || fail "mero-tee-v: $(cat "$S/calls")"
grep -qx -- '-X PATCH repos/o/r/releases/id-mero-kms-v2.3.170 -F prerelease=false -f make_latest=false --jq .*' "$S/calls" || fail "mero-kms-v: $(cat "$S/calls")"
grep -qx -- '-X PATCH repos/o/r/releases/id-2.3.170 -F prerelease=false -f make_latest=true --jq .*' "$S/calls" || fail "umbrella: $(cat "$S/calls")"
[[ "$(tail -n 1 "$S/calls")" == *id-2.3.170* ]] || fail "the umbrella was not promoted last"
! grep -qvE '^-X PATCH ' "$S/calls" || fail "a write other than the flag PATCH: $(cat "$S/calls")"

run false
grep -q 'id-2.3.170 -F prerelease=false -f make_latest=false' "$S/calls" || fail "the umbrella took Latest with LATEST=false"

# A re-run after the components were promoted only finishes the umbrella.
S="$WORK/state-resume"
mkdir -p "$S"
printf 'mero-tee-v2.3.170\nmero-kms-v2.3.170\n' >"$S/released"
run resume
[[ "$(wc -l <"$S/calls" | tr -d ' ')" == 1 ]] || fail "a resumed promotion touched a release twice: $(cat "$S/calls")"

echo "PASS: a promotion only flips prerelease and make_latest"
