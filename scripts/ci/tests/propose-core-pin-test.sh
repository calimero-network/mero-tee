#!/usr/bin/env bash
# scripts/release/propose-core-pin.sh against a fake `gh`, a fake core
# `pins.py` (a `python3` on PATH) and a local bare repository standing in for
# core:
#
#   * stage waits until N, mero-tee-vN and mero-kms-vN are all published
#   * stage pushes chore/pins-staging-N and opens one PR with the contract title
#   * a second run (the other release workflow) updates that PR, adds no commit
#     and never force-pushes
#   * pins.py exit 2 (already pinned) and 3 (frozen elsewhere) succeed with a
#     notice; exit 1, or no pins.py on core master, fails
#   * pins.py never sees a token
#   * promote refuses while mero-tee-vN or mero-kms-vN is a pre-release, and
#     otherwise proposes chore/pins-production-N with core's clean version
#
# Usage: scripts/ci/tests/propose-core-pin-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${REPO_ROOT}/scripts/release/propose-core-pin.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"

cat >"$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
# releases: "<tag> <draft|candidate|release>" per line; prs: "<branch> <number>"
# per line; calls: every pr command with the token it carried.
set -euo pipefail
S="${FAKE_GH_STATE:?}"
case "$1 $2" in
  "api repos/o/mero-tee/releases/tags/"*)
    [[ "${GH_TOKEN}" == releases-token ]] || { echo "release read with ${GH_TOKEN}" >&2; exit 9; }
    tag="${2##*/}"
    state="$(awk -v t="${tag}" '$1 == t { print $2 }' "$S/releases")"
    [[ -n "${state}" ]] || exit 1
    echo "${state}"
    ;;
  "api users/pins-bot[bot]") echo 42 ;;
  "pr list")
    echo "list ${GH_TOKEN}" >>"$S/calls"
    branch="$(printf '%s\n' "$@" | grep -A1 -x -- --head | tail -n 1)"
    awk -v b="${branch}" '$1 == b { print $2 }' "$S/prs"
    ;;
  "pr edit")
    echo "edit $3 ${GH_TOKEN}" >>"$S/calls"
    ;;
  "pr create")
    branch="$(printf '%s\n' "$@" | grep -A1 -x -- --head | tail -n 1)"
    title="$(printf '%s\n' "$@" | grep -A1 -x -- --title | tail -n 1)"
    body="$(printf '%s\n' "$@" | grep -A1 -x -- --body-file | tail -n 1)"
    base="$(printf '%s\n' "$@" | grep -A1 -x -- --base | tail -n 1)"
    echo "create ${base} ${branch} ${GH_TOKEN} ${title}" >>"$S/calls"
    cp "${body}" "$S/body"
    echo "${branch} 7" >>"$S/prs"
    ;;
  *) echo "fake gh: unexpected $*" >&2; exit 2 ;;
esac
EOF

# core's pins.py: writes the pin, 2 when it is there already, 3 frozen, 1 error.
cat >"$WORK/bin/python3" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
S="${FAKE_GH_STATE:?}"
[[ "$1" == scripts/release/pins.py ]] || { echo "fake python3: unexpected $*" >&2; exit 9; }
env | grep -qE '^(GH_TOKEN|CORE_TOKEN|RELEASES_TOKEN|GIT_CONFIG_VALUE_0)=' && { echo "pins.py saw a token" >&2; exit 9; }
echo "${*:2}" >>"$S/pins"
[[ -z "${FAKE_PINS_RC:-}" ]] || exit "${FAKE_PINS_RC}"
case "$2" in
  stage) file=releases/staging.yaml; want="mero_tee: $4 core: $6 ref: $8" ;;
  promote) file=releases/production.yaml; want="mero_tee: $4" ;;
esac
[[ "$(cat "${file}")" != "${want}" ]] || exit 2
echo "${want}" >"${file}"
EOF
chmod +x "$WORK/bin/gh" "$WORK/bin/python3"

g() { git -c user.name=t -c user.email=t@t "$@"; }

# A fresh core: master carries pins.py (unless told not to) and the two files.
new_core() { # with_pins
  rm -rf "$WORK/core.git" "$WORK/seed"
  git init --quiet --bare -b master "$WORK/core.git"
  git init --quiet -b master "$WORK/seed"
  mkdir -p "$WORK/seed/releases" "$WORK/seed/scripts/release"
  echo "mero_tee: 2.3.169" >"$WORK/seed/releases/staging.yaml"
  echo "mero_tee: 2.3.168" >"$WORK/seed/releases/production.yaml"
  [[ "$1" == no ]] || echo "# core's pins.py" >"$WORK/seed/scripts/release/pins.py"
  g -C "$WORK/seed" add -A
  g -C "$WORK/seed" commit --quiet -m seed
  g -C "$WORK/seed" push --quiet "$WORK/core.git" master
}

# The release states, then: run <name> <mode>; sets S, OUT and RC.
releases() { printf '%s\n' "$@" >"$WORK/releases"; }
run() {
  S="$WORK/state-$1"
  rm -rf "$S" "$WORK/core"
  mkdir -p "$S"
  cp "$WORK/releases" "$S/releases"
  [[ -f "$WORK/prs" ]] && cp "$WORK/prs" "$S/prs" || : >"$S/prs"
  : >"$S/calls"
  : >"$S/pins"
  git clone --quiet -b master "$WORK/core.git" "$WORK/core"
  RC=0
  (
    cd "$WORK"
    PATH="$WORK/bin:$PATH" FAKE_GH_STATE="$S" VERSION=2.3.170 MEROD_VERSION=1.0.0-rc.45 \
      PIN_REF=refs/heads/master CORE_DIR=core CORE_TOKEN=core-token APP_SLUG=pins-bot \
      RELEASES_TOKEN=releases-token GITHUB_REPOSITORY=o/mero-tee RUN_URL=https://run/1 \
      CORE_REPOSITORY=o/core CORE_REMOTE="$WORK/core.git" bash "$SCRIPT" "$2"
  ) >"$S/out" 2>&1 || RC=$?
  cp "$S/prs" "$WORK/prs"
  OUT="$(cat "$S/out")"
}
branch_log() { git -C "$WORK/core.git" log --format='%an <%ae>|%s' "$1" 2>/dev/null; }

all_published=("mero-tee-v2.3.170 candidate" "mero-kms-v2.3.170 candidate" "2.3.170 candidate")

# --- stage waits for the other release workflow ---
new_core yes
rm -f "$WORK/prs"
releases "mero-tee-v2.3.170 candidate" "2.3.170 candidate"
run waiting stage
[[ "${RC}" == 0 ]] || fail "waiting: exit ${RC}: ${OUT}"
[[ "${OUT}" == *"not fully published yet"* ]] || fail "waiting: no notice: ${OUT}"
[[ ! -s "$S/pins" && ! -s "$S/calls" ]] || fail "waiting: it ran pins.py or touched a PR"
releases "mero-tee-v2.3.170 candidate" "mero-kms-v2.3.170 draft" "2.3.170 candidate"
run draft stage
[[ "${RC}" == 0 && ! -s "$S/pins" ]] || fail "a draft counted as published: ${OUT}"

# --- stage proposes once everything is published ---
releases "${all_published[@]}"
run stage stage
[[ "${RC}" == 0 ]] || fail "stage: exit ${RC}: ${OUT}"
grep -qx -- "stage --mero-tee 2.3.170 --merod 1.0.0-rc.45 --ref refs/heads/master" "$S/pins" || fail "stage: pins.py args: $(cat "$S/pins")"
log="$(branch_log chore/pins-staging-2.3.170)"
[[ "$(wc -l <<<"${log}" | tr -d ' ')" == 2 ]] || fail "stage: want one commit on master: ${log}"
[[ "$(head -n 1 <<<"${log}")" == "pins-bot[bot] <42+pins-bot[bot]@users.noreply.github.com>|chore(pins): stage mero-tee 2.3.170 with core 1.0.0-rc.45 on staging" ]] || fail "stage: commit: ${log}"
[[ "$(git -C "$WORK/core.git" show chore/pins-staging-2.3.170:releases/staging.yaml)" == "mero_tee: 2.3.170 core: 1.0.0-rc.45 ref: refs/heads/master" ]] || fail "stage: staging.yaml not written"
grep -qx "create master chore/pins-staging-2.3.170 core-token chore(pins): stage mero-tee 2.3.170 with core 1.0.0-rc.45 on staging" "$S/calls" || fail "stage: PR: $(cat "$S/calls")"
grep -q "https://run/1" "$S/body" || fail "stage: the body does not name the run"
grep -q "pin.yml" "$S/body" || fail "stage: the body does not say merging runs pin.yml"
[[ "$(git -C "$WORK/core.git" rev-parse master)" == "$(git -C "$WORK/seed" rev-parse HEAD)" ]] || fail "stage: master moved"
first_head="$(git -C "$WORK/core.git" rev-parse chore/pins-staging-2.3.170)"

# --- the other release workflow finishes: same PR, no new commit ---
run second stage
[[ "${RC}" == 0 ]] || fail "second: exit ${RC}: ${OUT}"
[[ "$(git -C "$WORK/core.git" rev-parse chore/pins-staging-2.3.170)" == "${first_head}" ]] || fail "second: the branch moved"
grep -qx "edit 7 core-token" "$S/calls" || fail "second: PR not updated: $(cat "$S/calls")"
! grep -q '^create' "$S/calls" || fail "second: a second PR was opened"

# --- the branch is behind what pins.py writes now: a commit on top, no force ---
g -C "$WORK/seed" fetch --quiet "$WORK/core.git" chore/pins-staging-2.3.170
g -C "$WORK/seed" checkout --quiet -B stale FETCH_HEAD
echo "mero_tee: stale" >"$WORK/seed/releases/staging.yaml"
g -C "$WORK/seed" commit --quiet -am stale
g -C "$WORK/seed" push --quiet "$WORK/core.git" stale:chore/pins-staging-2.3.170
stale_head="$(git -C "$WORK/core.git" rev-parse chore/pins-staging-2.3.170)"
g -C "$WORK/seed" checkout --quiet master
run behind stage
[[ "${RC}" == 0 ]] || fail "behind: exit ${RC}: ${OUT}"
[[ "$(git -C "$WORK/core.git" rev-parse chore/pins-staging-2.3.170~1)" == "${stale_head}" ]] || fail "behind: not a commit on top of the branch"
grep -qx "edit 7 core-token" "$S/calls" || fail "behind: PR not updated"

# --- master has it already (the PR merged) ---
g -C "$WORK/seed" checkout --quiet master
echo "mero_tee: 2.3.170 core: 1.0.0-rc.45 ref: refs/heads/master" >"$WORK/seed/releases/staging.yaml"
g -C "$WORK/seed" commit --quiet -am merged
g -C "$WORK/seed" push --quiet "$WORK/core.git" master
run merged stage
[[ "${RC}" == 0 && "${OUT}" == *"already pinned"* ]] || fail "merged: want a notice: ${RC} ${OUT}"
[[ ! -s "$S/calls" ]] || fail "merged: touched a PR: $(cat "$S/calls")"

# --- frozen elsewhere, pins.py error, no pins.py ---
new_core yes
rm -f "$WORK/prs"
FAKE_PINS_RC=3 run frozen stage
[[ "${RC}" == 0 && "${OUT}" == *"frozen"* ]] || fail "frozen: want a notice: ${RC} ${OUT}"
[[ ! -s "$S/calls" ]] || fail "frozen: touched a PR"
git -C "$WORK/core.git" rev-parse --verify --quiet chore/pins-staging-2.3.170 >/dev/null && fail "frozen: pushed a branch"
FAKE_PINS_RC=1 run error stage
[[ "${RC}" != 0 ]] || fail "error: pins.py exit 1 succeeded"
FAKE_PINS_RC=5 run unknown stage
[[ "${RC}" != 0 ]] || fail "unknown: pins.py exit 5 succeeded"
new_core no
run nopins stage
[[ "${RC}" != 0 && "${OUT}" == *"no scripts/release/pins.py"* ]] || fail "nopins: want a failure naming pins.py: ${RC} ${OUT}"

# --- promote: production refuses a pre-release ---
new_core yes
rm -f "$WORK/prs"
releases "mero-tee-v2.3.170 release" "mero-kms-v2.3.170 candidate" "2.3.170 release"
run prerelease promote
[[ "${RC}" != 0 && "${OUT}" == *"mero-kms-v2.3.170 is candidate"* ]] || fail "prerelease: want a refusal: ${RC} ${OUT}"
[[ ! -s "$S/pins" ]] || fail "prerelease: ran pins.py"
releases "mero-tee-v2.3.170 release" "mero-kms-v2.3.170 release" "2.3.170 release"
run promote promote
[[ "${RC}" == 0 ]] || fail "promote: exit ${RC}: ${OUT}"
grep -qx -- "promote --mero-tee 2.3.170" "$S/pins" || fail "promote: pins.py args: $(cat "$S/pins")"
grep -qx "create master chore/pins-production-2.3.170 core-token chore(pins): promote mero-tee 2.3.170 with core 1.0.0 to production" "$S/calls" || fail "promote: PR: $(cat "$S/calls")"
[[ "$(git -C "$WORK/core.git" show chore/pins-production-2.3.170:releases/production.yaml)" == "mero_tee: 2.3.170" ]] || fail "promote: production.yaml not written"

echo "PASS: pin proposals open or update one core PR, only for a published (stage) or promoted (promote) release"
