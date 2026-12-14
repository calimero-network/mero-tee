#!/usr/bin/env bash
# Propose a platform pin in core (release process v3.2, platform line): open,
# or update, the core PR that writes releases/staging.yaml (stage) or
# releases/production.yaml (promote) with core's scripts/release/pins.py.
# Merging that PR runs core's pin.yml, which pins the managers. Nothing here
# pins anything.
#
#   propose-core-pin.sh stage    after a candidate N is fully published
#   propose-core-pin.sh promote  after promote.yaml made N a release
#
# stage: N, mero-tee-vN and mero-kms-vN must all be published (not drafts).
# Release mero-tee and Release mero-kms both call this when they finish; the
# first to finish sees the other's release missing and leaves the proposal to
# it.
# promote: mero-tee-vN and mero-kms-vN must no longer be pre-releases, because
# production runs only a promoted release. Otherwise it fails.
#
# pins.py runs on core master first. Exit 2 (already pinned there) and 3
# (staging is frozen on another branch) end here with a notice; 1, or anything
# else, fails. On 0 the change goes to the branch chore/pins-<env>-N. When that
# branch exists already (a re-run, or the other release workflow), pins.py runs
# again on it, a new commit goes on top only when it changes something, and the
# open PR is updated instead of opening a second. Nothing is force-pushed.
#
# Inputs (env):
#   VERSION            N, the mero-tee umbrella release
#   MEROD_VERSION      merodVersion that N bundles (A.B.C-rc.K or A.B.C)
#   PIN_REF            stage: github.ref of the mero-tee run (pins.py --ref)
#   CORE_DIR           a checkout of core master (no persisted credentials)
#   CORE_TOKEN         token that may push to core and open PRs there (the App token)
#   APP_SLUG           the App's slug; commits are authored by <slug>[bot]
#   RELEASES_TOKEN     token that reads this repository's releases
#   GITHUB_REPOSITORY  this repository
#   RUN_URL            the mero-tee run, named in the PR body
#   CORE_REPOSITORY    default calimero-network/core
#   CORE_REMOTE        git remote of core (tests); default https://github.com/CORE_REPOSITORY.git
set -euo pipefail

mode="${1:-}"
case "${mode}" in
  stage) env_name=staging ;;
  promote) env_name=production ;;
  *)
    echo "::error::usage: propose-core-pin.sh stage|promote"
    exit 1
    ;;
esac

required=(VERSION MEROD_VERSION CORE_DIR CORE_TOKEN APP_SLUG RELEASES_TOKEN GITHUB_REPOSITORY RUN_URL)
[[ "${mode}" == stage ]] && required+=(PIN_REF)
for var in "${required[@]}"; do
  if [[ -z "${!var:-}" ]]; then
    echo "::error::${var} is required"
    exit 1
  fi
done
core_repo="${CORE_REPOSITORY:-calimero-network/core}"
version="${VERSION:?}"
merod="${MEROD_VERSION}"

if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::VERSION ${version} is not an umbrella release X.Y.Z."
  exit 1
fi
if [[ "${merod}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-rc\.[0-9]+)?$ ]]; then
  merod_final="${BASH_REMATCH[1]}"
else
  echo "::error::merodVersion ${merod} is neither a core candidate X.Y.Z-rc.N nor a release X.Y.Z."
  exit 1
fi

# draft | candidate | release | missing
release_state() {
  GH_TOKEN="${RELEASES_TOKEN}" gh api "repos/${GITHUB_REPOSITORY}/releases/tags/$1" \
    --jq 'if .draft then "draft" elif .prerelease then "candidate" else "release" end' 2>/dev/null || echo missing
}

if [[ "${mode}" == stage ]]; then
  for tag in "mero-tee-v${version}" "mero-kms-v${version}" "${version}"; do
    state="$(release_state "${tag}")"
    if [[ "${state}" != candidate && "${state}" != release ]]; then
      echo "::notice::${tag} is ${state}: candidate ${version} is not fully published yet. The release workflow that publishes it last proposes the staging pin."
      exit 0
    fi
  done
  title="chore(pins): stage mero-tee ${version} with core ${merod} on staging"
  pins_args=(stage --mero-tee "${version}" --merod "${merod}" --ref "${PIN_REF}")
else
  for tag in "mero-tee-v${version}" "mero-kms-v${version}"; do
    state="$(release_state "${tag}")"
    if [[ "${state}" != release ]]; then
      echo "::error::${tag} is ${state}: production runs only a promoted release, so its pin is not proposed."
      exit 1
    fi
  done
  title="chore(pins): promote mero-tee ${version} with core ${merod_final} to production"
  pins_args=(promote --mero-tee "${version}")
fi
branch="chore/pins-${env_name}-${version}"

cd "${CORE_DIR}"
if [[ ! -f scripts/release/pins.py ]]; then
  echo "::error::core has no scripts/release/pins.py on master: nothing can write releases/${env_name}.yaml."
  exit 1
fi

# The token reaches git through the environment, never a URL or the checkout's config.
basic="$(printf 'x-access-token:%s' "${CORE_TOKEN}" | base64 | tr -d '\n')"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${basic}"
export GH_TOKEN="${CORE_TOKEN}"
remote="${CORE_REMOTE:-https://github.com/${core_repo}.git}"

bot_id="$(gh api "users/${APP_SLUG}[bot]" --jq '.id')"
git config user.name "${APP_SLUG}[bot]"
git config user.email "${bot_id}+${APP_SLUG}[bot]@users.noreply.github.com"

# 0 changed, 2 nothing to change, 3 frozen elsewhere; anything else is an error.
run_pins() {
  local rc=0
  # pins.py only edits files: it gets no token.
  env -u GH_TOKEN -u CORE_TOKEN -u RELEASES_TOKEN -u GIT_CONFIG_COUNT -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 \
    python3 scripts/release/pins.py "${pins_args[@]}" || rc=$?
  case "${rc}" in
    0 | 2 | 3) return "${rc}" ;;
    *)
      echo "::error::pins.py ${pins_args[*]} failed (exit ${rc})."
      exit 1
      ;;
  esac
}

pin_notice() { # exit code, where
  case "$1" in
    2) echo "::notice::mero-tee ${version} is already pinned in releases/${env_name}.yaml on $2: nothing to propose." ;;
    3) echo "::notice::Staging is frozen on another branch, so ${PIN_REF:-this ref} does not change it ($2): nothing to propose." ;;
  esac
}

rc=0
run_pins || rc=$?
if [[ "${rc}" -ne 0 ]]; then
  pin_notice "${rc}" "core master"
  exit 0
fi

git fetch --quiet "${remote}" master
if git ls-remote --exit-code --heads "${remote}" "refs/heads/${branch}" >/dev/null; then
  # The branch exists: build on it, never replace it.
  git reset --quiet --hard
  git clean --quiet -fd
  git fetch --quiet "${remote}" "refs/heads/${branch}"
  git checkout --quiet -B "${branch}" FETCH_HEAD
  rc=0
  run_pins || rc=$?
  if [[ "${rc}" -eq 3 ]]; then
    pin_notice 3 "${branch}"
    exit 0
  fi
else
  git checkout --quiet -B "${branch}"
fi

if [[ -n "$(git status --porcelain)" ]]; then
  git add -A
  git commit --quiet -m "${title}" -m "Proposed by mero-tee run ${RUN_URL}."
  git fetch --quiet "${remote}" master
  git push --quiet "${remote}" "HEAD:refs/heads/${branch}"
  echo "Pushed ${branch}."
else
  echo "${branch} already carries the change."
fi

body_file="$(mktemp)"
trap 'rm -f "${body_file}"' EXIT
{
  echo "Proposed by mero-tee run ${RUN_URL}."
  echo
  if [[ "${mode}" == stage ]]; then
    echo "It stages candidate mero-tee ${version} (https://github.com/${GITHUB_REPOSITORY}/releases/tag/${version}) with core ${merod} in \`releases/staging.yaml\`."
  else
    echo "It promotes mero-tee ${version} (https://github.com/${GITHUB_REPOSITORY}/releases/tag/${version}) with core ${merod_final} to \`releases/production.yaml\`. mero-tee-v${version} and mero-kms-v${version} are releases, not pre-releases."
  fi
  echo
  echo "Merging it runs core's \`pin.yml\`, which pins it in the ${env_name} manager."
} >"${body_file}"

pr="$(gh pr list -R "${core_repo}" --head "${branch}" --state open --json number --jq '.[0].number // empty')"
if [[ -n "${pr}" ]]; then
  gh pr edit "${pr}" -R "${core_repo}" --title "${title}" --body-file "${body_file}"
  echo "Updated ${core_repo}#${pr}."
else
  gh pr create -R "${core_repo}" --base master --head "${branch}" --title "${title}" --body-file "${body_file}"
fi
