#!/usr/bin/env bash
# Allocate this release's image number, under the lock the caller holds
# (Release mero-tee's preflight job: concurrency group `mero-tee-image-number`).
#
# A release's number is versions.json `imageVersion`, the number the bump PR
# set. It is baked into the image (the release floor, merotee role) and so
# measured: it cannot be changed after the commit. What is allocated here is
# the right to publish it, from the highest number any release has taken:
#
#   - The number must be above every number already taken: the highest of the
#     tags X.Y.Z, mero-tee-vX.Y.Z and mero-kms-vX.Y.Z, candidates included.
#   - It is reserved by creating the umbrella tag X.Y.Z at this commit. A tag
#     is created once or not at all, so two runs cannot both take a number.
#   - A run of the same commit whose node release is not published yet (a
#     re-run after a failed build) reuses its reservation.
#   - A number whose node release is published is refused: nothing replaces a
#     published image. A retry takes the next number.
#
# A refusal fails the run before anything is built, and names the number to
# set: the highest taken plus one patch.
#
# Inputs: GH_TOKEN (a token that can create tags), GITHUB_REPOSITORY,
# GITHUB_SHA, GITHUB_OUTPUT, mero-tee/versions.json.
# For tests: ALLOC_TAGS_FILE (lines "TAG SHA" instead of the repository's
# tags) and ALLOC_DRY_RUN=1 (print the reservation instead of making it).
# Outputs (GITHUB_OUTPUT): image_version, allocation (reserved|reused).
set -euo pipefail

for var in GITHUB_REPOSITORY GITHUB_SHA GITHUB_OUTPUT; do
  if [[ -z "${!var:-}" ]]; then
    echo "::error::${var} is required"
    exit 1
  fi
done

if [[ -n "${GITHUB_REF:-}" && "${GITHUB_REF}" != "refs/heads/master" && ! "${GITHUB_REF}" =~ ^refs/heads/release/[0-9]+\.[0-9]+$ ]]; then
  echo "::error::Only master and release/X.Y publish; ${GITHUB_REF} does not allocate a number."
  exit 1
fi

version="$(jq -er '.imageVersion' mero-tee/versions.json)"
if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::versions.json imageVersion '${version}' is not X.Y.Z"
  exit 1
fi

# "TAG SHA" per line: every tag of the repository and the object it names.
list_tags() {
  if [[ -n "${ALLOC_TAGS_FILE:-}" ]]; then
    cat "${ALLOC_TAGS_FILE}"
    return
  fi
  gh api --paginate "repos/${GITHUB_REPOSITORY}/git/matching-refs/tags/" \
    --jq '.[] | "\(.ref | sub("^refs/tags/"; "")) \(.object.sha)"'
}

tags="$(list_tags)"

sha_of() {
  awk -v t="$1" '$1 == t { print $2; exit }' <<< "${tags}"
}

# The highest number any release family has taken.
highest="$(
  awk '{ print $1 }' <<< "${tags}" |
    sed -nE 's/^(mero-tee-v|mero-kms-v)?([0-9]+\.[0-9]+\.[0-9]+)$/\2/p' |
    sort -V | tail -n 1
)"
next_free() {
  if [[ -z "${highest}" ]]; then
    echo "${version}"
    return
  fi
  local major minor patch
  IFS=. read -r major minor patch <<< "${highest}"
  echo "${major}.${minor}.$((patch + 1))"
}

refuse() {
  echo "::error::${1} Set imageVersion (and mero-kms/Cargo.toml) to $(next_free) or higher in a new commit."
  exit 1
}

reserved_at="$(sha_of "${version}")"
if [[ -n "$(sha_of "mero-tee-v${version}")" ]]; then
  refuse "mero-tee-v${version} is published: nothing replaces a published image."
fi
if [[ -n "$(sha_of "mero-kms-v${version}")" ]]; then
  refuse "mero-kms-v${version} is published without its node release."
fi
if [[ -n "${reserved_at}" ]]; then
  if [[ "${reserved_at}" != "${GITHUB_SHA}" ]]; then
    refuse "${version} is taken by commit ${reserved_at}."
  fi
  echo "Reusing ${version}: reserved at this commit, its node release is not published yet."
  printf 'image_version=%s\nallocation=reused\n' "${version}" >> "${GITHUB_OUTPUT}"
  exit 0
fi
if [[ -n "${highest}" ]]; then
  top="$(printf '%s\n%s\n' "${highest}" "${version}" | sort -V | tail -n 1)"
  if [[ "${top}" != "${version}" || "${highest}" == "${version}" ]]; then
    refuse "${version} is not above ${highest}, the highest number a release has taken."
  fi
fi

if [[ "${ALLOC_DRY_RUN:-}" == "1" ]]; then
  echo "dry run: would create tag ${version} at ${GITHUB_SHA}"
elif ! gh api -X POST "repos/${GITHUB_REPOSITORY}/git/refs" \
  -f "ref=refs/tags/${version}" -f "sha=${GITHUB_SHA}" >/dev/null; then
  # Lost a race the lock should have prevented, or the token cannot create tags.
  now="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${version}" --jq '.object.sha' 2>/dev/null || true)"
  if [[ "${now}" != "${GITHUB_SHA}" ]]; then
    refuse "Could not reserve ${version} (tag now at '${now:-none}')."
  fi
fi
echo "Reserved ${version} at ${GITHUB_SHA} (highest taken before: ${highest:-none})."
printf 'image_version=%s\nallocation=reserved\n' "${version}" >> "${GITHUB_OUTPUT}"
