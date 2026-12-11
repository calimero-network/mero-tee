#!/usr/bin/env bash
# Promote candidate VERSION: mero-tee-vVERSION, mero-kms-vVERSION and the
# umbrella VERSION stop being GitHub pre-releases. Each release gets one PATCH
# that sets only `prerelease=false` and an explicit `make_latest`. Nothing is
# rebuilt, re-signed or uploaded: the files, their Sigstore bundles (which name the push run on
# master that built them, as merod and mdma require) and the images are the
# ones staging ran. The asset digests are read before and after, and the run
# fails if they differ.
#
# The components go first and the umbrella last, so a run that stops halfway is
# resumed by running it again. The umbrella becomes Latest when LATEST=true.
#
# Inputs: GH_TOKEN (a token that can edit releases), GITHUB_REPOSITORY,
# VERSION, LATEST.
set -euo pipefail

for var in GITHUB_REPOSITORY VERSION LATEST; do
  if [[ -z "${!var:-}" ]]; then
    echo "::error::${var} is required"
    exit 1
  fi
done
repo="${GITHUB_REPOSITORY}"
tags=("mero-tee-v${VERSION}" "mero-kms-v${VERSION}" "${VERSION}")

digests() {
  local tag
  for tag in "${tags[@]}"; do
    gh api "repos/${repo}/releases/tags/${tag}" \
      --jq ".assets[] | \"${tag} \(.name) \(.size) \(.digest // \"no-digest\")\"" | sort
  done
}

before="$(digests)"
echo "Assets of ${VERSION}:"
echo "${before}"

for tag in "${tags[@]}"; do
  if [[ "$(gh api "repos/${repo}/releases/tags/${tag}" --jq '.prerelease')" != "true" ]]; then
    echo "${tag} is a release already."
    continue
  fi
  make_latest=false
  if [[ "${tag}" == "${VERSION}" && "${LATEST}" == "true" ]]; then
    make_latest=true
  fi
  # Only the two flags, always both: an immutable release accepts this (its
  # tag and assets are locked; adding or deleting an asset is refused).
  id="$(gh api "repos/${repo}/releases/tags/${tag}" --jq '.id')"
  gh api -X PATCH "repos/${repo}/releases/${id}" \
    -F prerelease=false -f "make_latest=${make_latest}" --jq '"\(.tag_name): prerelease=\(.prerelease)"'
  echo "${tag} is now a release (make_latest=${make_latest})."
done

after="$(digests)"
if [[ "${before}" != "${after}" ]]; then
  echo "::error::The assets of ${VERSION} changed during the promotion:"
  diff <(echo "${before}") <(echo "${after}") || true
  exit 1
fi

{
  echo "## Promoted ${VERSION}"
  echo ""
  echo "mero-tee-v${VERSION}, mero-kms-v${VERSION} and ${VERSION} are releases; Latest: ${LATEST}."
  echo "Their files are the candidate's, unchanged:"
  echo ""
  echo '```'
  echo "${after}"
  echo '```'
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
