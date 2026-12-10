#!/usr/bin/env bash
# Check that the candidate promote.yaml runs from may be promoted, and say how.
#
# A promotion runs from the umbrella tag X.Y.Z of a candidate (Use workflow
# from: X.Y.Z). It is promotable when:
#   - X.Y.Z, mero-tee-vX.Y.Z and mero-kms-vX.Y.Z are all published (not drafts);
#   - the tag's commit is on master or release/X.Y and carries imageVersion X.Y.Z;
#   - the merod it bundles (versions.json merodVersion) is a promoted core
#     release: for a core candidate A.B.C-rc.N, the core release A.B.C exists,
#     is not a pre-release, and is on the candidate's commit (core promotes the
#     same files). Production only runs a promoted platform, and core is
#     promoted first.
# Staging having run it is the reviewers' check, at the release-promotion
# environment's approval: nothing here can read staging's pins yet.
#
# Inputs: GH_TOKEN, GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY, GITHUB_OUTPUT,
# mero-tee/versions.json at the tag. CORE_REPOSITORY defaults to
# calimero-network/core.
# Outputs: version, state (candidate: something is left to promote; promoted:
# all three are releases already) and latest (true when X.Y.Z is above every
# promoted release, so it becomes Latest).
set -euo pipefail

for var in GITHUB_REF GITHUB_SHA GITHUB_REPOSITORY GITHUB_OUTPUT; do
  if [[ -z "${!var:-}" ]]; then
    echo "::error::${var} is required"
    exit 1
  fi
done
core_repo="${CORE_REPOSITORY:-calimero-network/core}"
repo="${GITHUB_REPOSITORY}"

if [[ ! "${GITHUB_REF}" =~ ^refs/tags/([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  echo "::error::A promotion runs from a candidate's umbrella tag, like refs/tags/2.3.170, not ${GITHUB_REF}."
  exit 2
fi
version="${BASH_REMATCH[1]}"

image_version="$(jq -er '.imageVersion' mero-tee/versions.json)"
if [[ "${image_version}" != "${version}" ]]; then
  echo "::error::The tag ${version} is on a commit whose imageVersion is ${image_version}."
  exit 1
fi

# The tag's commit is on master or on a release branch release/X.Y.
on_branch=""
for branch in master $(gh api --paginate "repos/${repo}/branches" --jq '.[].name | select(test("^release/[0-9]+\\.[0-9]+$"))'); do
  status="$(gh api "repos/${repo}/compare/${GITHUB_SHA}...${branch}" --jq '.status' 2>/dev/null)" || status=unknown
  if [[ "${status}" == "ahead" || "${status}" == "identical" ]]; then
    on_branch="${branch}"
    break
  fi
done
if [[ -z "${on_branch}" ]]; then
  echo "::error::${version} (${GITHUB_SHA}) is on neither master nor a release/X.Y branch."
  exit 1
fi
echo "${version} (${GITHUB_SHA}) is on ${on_branch}."

# Every release of the candidate is published; collect which are still pre-releases.
left=0
for tag in "mero-tee-v${version}" "mero-kms-v${version}" "${version}"; do
  state="$(gh api "repos/${repo}/releases/tags/${tag}" --jq 'if .draft then "draft" elif .prerelease then "candidate" else "release" end' 2>/dev/null)" || state=missing
  case "${state}" in
    candidate) left=$((left + 1)); echo "${tag}: candidate" ;;
    release) echo "${tag}: already a release" ;;
    *)
      echo "::error::${tag} is ${state}: only a published candidate is promoted."
      exit 1
      ;;
  esac
done

# The merod it bundles is promoted in core.
merod="$(jq -er '.merodVersion' mero-tee/versions.json)"
commit_of() { gh api "repos/${core_repo}/commits/$1" --jq '.sha' 2>/dev/null || echo "none:$1"; }
if [[ "${merod}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-rc\.[0-9]+$ ]]; then
  final="${BASH_REMATCH[1]}"
elif [[ "${merod}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  final="${merod}"
else
  echo "::error::merodVersion ${merod} is neither a core candidate X.Y.Z-rc.N nor a release X.Y.Z."
  exit 1
fi
final_pre="$(gh api "repos/${core_repo}/releases/tags/${final}" --jq '.prerelease' 2>/dev/null)" || final_pre=missing
if [[ "${final_pre}" != "false" ]]; then
  echo "::error::${version} bundles merod ${merod}, but core ${final} is not a promoted release (${final_pre}). Promote core first."
  exit 1
fi
if [[ "${final}" != "${merod}" && "$(commit_of "${final}")" != "$(commit_of "${merod}")" ]]; then
  echo "::error::core ${final} is not on the commit of ${merod}: ${version} bundles a candidate core did not promote."
  exit 1
fi
echo "merod ${merod} is promoted in core as ${final}."

# Latest: above every release already promoted.
highest="$(
  gh release list --repo "${repo}" --exclude-drafts --exclude-pre-releases --limit 200 --json tagName --jq '.[].tagName' |
    { grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || true; } | grep -vxF "${version}" | sort -V | tail -n 1 || true
)"
latest=false
if [[ -z "${highest}" || "$(printf '%s\n%s\n' "${highest}" "${version}" | sort -V | tail -n 1)" == "${version}" ]]; then
  latest=true
fi

if [[ "${left}" -eq 0 ]]; then
  state=promoted
else
  state=candidate
fi
echo "version=${version} state=${state} latest=${latest} (highest release before: ${highest:-none})"
printf 'version=%s\nstate=%s\nlatest=%s\n' "${version}" "${state}" "${latest}" >> "${GITHUB_OUTPUT}"
