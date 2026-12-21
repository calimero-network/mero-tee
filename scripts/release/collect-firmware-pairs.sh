#!/usr/bin/env bash
set -euo pipefail

# Print the firmware pairs a release publishes: its fresh pairs, then the pairs
# of earlier releases of the same asset, newest first, until MAX_PAIRS distinct
# pairs. A pair is {"mrtd": <96 hex>, "rtmr0": <96 hex>}; Google rolls new TDX
# firmware out region by region, so a release lists the firmware seen recently,
# not just its own probe's.
#
# Usage: collect-firmware-pairs.sh --fresh <pairs.json> --tag-prefix <prefix>
#          --asset <name> --workflow <workflow file> --pairs <jq path>
#          [--legacy-mrtd <jq path> --legacy-rtmr0 <jq path>]
#          [--exclude-tag <tag>] [--max <n>]
#
#   --fresh        JSON array of this release's pairs, [] when it has none yet
#   --tag-prefix   releases to walk, e.g. mero-tee-v or mero-kms-v
#   --asset        the signed asset to read; <asset>.bundle.json must sit beside it
#   --workflow     the workflow that signs the asset (the pinned signing identity)
#   --pairs        jq path of the pair list in the asset
#   --legacy-*     jq paths of the single MRTD and RTMR0 an older release of the
#                  asset carries in place of the pair list
#   --exclude-tag  a release to skip, normally the one being built
# Env: GITHUB_REPOSITORY (default calimero-network/mero-tee), `gh` credentials.
# Output: the JSON array of pairs on stdout.
#
# Every release read is verified with the cosign bundle against the same
# identity merod and verify-node-policy.sh pin. A release that has the asset but
# fails verification, has no bundle, or lists a malformed pair stops the run:
# carrying a pair nobody signed would let one forged release widen what the
# KMS and merod admit.

MAX_PAIRS=3 # distinct pairs, fresh included
MAX_RELEASES=20 # releases of the prefix examined
MAX_LIST=32 # pairs one list may hold
OIDC_ISSUER="https://token.actions.githubusercontent.com"
repo="${GITHUB_REPOSITORY:-calimero-network/mero-tee}"

fresh_file="" tag_prefix="" asset="" workflow="" pairs_path="" legacy_mrtd="" legacy_rtmr0="" exclude_tag=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --fresh) fresh_file="${2:?}" ;;
    --tag-prefix) tag_prefix="${2:?}" ;;
    --asset) asset="${2:?}" ;;
    --workflow) workflow="${2:?}" ;;
    --pairs) pairs_path="${2:?}" ;;
    --legacy-mrtd) legacy_mrtd="${2:?}" ;;
    --legacy-rtmr0) legacy_rtmr0="${2:?}" ;;
    --exclude-tag) exclude_tag="${2:?}" ;;
    --max) MAX_PAIRS="${2:?}" ;;
    *) echo "::error::unknown argument $1" >&2; exit 2 ;;
  esac
  shift 2
done
for var in fresh_file tag_prefix asset workflow pairs_path; do
  [[ -n "${!var}" ]] || { echo "::error::--${var//_/-} is required" >&2; exit 2; }
done
[[ "${MAX_PAIRS}" =~ ^[0-9]+$ && "${MAX_PAIRS}" -ge 1 ]] || { echo "::error::--max must be a positive integer" >&2; exit 2; }
if [[ -n "${legacy_mrtd}${legacy_rtmr0}" && ( -z "${legacy_mrtd}" || -z "${legacy_rtmr0}" ) ]]; then
  echo "::error::--legacy-mrtd and --legacy-rtmr0 go together" >&2
  exit 2
fi

# Lower-cases and checks a pair list of min..MAX_LIST pairs, or fails.
# \A..\z: `$` would also match before a trailing newline.
# shellcheck disable=SC2016 # jq program, not shell
NORM='
  def hex: type == "string" and test("\\A[0-9A-Fa-f]{96}\\z");
  def norm($min):
    if type == "array" and length >= $min and length <= '"${MAX_LIST}"'
       and all(.[]; type == "object" and (.mrtd | hex) and (.rtmr0 | hex))
    then map({mrtd: (.mrtd | ascii_downcase), rtmr0: (.rtmr0 | ascii_downcase)})
    else error("not a list of valid firmware pairs") end;
'

if ! acc="$(jq -ce "${NORM}"' norm(0)' "${fresh_file}" 2>/dev/null)"; then
  echo "::error::${fresh_file} is not a list of firmware pairs (96 hex characters each, at most ${MAX_LIST})" >&2
  exit 1
fi

# Appends a pair list, dropping pairs already held, keeping first-seen order.
merge() {
  jq -ce --argjson add "$2" '
    reduce $add[] as $p (.; if index([$p]) then . else . + [$p] end) | .[:'"${MAX_PAIRS}"']
  ' <<< "$1"
}

# The pairs an asset lists, or its single MRTD/RTMR0 when it predates the list.
asset_pairs() {
  local file="$1" legacy="null"
  if [[ -n "${legacy_mrtd}" ]]; then
    legacy="[{mrtd: (${legacy_mrtd}), rtmr0: (${legacy_rtmr0})}]"
  fi
  jq -ce "${NORM}"' ('"${pairs_path}"') as $p | (if $p != null then $p else '"${legacy}"' end) | norm(1)' "${file}"
}

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
identity="^https://github.com/${repo}/.github/workflows/${workflow}@refs/heads/master$"

releases="$(gh release list --repo "${repo}" --limit 100 --json tagName,isDraft)"
examined=0
while read -r tag; do
  [[ "$(jq 'length' <<< "${acc}")" -lt "${MAX_PAIRS}" && "${examined}" -lt "${MAX_RELEASES}" ]] || break
  [[ "${tag}" == "${tag_prefix}"* && "${tag}" != "${exclude_tag}" ]] || continue
  examined=$((examined + 1))

  names="$(gh release view "${tag}" --repo "${repo}" --json assets | jq -r '.assets[].name')"
  grep -qxF "${asset}" <<< "${names}" || { echo "${tag}: no ${asset}, skipped" >&2; continue; }
  if ! grep -qxF "${asset}.bundle.json" <<< "${names}"; then
    echo "::error::${tag} has ${asset} but no ${asset}.bundle.json; refusing to carry an unsigned list" >&2
    exit 1
  fi
  dir="${work}/${tag}"
  mkdir -p "${dir}"
  gh release download "${tag}" --repo "${repo}" --dir "${dir}" --pattern "${asset}" --pattern "${asset}.bundle.json"
  if ! cosign verify-blob --bundle "${dir}/${asset}.bundle.json" \
    --certificate-identity-regexp "${identity}" \
    --certificate-oidc-issuer "${OIDC_ISSUER}" "${dir}/${asset}" >/dev/null 2>&1; then
    echo "::error::${tag}: ${asset} does not verify against ${workflow} on master; refusing to carry its pairs" >&2
    exit 1
  fi
  if ! found="$(asset_pairs "${dir}/${asset}" 2>/dev/null)"; then
    echo "::error::${tag}: ${asset} has no well-formed firmware pairs at ${pairs_path}" >&2
    exit 1
  fi
  acc="$(merge "${acc}" "${found}")"
  echo "${tag}: $(jq length <<< "${found}") pair(s), $(jq length <<< "${acc}") carried so far" >&2
done < <(jq -r '.[] | select(.isDraft | not) | .tagName' <<< "${releases}")

echo "${acc}"
