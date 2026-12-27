#!/usr/bin/env bash
# scripts/release/collect-firmware-pairs.sh decides which firmware a release
# keeps admitting. This runs the real script against fake `gh` and `cosign`
# (no network): fake releases are directories of assets, and a bundle whose
# content is "invalid" fails verification.
#
# Usage: scripts/ci/tests/collect-firmware-pairs-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
COLLECT="${REPO_ROOT}/scripts/release/collect-firmware-pairs.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
FAKE="${TMP}/fake"
STUBS="${TMP}/stubs"
mkdir -p "${FAKE}" "${STUBS}"
failures=0

cat > "${STUBS}/gh" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "release list") cat "${FAKE}/releases.json" ;;
  "release view")
    ls "${FAKE}/$3" | jq -R . | jq -s '{assets: map({name: .})}' ;;
  "release download")
    tag="$3"; shift 3
    dir=""; names=()
    while [[ $# -gt 0 ]]; do
      case "$1" in --dir) dir="$2" ;; --pattern) names+=("$2") ;; esac
      shift
    done
    for n in "${names[@]}"; do cp "${FAKE}/${tag}/${n}" "${dir}/${n}"; echo "${tag}" >> "${FAKE}/downloads.log"; done ;;
  *) echo "unexpected gh $*" >&2; exit 99 ;;
esac
STUB
cat > "${STUBS}/cosign" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "${FAKE}/cosign.log"
bundle=""
while [[ $# -gt 0 ]]; do
  [[ "$1" == --bundle ]] && bundle="$2"
  shift
done
[[ "$(cat "${bundle}")" != invalid ]] || { echo "cosign: signature mismatch" >&2; exit 1; }
STUB
chmod +x "${STUBS}/gh" "${STUBS}/cosign"
export FAKE PATH="${STUBS}:${PATH}" GITHUB_REPOSITORY=calimero-network/mero-tee

# hex <n>: 96 hex characters made of byte n.
hex() { printf "$(printf '%02x' "$1")%.0s" $(seq 48); }
pair() { jq -n --arg m "$(hex "$1")" --arg r "$(hex "$2")" '{mrtd: $m, rtmr0: $r}'; }
pairs() { local a=(); for n in "$@"; do a+=("$(pair "$n" "$((n + 100))")"); done; printf '%s\n' "${a[@]}" | jq -s .; }

# asset_pairs <tag> <n>...: a node asset listing those pairs, signed.
asset_pairs() {
  local tag="$1"; shift
  mkdir -p "${FAKE}/${tag}"
  pairs "$@" | jq --arg t "${tag#mero-*-v}" '{tag: $t, role: "node", profiles: {"locked-read-only": {allowed_firmware: .}}}' > "${FAKE}/${tag}/published-mrtds.json"
  echo valid > "${FAKE}/${tag}/published-mrtds.json.bundle.json"
}
# asset_legacy <tag> <n>: an older asset with one allowed_mrtd and allowed_rtmr0.
asset_legacy() {
  mkdir -p "${FAKE}/$1"
  jq -n --arg t "${1#mero-*-v}" --arg m "$(hex "$2")" --arg r "$(hex "$(($2 + 100))")" \
    '{tag: $t, role: "node", profiles: {"locked-read-only": {allowed_mrtd: [$m], allowed_rtmr0: [$r]}}}' > "${FAKE}/$1/published-mrtds.json"
  echo valid > "${FAKE}/$1/published-mrtds.json.bundle.json"
}
# releases <tag>...: newest first; a tag ending in :draft is a draft, :pre a pre-release.
releases() {
  for t in "$@"; do jq -n --arg t "${t}" '($t | split(":")) as $p | {tagName: $p[0], isDraft: ($p[1] == "draft"), isPrerelease: ($p[1] == "pre")}'; done | jq -s . > "${FAKE}/releases.json"
}
reset() { rm -rf "${FAKE}"; mkdir -p "${FAKE}"; }

# collect <fresh n>...: runs the script for the node asset; JSON on stdout, exit status kept.
collect() {
  local fresh_n=("$@")
  if [[ ${#fresh_n[@]} -eq 0 ]]; then echo '[]' > "${TMP}/fresh.json"; else pairs "${fresh_n[@]}" > "${TMP}/fresh.json"; fi
  bash "${COLLECT}" --fresh "${TMP}/fresh.json" --tag-prefix mero-tee-v --asset published-mrtds.json \
    --workflow release-node-image-gcp.yaml --role node \
    --pairs '.profiles["locked-read-only"].allowed_firmware' \
    --legacy-mrtd '.profiles["locked-read-only"].allowed_mrtd' \
    --legacy-rtmr0 '.profiles["locked-read-only"].allowed_rtmr0' "${EXTRA[@]}" 2> "${TMP}/stderr"
}
EXTRA=()

report() {
  if [[ "$2" == "$1" ]]; then echo "ok   $3"; else echo "FAIL $3: got $2, expected $1"; failures=$((failures + 1)); fi
}
# expect_pairs <name> <want n...> : collect's output equals those pairs (N, N+100).
expect_pairs() {
  local name="$1" fresh="$2"; shift 2
  local got
  # shellcheck disable=SC2086 # the fresh list is words
  got="$(collect ${fresh} 2>/dev/null | jq -c .)" || got="exit $?"
  report "$(pairs "$@" | jq -c .)" "${got}" "${name}"
}
expect_fail() {
  local name="$1" fresh="$2" got
  # shellcheck disable=SC2086 # the fresh list is words
  if collect ${fresh} >/dev/null 2>&1; then got=accepted; else got=refused; fi
  report refused "${got}" "${name}"
}

# Newest first, deduplicated, capped at eight, and older releases are not read once full.
reset
asset_pairs mero-tee-v2.3.4 2 3 4; asset_pairs mero-tee-v2.3.3 2 5 6; asset_pairs mero-tee-v2.3.2 7 8; asset_pairs mero-tee-v2.3.1 9
releases mero-tee-v2.3.4 mero-tee-v2.3.3 mero-tee-v2.3.2 mero-tee-v2.3.1
expect_pairs "fresh first, then newest releases, duplicates dropped, at most eight" 1 1 2 3 4 5 6 7 8
report absent "$(grep -c "mero-tee-v2.3.1" "${FAKE}/downloads.log" | sed 's/^0$/absent/')" "a release past the cap is not downloaded"

# A fresh pair that an earlier release already lists is not counted twice.
reset
asset_pairs mero-tee-v2.3.2 1 2; asset_pairs mero-tee-v2.3.1 3 4
releases mero-tee-v2.3.2 mero-tee-v2.3.1
expect_pairs "a fresh pair seen before counts once" 1 1 2 3 4

# One release holding more than the room left is truncated, newest pairs first.
reset
asset_pairs mero-tee-v2.3.1 2 3 4 5 6 7 8 9
releases mero-tee-v2.3.1
expect_pairs "a release with more pairs than room is cut at eight" 1 1 2 3 4 5 6 7 8

# No fresh pair: the carried ones alone.
reset
asset_pairs mero-tee-v2.3.1 5 6
releases mero-tee-v2.3.1
expect_pairs "an empty fresh list carries earlier pairs" "" 5 6

# Upper-case hex is normalised.
reset
mkdir -p "${FAKE}/mero-tee-v2.3.1"
pairs 7 | jq '.[0].mrtd |= ascii_upcase | {tag: "2.3.1", role: "node", profiles: {"locked-read-only": {allowed_firmware: .}}}' > "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
echo valid > "${FAKE}/mero-tee-v2.3.1/published-mrtds.json.bundle.json"
releases mero-tee-v2.3.1
expect_pairs "upper-case hex is lower-cased" 1 1 7

# Releases written before the pair list contribute their one MRTD and RTMR0.
reset
asset_legacy mero-tee-v2.3.2 8; asset_pairs mero-tee-v2.3.1 9
releases mero-tee-v2.3.2 mero-tee-v2.3.1
expect_pairs "an older release contributes allowed_mrtd[0] and allowed_rtmr0[0]" 1 1 8 9

# Releases that do not count: drafts, other prefixes, no asset, the excluded tag.
reset
asset_pairs mero-tee-v2.3.9 20; asset_pairs mero-kms-v2.3.8 21; asset_pairs mero-tee-v2.3.7 22
mkdir -p "${FAKE}/mero-tee-v2.3.6"; echo x > "${FAKE}/mero-tee-v2.3.6/other.json"
asset_pairs mero-tee-v2.3.5 23
releases mero-tee-v2.3.10:draft mero-tee-v2.3.9 mero-kms-v2.3.8 mero-tee-v2.3.7 mero-tee-v2.3.6 mero-tee-v2.3.5
EXTRA=(--exclude-tag mero-tee-v2.3.9)
expect_pairs "drafts, other prefixes, releases without the asset and the excluded tag are skipped" 1 1 22 23
EXTRA=()

# The KMS release asks for 3 and adds its fresh pair later.
reset
asset_pairs mero-tee-v2.3.1 2 3 4 5
releases mero-tee-v2.3.1
EXTRA=(--max 3)
expect_pairs "--max 3 with no fresh pair carries three" "" 2 3 4
EXTRA=()

# A pre-release can be the only one listing live firmware; a draft was never published.
reset
asset_pairs mero-tee-v2.3.2 2; asset_pairs mero-tee-v2.3.1 3
releases mero-tee-v2.3.2:draft mero-tee-v2.3.1:pre
expect_pairs "a pre-release's pair is carried and a draft's is not" 1 1 3

# --max.
reset
asset_pairs mero-tee-v2.3.1 2 3
releases mero-tee-v2.3.1
EXTRA=(--max 2)
expect_pairs "--max caps the list" 1 1 2
EXTRA=()

# Only the 20 newest releases are read.
reset
tags=()
for i in $(seq 25 -1 1); do asset_pairs "mero-tee-v2.3.${i}" 1; tags+=("mero-tee-v2.3.${i}"); done
asset_pairs mero-tee-v2.3.5 30 # the 21st release
releases "${tags[@]}"
expect_pairs "the walk stops after 20 releases" 1 1

# The signing identity is the pinned workflow on master.
report present "$(grep -c -- '--certificate-identity-regexp ^https://github\\.com/calimero-network/mero-tee/\\.github/workflows/release-node-image-gcp\\.yaml@refs/heads/master$ --certificate-oidc-issuer https://token.actions.githubusercontent.com' "${FAKE}/cosign.log" | sed 's/^[1-9][0-9]*$/present/')" "cosign is given the pinned workflow identity"

# Fail closed.
reset
asset_pairs mero-tee-v2.3.2 2; asset_pairs mero-tee-v2.3.1 3
echo invalid > "${FAKE}/mero-tee-v2.3.2/published-mrtds.json.bundle.json"
releases mero-tee-v2.3.2 mero-tee-v2.3.1
expect_fail "a release whose bundle fails verification stops the run" 1
report present "$(grep -c "mero-tee-v2.3.2" "${TMP}/stderr" | sed 's/^[1-9][0-9]*$/present/')" "the failure names the release"
report present "$(grep -c "cosign: signature mismatch" "${TMP}/stderr" | sed 's/^[1-9][0-9]*$/present/')" "the failure shows cosign's error"

# A signed asset from another release, or another role or profile, is not this release's.
reset
asset_pairs mero-tee-v2.3.1 2
jq '.tag = "2.3.9"' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "an asset whose tag is another release's stops the run" 1
report present "$(grep -c "mero-tee-v2.3.1" "${TMP}/stderr" | sed 's/^[1-9][0-9]*$/present/')" "the mismatch names the release"

reset
asset_pairs mero-tee-v2.3.1 2
jq '.role = "kms"' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "an asset of another role stops the run" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq 'del(.role)' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "an asset with no role stops the run" 1

reset
mkdir -p "${FAKE}/mero-kms-v2.3.1"
pairs 2 | jq '{tag: "2.3.1", role: "kms", profile: "debug", policy: {kms_allowed_firmware: .}}' > "${FAKE}/mero-kms-v2.3.1/kms-attestation-policy.locked-read-only.json"
echo valid > "${FAKE}/mero-kms-v2.3.1/kms-attestation-policy.locked-read-only.json.bundle.json"
releases mero-kms-v2.3.1
echo '[]' > "${TMP}/fresh.json"
kms_collect() {
  bash "${COLLECT}" --fresh "${TMP}/fresh.json" --tag-prefix mero-kms-v --asset kms-attestation-policy.locked-read-only.json \
    --workflow release-kms.yaml --role kms --profile "$1" --pairs '.policy.kms_allowed_firmware' 2>/dev/null
}
report refused "$(kms_collect locked-read-only >/dev/null && echo accepted || echo refused)" "a KMS policy of another profile stops the run"
report accepted "$(kms_collect debug >/dev/null && echo accepted || echo refused)" "a KMS policy of the profile asked for is read"

reset
asset_pairs mero-tee-v2.3.1 2; rm "${FAKE}/mero-tee-v2.3.1/published-mrtds.json.bundle.json"
releases mero-tee-v2.3.1
expect_fail "a release with the asset but no bundle stops the run" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware[0].mrtd = "abcd"' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "a short MRTD in a release stops the run" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware[0] |= del(.rtmr0)' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "a pair without rtmr0 stops the run" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware[0].mrtd += "\n"' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "a trailing newline in a value stops the run" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware = []' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "an empty pair list is not silently the legacy one" 1

reset
asset_pairs mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware = (. as $r | [range(33)] | map($r.profiles["locked-read-only"].allowed_firmware[0]))' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "more than 32 pairs stops the run" 1

reset
mkdir -p "${FAKE}/mero-tee-v2.3.1"; echo '{"tag": "2.3.1", "role": "node", "profiles": {"locked-read-only": {}}}' > "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"; echo valid > "${FAKE}/mero-tee-v2.3.1/published-mrtds.json.bundle.json"
releases mero-tee-v2.3.1
expect_fail "a release with neither pairs nor legacy values stops the run" 1

reset
releases
for bad in '[{"mrtd": "abc", "rtmr0": "abc"}]' '{}' "$(pairs 1 1 | jq -c .)"; do
  echo "${bad}" > "${TMP}/fresh.json"
  if bash "${COLLECT}" --fresh "${TMP}/fresh.json" --tag-prefix mero-tee-v --asset published-mrtds.json --workflow w --pairs . >/dev/null 2>&1; then
    report refused accepted "a malformed fresh list: ${bad:0:30}"
  else
    report refused refused "a malformed fresh list: ${bad:0:30}"
  fi
done

# Several legacy values do not say which MRTD goes with which RTMR0.
for edit in '.allowed_mrtd += .allowed_mrtd' '.allowed_rtmr0 += .allowed_rtmr0' '.allowed_mrtd = []' 'del(.allowed_rtmr0)'; do
  reset
  asset_legacy mero-tee-v2.3.1 2
  jq '.profiles["locked-read-only"] |= ('"${edit}"')' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/x" && mv -f "${TMP}/x" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
  releases mero-tee-v2.3.1
  expect_fail "an older release without exactly one value per list: ${edit}" 1
done

# Only an asset without the key predates pairs; a null list is malformed.
reset
asset_legacy mero-tee-v2.3.1 2
jq '.profiles["locked-read-only"].allowed_firmware = null' "${FAKE}/mero-tee-v2.3.1/published-mrtds.json" > "${TMP}/null.json"
mv -f "${TMP}/null.json" "${FAKE}/mero-tee-v2.3.1/published-mrtds.json"
releases mero-tee-v2.3.1
expect_fail "an asset with a null pair list" 1

# A retired pair is never listed again. Runs a copy of the scripts beside its own deny list.
cp -R "${REPO_ROOT}/scripts/release" "${TMP}/release"
COLLECT="${TMP}/release/collect-firmware-pairs.sh"
DENY="${TMP}/release/retired-firmware-pairs.json"

reset
asset_pairs mero-tee-v2.3.2 2 3; asset_pairs mero-tee-v2.3.1 4 5
releases mero-tee-v2.3.2 mero-tee-v2.3.1
pairs 2 | jq '.[0].mrtd |= ascii_upcase' >| "${DENY}"
expect_pairs "a retired carried pair is dropped, and does not use up a place" 1 1 3 4 5
pairs 1 >| "${DENY}"
expect_fail "a retired fresh pair stops the run" 1
report present "$(grep -c "retired" "${TMP}/stderr" | sed 's/^[1-9][0-9]*$/present/')" "the failure says the pair is retired"
for bad in '' '{}' '[{"mrtd": "abc", "rtmr0": "abc"}]' 'not json'; do
  echo "${bad}" >| "${DENY}"
  expect_fail "a malformed deny list: '${bad}'" 1
done
rm -f "${DENY}"
expect_fail "a missing deny list" 1
releases
# shellcheck disable=SC2046 # one word per pair
pairs $(seq 2 41) >| "${DENY}"
expect_pairs "a deny list may outgrow a policy's 32 pairs" 1 1
cp -f "${REPO_ROOT}/scripts/release/retired-firmware-pairs.json" "${DENY}"
expect_pairs "the committed deny list is valid" 9 9

if [[ "${failures}" -gt 0 ]]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "All firmware pair collection checks passed"
