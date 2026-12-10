#!/usr/bin/env bash
# The node release NODE_TAG that this KMS release bakes in must come from this
# run's branch: its commit is GITHUB_SHA or an ancestor of it. Master and
# release/X.Y both publish, so a number taken on one branch must not pair with
# a KMS built on the other.
# Inputs: GH_TOKEN, NODE_TAG, GITHUB_SHA, GITHUB_REPOSITORY.
set -euo pipefail

for var in NODE_TAG GITHUB_SHA GITHUB_REPOSITORY; do
  if [[ -z "${!var:-}" ]]; then
    echo "::error::${var} is required"
    exit 1
  fi
done

node_commit="$(gh api "repos/${GITHUB_REPOSITORY}/commits/${NODE_TAG}" --jq '.sha')"
status="$(gh api "repos/${GITHUB_REPOSITORY}/compare/${node_commit}...${GITHUB_SHA}" --jq '.status')"
if [[ "${status}" != "ahead" && "${status}" != "identical" ]]; then
  echo "::error::${NODE_TAG} was built from ${node_commit}, which is not this commit or behind it (${status}): it belongs to another branch."
  exit 1
fi
echo "${NODE_TAG} (${node_commit}) is on this branch (${status})."
