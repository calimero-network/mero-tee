#!/usr/bin/env bash
set -euo pipefail

# Verify node-image asset signatures against workflow identity.
# Inputs: GITHUB_REPOSITORY plus artifacts/*.sig and *.pem files.

assets=(
  "artifacts/published-mrtds.json"
  "artifacts/release-provenance.json"
  "artifacts/node-image-gcp-release-sbom.spdx.json"
  "artifacts/node-image-gcp-checksums.txt"
)

cert_identity_regex="^https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release-node-image-gcp.yaml@refs/heads/(master|release/[0-9]+\.[0-9]+)$"
cert_oidc_issuer="https://token.actions.githubusercontent.com"

for asset in "${assets[@]}"; do
  cosign verify-blob \
    --certificate "${asset}.pem" \
    --signature "${asset}.sig" \
    --certificate-identity-regexp "${cert_identity_regex}" \
    --certificate-oidc-issuer "${cert_oidc_issuer}" \
    "${asset}"
  # The bundle is what merod verifies, so check it on its own too.
  cosign verify-blob \
    --bundle "${asset}.bundle.json" \
    --certificate-identity-regexp "${cert_identity_regex}" \
    --certificate-oidc-issuer "${cert_oidc_issuer}" \
    "${asset}"
done
