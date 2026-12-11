#!/bin/bash
# configure_vector.sh
# Configure Vector with partial config, sink configuration, and optional bearer token authentication
#
# Usage: ./configure_vector.sh <partial_config_path> <victoria_logs_url> <auth_enabled> <secret_provider> <secret_name>
#
# Parameters:
#   partial_config_path   - Path to partial vector config with sources/transforms (e.g., /etc/vector/vector_partial.yaml)
#   victoria_logs_url     - Victoria Logs endpoint URL
#   auth_enabled          - "true" or "false"
#   secret_provider       - "provided" (only used if auth_enabled=true)
#   secret_name           - path of the token file (only used if auth_enabled=true)
#
# Example:
# ./configure_vector.sh \
#   "/etc/vector/vector_partial.yaml" \
#   "https://victoria-lb.apps.dev.p2p.aws.calimero.network/insert/elasticsearch" \
#   true \
#   gcp \
#   victoria-lb-logs-bearer-token

set -euo pipefail

if [ $# -ne 5 ]; then
    echo "Usage: $0 <partial_config_path> <victoria_logs_url> <auth_enabled> <secret_provider> <secret_name>"
    exit 1
fi

PARTIAL_CONFIG_PATH="$1"
VICTORIA_LOGS_URL="$2"
AUTH_ENABLED="$3"
SECRET_PROVIDER="$4"
SECRET_NAME="$5"

VECTOR_CONFIG_PATH="/etc/vector/vector.yaml"
# vector.yaml carries the bearer token: create everything owner-only.
umask 077

# The URL is pasted into vector's YAML, so a newline or quote in it would
# inject configuration. It comes from instance metadata, which is untrusted, so
# accept only a plain http(s) URL.
URL_RE='^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
if [[ ! "$VICTORIA_LOGS_URL" =~ $URL_RE ]]; then
    echo "Error: Victoria Logs URL is not a plain http(s) URL; refusing to configure" >&2
    exit 1
fi

# Only a debug image may send this over plain http. The request carries the
# observability bearer token and every line or sample it ships, and the URL is
# whatever instance metadata names, so on any other profile, an unknown one
# included, a plain-http endpoint would hand both to anyone on the path.
EGRESS_PROFILE=$(tr -d '\r\n' < "${OBS_PROFILE_FILE:-/etc/calimero/image-profile}" 2>/dev/null || true)
case "${EGRESS_PROFILE}" in
    debug|debug-read-only) ;;
    *)
        if [[ "$VICTORIA_LOGS_URL" != https://* ]]; then
            echo "Error: profile '${EGRESS_PROFILE:-unknown}' ships only to an https endpoint; refusing a plain-http URL" >&2
            exit 1
        fi
        ;;
esac

echo "=== Configuring Vector ==="
echo "Partial config: $PARTIAL_CONFIG_PATH"
echo "Victoria Logs URL: $VICTORIA_LOGS_URL"
echo "Authentication: $AUTH_ENABLED"

# 1. Validate partial config exists
echo ""
echo "Step 1: Validating partial configuration file..."
if [ ! -f "$PARTIAL_CONFIG_PATH" ]; then
    echo "Error: Partial config file $PARTIAL_CONFIG_PATH does not exist"
    exit 1
fi
echo "Partial configuration file validated: $PARTIAL_CONFIG_PATH"

# 2. Fetch bearer token if auth enabled
AUTH_HEADER_LINE=""
if [ "$AUTH_ENABLED" = "true" ]; then
    echo ""
    echo "Step 2: Fetching bearer token from $SECRET_PROVIDER..."
    /etc/vector/fetch_secret.sh "$SECRET_PROVIDER" "$SECRET_NAME" > /etc/vector/bearer_token
    chmod 600 /etc/vector/bearer_token

    # Pasted into vector's YAML: refuse anything a bearer token cannot contain.
    if [[ ! "$(cat /etc/vector/bearer_token)" =~ ^[A-Za-z0-9._~+/=-]{1,4096}$ ]]; then
        rm -f /etc/vector/bearer_token
        echo "Error: the bearer token has characters a token cannot; refusing to configure" >&2
        exit 1
    fi

    BEARER_TOKEN=$(cat /etc/vector/bearer_token)
    AUTH_HEADER_LINE="        Authorization: \"Bearer ${BEARER_TOKEN}\""
    echo "Bearer token fetched and saved"
else
    echo ""
    echo "Step 2: Skipping bearer token (auth disabled)"
fi

# 3. Create final Vector configuration
echo ""
echo "Step 3: Creating final Vector configuration..."

# Read partial config content
PARTIAL_CONFIG=$(cat "$PARTIAL_CONFIG_PATH")

# The sink reads only `guard_egress`, which runs egress-guard.vrl (field
# allowlist, credential masking, size cap). A partial config without it would
# leave vector with a sink whose input does not exist; say why instead.
if ! grep -q '^  guard_egress:' "$PARTIAL_CONFIG_PATH" || [ ! -s "${EGRESS_GUARD_PATH:-/etc/vector/egress-guard.vrl}" ]; then
    echo "Error: no guard_egress transform or egress-guard.vrl; refusing to ship logs unfiltered" >&2
    exit 1
fi

# Stamp which image this node runs. `locked-read-only` is production; the debug
# profiles are not publicly trusted and are rebuilt freely. Without it, a log
# line from a throwaway debug node reads identically to one from production.
#
# Written by the playbook at build time and covered by the measured root hash,
# so a node cannot misreport it. `unknown` rather than a guess if it is absent.
# A KMS image keeps its profile at /etc/mero-kms/image-profile and says so in
# OBS_PROFILE_FILE; a node image leaves it unset.
NODE_PROFILE=$(tr -d '\r\n' < "${OBS_PROFILE_FILE:-/etc/calimero/image-profile}" 2>/dev/null || true)
NODE_PROFILE=${NODE_PROFILE:-unknown}
PARTIAL_CONFIG=${PARTIAL_CONFIG//__IMAGE_PROFILE__/$NODE_PROFILE}
echo "Image profile: ${NODE_PROFILE}"

# vector's own metrics, for vmagent. A partial that declares the
# internal_metrics source `vector_metrics` (the node image's) gets an exporter
# on loopback only: the endpoint asks for no credential, and a locked image
# opens no port beyond its own. vmagent's `vector` job scrapes 127.0.0.1:9598.
METRICS_SINK=""
if grep -q '^  vector_metrics:$' "$PARTIAL_CONFIG_PATH"; then
    METRICS_SINK='
  vector_metrics_exporter:
    type: prometheus_exporter
    inputs:
      - vector_metrics
    address: "127.0.0.1:9598"'
    echo "Exporting vector's own metrics on 127.0.0.1:9598"
fi

# Create final config with partial content + sink section
cat > "$VECTOR_CONFIG_PATH" <<EOFVECTOR
${PARTIAL_CONFIG}

sinks:
  victoria_logs:
    type: elasticsearch
    inputs:
      - guard_egress
    api_version: v8
    compression: gzip
    endpoints:
      - "${VICTORIA_LOGS_URL}"
    mode: bulk
    healthcheck:
      enabled: false
    request:
      headers:
${AUTH_HEADER_LINE}
        AccountID: "0"
        ProjectID: "0"
        VL-Msg-Field: message
        VL-Stream-Fields: stream,hostname,unit,instance_name,instance_type,instance_profile
        VL-Time-Field: timestamp
${METRICS_SINK}
EOFVECTOR

echo "Final Vector configuration created at $VECTOR_CONFIG_PATH"

# 4. Enable and restart vector service
echo ""
echo "Step 4: Enabling and restarting vector service..."
systemctl enable vector
systemctl restart vector

echo ""
echo "=== Vector configuration complete ==="
echo ""
systemctl status vector --no-pager
