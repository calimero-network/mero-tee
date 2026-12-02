#!/usr/bin/env bash
# merod's [outbound] settings come from the `outbound-hosts` instance metadata,
# on every boot, and never reach a job node.
#
# merod reads [outbound] only from config.toml, which `merod init` writes once,
# or from a settings file named by MEROD_SETTINGS, read at start. So
# calimero-init writes that file from the metadata on every boot and names it
# in merod.env. This test executes the release block (which rewrites merod.env)
# and the merod decision out of the template, against stub metadata and a stub
# merod, and checks:
#
#   * `*` or a host list -> the file holds [outbound] enabled with each host
#     quoted, merod.env names it once, and the log says OUTBOUND (hosts=...);
#     on a first boot and on an already-initialized node alike
#   * a later boot with another list -> the new list, still one merod.env line
#   * no key -> no file, no MEROD_SETTINGS, OUTBOUND off
#   * anything but `*` or comma-separated hosts -> refused before merod init
#   * a job node -> no file, no MEROD_SETTINGS, the key ignored with a warning
#   * `outbound-secrets` (JSON of NAME -> value, packages, signers, hosts) ->
#     an [outbound.env_secrets.NAME] table naming OUTBOUND_SECRET_NAME and the
#     value in merod-secrets.env (mode 0600), never in the settings file or the
#     log; malformed -> refused before merod init; without outbound-hosts, on a
#     job node, or on a later boot without the key -> no secrets file
#
# Usage: scripts/ci/tests/calimero-init-outbound-settings-test.sh
# shellcheck disable=SC2016
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TEMPLATE="${REPO_ROOT}/mero-tee/ansible/roles/merotee/templates/calimero-init.sh.j2"

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ -r "$TEMPLATE" ]] || fail "cannot read ${TEMPLATE}"
python3 -c 'import tomllib' 2>/dev/null || fail "python3 3.11 or later is needed (tomllib)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

release_block="$(awk '/^MIN_TEE_RELEASE_FILE=/{on=1} /^# Extra `merod init` arguments/{exit} on{print}' "$TEMPLATE")"
decision="$(awk '/^NODE_CONFIG="\$CALIMERO_HOME\/\$CALIMERO_NODE\/config.toml"$/{on=1} /^log "Starting services\.\.\."$/{exit} on{print}' "$TEMPLATE")"
[[ -n "$release_block" ]] || fail "could not find the release block (MIN_TEE_RELEASE_FILE=... up to INIT_EXTRA_ARGS)"
[[ -n "$decision" ]] || fail "could not find the merod block (NODE_CONFIG=... up to 'Starting services')"
grep -qF '} > /etc/calimero/merod.env' <<<"$release_block" || fail "the release block no longer rewrites merod.env"
grep -qF '  init_node' <<<"$decision" || fail "the merod block does not reach init_node; the slice boundary moved"

JID="$(printf 'job' | sha256sum | awk '{print $1}')"

# boot NAME HOME(fresh|existing) [KEY=VALUE...]: one boot of node NAME with
# this instance metadata. Boots of one NAME share its disk and merod.env.
boot() {
  local name="$1" home_state="$2" dir="$WORK/$1"
  shift 2
  rm -rf "$dir/meta" "$dir/init-ran" "$dir/log"
  mkdir -p "$dir/bin" "$dir/meta" "$dir/run" "$dir/home"
  local kv
  for kv in "$@"; do printf '%s' "${kv#*=}" >"$dir/meta/${kv%%=*}"; done
  printf '#!/usr/bin/env bash\necho "--kms-identity <F> --node-id <N>"\n' >"$dir/bin/merod"
  chmod +x "$dir/bin/merod"
  if [[ "$home_state" == existing ]]; then
    mkdir -p "$dir/home/default" && : >"$dir/home/default/config.toml"
  fi

  local block="${release_block}"$'\nINIT_EXTRA_ARGS=()\nMEROD_READY=false\n'"${decision}"
  block="${block//\/etc\/calimero\//$dir/}"
  block="${block//\/run\/calimero\//$dir/run/}"
  block="${block//\/run\/systemd\/system\/merod.service.d/$dir/dropin}"
  cat >"$dir/run.sh" <<RUN
set -euo pipefail
log() { echo "\$*" >>"$dir/log"; }
fatal() { log "ERROR: \$*"; exit 1; }
stage() { :; }
get_meta() { cat "$dir/meta/\$1" 2>/dev/null || true; }
init_node() { : >"$dir/init-ran"; }
BIN_DIR="$dir/bin"
CALIMERO_HOME="$dir/home"
CALIMERO_NODE="default"
IMAGE_PROFILE="debug"
KMS_URL="https://kms.example:8080/"
TEE_RELEASE_VERSION="2.3.70"
JOB_NODE="\$(get_meta job-node)"
JOB_CLUSTER_IDENTITY="\$(get_meta cluster-identity)"
$block
RUN
  set +e
  bash "$dir/run.sh" >/dev/null 2>&1
  echo $? >"$dir/rc"
  set -e
}

rc() { cat "$WORK/$1/rc"; }
logged() { grep -qF -- "$2" "$WORK/$1/log" 2>/dev/null; }
settings_lines() { grep -c '^MEROD_SETTINGS=' "$WORK/$1/merod.env" 2>/dev/null || true; }

# expect_on NAME HOSTS-JSON LOGGED-HOSTS: the boot passed, the settings file is
# exactly [outbound] enabled with HOSTS, and merod.env names it once.
expect_on() {
  local name="$1" hosts="$2" shown="$3" dir="$WORK/$1"
  [[ "$(rc "$name")" == 0 ]] || fail "$name: the boot failed: $(cat "$dir/log")"
  python3 - "$dir/run/merod-settings.toml" "$hosts" <<'PY' || fail "$name: the settings file is not [outbound] enabled with $hosts"
import json, sys, tomllib
got = tomllib.load(open(sys.argv[1], "rb"))
want = {"outbound": {"enabled": True, "hosts": json.loads(sys.argv[2])}}
sys.exit(0 if got == want else f"got {got}")
PY
  [[ "$(settings_lines "$name")" == 1 ]] || fail "$name: merod.env must name the settings file exactly once: $(cat "$dir/merod.env")"
  grep -qx "MEROD_SETTINGS=\"$dir/run/merod-settings.toml\"" "$dir/merod.env" \
    || fail "$name: merod.env must point MEROD_SETTINGS at the settings file: $(cat "$dir/merod.env")"
  logged "$name" "OUTBOUND (hosts=$shown)" || fail "$name: the boot must log OUTBOUND (hosts=$shown): $(cat "$dir/log")"
}

# expect_off NAME: no settings file and no MEROD_SETTINGS.
expect_off() {
  local name="$1" dir="$WORK/$1"
  [[ ! -e "$dir/run/merod-settings.toml" ]] || fail "$name: a settings file was written: $(cat "$dir/run/merod-settings.toml")"
  [[ "$(settings_lines "$name")" == 0 ]] || fail "$name: merod.env names a settings file: $(cat "$dir/merod.env")"
}

FRESH=(node-id=1 public-url=https://n1.example.com/ cluster=eu1)

# --- a first boot, then later boots of the same node ------------------------------
boot node fresh "${FRESH[@]}" 'outbound-hosts=*'
[[ -f "$WORK/node/init-ran" ]] || fail "a first boot must run merod init"
expect_on node '["*"]' '*'
boot node existing 'outbound-hosts=api.example.com,files.example.org'
[[ ! -f "$WORK/node/init-ran" ]] || fail "an initialized node must not run merod init again"
expect_on node '["api.example.com", "files.example.org"]' 'api.example.com,files.example.org'
boot node existing
[[ "$(rc node)" == 0 ]] || fail "a boot without outbound-hosts failed: $(cat "$WORK/node/log")"
[[ "$(settings_lines node)" == 0 ]] || fail "a boot without outbound-hosts must drop MEROD_SETTINGS: $(cat "$WORK/node/merod.env")"
logged node "OUTBOUND off" || fail "a boot without outbound-hosts must log OUTBOUND off"

# --- an initialized node, a single host -------------------------------------------
boot one existing 'outbound-hosts=api.example.com'
expect_on one '["api.example.com"]' 'api.example.com'

# --- no key: outbound stays off -----------------------------------------------------
boot unset fresh "${FRESH[@]}"
[[ "$(rc unset)" == 0 ]] || fail "a boot without outbound-hosts failed: $(cat "$WORK/unset/log")"
expect_off unset
logged unset "OUTBOUND off" || fail "a boot without outbound-hosts must log OUTBOUND off"

# --- anything else is refused, before merod init ---------------------------------
n=0
for bad in '*,api.example.com' 'api.example.com, files.example.org' 'api.example.com,' ',api.example.com' \
            'https://api.example.com' 'api.example.com:443' 'api.example.com/x' '-api.example.com' \
            'api"example.com' 'api.example.com]' '**' ' '; do
  n=$((n + 1))
  boot "bad$n" fresh "${FRESH[@]}" "outbound-hosts=$bad"
  [[ "$(rc "bad$n")" != 0 ]] || fail "outbound-hosts '$bad' must stop the boot"
  logged "bad$n" "ERROR: instance metadata 'outbound-hosts'" || fail "outbound-hosts '$bad' must be refused by name: $(cat "$WORK/bad$n/log")"
  [[ ! -f "$WORK/bad$n/init-ran" ]] || fail "outbound-hosts '$bad' must be refused before merod init"
  expect_off "bad$n"
done

# --- a job node: never ----------------------------------------------------------
boot job fresh job-node=true "cluster-identity=$JID" node-id=7 cluster=eu1 'outbound-hosts=*'
[[ "$(rc job)" == 0 ]] || fail "a job node with outbound-hosts failed: $(cat "$WORK/job/log")"
grep -qx 'MEROD_JOB_NODE="true"' "$WORK/job/merod.env" || fail "the job-node branch did not run"
expect_off job
logged job "WARN: job-node ignores replica-only metadata: outbound-hosts" \
  || fail "a job node must say it ignores outbound-hosts: $(cat "$WORK/job/log")"

# --- outbound-secrets ----------------------------------------------------------
SIGNER='did:key:z6MknF3p5L5FDHJQ7FREUapuX4Wmp4MtF6WrHYaXS2B3eZQd'
VALUE='sk-te"st\value'
secrets_json() { # NAME VALUE: one secret for com.example.app on api.example.com
  python3 -c 'import json,sys; print(json.dumps({sys.argv[1]: {"value": sys.argv[2], "packages": ["com.example.app"], "signers": [sys.argv[3]], "hosts": ["api.example.com"]}}))' "$1" "$2" "$SIGNER"
}
secrets_file() { echo "$WORK/$1/run/merod-secrets.env"; }

boot sec existing 'outbound-hosts=api.example.com' "outbound-secrets=$(secrets_json API_KEY "$VALUE")"
[[ "$(rc sec)" == 0 ]] || fail "a boot with outbound-secrets failed: $(cat "$WORK/sec/log")"
python3 - "$WORK/sec/run/merod-settings.toml" "$SIGNER" <<'PY' || fail "the settings file does not name the secret's variable and scope"
import sys, tomllib
got = tomllib.load(open(sys.argv[1], "rb"))
want = {"outbound": {"enabled": True, "hosts": ["api.example.com"], "env_secrets": {"API_KEY": {
    "env": "OUTBOUND_SECRET_API_KEY", "packages": ["com.example.app"], "signers": [sys.argv[2]],
    "hosts": ["api.example.com"]}}}}
sys.exit(0 if got == want else f"got {got}")
PY
f="$(secrets_file sec)"
[[ "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" == 600 ]] || fail "merod-secrets.env must be mode 0600"
[[ "$(cat "$f")" == 'OUTBOUND_SECRET_API_KEY="sk-te\"st\\value"' ]] || fail "merod-secrets.env holds: $(cat "$f")"
grep -qF 'sk-te' "$WORK/sec/run/merod-settings.toml" "$WORK/sec/log" "$WORK/sec/merod.env" && fail "the value leaked outside merod-secrets.env"
logged sec "OUTBOUND secrets (API_KEY)" || fail "the boot must log the secret's name: $(cat "$WORK/sec/log")"
boot sec existing 'outbound-hosts=api.example.com'
[[ "$(rc sec)" == 0 && ! -e "$(secrets_file sec)" ]] || fail "a later boot without outbound-secrets must leave no secrets file"

n=0
long="$(printf 'k%.0s' $(seq 4097))"
for bad in 'not json' '[]' '{"lower": {"value": "v", "packages": ["com.example.app"], "signers": ["'"$SIGNER"'"], "hosts": ["api.example.com"]}}' \
           "$(secrets_json API_KEY '')" "$(secrets_json API_KEY 'has space')" "$(secrets_json API_KEY "$long")" \
           "$(secrets_json API_KEY $'line\nbreak')" \
           '{"API_KEY": {"value": "v", "packages": ["Bad Package"], "signers": ["'"$SIGNER"'"], "hosts": ["api.example.com"]}}' \
           '{"API_KEY": {"value": "v", "packages": ["com.example.app"], "signers": ["not-a-did"], "hosts": ["api.example.com"]}}' \
           '{"API_KEY": {"value": "v", "packages": ["com.example.app"], "signers": ["'"$SIGNER"'"], "hosts": ["https://api.example.com"]}}' \
           '{"API_KEY": {"value": "v", "packages": [], "signers": ["'"$SIGNER"'"], "hosts": ["api.example.com"]}}' \
           '{"API_KEY": {"value": "v", "packages": ["com.example.app"], "signers": ["'"$SIGNER"'"]}}' \
           '{"API_KEY": {"value": "v", "packages": ["com.example.app"], "signers": ["'"$SIGNER"'"], "hosts": ["api.example.com"], "env": "MEROD_DEV"}}'; do
  n=$((n + 1))
  boot "badsec$n" fresh "${FRESH[@]}" 'outbound-hosts=api.example.com' "outbound-secrets=$bad"
  [[ "$(rc "badsec$n")" != 0 ]] || fail "outbound-secrets case $n must stop the boot"
  logged "badsec$n" "ERROR: instance metadata 'outbound-secrets'" || fail "outbound-secrets case $n must be refused by name: $(cat "$WORK/badsec$n/log")"
  [[ ! -f "$WORK/badsec$n/init-ran" && ! -e "$(secrets_file "badsec$n")" ]] || fail "outbound-secrets case $n must be refused before merod init, with no secrets file"
done

boot secoff fresh "${FRESH[@]}" "outbound-secrets=$(secrets_json API_KEY v)"
[[ "$(rc secoff)" == 0 && ! -e "$(secrets_file secoff)" ]] || fail "outbound-secrets without outbound-hosts must write no secrets file"
logged secoff "WARN: outbound-secrets ignored: outbound is off" || fail "outbound-secrets without outbound-hosts must say it is ignored"

boot secjob fresh job-node=true "cluster-identity=$JID" node-id=7 cluster=eu1 "outbound-secrets=$(secrets_json API_KEY v)"
[[ "$(rc secjob)" == 0 && ! -e "$(secrets_file secjob)" ]] || fail "a job node must write no secrets file"
logged secjob "outbound-secrets" || fail "a job node must say it ignores outbound-secrets: $(cat "$WORK/secjob/log")"

echo "OK: merod's [outbound] settings follow outbound-hosts on every boot, checked, and never on a job node; outbound-secrets reach only merod-secrets.env"
