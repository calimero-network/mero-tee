#!/usr/bin/env bash
# merod 1.0 is configured from instance metadata, with its storage key from
# mero-kms only, and locked-read-only never boots a node without one.
#
# In TDX mode merod 1.0 takes its storage key K_r only from mero-kms
# (`--kms-url` + `--kms-identity`); `--storage-key[-file]` is refused without
# `--dev`, which this image never passes. So calimero-init must hand `merod
# init` the KMS and the cluster settings mdma stamps as instance metadata, check
# every value before it becomes the node's identity for good, and pass nothing
# that would weaken TDX mode. Governance is passed on a first boot only, from
# an allowlist, because genesis fixes it for good.
#
# Like the data-disk test this one EXECUTES the decision: it slices the block
# (and `init_node`) out of the template, runs it against a stub merod and stub
# metadata, and checks what `merod init` was called with, or that it was not
# called at all:
#
#   * KMS, release, node-id, public-url, cluster -> init with the KMS identity
#     on the data disk and each metadata key as merod's own flag
#   * a KMS URL, no release                     -> refuse
#   * no KMS: locked with a disk store          -> refuse; memory-only or debug
#                                                  -> boot, merod not started; a
#                                                  merod with `attest --serve`
#                                                  serves the release attestation
#                                                  on merod's address instead
#   * a merod that is not 1.0                    -> refuse, on every profile
#   * no node-id / public-url; no cluster on locked -> refuse
#   * a value that is not the shape merod takes  -> refuse
#   * peer-profiles naming a debug profile        -> refuse on locked-read-only;
#                                                  passed on the debug profiles
#   * kms-identity: valid -> written 0600 to merod's --kms-identity path and
#     never logged; malformed -> refuse; absent on a locked cluster with a
#     disk store -> refuse; absent on debug or memory-only -> merod generates
#     one, and the boot says so
#   * governance (release-approvals, app-upgrades, outbound-approvals:
#     owner|operator; deployments: open|granted; deployers: operator|owner;
#     sign-up: open|invite|closed)
#     -> passed to merod init on a first boot, the bootstrap
#     node's and every other node's (whichever founding node leads first writes
#     genesis), and logged; any other value -> refuse, before merod init; a
#     value for a flag the merod does not take -> refuse; on a
#     later boot -> ignored, even if invalid, and the boot says so
#   * --dev, storage keys, the ops token in the clear -> never passed
#   * job-node=true + cluster-identity           -> no init, no KMS, memory-only
#     store; merod.env gets MEROD_JOB_NODE, MEROD_CLUSTER_IDENTITY, the node id
#     and cluster, and a drop-in unsets the unit's MEROD_METRICS_LISTEN; any
#     other job-node value, a bad or missing identity, a missing cluster or
#     node-id, replica-only keys (kms-url, kms-identity, peers, bootstrap, the
#     governance keys), or an identity without job-node -> refuse; a replica boot after a job boot
#     leaves no job line in merod.env and no drop-in
#   * an existing node                           -> no init, merod started
#   * v1 state on the disk                       -> warned about, left alone
#
# Usage: scripts/ci/tests/calimero-init-store-encryption-test.sh
# shellcheck disable=SC2016
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TEMPLATE="${REPO_ROOT}/mero-tee/ansible/roles/merotee/templates/calimero-init.sh.j2"

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ -r "$TEMPLATE" ]] || fail "cannot read ${TEMPLATE}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- slice the code under test out of the template --------------------------
init_fn="$(awk '/^INIT_EXTRA_ARGS=\(\)$/,/^}$/' "$TEMPLATE")"
job_gate="$(awk '/^JOB_NODE=/,/^fi$/' "$TEMPLATE")"
release_block="$(awk '/^MIN_TEE_RELEASE_FILE=/{on=1} /^# Extra `merod init` arguments/{exit} on{print}' "$TEMPLATE")"
decision="$(awk '/^NODE_CONFIG="\$CALIMERO_HOME\/\$CALIMERO_NODE\/config.toml"$/{on=1} /^log "Starting services\.\.\."$/{exit} on{print}' "$TEMPLATE")"
[[ -n "$init_fn" ]] || fail "could not find init_node / INIT_EXTRA_ARGS in the template; this test slices on them"
[[ -n "$job_gate" ]] || fail "could not find the job-node gate (JOB_NODE=... up to its fi) in the template; this test slices on it"
[[ -n "$release_block" ]] || fail "could not find the release block (MIN_TEE_RELEASE_FILE=... up to INIT_EXTRA_ARGS) in the template; this test slices on it"
[[ -n "$decision" ]] || fail "could not find the merod block (NODE_CONFIG=... up to 'Starting services') in the template"
grep -qF 'merod_is_1_0' <<<"$decision" || fail "the sliced block does not contain the decision it is meant to test"
grep -qF '  init_node' <<<"$decision" || fail "the sliced block does not reach init_node; the slice boundary moved"
# merod verifies the KMS against MERO_TEE_VERSION, so the template must export
# it (from the sanitized metadata value) before the decision runs.
export_line=$(grep -nF 'export MERO_TEE_VERSION="$SANITIZED_TEE_RELEASE_VERSION"' "$TEMPLATE" | head -1 | cut -d: -f1)
node_config_line=$(grep -nF 'NODE_CONFIG="$CALIMERO_HOME/$CALIMERO_NODE/config.toml"' "$TEMPLATE" | head -1 | cut -d: -f1)
if [[ -z "$export_line" || -z "$node_config_line" ]] || (( export_line > node_config_line )); then
  fail "calimero-init must export MERO_TEE_VERSION before the merod decision"
fi
grep -q '^CALIMERO_HOME="/mnt/data/merod"$' "$TEMPLATE" \
  || fail "merod 1.0's home must be /mnt/data/merod, apart from v1's /mnt/data/calimero"

URL="https://kms.example:8080/"
PUBLIC="https://n1.eu1.example.com/"
JID="$(printf 'job' | sha256sum | awk '{print $1}')"
SHA="$(printf 'ops' | sha256sum | awk '{print $1}')"

# kms_identity [MODE]: base64 of a protobuf libp2p Ed25519 keypair, the shape
# mdma stamps (`new_kms_identity`). MODE `short` drops a byte, `prefix` breaks
# the protobuf header, `mismatch` pairs the secret with another key's public.
kms_identity() {
  python3 - "${1:-ok}" <<'PY'
import base64, os, subprocess, sys
mode = sys.argv[1]
def public(secret):
    der = bytes.fromhex("302e020100300506032b657004220420") + secret
    return subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                          input=der, capture_output=True, check=True).stdout[-32:]
secret = os.urandom(32)
pub = public(os.urandom(32) if mode == "mismatch" else secret)
head = bytes([0x08, 0x02 if mode == "prefix" else 0x01, 0x12, 0x40])
raw = head + secret + pub
if mode == "short":
    raw = raw[:67]
print(base64.b64encode(raw).decode(), end="")
PY
}
ID="$(kms_identity)"
[[ "$(printf '%s' "$ID" | base64 -d | wc -c)" == 68 ]] || fail "the test's KMS identity is not 68 bytes"

# run_case NAME PROFILE KMS_URL RELEASE MEROD(1.0|1.0-attest|1.0-nogrants|1.0-nosignup|v1) HOME(fresh|existing|v1) STORE_FS [KEY=VALUE...]
# Each KEY=VALUE is one instance metadata item. `1.0-nogrants` is a merod 1.0
# from before --deployments and --deployers (1.0.0-rc.5 and earlier);
# `1.0-nosignup` one from before --sign-up (1.0.0-rc.8 and earlier).
run_case() {
  local name="$1" profile="$2" kms_url="$3" release="$4" merod="$5" home_state="$6" store_fs="$7"
  shift 7
  local dir="$WORK/$name"
  mkdir -p "$dir/bin" "$dir/mnt/data/merod" "$dir/meta"
  local kv
  for kv in "$@"; do [[ -n "$kv" ]] && printf '%s' "${kv#*=}" >"$dir/meta/${kv%%=*}"; done

  cat >"$dir/bin/merod" <<STUB
#!/usr/bin/env bash
if [[ " \$* " == *" attest "* && " \$* " == *" --help "* ]]; then
  [[ "$merod" == 1.0-attest ]] || { echo "error: unrecognized subcommand 'attest'" >&2; exit 2; }
  echo "Usage: merod attest [OPTIONS]"
  echo "      --serve <ADDR>"
  exit 0
fi
if [[ " \$* " == *" --help "* ]]; then
  echo "Usage: merod init [OPTIONS]"
  echo "      --kms-url <URL>"
  if [[ "$merod" == 1.0* ]]; then
    echo "      --node-id <N>"
    echo "      --kms-identity <FILE>"
    echo "      --release-approvals <RELEASE_APPROVALS>"
    echo "      --app-upgrades <APP_UPGRADES>"
    echo "      --outbound-approvals <OUTBOUND_APPROVALS>"
  fi
  if [[ "$merod" == 1.0 || "$merod" == 1.0-attest || "$merod" == 1.0-nosignup ]]; then
    echo "      --deployments <DEPLOYMENTS>"
    echo "      --deployers <DEPLOYERS>"
  fi
  if [[ "$merod" == 1.0 || "$merod" == 1.0-attest ]]; then
    echo "      --sign-up <SIGN_UP>"
    echo "      --attestation-verifier-url <URL>"
  fi
  exit 0
fi
[[ " \$* " == *" init "* ]] || exit 0
printf '%s\n' "\$@" >"$dir/init-args"
printf '%s\n' "\${MERO_TEE_VERSION:-}" >"$dir/init-release"
STUB
  chmod +x "$dir/bin/merod"
  printf '#!/usr/bin/env bash\necho %s\n' "$store_fs" >"$dir/bin/findmnt"
  printf '#!/usr/bin/env bash\nexit 0\n' >"$dir/bin/swapon"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$@" >"%s/systemd-run-args"\n' "$dir" >"$dir/bin/systemd-run"
  chmod +x "$dir/bin/findmnt" "$dir/bin/swapon" "$dir/bin/systemd-run"

  case "$home_state" in
    fresh) ;;
    existing) mkdir -p "$dir/mnt/data/merod/default"
              printf 'node-id = 1\nkms-url = "%s"\n' "$URL" >"$dir/mnt/data/merod/default/config.toml" ;;
    v1) mkdir -p "$dir/mnt/data/calimero/default"
        printf '[identity]\n' >"$dir/mnt/data/calimero/default/config.toml" ;;
  esac

  local block
  block="${decision//\"\/mnt\/data\/calimero\"/\"$dir\/mnt\/data\/calimero\"}"
  block="${block//\/etc\/calimero\/merod.env/$dir/merod.env}"
  block="${block//\/run\/systemd\/system\/merod.service.d/$dir/dropin}"
  local rblock="${release_block//\/etc\/calimero\//$dir/}"
  [[ -z "${STALE_ENV:-}" ]] || printf 'MEROD_JOB_NODE="true"\nMEROD_CLUSTER_IDENTITY="%s"\n' "$JID" >"$dir/merod.env"
  cat >"$dir/run.sh" <<RUN
set -euo pipefail
LOG="$dir/log"
log() { echo "\$*" >>"$dir/log"; }
fatal() { log "ERROR: \$*"; exit 1; }
stage() { echo "\$1: \$2" >>"$dir/stages"; }
get_meta() { cat "$dir/meta/\$1" 2>/dev/null || true; }
if [[ -n "$release" ]]; then export MERO_TEE_VERSION="$release"; fi
PATH="$dir/bin:\$PATH"
BIN_DIR="$dir/bin"
CALIMERO_HOME="$dir/mnt/data/merod"
CALIMERO_NODE="default"
IMAGE_PROFILE="$profile"
KMS_URL="$kms_url"
TEE_RELEASE_VERSION="$release"
SANITIZED_TEE_RELEASE_VERSION="$release"
EPHEMERAL_STORE=""
$job_gate
$rblock
echo "\$EPHEMERAL_STORE" >"$dir/ephemeral"
$init_fn
$block
echo "\$MEROD_READY" >"$dir/ready"
RUN
  set +e
  bash "$dir/run.sh" >/dev/null 2>&1
  echo $? >"$dir/rc"
  set -e
}

rc() { cat "$WORK/$1/rc"; }
ready() { cat "$WORK/$1/ready" 2>/dev/null || echo unset; }
init_ran() { [[ -f "$WORK/$1/init-args" ]]; }
# The argument after FLAG in merod init's argv, or nothing.
arg() { awk -v f="$2" 'p{print; exit} $0==f{p=1}' "$WORK/$1/init-args" 2>/dev/null; }
has_flag() { grep -qx -- "$2" "$WORK/$1/init-args" 2>/dev/null; }
logged() { grep -qF "$2" "$WORK/$1/log" 2>/dev/null; }

BASE=(node-id=1 "public-url=$PUBLIC" cluster=eu1 "kms-identity=$ID")

# --- a new node: the KMS, its identity on the data disk, the cluster --------
run_case full locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" \
  "peers=1=https://n1.eu1.example.com/,2=https://n2.eu1.example.com/" bootstrap=true \
  rp-id=example.com "origins=https://app.example.com,https://cloud.example.com" \
  "ops-token-sha256=$SHA" "operator-key=$SHA" "registry-url=https://registry.example.com/" apps-domain=apps.example.com \
  peer-profiles=locked-read-only peer-min-release=2.3.120 replicas=3 \
  release-approvals=operator app-upgrades=operator outbound-approvals=operator \
  deployments=granted deployers=operator sign-up=invite \
  dev=true storage-key=00 storage-key-file=/x ops-token=plain allow-unsigned-bundles=true listen=0.0.0.0:1
[[ "$(rc full)" == 0 ]] || fail "a new node with a KMS, a release and its cluster metadata should initialise (rc=$(rc full)): $(cat "$WORK/full/log")"
init_ran full || fail "merod init was not run for a new node"
[[ "$(arg full --kms-url)" == "$URL" ]] || fail "merod init was not given --kms-url"
[[ "$(arg full --kms-identity)" == "$WORK/full/mnt/data/merod/kms-identity" ]] \
  || fail "the KMS identity must live in merod's home on the data disk, got '$(arg full --kms-identity)'"
[[ "$(cat "$WORK/full/init-release")" == 2.3.70 ]] || fail "MERO_TEE_VERSION was not exported to merod init"
for kv in node-id=1 "public-url=$PUBLIC" cluster=eu1 \
          "peers=1=https://n1.eu1.example.com/,2=https://n2.eu1.example.com/" bootstrap=true \
          rp-id=example.com "origins=https://app.example.com,https://cloud.example.com" \
          "ops-token-sha256=$SHA" "operator-key=$SHA" "registry-url=https://registry.example.com/" apps-domain=apps.example.com \
          peer-profiles=locked-read-only peer-min-release=2.3.120 replicas=3; do
  [[ "$(arg full "--${kv%%=*}")" == "${kv#*=}" ]] || fail "metadata ${kv%%=*} did not reach merod init as --${kv%%=*} ${kv#*=}"
done
for kv in release-approvals=operator app-upgrades=operator outbound-approvals=operator \
          deployments=granted deployers=operator sign-up=invite; do
  [[ "$(arg full "--${kv%%=*}")" == "${kv#*=}" ]] || fail "governance metadata ${kv%%=*} did not reach the bootstrap node's merod init"
done
logged full "GOVERNANCE (fixed at the cluster's genesis, attested with every receipt key): release-approvals=operator app-upgrades=operator outbound-approvals=operator deployments=granted deployers=operator sign-up=invite" \
  || fail "the governance a node is initialised with must be logged: $(cat "$WORK/full/log")"
for flag in --dev --storage-key --storage-key-file \
            --ops-token --allow-unsigned-bundles --listen --data-dir --metrics-listen; do
  has_flag full "$flag" && fail "merod init was given $flag from instance metadata"
done
[[ "$(ready full)" == true ]] || fail "a node that initialised must be started"
# The cluster's identity, byte for byte, owner-only, and never in the log.
idf="$WORK/full/mnt/data/merod/kms-identity"
[[ -f "$idf" ]] || fail "the kms-identity metadata was not written to merod's --kms-identity path"
cmp -s "$idf" <(printf '%s' "$ID" | base64 -d) || fail "the KMS identity file is not the decoded kms-identity metadata"
[[ "$(stat -c %a "$idf")" == 600 ]] || fail "the KMS identity file must be 0600, got $(stat -c %a "$idf")"
[[ "$(stat -c %u "$idf")" == "$(id -u)" ]] || fail "the KMS identity file must be owned by the user that runs calimero-init (root)"
[[ ! -e "$idf.tmp" ]] || fail "a temporary copy of the KMS identity was left behind"
logged full "Installed the cluster KMS identity" || fail "installing the KMS identity must be logged"
for f in "$WORK/full/log" "$WORK/full/init-args"; do
  grep -qF "${ID:0:24}" "$f" && fail "the KMS identity value reached $(basename "$f")"
done
for name in $(cd "$WORK/full" && ls); do
  [[ -f "$WORK/full/$name" ]] && grep -qF "${ID:0:24}" "$WORK/full/$name" && fail "the KMS identity value is in $name"
done

# Only the keys that are set reach merod init.
run_case minimal debug "$URL" 2.3.70 1.0 fresh ext4 node-id=7 "public-url=$PUBLIC"
[[ "$(rc minimal)" == 0 ]] || fail "a debug node with node-id and public-url should initialise: $(cat "$WORK/minimal/log")"
[[ "$(wc -l <"$WORK/minimal/init-args")" == 13 ]] \
  || fail "unset metadata reached merod init: $(tr '\n' ' ' <"$WORK/minimal/init-args")"

for kv in release-approvals=owner deployments=open deployers=operator sign-up=open; do
  logged minimal "$kv(merod default)" || fail "unset governance must be logged as merod's default ($kv): $(cat "$WORK/minimal/log")"
done

# --- governance ------------------------------------------------------------------
# A founding node that is not the bootstrap node gets the same values: should
# the bootstrap node fail before genesis commits, it may lead first and write
# genesis from its own configuration. Mixed values, each its own flag.
run_case gov-founder locked-read-only "$URL" 2.3.70 1.0 fresh ext4 node-id=2 "public-url=$PUBLIC" cluster=eu1 \
  "kms-identity=$ID" "peers=1=https://n1.eu1.example.com/,2=https://n2.eu1.example.com/" \
  release-approvals=operator app-upgrades=owner outbound-approvals=operator deployments=granted deployers=owner \
  sign-up=closed
[[ "$(rc gov-founder)" == 0 ]] || fail "a non-bootstrap first boot with valid governance should initialise: $(cat "$WORK/gov-founder/log")"
has_flag gov-founder --bootstrap && fail "the test's founding node must not be the bootstrap node"
[[ "$(arg gov-founder --release-approvals)" == operator && "$(arg gov-founder --app-upgrades)" == owner \
   && "$(arg gov-founder --outbound-approvals)" == operator \
   && "$(arg gov-founder --deployments)" == granted && "$(arg gov-founder --deployers)" == owner \
   && "$(arg gov-founder --sign-up)" == closed ]] \
  || fail "governance did not reach a founding node's merod init: $(tr '\n' ' ' <"$WORK/gov-founder/init-args")"

# Only the keys that are set: one key, one flag.
run_case gov-one debug "$URL" 2.3.70 1.0 fresh ext4 node-id=7 "public-url=$PUBLIC" release-approvals=operator
[[ "$(arg gov-one --release-approvals)" == operator ]] || fail "release-approvals alone did not reach merod init"
has_flag gov-one --app-upgrades && fail "an unset app-upgrades reached merod init"
has_flag gov-one --outbound-approvals && fail "an unset outbound-approvals reached merod init"
has_flag gov-one --deployments && fail "an unset deployments reached merod init"
has_flag gov-one --deployers && fail "an unset deployers reached merod init"
has_flag gov-one --sign-up && fail "an unset sign-up reached merod init"

# A merod from before deployer grants: unset, it boots as before; set, the boot
# stops rather than founding a cluster that is silently open to every account.
run_case gov-old-unset locked-read-only "$URL" 2.3.70 1.0-nogrants fresh ext4 "${BASE[@]}" bootstrap=true \
  release-approvals=operator
[[ "$(rc gov-old-unset)" == 0 ]] || fail "a merod without --deployments must still boot when no one asks for it: $(cat "$WORK/gov-old-unset/log")"
has_flag gov-old-unset --deployments && fail "--deployments reached a merod that does not take it"
for kv in deployments=granted deployers=owner; do
  name="gov-old-${kv%%=*}"
  run_case "$name" locked-read-only "$URL" 2.3.70 1.0-nogrants fresh ext4 "${BASE[@]}" bootstrap=true "$kv"
  [[ "$(rc "$name")" != 0 ]] || fail "$kv was accepted for a merod that does not take --${kv%%=*}"
  init_ran "$name" && fail "merod init ran without the $kv it was asked for"
  logged "$name" "this image's merod does not take --${kv%%=*}" || fail "the refusal must say why: $(cat "$WORK/$name/log")"
done

# A merod from before the sign-up policy (1.0.0-rc.8): with the key absent, as
# mdma leaves it for `open`, it boots as before and gets no --sign-up; set, the
# boot stops rather than founding a cluster anyone may sign up to.
run_case signup-old-unset locked-read-only "$URL" 2.3.70 1.0-nosignup fresh ext4 "${BASE[@]}" bootstrap=true \
  deployments=granted deployers=operator
[[ "$(rc signup-old-unset)" == 0 ]] || fail "a merod without --sign-up must still boot when the key is absent: $(cat "$WORK/signup-old-unset/log")"
has_flag signup-old-unset --sign-up && fail "--sign-up reached a merod that does not take it"
[[ "$(arg signup-old-unset --deployments)" == granted ]] || fail "deployments must still reach a merod without --sign-up"
for value in invite closed; do
  name="signup-old-$value"
  run_case "$name" locked-read-only "$URL" 2.3.70 1.0-nosignup fresh ext4 "${BASE[@]}" bootstrap=true "sign-up=$value"
  [[ "$(rc "$name")" != 0 ]] || fail "sign-up=$value was accepted for a merod that does not take --sign-up"
  init_ran "$name" && fail "merod init ran without the sign-up=$value it was asked for"
  logged "$name" "this image's merod does not take --sign-up" || fail "the refusal must say why: $(cat "$WORK/$name/log")"
done
for value in open invite closed; do
  name="signup-$value"
  run_case "$name" debug "$URL" 2.3.70 1.0 fresh ext4 node-id=7 "public-url=$PUBLIC" "sign-up=$value"
  [[ "$(rc "$name")" == 0 ]] || fail "sign-up=$value should initialise: $(cat "$WORK/$name/log")"
  [[ "$(arg "$name" --sign-up)" == "$value" ]] || fail "sign-up=$value did not reach merod init as --sign-up $value"
done

# The verifier link (core #5020): passed to a merod that takes it; skipped with a
# warning, never a failed boot, on one that does not; a malformed value stops it.
run_case verifier debug "$URL" 2.3.70 1.0 fresh ext4 node-id=7 "public-url=$PUBLIC" \
  attestation-verifier-url=https://verify.example.com
[[ "$(rc verifier)" == 0 ]] || fail "attestation-verifier-url should initialise: $(cat "$WORK/verifier/log")"
[[ "$(arg verifier --attestation-verifier-url)" == https://verify.example.com ]] \
  || fail "attestation-verifier-url did not reach merod init"
run_case verifier-old locked-read-only "$URL" 2.3.70 1.0-nosignup fresh ext4 "${BASE[@]}" bootstrap=true \
  attestation-verifier-url=https://verify.example.com
[[ "$(rc verifier-old)" == 0 ]] || fail "a merod without --attestation-verifier-url must still boot: $(cat "$WORK/verifier-old/log")"
has_flag verifier-old --attestation-verifier-url && fail "--attestation-verifier-url reached a merod that does not take it"
logged verifier-old "does not take --attestation-verifier-url" || fail "the skipped link must be logged: $(cat "$WORK/verifier-old/log")"
run_case verifier-bad debug "$URL" 2.3.70 1.0 fresh ext4 node-id=7 "public-url=$PUBLIC" \
  "attestation-verifier-url=javascript:alert(1)"
[[ "$(rc verifier-bad)" != 0 ]] || fail "a malformed attestation-verifier-url was accepted"
init_ran verifier-bad && fail "merod init ran with a malformed attestation-verifier-url"

# Not on the allowlist: refused on every profile, before merod init, saying why.
n=0
for bad in release-approvals=publisher release-approvals=Owner "app-upgrades=owner " app-upgrades=operator,owner \
           "outbound-approvals=owner; reboot" outbound-approvals=1 outbound-approvals=none; do
  for profile in locked-read-only debug; do
    n=$((n + 1))
    run_case "gov-bad-$n" "$profile" "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" bootstrap=true "$bad"
    [[ "$(rc "gov-bad-$n")" != 0 ]] || fail "governance metadata '$bad' was accepted on $profile"
    init_ran "gov-bad-$n" && fail "merod init ran with governance metadata '$bad' on $profile"
    logged "gov-bad-$n" "'${bad%%=*}' must be one of: owner operator" || fail "a refused governance value must say why: $(cat "$WORK/gov-bad-$n/log")"
  done
done
for c in "deployments=Granted|open granted" "deployments=closed|open granted" "deployments=owner|open granted" \
         "deployers=open|operator owner" "deployers=operator |operator owner" "deployers=publisher|operator owner" \
         "sign-up=Invite|open invite closed" "sign-up=granted|open invite closed" "sign-up=invite-only|open invite closed"; do
  bad="${c%%|*}" allowed="${c#*|}"
  n=$((n + 1))
  run_case "gov-bad-$n" locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" bootstrap=true "$bad"
  [[ "$(rc "gov-bad-$n")" != 0 ]] || fail "governance metadata '$bad' was accepted"
  init_ran "gov-bad-$n" && fail "merod init ran with governance metadata '$bad'"
  logged "gov-bad-$n" "'${bad%%=*}' must be one of: $allowed" || fail "a refused value must say why: $(cat "$WORK/gov-bad-$n/log")"
done

# A later boot: the configuration exists, genesis has been written. Valid or
# not, the keys change nothing and stop nothing, and the boot says they were
# ignored.
for c in "gov-restart operator" "gov-restart-bad publisher"; do
  read -r name value <<<"$c"
  run_case "$name" locked-read-only "$URL" 2.3.70 1.0 existing ext4 node-id=1 "public-url=$PUBLIC" cluster=eu1 \
    bootstrap=true "release-approvals=$value" "app-upgrades=$value" "outbound-approvals=$value" \
    "deployments=$value" "deployers=$value" "sign-up=$value"
  [[ "$(rc "$name")" == 0 ]] || fail "governance metadata ($value) must not stop a later boot: $(cat "$WORK/$name/log")"
  init_ran "$name" && fail "merod init re-ran over an existing node with governance metadata"
  [[ "$(ready "$name")" == true ]] || fail "an existing node with governance metadata must be started"
  logged "$name" "Governance metadata ignored on this boot (release-approvals app-upgrades outbound-approvals deployments deployers sign-up)" \
    || fail "a later boot must say the governance metadata was ignored: $(cat "$WORK/$name/log")"
done

# --- a KMS with no release to verify it against: refuse ---------------------
run_case no-release locked-read-only "$URL" "" 1.0 fresh ext4 "${BASE[@]}"
[[ "$(rc no-release)" != 0 ]] || fail "a KMS URL without tee-release-version must stop the boot"
init_ran no-release && fail "merod init ran with an unverifiable KMS"

# --- no KMS -------------------------------------------------------------------
run_case locked-no-kms locked-read-only "" 2.3.70 1.0 fresh ext4 "${BASE[@]}"
[[ "$(rc locked-no-kms)" != 0 ]] || fail "locked-read-only with its store on a disk must refuse to boot without kms-url"
init_ran locked-no-kms && fail "merod init ran without a KMS"

run_case memory-only locked-read-only "" "" 1.0 fresh tmpfs "${BASE[@]}"
[[ "$(rc memory-only)" == 0 ]] || fail "a memory-only node without a KMS (the measurement VM) must still boot"
init_ran memory-only && fail "merod init ran without a KMS on a memory-only node"
[[ "$(ready memory-only)" == false ]] || fail "merod must not be started without a storage key source"
logged memory-only "NOT started" || fail "a node that does not start merod must say so"
[[ ! -f "$WORK/memory-only/systemd-run-args" ]] || fail "a merod without 'attest' must not be started as merod-attest"

# The release and staging probes boot exactly so, and measure the image from
# its release attestation: with a merod that has `attest --serve`, serve it on
# merod's address, as a unit that outlives calimero-init.
run_case memory-attest debug "" "" 1.0-attest fresh tmpfs "${BASE[@]}"
[[ "$(rc memory-attest)" == 0 ]] || fail "a memory-only node with merod attest must boot: $(cat "$WORK/memory-attest/log")"
[[ "$(ready memory-attest)" == false ]] || fail "merod run must still not be started without a KMS"
sr="$WORK/memory-attest/systemd-run-args"
[[ -f "$sr" ]] || fail "no KMS and a merod with attest: merod-attest was not started"
grep -qx -- '--unit=merod-attest' "$sr" || fail "the attestation server must run as unit merod-attest: $(tr '\n' ' ' <"$sr")"
grep -qx -- '--setenv=MERO_TEE_PROFILE=debug' "$sr" || fail "merod attest must claim the image's profile"
grep -qx -- '--property=LimitCORE=0' "$sr" || fail "merod attest must not dump core"
grep -qx -- '--no-block' "$sr" || fail "calimero-init must not wait on merod-attest's start job"
[[ "$(tail -2 "$sr" | tr '\n' ' ')" == "--serve 127.0.0.1:2528 " ]] || fail "merod attest must serve on merod's --listen: $(tr '\n' ' ' <"$sr")"
grep -qx -- 'attest' "$sr" || fail "merod-attest must run 'merod attest'"
logged memory-attest "release attestation" || fail "serving the release attestation must be logged"

run_case debug-no-kms debug-read-only "" 2.3.70 1.0 fresh ext4 "${BASE[@]}"
[[ "$(rc debug-no-kms)" == 0 ]] || fail "a debug node without a KMS should boot (without merod)"
[[ "$(ready debug-no-kms)" == false ]] || fail "merod 1.0 cannot run without a KMS in TDX mode; it must not be started"

# --- a merod that is not 1.0 ---------------------------------------------------
run_case old-merod debug "$URL" 2.3.70 v1 fresh ext4 "${BASE[@]}"
[[ "$(rc old-merod)" != 0 ]] || fail "an image whose merod is not 1.0 must refuse, on every profile"
init_ran old-merod && fail "merod init ran on a merod that is not 1.0"

# --- required metadata ---------------------------------------------------------
run_case no-node-id locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "public-url=$PUBLIC" cluster=eu1
[[ "$(rc no-node-id)" != 0 ]] || fail "a node without node-id metadata must not initialise"
run_case no-public-url locked-read-only "$URL" 2.3.70 1.0 fresh ext4 node-id=1 cluster=eu1
[[ "$(rc no-public-url)" != 0 ]] || fail "a node without public-url metadata must not initialise"
run_case no-cluster locked-read-only "$URL" 2.3.70 1.0 fresh ext4 node-id=1 "public-url=$PUBLIC"
[[ "$(rc no-cluster)" != 0 ]] || fail "locked-read-only must not take merod's default cluster (dev)"
init_ran no-cluster && fail "merod init ran on locked-read-only without a cluster"

# --- values that are not what merod takes -------------------------------------
n=0
for bad in "node-id=1; reboot" "node-id=-1" "public-url=javascript:alert(1)" "public-url=https://a b/" \
           "cluster=eu 1" "peers=1=https://n1/,two=https://n2/" "bootstrap=yes" \
           "ops-token-sha256=abc" "operator-key=xyz" "origins=https://a.example,ftp://b" "replicas=three" \
           "peer-profiles=Locked" "rp-id=-bad-.example"; do
  key="${bad%%=*}"
  args=("${BASE[@]}")
  args=("${args[@]/#${key}=*/}")
  n=$((n + 1))
  run_case "bad-$n" locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${args[@]}" "$bad"
  last="$WORK/bad-$n"
  [[ "$(cat "$last/rc")" != 0 ]] || fail "metadata '$bad' was accepted"
  [[ -f "$last/init-args" ]] && fail "merod init ran with metadata '$bad'"
done

# --- peer-profiles: a production node never accepts a debug peer ---------------
# merod already drops debug peer profiles unless the node itself is debug
# (core's is_debug_profile: the name contains "debug"); a non-debug image also
# refuses to be initialised with one, so the defence does not rest on merod
# alone and a manager that asks for it learns at once.
n=0
for value in debug debug-read-only locked-read-only,debug-read-only debug,locked-read-only \
             locked-read-only,locked-debug; do
  n=$((n + 1))
  run_case "peer-debug-$n" locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" "peer-profiles=$value"
  [[ "$(rc "peer-debug-$n")" != 0 ]] || fail "peer-profiles=$value was accepted on locked-read-only"
  init_ran "peer-debug-$n" && fail "merod init ran on locked-read-only with peer-profiles=$value"
  logged "peer-debug-$n" "'peer-profiles' names a debug profile" \
    || fail "a refused peer-profiles must say why: $(cat "$WORK/peer-debug-$n/log")"
done
# A debug image may trust debug peers (a debug cluster is made of them).
for profile in debug debug-read-only; do
  name="peer-debug-on-$profile"
  run_case "$name" "$profile" "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" peer-profiles=locked-read-only,debug-read-only
  [[ "$(rc "$name")" == 0 ]] || fail "a $profile node with debug peer-profiles should initialise: $(cat "$WORK/$name/log")"
  [[ "$(arg "$name" --peer-profiles)" == locked-read-only,debug-read-only ]] \
    || fail "peer-profiles did not reach a $profile node's merod init"
done

# --- kms-identity ----------------------------------------------------------------
# Malformed: refused on every profile, and nothing is written.
n=0
for bad in "not base64!" "$(kms_identity short)" "$(kms_identity prefix)" "$(kms_identity mismatch)" \
           "$(head -c 68 /dev/urandom | base64 -w0)" "${ID}AAAA"; do
  for profile in locked-read-only debug; do
    n=$((n + 1))
    args=("${BASE[@]}")
    args=("${args[@]/#kms-identity=*/}")
    run_case "bad-id-$n" "$profile" "$URL" 2.3.70 1.0 fresh ext4 "${args[@]}" "kms-identity=$bad"
    [[ "$(rc "bad-id-$n")" != 0 ]] || fail "kms-identity '$bad' was accepted on $profile"
    init_ran "bad-id-$n" && fail "merod init ran with kms-identity '$bad' on $profile"
    [[ -e "$WORK/bad-id-$n/mnt/data/merod/kms-identity" ]] && fail "a malformed kms-identity was written on $profile"
    logged "bad-id-$n" "'kms-identity' is not" || fail "a refused kms-identity must say why"
  done
done

# Absent on a locked cluster whose store is on the disk: refused, because a
# node merod gives its own identity cannot read its cluster's store.
NO_ID=(node-id=1 "public-url=$PUBLIC" cluster=eu1)
run_case locked-no-id locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${NO_ID[@]}"
[[ "$(rc locked-no-id)" != 0 ]] || fail "locked-read-only with a cluster and no kms-identity must refuse to initialise"
init_ran locked-no-id && fail "merod init ran on a locked cluster node without the cluster's KMS identity"
logged locked-no-id "no kms-identity metadata" || fail "a node refused for a missing kms-identity must say so"

# Absent on debug, or on a memory-only store: merod generates one, and says so.
for c in "debug-no-id debug ext4" "debug-ro-no-id debug-read-only ext4" "memory-no-id locked-read-only tmpfs"; do
  read -r name profile fs <<<"$c"
  run_case "$name" "$profile" "$URL" 2.3.70 1.0 fresh "$fs" "${NO_ID[@]}"
  [[ "$(rc "$name")" == 0 ]] || fail "$profile ($fs) without kms-identity should let merod generate one: $(cat "$WORK/$name/log")"
  init_ran "$name" || fail "merod init did not run on $profile ($fs) without kms-identity"
  [[ "$(arg "$name" --kms-identity)" == "$WORK/$name/mnt/data/merod/kms-identity" ]] \
    || fail "merod must still be pointed at the identity path to generate one there"
  [[ -e "$WORK/$name/mnt/data/merod/kms-identity" ]] && fail "calimero-init wrote an identity it was never given"
  logged "$name" "merod will generate a per-node KMS" || fail "a node whose identity merod generates must say so"
done

# --- a job node: no KMS, no store, no init; merod gets it through merod.env ----
JOB=(job-node=true "cluster-identity=$JID" node-id=3 cluster=eu1)
run_case job locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}"
[[ "$(rc job)" == 0 ]] || fail "a job node should boot: $(cat "$WORK/job/log")"
init_ran job && fail "merod init ran for a job node"
[[ "$(ready job)" == true ]] || fail "a job node must start merod"
[[ "$(cat "$WORK/job/ephemeral")" == true ]] || fail "a job node holds no state and must use a memory-only store"
[[ "$(cat "$WORK/job/merod.env")" == "$(printf '%s\n' 'MERO_TEE_VERSION="2.3.70"' 'MERO_TEE_PROFILE="locked-read-only"' \
    'MEROD_JOB_NODE="true"' "MEROD_CLUSTER_IDENTITY=\"$JID\"" 'MEROD_NODE_ID="3"' 'MEROD_CLUSTER="eu1"')" ]] \
  || fail "a job node's merod.env is not exactly the TEE release and the job-node settings: $(cat "$WORK/job/merod.env")"
[[ -d "$WORK/job/mnt/data/merod/default/data" ]] || fail "a job node's data directory was not created"
# merod refuses --metrics-listen with --job-node and the unit always sets it.
[[ "$(cat "$WORK/job/dropin/job-node.conf")" == "$(printf '%s\n' '[Service]' 'UnsetEnvironment=MEROD_METRICS_LISTEN')" ]] \
  || fail "a job node must unset MEROD_METRICS_LISTEN through a merod.service drop-in"

# Replica-only keys are refused: the manager thinks it is creating a replica.
n=0
for extra in "kms-identity=$ID" "peers=1=https://n1.example.com/" bootstrap=true \
  release-approvals=operator app-upgrades=operator outbound-approvals=operator; do
  n=$((n + 1))
  run_case "job-replica-$n" locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "$extra"
  [[ "$(rc "job-replica-$n")" != 0 ]] || fail "a job node with '${extra%%=*}' must refuse"
  init_ran "job-replica-$n" && fail "merod init ran for a job node with '${extra%%=*}'"
  logged "job-replica-$n" "is for a replica" || fail "a job node refused for '${extra%%=*}' must say why"
  [[ ! -e "$WORK/job-replica-$n/dropin" ]] || fail "a refused job node left a drop-in"
done
run_case job-kms-url locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "kms-url=$URL"
[[ "$(rc job-kms-url)" != 0 ]] || fail "a job node with kms-url must refuse"
logged job-kms-url "is for a replica" || fail "a job node refused for kms-url must say why"

# Other replica-only keys are not passed, and the boot names them.
run_case job-stray locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "public-url=$PUBLIC" replicas=3
[[ "$(rc job-stray)" == 0 ]] || fail "a job node with stray replica metadata should boot: $(cat "$WORK/job-stray/log")"
grep -qE 'PUBLIC|PEERS|REPLICAS|KMS|STORAGE' "$WORK/job-stray/merod.env" && fail "replica-only metadata reached a job node's merod.env"
logged job-stray "WARN: job-node ignores replica-only metadata: public-url replicas" || fail "ignored replica-only keys must be named"

# job-slots: a job node's compute slot count, 1..64 (merod's MAX_JOB_SLOTS), passed to merod as MEROD_JOB_SLOTS.
for ok in 1 4 64; do
  run_case job-slots locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "job-slots=$ok"
  [[ "$(rc job-slots)" == 0 ]] || fail "job-slots=$ok should boot: $(cat "$WORK/job-slots/log")"
  [[ "$(tail -n1 "$WORK/job-slots/merod.env")" == "MEROD_JOB_SLOTS=\"$ok\"" ]] \
    || fail "job-slots=$ok must reach merod.env as MEROD_JOB_SLOTS: $(cat "$WORK/job-slots/merod.env")"
done
grep -q MEROD_JOB_SLOTS "$WORK/job/merod.env" && fail "a job node without job-slots must leave merod's default alone"
for bad in 0 -1 65 999 1000 0004 "" abc 4.5 " 4" 1234567890123456789 "4; rm -rf $WORK/pwned" '$(touch $WORK/pwned)'; do
  [[ -n "$bad" ]] || { run_case job-slots-bad locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "job-slots="; [[ "$(rc job-slots-bad)" == 0 ]] || fail "an empty job-slots is absent and should boot"; continue; }
  run_case job-slots-bad locked-read-only "" 2.3.70 1.0 fresh ext4 "${JOB[@]}" "job-slots=$bad"
  [[ "$(rc job-slots-bad)" != 0 ]] || fail "job-slots '$bad' was accepted"
  logged job-slots-bad "'job-slots' must be an integer from 1 to 64" || fail "job-slots '$bad' must be refused for its shape"
  grep -q MEROD_JOB_SLOTS "$WORK/job-slots-bad/merod.env" && fail "job-slots '$bad' reached merod.env"
done
[[ ! -e "$WORK/pwned" ]] || fail "a job-slots value was executed"
run_case slots-no-job locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" job-slots=4
[[ "$(rc slots-no-job)" == 0 ]] || fail "job-slots on a replica must be ignored, not refused: $(cat "$WORK/slots-no-job/log")"
grep -q MEROD_JOB_SLOTS "$WORK/slots-no-job/merod.env" && fail "job-slots reached a replica's merod.env"

for bad in "job-node=yes" "job-node=TRUE" "job-node=false" "job-node=true " "job-node=1"; do
  run_case job-bad locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" "${bad}"
  [[ "$(rc job-bad)" != 0 ]] || fail "'$bad' booted a node instead of refusing"
  init_ran job-bad && fail "merod init ran with '$bad'"
  logged job-bad "must be exactly 'true' or absent" || fail "'$bad' must be refused for its value"
done

for bad in "${JID:0:63}" "${JID}0" "$(printf %s "$JID" | tr a-f A-F)" "${JID:0:63}g" "$JID $JID" "\$(touch $WORK/pwned)" "${JID:0:60};rm" "0x${JID:2}"; do
  run_case job-bad-id locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true "cluster-identity=$bad" node-id=3 cluster=eu1
  [[ "$(rc job-bad-id)" != 0 ]] || fail "cluster-identity '$bad' was accepted"
  init_ran job-bad-id && fail "merod init ran with cluster-identity '$bad'"
  logged job-bad-id "not 64 lowercase hex digits" || fail "cluster-identity '$bad' must be refused for its shape"
done
[[ ! -e "$WORK/pwned" ]] || fail "a cluster-identity was executed"

run_case job-no-id locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true node-id=3 cluster=eu1
[[ "$(rc job-no-id)" != 0 ]] || fail "job-node without cluster-identity must refuse"
logged job-no-id "not 64 lowercase hex digits" || fail "a missing cluster-identity must be refused for its shape"
for extra in "" job-node=false; do
  run_case id-no-job locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}" "cluster-identity=$JID" "$extra"
  [[ "$(rc id-no-job)" != 0 ]] || fail "cluster-identity without job-node=true ('$extra') must refuse"
  init_ran id-no-job && fail "merod init ran with a stray cluster-identity"
  logged id-no-job "set without job-node=true" || fail "a stray cluster-identity must be refused as such"
done

run_case job-no-release locked-read-only "" "" 1.0 fresh ext4 "${JOB[@]}"
[[ "$(rc job-no-release)" != 0 ]] || fail "a job node without tee-release-version cannot attest and must refuse"
logged job-no-release "job-node needs tee-release-version" || fail "a missing release must be refused as such"
run_case job-no-node-id locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true "cluster-identity=$JID" cluster=eu1
[[ "$(rc job-no-node-id)" != 0 ]] || fail "a job node without node-id must refuse"
logged job-no-node-id "job-node needs node-id" || fail "a missing node-id must be refused as such"
run_case job-bad-node-id locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true "cluster-identity=$JID" "node-id=3; reboot" cluster=eu1
[[ "$(rc job-bad-node-id)" != 0 ]] || fail "a job node with a malformed node-id must refuse"
logged job-bad-node-id "job-node needs node-id" || fail "a malformed node-id must be refused as such"
run_case job-no-cluster locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true "cluster-identity=$JID" node-id=3
[[ "$(rc job-no-cluster)" != 0 ]] || fail "a job node without cluster must refuse"
logged job-no-cluster "no cluster metadata" || fail "a missing cluster must be refused as such"
run_case job-bad-cluster locked-read-only "" 2.3.70 1.0 fresh ext4 job-node=true "cluster-identity=$JID" node-id=3 "cluster=eu 1"
[[ "$(rc job-bad-cluster)" != 0 ]] || fail "a job node with a malformed cluster must refuse"
logged job-bad-cluster "'cluster' is not a valid value" || fail "a malformed cluster must be refused as such"

# A replica boot after a job boot (same merod.env) keeps no job line, and no drop-in.
STALE_ENV=1 run_case after-job locked-read-only "$URL" 2.3.70 1.0 fresh ext4 "${BASE[@]}"
[[ "$(rc after-job)" == 0 ]] || fail "a replica boot over a job merod.env should boot: $(cat "$WORK/after-job/log")"
grep -q 'MEROD_JOB_NODE\|MEROD_CLUSTER_IDENTITY' "$WORK/after-job/merod.env" && fail "a replica's merod.env kept a job-node line"
[[ ! -e "$WORK/after-job/dropin" ]] || fail "a replica boot wrote the job-node drop-in"
[[ ! -e "$WORK/full/dropin" ]] || fail "a replica boot wrote the job-node drop-in"
grep -q JOB "$WORK/full/merod.env" && fail "a replica's merod.env mentions the job node"

# --- an existing node is never re-initialised ---------------------------------
run_case existing locked-read-only "$URL" 2.3.70 1.0 existing ext4 node-id=9 "public-url=$PUBLIC" cluster=eu1
[[ "$(rc existing)" == 0 ]] || fail "an existing node should boot"
init_ran existing && fail "merod init re-ran over an existing node"
[[ "$(ready existing)" == true ]] || fail "an existing node must be started"
logged existing "Governance metadata ignored" && fail "a later boot with no governance metadata must not claim to ignore any"

run_case existing-no-release locked-read-only "$URL" "" 1.0 existing ext4
[[ "$(rc existing-no-release)" != 0 ]] || fail "an existing node with no tee-release-version must not start"

# --- v1 state on the disk is left alone ----------------------------------------
run_case v1-state locked-read-only "$URL" 2.3.70 1.0 v1 ext4 "${BASE[@]}"
[[ "$(rc v1-state)" == 0 ]] || fail "a disk holding v1 state should still get a merod 1.0 node"
logged v1-state "v1 node's state" || fail "v1 state on the disk must be reported"
[[ -f "$WORK/v1-state/mnt/data/calimero/default/config.toml" ]] || fail "v1 state was touched"

echo "PASS: merod 1.0 is configured from checked metadata with its storage key from mero-kms, and never without one on locked-read-only"
