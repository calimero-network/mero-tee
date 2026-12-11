#!/usr/bin/env bash
# vmagent scrapes only what this node serves, and vector serves its own metrics.
#
# calimero-init joins the image's per-job scrape files (/etc/vmagent/jobs) into
# /run/vmagent/scrape_config.yml on every boot. This test runs that function out
# of the template against stub job files and checks:
#
#   * a replica (no job-node)          -> node_exporter, merod (127.0.0.1:9464)
#   * a job node                       -> no merod job: merod --job-node refuses
#                                         --metrics-listen, so it would be `up`=0
#                                         for the node's whole life
#   * logs-endpoint set                -> a vector job (127.0.0.1:9598)
#   * logs-endpoint unset              -> no vector job: vector is not started
#   * a missing job file               -> the function fails, no config is written
#
# and that configure_vector.sh gives the node image's partial (and only a partial
# that declares the `vector_metrics` source) a prometheus_exporter sink on the
# loopback address the vector job scrapes.
#
# Usage: scripts/ci/tests/vmagent-scrape-jobs-test.sh
# shellcheck disable=SC2016
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ROLES="${REPO_ROOT}/mero-tee/ansible/roles"
TEMPLATE="${ROLES}/merotee/templates/calimero-init.sh.j2"
TASKS="${ROLES}/merotee/tasks/main.yml"

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ -r "$TEMPLATE" ]] || fail "cannot read ${TEMPLATE}"
python3 -c 'import yaml' 2>/dev/null || fail "python3 with PyYAML is needed"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fn="$(awk '/^VMAGENT_SCRAPE_CONFIG=/{on=1} on{print} on && /^}$/{exit}' "$TEMPLATE")"
[[ -n "$fn" ]] || fail "could not find VMAGENT_SCRAPE_CONFIG= and write_vmagent_scrape_config() in ${TEMPLATE#"${REPO_ROOT}"/}"
grep -qF 'configure_vmagent.sh "$VMAGENT_SCRAPE_CONFIG"' "$TEMPLATE" \
  || fail "calimero-init no longer hands vmagent the joined scrape config"

# Every job file the function names is installed by the role.
for job in node-exporter merod vector; do
  [[ -s "${ROLES}/merotee/files/vmagent-scrape-${job}.yml" ]] || fail "missing vmagent-scrape-${job}.yml"
  grep -qE "^    - ${job}$" "$TASKS" || fail "${TASKS#"${REPO_ROOT}"/} does not install the ${job} scrape job"
done

# scrape_jobs JOB_NODE LOGS_ENDPOINT -> prints "job=target ..." of the written config.
scrape_jobs() {
  local dir; dir="$(mktemp -d "$WORK/run.XXXXXX")"
  mkdir -p "$dir/jobs"
  cp "${ROLES}"/merotee/files/vmagent-scrape-node-exporter.yml "$dir/jobs/node-exporter.yml"
  cp "${ROLES}"/merotee/files/vmagent-scrape-merod.yml "$dir/jobs/merod.yml"
  cp "${ROLES}"/merotee/files/vmagent-scrape-vector.yml "$dir/jobs/vector.yml"
  local body="${fn//\/etc\/vmagent\/jobs/$dir/jobs}"
  body="${body//\/run\/vmagent/$dir/run}"
  JOB_NODE="$1" LOGS_ENDPOINT="$2" bash -c "set -euo pipefail; log() { echo \"\$*\" >>'$dir/log'; }; $body; write_vmagent_scrape_config" \
    || { echo "write_vmagent_scrape_config failed: $(cat "$dir/log" 2>/dev/null)" >&2; return 1; }
  python3 - "$dir/run/scrape_config.yml" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
assert set(cfg) == {"scrape_configs"}, cfg
out = []
for job in cfg["scrape_configs"]:
    (static,) = job["static_configs"]
    out.append(f'{job["job_name"]}={",".join(static["targets"])}')
print(" ".join(out))
PY
}

want() { # <got> <want> <case>
  [[ "$1" == "$2" ]] || fail "$3: got '$1', want '$2'"
  echo "ok: $3: $1"
}

want "$(scrape_jobs "" "https://logs.example/insert")" \
  "node_exporter=localhost:9100 merod=127.0.0.1:9464 vector=127.0.0.1:9598" "replica with logs"
want "$(scrape_jobs "" "")" \
  "node_exporter=localhost:9100 merod=127.0.0.1:9464" "replica without logs"
want "$(scrape_jobs true "https://logs.example/insert")" \
  "node_exporter=localhost:9100 vector=127.0.0.1:9598" "job node with logs"
want "$(scrape_jobs true "")" \
  "node_exporter=localhost:9100" "job node without logs"

# A missing job file fails and leaves no config behind.
dir="$WORK/missing"
mkdir -p "$dir/jobs"
cp "${ROLES}"/merotee/files/vmagent-scrape-node-exporter.yml "$dir/jobs/node-exporter.yml"
body="${fn//\/etc\/vmagent\/jobs/$dir/jobs}"
body="${body//\/run\/vmagent/$dir/run}"
if JOB_NODE="" LOGS_ENDPOINT="" bash -c "set -euo pipefail; log() { :; }; $body; write_vmagent_scrape_config" 2>/dev/null; then
  fail "a missing merod job file must fail the scrape config"
fi
[[ ! -e "$dir/run/scrape_config.yml" ]] || fail "a failed join left a scrape config behind"
echo "ok: a missing job file fails and writes nothing"

# --- vector's exporter --------------------------------------------------------
SB="$WORK/vector"
mkdir -p "$SB/bin" "$SB/vector" "$SB/calimero"
sed -e "s@/etc/vector@${SB}/vector@g" -e "s@/etc/calimero@${SB}/calimero@g" \
  "${ROLES}/vector/files/configure_vector.sh" >"$SB/configure.sh"
chmod +x "$SB/configure.sh"
cp "${ROLES}/vector/files/egress-guard.vrl" "$SB/vector/egress-guard.vrl"
printf '#!/usr/bin/env bash\nexit 0\n' >"$SB/bin/systemctl"
chmod +x "$SB/bin/systemctl"
printf 'locked-read-only\n' >"$SB/calimero/image-profile"

# sinks <partial> -> prints "name:type:address:inputs" per sink.
sinks() {
  cp "$1" "$SB/vector/vector_partial.yaml"
  PATH="$SB/bin:$PATH" "$SB/configure.sh" "$SB/vector/vector_partial.yaml" \
    "https://logs.example/insert/elasticsearch" false provided "" >"$SB/out" 2>&1 \
    || { cat "$SB/out" >&2; fail "configure_vector.sh failed for ${1#"${REPO_ROOT}"/}"; }
  python3 - "$SB/vector/vector.yaml" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
for name, sink in cfg["sinks"].items():
    print(f'{name}:{sink["type"]}:{sink.get("address", "-")}:{",".join(sink["inputs"])}')
    if sink["type"] == "prometheus_exporter":
        src = cfg["sources"][sink["inputs"][0]]
        assert src["type"] == "internal_metrics", src
PY
}

got="$(sinks "${ROLES}/merotee/files/vector-partial-merod.yaml" | sort | tr '\n' ' ')"
want "$got" "vector_metrics_exporter:prometheus_exporter:127.0.0.1:9598:vector_metrics victoria_logs:elasticsearch:-:guard_egress " \
  "node image vector sinks"
got="$(sinks "${ROLES}/mero-kms/files/vector-partial-kms.yaml" | tr '\n' ' ')"
want "$got" "victoria_logs:elasticsearch:-:guard_egress " "KMS image vector sinks (no vector_metrics source, no exporter)"

echo "PASS: vmagent scrapes merod only on a replica and vector only with logs; vector exports its metrics on loopback"
