#!/usr/bin/env bash
#
# merod runs with jemalloc loaded, as merod.service sets it.
#
# A preload that finds no library is ignored by the loader: merod would start with glibc's
# allocator and only a line in its log would say so. This runs the merod the image bakes
# (sha256 from build-inputs.lock.json) with the unit's own LD_PRELOAD, and reads from
# /proc/<pid>/maps that the library is in the running process:
#
#   * with the unit's setting it is;
#   * without the setting, and with a path that does not exist, the same check fails;
#   * the file comes from a package the merotee role installs.
#
# Needs x86-64 Linux and that package installed. Set MEROD_BIN to a merod to skip the download.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TASKS="${ROOT}/mero-tee/ansible/roles/merotee/tasks/main.yml"

SB="$(mktemp -d)"
pid=""
stop() { if [[ -n "${pid}" ]]; then kill "${pid}" 2>/dev/null || true; wait "${pid}" 2>/dev/null || true; pid=""; fi; }
trap 'stop; rm -rf "${SB}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

lib="$(sed -n 's/^ *Environment=LD_PRELOAD=//p' "${TASKS}")"
[[ -n "${lib}" ]] || fail "merod.service sets no LD_PRELOAD"
package="$(dpkg -S "${lib}" | cut -d: -f1)" || fail "no installed package owns ${lib}"
grep -qxE " +name: ${package}" "${TASKS}" || fail "the merotee role does not install ${package}, which owns ${lib}"

if [[ -z "${MEROD_BIN:-}" ]]; then
  asset="merod_x86_64-unknown-linux-gnu.tar.gz"
  read -r version digest < <(jq -r --arg a "${asset}" '.merod | "\(.version) \(.sha256[$a])"' "${ROOT}/mero-tee/build-inputs.lock.json")
  curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors -o "${SB}/merod.tgz" \
    "https://github.com/calimero-network/core/releases/download/${version}/${asset}"
  echo "${digest}  ${SB}/merod.tgz" | sha256sum -c --quiet - || fail "merod archive does not match build-inputs.lock.json"
  tar -xzf "${SB}/merod.tgz" -C "${SB}"
  MEROD_BIN="${SB}/merod"
fi

# loaded NAME [VAR=VALUE]: a serving merod, started with that environment, has jemalloc in it.
loaded() {
  local name="$1" url="http://127.0.0.1:25280"
  shift
  env "$@" "${MEROD_BIN}" run --dev --bootstrap --node-id 1 --cluster jemalloc-test --peers "1=${url}/" \
    --listen "${url#http://}" --public-url "${url}/" --data-dir "${SB}/${name}" >"${SB}/${name}.log" 2>&1 &
  pid=$!
  for _ in $(seq 60); do
    curl -fsS -o /dev/null "${url}/health" 2>/dev/null && break
    kill -0 "${pid}" 2>/dev/null || break
    sleep 0.5
  done
  if ! curl -fsS -o /dev/null "${url}/health"; then
    tail -20 "${SB}/${name}.log" >&2
    fail "merod did not start (${name})"
  fi
  local found=1
  grep -q '/libjemalloc\.so' "/proc/${pid}/maps" && found=0
  stop
  return "${found}"
}

loaded unit "LD_PRELOAD=${lib}" || fail "merod runs without jemalloc although merod.service preloads ${lib}"
echo "ok   merod runs with ${lib} (${package})"
if loaded no-preload; then fail "the check finds jemalloc in a merod that was started without it"; fi
echo "ok   caught: no preload"
if loaded missing "LD_PRELOAD=${lib}.missing"; then fail "the check finds jemalloc although the preloaded file is missing"; fi
echo "ok   caught: a preloaded file that is missing"

echo "PASS: merod runs with jemalloc"
