#!/usr/bin/env bash
#
# Traefik passes every request to merod untouched.
#
# On a merod 1.0 node every request but `/health` and `/attestation` is a sealed
# envelope only the attested node can open, and merod authenticates its callers
# itself. Traefik is a TLS front and nothing else, so the routing file must be:
#
#   * one router, `PathPrefix(`/`)`, on both entrypoints, to one service;
#   * no middleware anywhere: no forwardAuth (there is no mero-auth), no rate
#     limit (peers share the public URL), no CORS (merod's `--origins` decides),
#     no header rewriting -- on the routers, in the routing file, or on the
#     static config's entrypoints;
#   * the Host header passed on (`--apps-domain` routes on it);
#   * pointed at the loopback address merod.service gives merod (MEROD_LISTEN);
#   * done with an idle connection before merod is (45 s until a first request,
#     120 s after one), or a request could go out on one merod is closing;
#   * given at least 32,768 source ports, none of them a port the image listens on.
#
# The template is rendered with Jinja and parsed as YAML, so what is checked is
# the file the image ships. The checker is then run against changed copies, each
# of which must fail.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ROLE="$ROOT/mero-tee/ansible/roles/mero-traefik"
UNIT_TASKS="$ROOT/mero-tee/ansible/roles/merotee/tasks/main.yml"

check() { # STATIC_CONFIG UNIT_TASKS
  python3 - "$ROLE/templates/traefik-routing.yml.j2" "$1" "$2" <<'PY'
import re
import sys

import jinja2
import yaml

routing_path, static_path, unit_path = sys.argv[1:4]
failures = []

rendered = jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(
    open(routing_path, encoding="utf-8").read()
).render()
routing = yaml.safe_load(rendered)
static = yaml.safe_load(open(static_path, encoding="utf-8"))

http = routing.get("http", {})
routers = http.get("routers", {})
services = http.get("services", {})

if list(routers) != ["merod"]:
    failures.append(f"expected exactly one router `merod`, got {sorted(routers)}")
router = routers.get("merod", {})
if router.get("rule") != "PathPrefix(`/`)":
    failures.append(f"the router must match every path, got rule {router.get('rule')!r}")
if sorted(router.get("entryPoints", [])) != ["web", "websecure"]:
    failures.append(f"the router must serve both entrypoints, got {router.get('entryPoints')}")
if router.get("middlewares"):
    failures.append(f"the router carries middleware {router['middlewares']}")
if "middlewares" in http:
    failures.append(f"the routing file defines middleware {sorted(http['middlewares'])}")
for name, ep in (static.get("entryPoints") or {}).items():
    if (ep.get("http") or {}).get("middlewares"):
        failures.append(f"entrypoint {name} attaches middleware {ep['http']['middlewares']}")
if re.search(r"forwardAuth|rateLimit|accessControl|customRequestHeaders", rendered + open(static_path).read()):
    failures.append("forwardAuth, rateLimit, CORS or header rewriting appears in the traefik config")

if list(services) != [router.get("service")]:
    failures.append(f"the router's service {router.get('service')!r} is not the one service defined: {sorted(services)}")
lb = (services.get(router.get("service"), {}) or {}).get("loadBalancer", {})
if lb.get("passHostHeader") is False:
    failures.append("passHostHeader is off; --apps-domain frontends are routed by Host")
urls = [s.get("url") for s in lb.get("servers", [])]
if len(urls) != 1:
    failures.append(f"expected one upstream, got {urls}")
upstream = urls[0] if urls else ""
m = re.fullmatch(r"http://(127\.0\.0\.1:\d+)", upstream or "")
if not m:
    failures.append(f"the upstream must be merod on loopback over http, got {upstream!r}")

# The other half: the address merod.service gives merod.
unit = open(unit_path, encoding="utf-8").read()
listens = set(re.findall(r'^\s*Environment=MEROD_LISTEN=(\S+)$', unit, re.M))
if len(listens) != 1:
    failures.append(f"merod.service must set MEROD_LISTEN once, found {sorted(listens)}")
elif m and listens != {m.group(1)}:
    failures.append(f"traefik forwards to {m.group(1)} but merod listens on {listens.pop()}")

idle = ((static.get("serversTransport") or {}).get("forwardingTimeouts") or {}).get("idleConnTimeout")
seconds = re.fullmatch(r"(\d+)s", str(idle))
if not seconds or not 0 < int(seconds.group(1)) < 45:
    failures.append(f"idleConnTimeout must be under merod's 45 s, got {idle!r}")

ports = re.findall(r"^\s*net\.ipv4\.ip_local_port_range=(\d+) (\d+)$", unit, re.M)
if len(ports) != 1:
    failures.append(f"the image must set ip_local_port_range once, found {ports}")
else:
    first, last = map(int, ports[0])
    if last > 65535 or last - first < 32768 or first <= 9598:
        failures.append(f"the source ports {first}-{last} are too few, or take in a port the image listens on")

if failures:
    print("FAIL: traefik is not a plain pass-through to merod:")
    for f in failures:
        print(f"  - {f}")
    sys.exit(1)
print(f"PASS: traefik passes every request to merod at {upstream}, with no middleware")
PY
}

check "$ROLE/files/traefik-config.yml" "$UNIT_TASKS"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# mutate NAME SED-EXPRESSION EXPECTED-SUBSTRING
mutate() {
  local out
  sed -E "$2" "$ROLE/files/traefik-config.yml" >"$tmp/static.yml"
  sed -E "$2" "$UNIT_TASKS" >"$tmp/tasks.yml"
  if cmp -s "$tmp/static.yml" "$ROLE/files/traefik-config.yml" && cmp -s "$tmp/tasks.yml" "$UNIT_TASKS"; then
    echo "FAIL: mutation '$1' changed nothing"
    exit 1
  fi
  if out="$(check "$tmp/static.yml" "$tmp/tasks.yml")"; then
    echo "FAIL: mutation '$1' was not caught"
    exit 1
  fi
  if ! grep -qF -- "$3" <<<"$out"; then
    echo "FAIL: mutation '$1' failed for another reason than '$3': $out"
    exit 1
  fi
  echo "ok   mutation caught: $1"
}

mutate idle-as-long-as-merod 's/(idleConnTimeout: ).*/\145s/' "idleConnTimeout must be under"
mutate no-idle-timeout '/idleConnTimeout:/d' "idleConnTimeout must be under"
mutate default-ports 's/(ip_local_port_range=).*/\132768 60999/' "are too few"
mutate ports-over-a-listener 's/(ip_local_port_range=).*/\12000 65535/' "a port the image listens on"
mutate no-ports '/ip_local_port_range=/d' "must set ip_local_port_range once"
