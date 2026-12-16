#!/usr/bin/env bash
#
# A release allows TCB status `uptodate` only, or with the allow-outofdate flag
# `uptodate` and `outofdate` (GCP hosts lag Intel's TCB updates). Nothing else
# is a valid list: `revoked`, other statuses, or a list without `uptodate`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

python3 - "$ROOT/scripts/attestation/shared" <<'PY'
import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
from extract_tdx_policy_candidates import (  # noqa: E402
    require_valid_allowlist,
    report_observed_vs_allowed,
    resolve_allowed_tcb_statuses,
)

failures = []


def outcome(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            fn(*args, **kwargs)
        except RuntimeError as err:
            return str(err)
    return None


def expect(err, should_fail, why):
    if should_fail and err is None:
        failures.append(f"did not fail: {why}")
    elif not should_fail and err is not None:
        failures.append(f"failed: {why}: {err}")


for raw, flag, want in [
    (None, False, ["uptodate"]),
    (None, True, ["uptodate", "outofdate"]),
    (["uptodate,outofdate"], False, ["uptodate", "outofdate"]),
]:
    got = resolve_allowed_tcb_statuses(raw, flag)
    if got != want:
        failures.append(f"resolve({raw}, allow_outofdate={flag}) == {got}, want {want}")

# (allowed, should_fail, why)
list_cases = [
    (["uptodate"], False, "uptodate only"),
    (["uptodate", "outofdate"], False, "uptodate and outofdate, no acknowledgement needed"),
    (["outofdate", "uptodate"], False, "order does not matter"),
    (["outofdate"], True, "a list without uptodate"),
    (["uptodate", "revoked"], True, "revoked is never allowed"),
    (["uptodate", "outofdate", "revoked"], True, "revoked beside outofdate"),
    (["uptodate", "swhardeningneeded"], True, "any other status"),
    ([], True, "an empty list"),
]
for allowed, should_fail, why in list_cases:
    expect(outcome(require_valid_allowlist, allowed), should_fail, why)

# --require-observed-allowed: the probe host's own status must be allowed.
for observed, allowed, should_fail, why in [
    (["outofdate"], ["uptodate", "outofdate"], False, "outofdate probe, outofdate allowed"),
    (["uptodate"], ["uptodate", "outofdate"], False, "uptodate probe, both allowed (no acknowledgement rule)"),
    (["outofdate"], ["uptodate"], True, "outofdate probe, strict release"),
    (["uptodate"], ["uptodate"], False, "uptodate probe, strict release"),
]:
    expect(outcome(report_observed_vs_allowed, observed, allowed, require_observed_allowed=True), should_fail, why)

if failures:
    for f in failures:
        print(f"FAIL: {f}")
    sys.exit(1)
print("OK: uptodate, or uptodate and outofdate, and nothing else")
PY

for gone in '--keep-outofdate' 'tcb_recovery_ack' 'tcb-recovery-ack' 'TCB_RECOVERY_ACK'; do
  if grep -rn -e "${gone}" "$ROOT/.github" "$ROOT/scripts" "$ROOT/mero-tee" "$ROOT/docs/src" "$ROOT/docs/design" --exclude='tcb-*-test.sh'; then
    echo "FAIL: ${gone} is still used above"
    exit 1
  fi
done
echo "OK: no acknowledgement or --keep-outofdate left"
