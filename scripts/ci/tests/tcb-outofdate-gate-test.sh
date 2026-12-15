#!/usr/bin/env bash
#
# Every verifier accepts TCB status `uptodate` only. A release may widen that
# only when it carries an explicit acknowledgement (an emergency release after
# a TCB recovery), and the acknowledgement is per release, so the next normal
# release is back on `uptodate`. A probe host reporting `uptodate` while
# `outofdate` is allowed also stops an unacknowledged release.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

python3 - "$ROOT/scripts/attestation/shared" <<'PY'
import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
from extract_tdx_policy_candidates import (  # noqa: E402
    DEFAULT_ALLOWED_TCB_STATUSES,
    require_acknowledged_allowlist,
    require_outofdate_review,
    resolve_allowed_tcb_statuses,
)

failures = []
ACK = "TCB recovery 2026-12: Intel raised the level, GCP hosts not yet patched"


def outcome(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            fn(*args, **kwargs)
        except RuntimeError as err:
            return str(err)
    return None


def expect(err, should_fail, why, names=None):
    if should_fail and err is None:
        failures.append(f"did not fail: {why}")
    elif not should_fail and err is not None:
        failures.append(f"failed: {why}: {err}")
    elif should_fail and names and names not in err:
        failures.append(f"failure does not name {names!r}: {why}")


if DEFAULT_ALLOWED_TCB_STATUSES != ["uptodate"]:
    failures.append(f"the default must be exactly ['uptodate'], got {DEFAULT_ALLOWED_TCB_STATUSES}")
if resolve_allowed_tcb_statuses(None) != ["uptodate"]:
    failures.append("no --allowed-tcb-status must resolve to ['uptodate']")

# (allowed, acknowledgement, should_fail, why)
ack_cases = [
    (["uptodate"], None, False, "the default list needs no acknowledgement"),
    (["uptodate", "outofdate"], None, True, "outofdate without the acknowledgement"),
    (["uptodate", "outofdate"], "", True, "an empty acknowledgement is none"),
    (["uptodate", "outofdate"], ACK, False, "outofdate with the acknowledgement"),
    (["outofdate"], None, True, "outofdate alone without the acknowledgement"),
    (["uptodate", "swhardeningneeded"], None, True, "any other widening needs it too"),
    (["uptodate"], ACK, False, "an acknowledgement on the strict list is harmless"),
    (["uptodate", "revoked"], ACK, True, "revoked is never allowed, acknowledged or not"),
    (["uptodate", "swhardeningneeded"], ACK, True, "an acknowledgement allows outofdate only"),
    (["outofdate"], ACK, True, "uptodate stays in the list"),
    (["uptodate", "outofdate"], "  \t\n", True, "a whitespace-only acknowledgement is none"),
]
for allowed, ack, should_fail, why in ack_cases:
    expect(outcome(require_acknowledged_allowlist, allowed, ack), should_fail, why, "tcb-recovery-ack")

# The next normal release after an acknowledged one carries no acknowledgement:
# on the default list it passes, still carrying outofdate it does not.
expect(outcome(require_acknowledged_allowlist, resolve_allowed_tcb_statuses(None), None), False,
       "next normal release on the default list")
expect(outcome(require_acknowledged_allowlist, ["uptodate", "outofdate"], None), True,
       "next normal release still carrying outofdate", "tcb-recovery-ack")

# (observed, allowed, acknowledged, should_fail, why)
review_cases = [
    (["outofdate"], ["uptodate", "outofdate"], True, False, "recovery release: outofdate observed and allowed"),
    (["uptodate"], ["uptodate", "outofdate"], False, True, "a patched probe host while outofdate is still allowed"),
    (["uptodate"], ["uptodate", "outofdate"], True, False, "the acknowledgement lets the release through"),
    (["uptodate"], ["uptodate"], False, False, "outofdate already dropped"),
    ([], ["uptodate", "outofdate"], False, False, "no status reported (--allow-missing-tcb)"),
    (["outofdate", "uptodate"], ["uptodate", "outofdate"], False, True, "any candidate reporting uptodate"),
]
for observed, allowed, acknowledged, should_fail, why in review_cases:
    expect(outcome(require_outofdate_review, observed, allowed, acknowledged=acknowledged), should_fail, why)

if failures:
    for f in failures:
        print(f"FAIL: {f}")
    sys.exit(1)
print("OK: uptodate only unless acknowledged, and the acknowledgement is per release")
PY

# --keep-outofdate is gone: nothing may pass it.
if grep -rn -e '--keep-outofdate' "$ROOT/.github" "$ROOT/scripts" --exclude=tcb-outofdate-gate-test.sh; then
  echo "FAIL: --keep-outofdate is still passed or defined above"
  exit 1
fi
echo "OK: no --keep-outofdate left"
