#!/usr/bin/env python3
"""Extract KMS policy candidate values from ITA attestation token claims.

MRTD and RTMR0–3 are taken from **merod** ``data.quote.body`` when present (same as
``tdx_quote`` / KMS quote-first behaviour); otherwise from ``data.quoteB64`` bytes
(same layout as ``attestation-verifier`` ``extractMeasurementsFromQuoteB64``).

TCB status strings still come from ITA token claims (not present as plain text in the
quote blob we parse here). They are recorded as an *observation* of the probe host and
do NOT become the policy: ``allowed_tcb_statuses`` is the declared ``--allowed-tcb-status``
set (default ``uptodate`` only; any other list needs ``--tcb-recovery-ack``). Deriving the allowlist from whatever the probe happened to
report is how releases 2.3.48-2.3.52 all shipped ``["outofdate"]`` -- a policy that
rejects a fully patched host and accepts only a stale one.

Requires ``--attest-response`` (merod ``data.quoteB64`` shape or mero-kms ``/attest``
top-level ``quoteB64``): measurements are never taken from ITA claims alone.

This helper reads ``external-attestation-token-claims.json`` produced by
``scripts/attestation/shared/verify_tdx_quote_ita.py`` and derives candidate values for:

  - MERO_KMS_ALLOWED_TCB_STATUSES_JSON
  - MERO_KMS_ALLOWED_MRTD_JSON
  - MERO_KMS_ALLOWED_RTMR0_JSON
  - MERO_KMS_ALLOWED_RTMR1_JSON
  - MERO_KMS_ALLOWED_RTMR2_JSON
  - MERO_KMS_ALLOWED_RTMR3_JSON
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple


BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

# TDX quote binary layout (Intel TDX DCAP) — keep in sync with attestation.js
MRTD_LEN = 48
MRTD_OFFSET_V4 = 184
MRTD_OFFSET_V5 = 190
RTMR0_OFFSET_FROM_MRTD = 192


def decode_base64_flexible(value: str) -> Optional[bytes]:
    cleaned = value.strip()
    if not cleaned:
        return None
    if not BASE64_CANDIDATE_RE.match(cleaned):
        return None
    padded = cleaned + ("=" * ((4 - (len(cleaned) % 4)) % 4))
    try:
        return base64.b64decode(padded, validate=False)
    except Exception:
        return None


def walk_json(value: Any, path: str = "$") -> Iterable[Tuple[str, Any]]:
    yield path, value
    if isinstance(value, dict):
        for key, child in value.items():
            yield from walk_json(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk_json(child, f"{path}[{index}]")


def _norm_hex_96(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    s = value.strip().lower().replace("0x", "")
    if len(s) == 96 and all(c in "0123456789abcdef" for c in s):
        return s
    return None


def _measurements_from_merod_quote_body(attest_payload: Any) -> Optional[Dict[str, str]]:
    """MRTD and RTMR0–3 from ``data.quote.body`` (merod /admin-api/tee/attest)."""
    if not isinstance(attest_payload, dict):
        return None
    data = attest_payload.get("data")
    if not isinstance(data, dict):
        return None
    quote = data.get("quote")
    if not isinstance(quote, dict):
        return None
    body = quote.get("body")
    if not isinstance(body, dict):
        return None
    out: Dict[str, str] = {}
    for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
        h = _norm_hex_96(body.get(k))
        if h:
            out[k] = h
    return out if out else None


def _quote_b64_from_attest_payload(attest_payload: Any) -> Tuple[Optional[str], str]:
    """``data.quoteB64`` (merod) or top-level ``quoteB64`` (mero-kms /attest)."""
    if not isinstance(attest_payload, dict):
        return None, ""
    data = attest_payload.get("data")
    if isinstance(data, dict):
        for key in ("quoteB64", "quote_b64"):
            raw = data.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw.strip(), f"$.data.{key}"
    for key in ("quoteB64", "quote_b64"):
        raw = attest_payload.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip(), f"$.{key}"
    return None, ""


def _hex48(data: bytes) -> str:
    return data.hex()


def extract_measurements_from_quote_bytes(data: bytes) -> Optional[Dict[str, str]]:
    """Return mrtd, rtmr0..3 as 96-char lowercase hex, or None if layout unsupported."""
    if len(data) < MRTD_LEN:
        return None
    version = data[0] | (data[1] << 8)
    if version == 4:
        mrtd_offset = MRTD_OFFSET_V4
    elif version == 5:
        mrtd_offset = MRTD_OFFSET_V5
    else:
        return None
    if mrtd_offset + MRTD_LEN > len(data):
        return None
    rtmr0_off = mrtd_offset + RTMR0_OFFSET_FROM_MRTD
    if rtmr0_off + MRTD_LEN * 4 > len(data):
        return None
    out: Dict[str, str] = {
        "mrtd": _hex48(data[mrtd_offset : mrtd_offset + MRTD_LEN]),
    }
    for i in range(4):
        off = rtmr0_off + i * MRTD_LEN
        out[f"rtmr{i}"] = _hex48(data[off : off + MRTD_LEN])
    return out


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path: str, payload: Any) -> None:
    with open(path, "w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2, sort_keys=True)
        file.write("\n")


def normalize_key_segment(path: str) -> str:
    key = path.split(".")[-1]
    key = re.sub(r"\[[0-9]+\]", "", key)
    return re.sub(r"[^a-z0-9]", "", key.lower())


TCB_STATUS_ALIASES = {
    "uptodate": "uptodate",
    "up2date": "uptodate",
    "outofdate": "outofdate",
    "revoked": "revoked",
    "configurationandswhardeningneeded": "configurationandswhardeningneeded",
    "configurationneeded": "configurationneeded",
    "swhardeningneeded": "swhardeningneeded",
    "unrecognized": "unrecognized",
}


def normalize_tcb_status(raw: str) -> Optional[str]:
    token = re.sub(r"[^a-z0-9]", "", raw.strip().lower())
    if not token:
        return None

    # Unknown tokens pass through: ITA may report a status this table predates, and
    # dropping it would silently narrow an *observation*. Declared policy input is
    # validated separately in `resolve_allowed_tcb_statuses`.
    return TCB_STATUS_ALIASES.get(token, token)


def measurements_from_quote(attest_payload: Any) -> Tuple[Dict[str, Tuple[str, str]], str]:
    """Return per-target (hex, path) entries and the source path (merod body or quoteB64)."""
    body_meas = _measurements_from_merod_quote_body(attest_payload)
    if body_meas and body_meas.get("mrtd") and all(body_meas.get(f"rtmr{i}") for i in range(4)):
        bm = body_meas
        label = "quote:$.data.quote.body"
        out: Dict[str, Tuple[str, str]] = {"mrtd": (bm["mrtd"], label)}
        for i in range(4):
            k = f"rtmr{i}"
            out[k] = (bm[k], label)
        return out, "$.data.quote.body"

    quote_b64, field_path = _quote_b64_from_attest_payload(attest_payload)
    if not quote_b64:
        raise RuntimeError(
            "Attest JSON missing data.quote.body measurements and quote base64 "
            "(merod data.quoteB64 or mero-kms top-level quoteB64)"
        )
    raw = decode_base64_flexible(quote_b64)
    if raw is None:
        raise RuntimeError("Could not base64-decode data.quoteB64")
    parsed = extract_measurements_from_quote_bytes(raw)
    if parsed is None:
        raise RuntimeError(
            "Could not parse MRTD/RTMR from TD quote (expected quote version 4 or 5)"
        )
    label = f"quote:{field_path}"
    out = {
        "mrtd": (parsed["mrtd"], label),
    }
    for i in range(4):
        out[f"rtmr{i}"] = (parsed[f"rtmr{i}"], label)
    return out, field_path


def extract_tcb_status_candidates(payload: Any) -> List[Tuple[str, str, str]]:
    """TCB status strings from ITA claims: fixed key names first, then deterministic path order (no scoring)."""
    if isinstance(payload, dict):
        for key in (
            "attester_tcb_status",
            "attesterTcbStatus",
            "tcb_status",
            "tcbStatus",
        ):
            v = payload.get(key)
            if isinstance(v, str):
                ns = normalize_tcb_status(v)
                if ns is not None:
                    return [(ns, f"$.{key}", v)]

    rows: List[Tuple[str, str, str, str]] = []
    for path, value in walk_json(payload):
        if not isinstance(value, str):
            continue
        normalized_status = normalize_tcb_status(value)
        if normalized_status is None:
            continue
        key_norm = normalize_key_segment(path)
        path_norm = re.sub(r"[^a-z0-9]", "", path.lower())
        if key_norm in {"tcbstatus", "attestertcbstatus"}:
            rows.append((path, normalized_status, path, value))
        elif "tcb" in key_norm and "status" in key_norm:
            rows.append((path, normalized_status, path, value))
        elif "tcb" in path_norm and "status" in path_norm:
            rows.append((path, normalized_status, path, value))

    rows.sort(key=lambda x: x[0])
    seen: set[str] = set()
    out: List[Tuple[str, str, str]] = []
    for _, normalized_status, path, raw in rows:
        if normalized_status in seen:
            continue
        seen.add(normalized_status)
        out.append((normalized_status, path, raw))
    return out


# The declared default: every verifier accepts `uptodate` only. Core enforces it
# (`DEFAULT_ALLOWED_TCB_STATUS`) and an empty allowlist fails closed to it, so it
# must always be present; a wider list is a TCB recovery release and needs
# `--tcb-recovery-ack`.
DEFAULT_ALLOWED_TCB_STATUSES = ["uptodate"]
# What an acknowledged emergency release allows: Intel raised the TCB level and
# the cloud host is not patched yet.
RECOVERY_ALLOWED_TCB_STATUSES = ["uptodate", "outofdate"]


def resolve_allowed_tcb_statuses(
    raw_values: Optional[List[str]], recovery_ack: Optional[str] = None
) -> List[str]:
    """Normalize the declared ``--allowed-tcb-status`` set, defaulting to ``uptodate``.

    An acknowledged recovery release defaults to ``uptodate,outofdate`` instead.

    Deliberately independent of what the probe reported. Order is preserved and
    duplicates dropped so the emitted array is stable across runs on one input.
    """
    if raw_values is None:
        return list(RECOVERY_ALLOWED_TCB_STATUSES if recovery_ack else DEFAULT_ALLOWED_TCB_STATUSES)

    resolved: List[str] = []
    for raw in raw_values:
        # One flag may carry a comma-separated list, so a workflow can pass a single
        # `${{ vars.X }}` through without shell-splitting it.
        for token in raw.split(","):
            if not token.strip():
                continue
            normalized = normalize_tcb_status(token)
            # `normalize_tcb_status` deliberately passes an unknown token through, so
            # extraction can record a status ITA invents later. A *declared* policy gets
            # no such benefit of the doubt: a typo would silently become the whole
            # allowlist and reject every host.
            if normalized is None or normalized not in set(TCB_STATUS_ALIASES.values()):
                raise RuntimeError(
                    f"Unrecognized --allowed-tcb-status value: {token.strip()!r}. "
                    f"Known values: {', '.join(sorted(set(TCB_STATUS_ALIASES.values())))}."
                )
            if normalized not in resolved:
                resolved.append(normalized)

    if not resolved:
        raise RuntimeError(
            "--allowed-tcb-status resolved to an empty set; the KMS refuses to start "
            "with an empty allowlist, so refusing to generate such a policy."
        )
    return resolved


def report_observed_vs_allowed(
    observed: List[str],
    allowed: List[str],
    *,
    require_observed_allowed: bool,
) -> None:
    """Surface a probe host whose own TCB status the generated policy would reject.

    Silence here is what let ``["outofdate"]`` ship four releases running: the value
    went straight from one stale probe host into a published policy with nothing in
    the run naming it.
    """
    unmet = [status for status in observed if status not in allowed]
    if not unmet:
        return

    message = (
        f"Probe host reported TCB status {', '.join(unmet)}, which the generated "
        f"policy does not allow (allowed: {', '.join(allowed)}). The policy is correct; "
        "the probe fleet is behind on microcode and would itself be rejected by it."
    )
    if require_observed_allowed:
        raise RuntimeError(message)
    # GitHub renders the annotation; the stderr copy keeps it visible off-Actions.
    print(f"::warning::{message}")
    print(f"WARNING: {message}", file=sys.stderr)


def require_acknowledged_allowlist(allowed: List[str], recovery_ack: Optional[str]) -> None:
    """Fail unless ``allowed`` is the default list, or the recovery list with an acknowledgement.

    The acknowledgement belongs to one release run, so the next normal release has
    none and is held to the default list again.
    """
    statuses = sorted(set(allowed))
    if statuses == sorted(DEFAULT_ALLOWED_TCB_STATUSES):
        return
    if statuses == sorted(RECOVERY_ALLOWED_TCB_STATUSES) and recovery_ack and recovery_ack.strip():
        return
    message = (
        f"The policy allows TCB statuses {', '.join(allowed)}. It must be exactly "
        f"{', '.join(DEFAULT_ALLOWED_TCB_STATUSES)}, or with --tcb-recovery-ack <reason> exactly "
        f"{', '.join(RECOVERY_ALLOWED_TCB_STATUSES)}."
    )
    print(f"::error::{message}")
    raise RuntimeError(message)


def require_outofdate_review(
    observed: List[str],
    allowed: List[str],
    *,
    acknowledged: bool,
) -> None:
    """Fail once a probe host reports ``uptodate`` while ``outofdate`` is still allowed.

    ``outofdate`` is only for an acknowledged recovery release. A probe host that
    reports ``uptodate`` means the hosts are patched, so accepting ``outofdate``
    only admits hosts with known, fixed vulnerabilities; the release must drop it
    unless it carries the acknowledgement.
    """
    if "uptodate" not in observed or "outofdate" not in allowed or acknowledged:
        return
    message = (
        "The probe host reports TCB status uptodate, but the policy still accepts "
        "outofdate. Drop outofdate (run without --tcb-recovery-ack) or keep the "
        "acknowledged recovery release."
    )
    print(f"::error::{message}")
    raise RuntimeError(message)


def compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract MERO_KMS_ALLOWED_*_JSON candidates from ITA token claims"
    )
    parser.add_argument("--claims", required=True, help="Path to token claims JSON")
    parser.add_argument(
        "--attest-response",
        required=True,
        help="Path to merod /admin-api/tee/attest JSON (same as verify_tdx_quote_ita.py).",
    )
    parser.add_argument("--output-json", required=True, help="Output JSON summary path")
    parser.add_argument(
        "--output-env",
        required=False,
        help="Optional output env file path with MERO_KMS_ALLOWED_*_JSON entries",
    )
    parser.add_argument(
        "--allow-missing-tcb",
        action="store_true",
        help="Do not fail if no TCB status claim is found",
    )
    parser.add_argument(
        "--allowed-tcb-status",
        action="append",
        dest="allowed_tcb_status",
        metavar="STATUS",
        help=(
            "TCB status the generated policy will accept; repeatable. "
            "Defaults to 'uptodate'. This is a declared policy decision -- it is NOT "
            "derived from what the probe host reported, because a stale probe host "
            "would otherwise mint a policy that rejects every patched host."
        ),
    )
    parser.add_argument(
        "--require-observed-allowed",
        action="store_true",
        help=(
            "Fail instead of warning when the probe host's own TCB status is not in "
            "the allowed set. Flip this on once the probe fleet reports 'uptodate', "
            "so the inconsistency cannot come back silently."
        ),
    )
    parser.add_argument(
        "--tcb-recovery-ack",
        default=os.environ.get("TCB_RECOVERY_ACK", ""),
        metavar="REASON",
        help=(
            "Acknowledge an emergency TCB recovery release, which also allows 'outofdate'. "
            "Recorded in the signed policy; any list other than 'uptodate' fails without it. "
            "Defaults to $TCB_RECOVERY_ACK."
        ),
    )
    args = parser.parse_args()

    claims = load_json(args.claims)
    attest_payload = load_json(args.attest_response)
    from_quote, quote_field_path = measurements_from_quote(attest_payload)
    mrtd = from_quote["mrtd"]
    rtmr0 = from_quote["rtmr0"]
    rtmr1 = from_quote["rtmr1"]
    rtmr2 = from_quote["rtmr2"]
    rtmr3 = from_quote["rtmr3"]
    measurement_source = "td_quote"
    tcb_candidates = extract_tcb_status_candidates(claims)
    if not tcb_candidates and not args.allow_missing_tcb:
        raise RuntimeError(
            "Could not extract attester TCB status from token claims; refusing to generate candidate policy."
        )

    observed_tcb_statuses = [value for value, _, _ in tcb_candidates]
    recovery_ack = args.tcb_recovery_ack.strip()
    allowed_tcb_statuses = resolve_allowed_tcb_statuses(args.allowed_tcb_status, recovery_ack)
    require_acknowledged_allowlist(allowed_tcb_statuses, recovery_ack)
    report_observed_vs_allowed(
        observed_tcb_statuses,
        allowed_tcb_statuses,
        require_observed_allowed=args.require_observed_allowed,
    )
    require_outofdate_review(
        observed_tcb_statuses,
        allowed_tcb_statuses,
        acknowledged=bool(recovery_ack),
    )

    allowed_mrtd = [mrtd[0]]
    allowed_rtmr0 = [rtmr0[0]]
    allowed_rtmr1 = [rtmr1[0]]
    allowed_rtmr2 = [rtmr2[0]]
    allowed_rtmr3 = [rtmr3[0]]

    output = {
        "schema_version": 1,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "measurement_source": measurement_source,
        "source_attest_response_path": args.attest_response,
        "quote_field_path": quote_field_path,
        "source_claims_path": args.claims,
        "source_claim_paths": {
            "mrtd": mrtd[1],
            "rtmr0": rtmr0[1],
            "rtmr1": rtmr1[1],
            "rtmr2": rtmr2[1],
            "rtmr3": rtmr3[1],
            "tcb_statuses": [
                {"value": value, "path": path, "raw": raw}
                for value, path, raw in tcb_candidates
            ],
        },
        "observed_tcb_statuses": observed_tcb_statuses,
        **({"tcb_recovery_ack": recovery_ack} if recovery_ack else {}),
        "policy": {
            "allowed_tcb_statuses": allowed_tcb_statuses,
            "allowed_mrtd": allowed_mrtd,
            "allowed_rtmr0": allowed_rtmr0,
            "allowed_rtmr1": allowed_rtmr1,
            "allowed_rtmr2": allowed_rtmr2,
            "allowed_rtmr3": allowed_rtmr3,
        },
        "github_repository_variables": {
            "MERO_KMS_ALLOWED_TCB_STATUSES_JSON": compact_json(allowed_tcb_statuses),
            "MERO_KMS_ALLOWED_MRTD_JSON": compact_json(allowed_mrtd),
            "MERO_KMS_ALLOWED_RTMR0_JSON": compact_json(allowed_rtmr0),
            "MERO_KMS_ALLOWED_RTMR1_JSON": compact_json(allowed_rtmr1),
            "MERO_KMS_ALLOWED_RTMR2_JSON": compact_json(allowed_rtmr2),
            "MERO_KMS_ALLOWED_RTMR3_JSON": compact_json(allowed_rtmr3),
        },
    }
    save_json(args.output_json, output)

    if args.output_env:
        with open(args.output_env, "w", encoding="utf-8") as env_file:
            for key, value in output["github_repository_variables"].items():
                env_file.write(f"{key}={value}\n")

    for key, value in output["github_repository_variables"].items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
