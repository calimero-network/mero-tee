#!/usr/bin/env python3
"""Check a booted node's measurements against its release's published-mrtds.json.

Usage: check-node-probe-published.py <profile> <measurement-policy-candidates.json> <published-mrtds.json>
"""

import json
import pathlib
import re
import sys

HEX96 = re.compile(r"[0-9a-fA-F]{96}")

profile = sys.argv[1]
probe_file = pathlib.Path(sys.argv[2])
published_file = pathlib.Path(sys.argv[3])


def normalize(values):
    out = []
    for value in values:
        if isinstance(value, str):
            candidate = value.strip().lower().removeprefix("0x")
            if candidate:
                out.append(candidate)
    return out


def published_firmware(published_profile):
    if "allowed_firmware" not in published_profile:
        # A release from before pairs has one MRTD and one RTMR0.
        mrtd = normalize(published_profile.get("allowed_mrtd", []))
        rtmr0 = normalize(published_profile.get("allowed_rtmr0", []))
        return {(mrtd[0], rtmr0[0])} if len(mrtd) == len(rtmr0) == 1 else set()
    pairs = published_profile["allowed_firmware"]
    if not isinstance(pairs, list) or not all(
        isinstance(pair, dict)
        and all(isinstance(pair.get(k), str) and HEX96.fullmatch(pair[k]) for k in ("mrtd", "rtmr0"))
        for pair in pairs
    ):
        return set()
    return {(pair["mrtd"].lower(), pair["rtmr0"].lower()) for pair in pairs}


probe_payload = json.loads(probe_file.read_text(encoding="utf-8"))
probe_policy = probe_payload.get("policy", {})
published_payload = json.loads(published_file.read_text(encoding="utf-8"))
published_profile = published_payload.get("profiles", {}).get(profile, {})

keys = [
    "allowed_tcb_statuses",
    "allowed_mrtd",
    "allowed_rtmr0",
    "allowed_rtmr1",
    "allowed_rtmr2",
]
for key in keys:
    probe_values = set(normalize(probe_policy.get(key, [])))
    published_values = set(normalize(published_profile.get(key, [])))
    if not probe_values:
        raise SystemExit(f"[mero-tee-node-e2e] ERROR: missing node probe values for {profile}.{key}")
    if not published_values:
        raise SystemExit(f"[mero-tee-node-e2e] ERROR: missing published node policy values for {profile}.{key}")
    # The published MRTD and RTMR0 lists also carry the firmware of earlier releases.
    carried = key in ("allowed_mrtd", "allowed_rtmr0")
    if (carried and not probe_values <= published_values) or (not carried and probe_values != published_values):
        raise SystemExit(
            f"[mero-tee-node-e2e] ERROR: node probe measurements do not exactly match published policy "
            f"for profile={profile} key={key}\n"
            f"  probe:     {sorted(probe_values)}\n"
            f"  published: {sorted(published_values)}"
        )
published_pairs = published_firmware(published_profile)
probe_pairs = {
    (m, r)
    for m in normalize(probe_policy.get("allowed_mrtd", []))
    for r in normalize(probe_policy.get("allowed_rtmr0", []))
}
if not published_pairs or not probe_pairs <= published_pairs:
    raise SystemExit(
        f"[mero-tee-node-e2e] ERROR: probe firmware pair is not in published allowed_firmware for profile={profile}\n"
        f"  probe:     {sorted(probe_pairs)}\n"
        f"  published: {sorted(published_pairs)}"
    )
print(f"[mero-tee-node-e2e] OK: probed node measurements match published policy (firmware pair listed) for profile={profile}")
