#!/usr/bin/env python3
"""File (or update) a GitHub issue when a post-release probe fails.

A post-release probe runs *after* the release is published, triggered by
``workflow_run``. That means its result is attached to nothing a release
consumer ever looks at: not the PR (there is none), not the release page, not
the tag's commit status. A red run leaves a red row in the Actions tab and
nothing else -- which is exactly how an anti-fake assertion failed against a
published image and went unread (calimero-network/mero-tee#251).

So say it out loud, where it survives: one open issue per (workflow, release).
Repeat failures for the same release comment on that issue rather than opening
another, so a flaky probe cannot bury the tracker.

The issue is deliberately NOT auto-closed on a later success. A probe that
failed against a published artifact stays a question for a human even after a
re-run goes green -- the artifact did not change, and "it passed the second
time" is a finding, not a resolution.

Only failures that say something about the release are filed. The probe names
why it failed (``--reason``, written by scripts/release/e2e-mero-tee-node-post-
release.sh). An infrastructure reason -- GCP refused to create the VM, a
download from GitHub was refused (``HTTP 503 Egress is over the account
limit``), the child probe could not be dispatched, CI credentials are missing
-- says nothing about the published artifact, so it opens no issue: it is
logged as a warning, and noted on the release's issue only if one is already
open. Any other reason, an unknown one, or none at all is filed: a
misclassified release problem must not go quiet.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

API_ROOT = "https://api.github.com"

# Failures of the machinery around the probe, not of the release. Kept short
# and explicit: anything not named here is treated as a release finding.
INFRA_REASONS = {
    "INSTANCE_CREATION_FAILED": "GCP did not create the probe VM",
    "ARTIFACT_DOWNLOAD_FAILED": "a release asset or probe artifact could not be downloaded",
    "PROBE_DISPATCH_FAILED": "the child probe workflow could not be dispatched or found",
    "CI_CONFIGURATION": "the probe's CI credentials or settings are missing",
}

# What each release reason means, for the issue body. Unknown codes are filed
# with their code as given.
RELEASE_REASONS = {
    "MEASUREMENT_MISMATCH": "a fresh VM measures differently from published-mrtds.json",
    "ITA_VERIFICATION_FAILURE": "Intel Trust Authority did not verify the probe VM's quote",
    "ANTI_FAKE_CHECK_FAILED": "the client-side quote checks (anti-fake) failed",
    "HEALTH_TIMEOUT": "the probe VM never answered with its release attestation",
    "PROBE_SHA_MISMATCH": "the child probe ran another commit than the release tag",
    "PROBE_TIMEOUT": "the child probe did not finish in time",
    "PROBE_FAILED": "the child probe failed in a step not classified",
}


def normalize_reason(raw: str) -> str:
    """The reason code, upper-cased, or ``UNKNOWN`` when none was recorded."""
    reason = (raw or "").strip().upper()
    return reason or "UNKNOWN"


def is_infrastructure(reason: str) -> bool:
    return normalize_reason(reason) in INFRA_REASONS


def describe_reason(reason: str) -> str:
    reason = normalize_reason(reason)
    if reason in INFRA_REASONS:
        return INFRA_REASONS[reason]
    return RELEASE_REASONS.get(reason, "no classified reason was recorded")


# Stamped into the issue body so a later run can find its own issue without
# depending on the title, which humans rename.
MARKER_TEMPLATE = "<!-- post-release-probe-failure:{workflow}:{version} -->"


def api_request(
    token: str, method: str, url: str, payload: Optional[Dict[str, Any]] = None
) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url=url, data=data, method=method)
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=30) as response:
        body = response.read().decode("utf-8")
    return json.loads(body) if body else None


def find_existing_issue(
    token: str, api_root: str, repo: str, marker: str
) -> Optional[Dict[str, Any]]:
    """Return the open issue carrying `marker`, if one exists.

    Listing and matching locally rather than using the search API: search is
    eventually consistent, and an issue opened minutes ago by the previous
    failing run may not be indexed yet. That would open a duplicate -- the one
    thing this function exists to prevent.
    """
    page = 1
    while page <= 10:
        issues: List[Dict[str, Any]] = api_request(
            token,
            "GET",
            f"{api_root}/repos/{repo}/issues?state=open&per_page=100&page={page}",
        )
        if not issues:
            return None
        for issue in issues:
            # The issues endpoint returns PRs too; they cannot carry our marker,
            # but skip them explicitly rather than relying on that.
            if "pull_request" in issue:
                continue
            if marker in (issue.get("body") or ""):
                return issue
        if len(issues) < 100:
            return None
        page += 1
    return None


def build_body(args: argparse.Namespace, marker: str) -> str:
    lines = [
        marker,
        "",
        f"`{args.workflow}` failed against release **{args.tag or args.version}**, "
        "which is already published.",
        "",
        "| | |",
        "| --- | --- |",
        f"| Release | `{args.tag or args.version}` |",
        f"| Version | `{args.version}` |",
        f"| Workflow | `{args.workflow}` |",
        f"| Failed job | `{args.job}` |",
        f"| Reason | `{normalize_reason(args.reason)}`: {describe_reason(args.reason)} |",
        f"| Run | {args.run_url} |",
    ]
    if args.artifacts_hint:
        lines.append(f"| Artifacts | {args.artifacts_hint} |")
    lines += [
        "",
        "### Why this is an issue and not just a red run",
        "",
        "This probe runs after publication, so its result is not attached to a "
        "pull request, the release page, or the tag's commit status. Without "
        "this issue the only trace is a row in the Actions tab.",
        "",
        "### What to check",
        "",
        "1. Open the run above and read the failing step's assertion — not just "
        "the job conclusion.",
        "2. **Download the run's artifacts now.** They carry the verifier "
        "output naming *which* assertion failed, and the probe workflows set a "
        "short `retention-days` (3 for the node probe, 14 for the KMS probe) — "
        "not the 90-day default. The evidence for a failure against a "
        "published release expires within days while the release stays up. "
        "The run page shows each artifact's exact expiry.",
        "3. Decide whether the published artifact is affected. If it is, that "
        "is a release problem, not a CI problem.",
        "",
        "_Filed automatically. Repeat failures for this release comment here "
        "rather than opening another issue. This is not auto-closed on a later "
        "green run: the published artifact does not change when CI is re-run._",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", default="")
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--artifacts-hint", default="")
    parser.add_argument(
        "--reason",
        default="",
        help="Why the probe failed (a code the probe recorded); infrastructure "
        "reasons open no issue.",
    )
    parser.add_argument("--label", action="append", default=[])
    parser.add_argument(
        "--api-root",
        default=os.environ.get("GITHUB_API_URL", API_ROOT),
        help="Override for testing against a local stand-in.",
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    api_root = args.api_root.rstrip("/")

    token = os.environ.get("GH_TOKEN", "")
    if not token and not args.dry_run:
        print("::error::GH_TOKEN is required to file the failure issue.")
        return 1

    marker = MARKER_TEMPLATE.format(workflow=args.workflow, version=args.version)
    reason = normalize_reason(args.reason)
    infra = is_infrastructure(reason)
    body = build_body(args, marker)
    title = f"Post-release probe failed for {args.tag or args.version}"

    if infra:
        print(
            f"::warning::Post-release probe for {args.tag or args.version} failed on "
            f"infrastructure ({reason}: {describe_reason(reason)}), not on the release. "
            f"Not filing a release issue; re-run it: {args.run_url}"
        )

    if args.dry_run:
        if infra:
            print(f"[dry-run] infrastructure failure ({reason}): no issue filed")
        else:
            print(f"[dry-run] title: {title}")
            print(body)
        return 0

    try:
        existing = find_existing_issue(token, api_root, args.repo, marker)
        if existing:
            number = existing["number"]
            note = (
                f"Failed again, on infrastructure (`{reason}`: {describe_reason(reason)}), "
                "which says nothing new about the release."
                if infra
                else f"Failed again (`{reason}`: {describe_reason(reason)})."
            )
            api_request(
                token,
                "POST",
                f"{api_root}/repos/{args.repo}/issues/{number}/comments",
                {"body": f"{note}\n\n- Run: {args.run_url}\n- Job: `{args.job}`"},
            )
            print(f"Commented on existing issue #{number}: {existing.get('html_url')}")
            return 0
        if infra:
            return 0

        payload: Dict[str, Any] = {"title": title, "body": body}
        if args.label:
            payload["labels"] = args.label
        created = api_request(
            token, "POST", f"{api_root}/repos/{args.repo}/issues", payload
        )
        print(f"Opened issue #{created['number']}: {created.get('html_url')}")
        return 0
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        # Never fail the workflow over the reporting step: the probe failure is
        # the finding, and masking it behind a reporting error helps nobody.
        print(f"::warning::Could not file the failure issue (HTTP {exc.code}): {detail}")
        return 0
    except urllib.error.URLError as exc:
        print(f"::warning::Could not file the failure issue: {exc}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
