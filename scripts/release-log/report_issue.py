#!/usr/bin/env python3
"""Open one GitHub issue for a failed release log check, or update the open one.

The issue is never closed automatically: a release that disappeared and came
back is still a question for a person.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import urllib.request
from typing import Any, Optional

TITLE = "Release log check: something we signed is missing"
BOT = "github-actions[bot]"


def github(method: str, path: str, payload: Optional[dict] = None) -> Any:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        data=json.dumps(payload).encode() if payload else None,
        method=method,
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    body = f"{args.report.read_text()}\nLatest run: {args.run_url}\n"
    # Only the bot's own issue counts: anyone can open one with this title.
    for issue in github("GET", f"issues?state=open&creator={BOT.replace('[', '%5B').replace(']', '%5D')}&per_page=100"):
        if issue["title"] == TITLE:
            github("PATCH", f"issues/{issue['number']}", {"body": body})
            print(f"Updated {issue['html_url']}")
            return 0
    print(f"Opened {github('POST', 'issues', {'title': TITLE, 'body': body})['html_url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
