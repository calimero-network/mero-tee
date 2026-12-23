#!/usr/bin/env python3
"""Check that every image we signed is still public, and keep copies of it.

A node or KMS image counts only when this repository's release workflow signed its
measurements, and each signature is in Rekor, a public log nobody can edit.
Someone could still sign an image, publish it, and later delete the release,
the commit or the workflow run. This script makes that visible:

``check``
    Every run of the release workflow is accounted for (GitHub numbers runs in
    order, so a deleted one leaves a gap). Every run that signed an image has
    its release. Every release matches its Rekor entry, and the commit that
    entry names is still on the default branch.
``record``
    Copy each release's signed files, and each run's number, into a directory:
    the ``release-records`` branch. A record is never changed.

It needs Python 3.9 and ``openssl``, and reads only public data, so anyone can
run ``check``. It makes several hundred GitHub requests, more than GitHub
answers without a login: set ``GH_TOKEN`` to any account's token.

What it does not catch, and why: docs/src/content/docs/build/verify-a-release.mdx.

Exit status: 0 all good, 1 something is missing or does not match, 2 something
could not be checked.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import dataclasses
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

GITHUB = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
REKOR = "https://rekor.sigstore.dev"
USER_AGENT = "release-log-check/1.0"
HERE = pathlib.Path(__file__).resolve().parent
SHA = re.compile(r"[0-9a-f]{40}")
WORKERS = 8
MEROD_ARCHIVE = "merod_x86_64-unknown-linux-gnu.tar.gz"


class NotFound(Exception):
    """The server says it has no such thing."""


class Unreachable(Exception):
    """The server did not give an answer, which says nothing about the thing."""


def http(url: str, data: Optional[bytes] = None, headers: Optional[Dict[str, str]] = None) -> bytes:
    """One request; tried again when the failure is the server's or the network's."""
    error = ""
    for attempt in range(4):
        if attempt:
            time.sleep(2**attempt)
        request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                raise NotFound(url) from e
            error = f"HTTP {e.code}"
            if e.code < 500 and e.code != 429:
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            error = str(getattr(e, "reason", e))
    raise Unreachable(f"{url}: {error}")


@dataclasses.dataclass
class Report:
    """What a check found: broken, not checkable, explained in config.json, fine."""

    failures: List[str] = dataclasses.field(default_factory=list)
    unknown: List[str] = dataclasses.field(default_factory=list)
    explained: List[str] = dataclasses.field(default_factory=list)
    passed: List[str] = dataclasses.field(default_factory=list)

    def exit_status(self) -> int:
        return 1 if self.failures else 2 if self.unknown else 0

    def markdown(self) -> str:
        verdict = {
            0: "✅ Every signed image is still public and matches the log.",
            1: "❌ Something is missing or does not match.",
            2: "⚠️ Nothing is wrong so far, but not everything could be checked.",
        }[self.exit_status()]
        lines = ["## Release log check", "", verdict, ""]
        for title, items in (
            ("Missing or wrong", self.failures),
            ("Could not be checked", self.unknown),
            ("Known and explained", self.explained),
        ):
            if items:
                lines += [f"### {title}", "", *(f"- {i}" for i in items), ""]
        return "\n".join(lines + [f"{len(self.passed)} releases passed every check."])


class Sources:
    """The two public services the check reads."""

    def __init__(self, repository: str, fetch: Callable[..., bytes] = http):
        self.repository = repository
        self.fetch = fetch
        self.answers: Dict[str, Any] = {}
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        self.github_headers = {"Accept": "application/vnd.github+json"}
        if token:
            self.github_headers["Authorization"] = f"Bearer {token}"

    def github(self, path: str, repository: str = "") -> Any:
        """An API answer, asked for once: a workflow's token gets 1,000 requests an hour."""
        url = f"{GITHUB}/repos/{repository or self.repository}/{path}"
        if url not in self.answers:
            self.answers[url] = json.loads(self.fetch(url, headers=self.github_headers))
        return self.answers[url]

    def file(self, commit: str, path: str) -> str:
        """A file at a commit, from GitHub's file host, which has no request limit to share."""
        return self.fetch(f"{RAW}/{self.repository}/{commit}/{path}").decode()

    def pages(self, path: str, key: str = "") -> List[Any]:
        found: List[Any] = []
        for page in range(1, 101):
            answer = self.github(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            items = answer[key] if key else answer
            found += items
            if len(items) < 100:
                break
        return found

    def asset(self, release: Dict[str, Any], name: str) -> bytes:
        for asset in release["assets"]:
            if asset["name"] == name:
                return self.fetch(asset["browser_download_url"])
        raise NotFound(f"{release['tag_name']} has no {name}")

    def tag_commit(self, repository: str, tag: str) -> str:
        found = self.github(f"git/ref/tags/{tag}", repository)["object"]
        if found["type"] == "tag":
            found = self.github(f"git/tags/{found['sha']}", repository)["object"]
        return found["sha"]

    def rekor_entry(self, index: int) -> Dict[str, Any]:
        answer = json.loads(self.fetch(f"{REKOR}/api/v1/log/entries?logIndex={index}"))
        return next(iter(answer.values()))


def signer(certificate: bytes) -> Tuple[str, str]:
    """The workflow and the commit a Sigstore signing certificate names."""
    text = subprocess.run(
        ["openssl", "x509", "-noout", "-text"], input=certificate, capture_output=True, check=True
    ).stdout.decode(errors="replace")
    workflow = re.search(r"URI:(\S+)", text)
    # Fulcio's extension 1.13: the digest of the source the workflow ran on.
    commit = re.search(r"1\.3\.6\.1\.4\.1\.57264\.1\.13:.*\n\s*\S*?([0-9a-f]{40})\s", text)
    if not workflow or not commit:
        raise ValueError("the signing certificate names no workflow or no commit")
    return workflow.group(1), commit.group(1)


def parse_time(text: str) -> dt.datetime:
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


class Checker:
    def __init__(self, config: Dict[str, Any], sources: Sources, now: dt.datetime, records: Optional[pathlib.Path]):
        self.config = config
        self.src = sources
        self.now = now
        self.records = records
        self.report = Report()
        self.signings: Dict[str, List[str]] = {}

    def fail(self, key: str, message: str) -> None:
        """A failure, unless config.json explains it by its key, in public."""
        reason = self.config["explained"].get(key)
        if reason:
            self.report.explained.append(f"{message} Explained: {reason}")
        else:
            self.report.failures.append(f"{message} (`{key}`)")

    def guarded(self, what: str, work: Callable[[], None]) -> None:
        try:
            work()
        except Unreachable as e:
            self.report.unknown.append(f"{what}: {e}")

    def each(self, items: List[Any], name: Callable[[Any], str], work: Callable[[Any], None]) -> None:
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            for done in [pool.submit(self.guarded, name(i), lambda i=i: work(i)) for i in items]:
                done.result()

    def recorded(self, *parts: str) -> List[pathlib.Path]:
        if not self.records:
            return []
        folder = self.records.joinpath(*parts)
        return sorted(p for p in folder.iterdir()) if folder.is_dir() else []

    def check(self) -> Report:
        for series in self.config["series"]:
            self.guarded(series["name"], lambda s=series: self.check_series(s))
        for items in (self.report.failures, self.report.unknown, self.report.explained, self.report.passed):
            items.sort()
        return self.report

    def check_series(self, series: Dict[str, Any]) -> None:
        prefix = series["tagPrefix"]
        runs = {
            r["run_number"]: r
            for r in self.src.pages(f"actions/workflows/{series['workflow']}/runs", "workflow_runs")
            if r["run_number"] >= series["firstRun"]
        }
        releases = {
            r["tag_name"]: r for r in self.src.pages("releases") if r["tag_name"].startswith(prefix) and not r["draft"]
        }
        self.check_runs_kept(series, runs)
        on_branch = [r for r in runs.values() if r["head_branch"] == self.config["branch"]]
        self.each(
            on_branch,
            lambda r: f"run {r['run_number']}",
            lambda r: self.check_run(series, r, releases),
        )
        # Rekor keeps every signature, but the release shows only one of them.
        for tag, times in self.signings.items():
            if tag.startswith(prefix) and tag in releases and len(times) > 1:
                self.fail(
                    f"signed-again:{tag}:{len(times)}",
                    f"{tag} was signed {len(times)} times: {', '.join(sorted(times))}.",
                )
        first = min((parse_time(r["created_at"]) for r in runs.values()), default=self.now)
        current = [r for r in releases.values() if r["assets"] and parse_time(r["published_at"]) >= first]
        self.each(current, lambda r: r["tag_name"], lambda r: self.check_release(series, r))
        for folder in self.recorded("releases"):
            if folder.name.startswith(prefix) and folder.name not in releases:
                self.fail(f"release:{folder.name}", f"{folder.name} was published and recorded, and is gone.")

    def check_runs_kept(self, series: Dict[str, Any], runs: Dict[int, Any]) -> None:
        """GitHub numbers a workflow's runs 1, 2, 3...: a gap is a deleted run.

        GitHub itself forgets old runs, so one recorded while it existed counts.
        """
        if not runs:
            raise Unreachable("GitHub lists no runs of the release workflow")
        kept = {int(p.stem) for p in self.recorded("runs", series["workflow"])}
        for number in range(series["firstRun"], max([*runs, *kept]) + 1):
            if number not in runs and number not in kept:
                self.fail(f"run:{series['workflow']}:{number}", f"Run {number} of {series['workflow']} was deleted.")

    def check_run(self, series: Dict[str, Any], run: Dict[str, Any], releases: Dict[str, Any]) -> None:
        """A run that signed measurements must have its release."""
        jobs = self.src.pages(f"actions/runs/{run['id']}/jobs?filter=all", "jobs")
        attempts = [
            job["run_attempt"]
            for job in jobs
            for step in job.get("steps") or []
            if step["name"] == series["signStep"] and step["conclusion"] == "success"
        ]
        if not attempts:
            # A renamed step would hide a signature, so the step must be there to skip.
            if series["signStep"] not in self.src.file(run["head_sha"], f".github/workflows/{series['workflow']}"):
                self.fail(
                    f"run:{series['workflow']}:{run['run_number']}",
                    f"[Run {run['run_number']}]({run['html_url']}) used a workflow with no step"
                    f' "{series["signStep"]}", so whether it signed is not known.',
                )
            return
        version = json.loads(self.src.file(run["head_sha"], "mero-tee/versions.json"))["imageVersion"]
        tag = f"{series['tagPrefix']}{version}"
        times = [f"[run {run['run_number']}, attempt {a}]({run['html_url']}/attempts/{a})" for a in attempts]
        self.signings.setdefault(tag, []).extend(times)
        release = releases.get(tag)
        if release and any(a["name"] == series["asset"] for a in release["assets"]):
            return
        age = self.now - parse_time(run["updated_at"])
        if age < dt.timedelta(hours=self.config["releaseGraceHours"]):
            return
        self.fail(
            f"unpublished:{series['workflow']}:{run['run_number']}",
            f"[Run {run['run_number']}]({run['html_url']}) signed {tag}, which is not published.",
        )

    def check_release(self, series: Dict[str, Any], release: Dict[str, Any]) -> None:
        """The release's file, its Rekor entry and the source commit agree."""
        tag = release["tag_name"]
        key = f"release:{tag}"
        before = len(self.report.failures) + len(self.report.explained)
        try:
            body = self.src.asset(release, series["asset"])
            payload = json.loads(self.src.asset(release, f"{series['asset']}.bundle.json"))["rekorBundle"]["Payload"]
        except NotFound:
            self.fail(key, f"{tag} has no signed {series['asset']}.")
            return
        try:
            entry = self.src.rekor_entry(int(payload["logIndex"]))
        except NotFound:
            self.fail(key, f"{tag}: Rekor has no entry {payload['logIndex']}.")
            return
        if entry["body"] != payload["body"] or entry["logID"] != payload["logID"]:
            self.fail(key, f"{tag}: Rekor's entry {payload['logIndex']} is not the one the release shows.")
            return
        spec = json.loads(base64.b64decode(entry["body"]))["spec"]
        if spec["data"]["hash"]["value"] != hashlib.sha256(body).hexdigest():
            self.fail(key, f"{tag}: {series['asset']} is not the file Rekor's entry {payload['logIndex']} records.")
            return
        workflow, commit = signer(base64.b64decode(spec["signature"]["publicKey"]["content"]))
        repo, branch = self.config["repository"], self.config["branch"]
        expected = f"https://github.com/{repo}/.github/workflows/{series['workflow']}@refs/heads/{branch}"
        if workflow != expected:
            self.fail(key, f"{tag} was signed by {workflow}, not {expected}.")
        self.check_commit(key, tag, commit)
        self.check_sources(key, tag, commit)
        self.check_record(series, release, body)
        if len(self.report.failures) + len(self.report.explained) == before:
            self.report.passed.append(tag)

    def check_commit(self, key: str, tag: str, commit: str) -> None:
        try:
            status = self.src.github(f"compare/{commit}...{self.config['branch']}")["status"]
        except NotFound:
            self.fail(key, f"{tag} was built from commit {commit}, which is gone from GitHub.")
            return
        if status not in ("ahead", "identical"):
            self.fail(key, f"{tag} was built from commit {commit}, which is not on {self.config['branch']}.")

    def check_sources(self, key: str, tag: str, commit: str) -> None:
        """The source of what the image bundles, such as merod, is still tagged."""
        try:
            versions = json.loads(self.src.file(commit, "mero-tee/versions.json"))
        except NotFound:
            return  # check_commit reports a commit that is gone
        for field, repository in self.config["sourceOf"].items():
            try:
                source = self.src.tag_commit(repository, versions[field])
            except NotFound:
                self.fail(key, f"{tag} bundles {repository} {versions[field]}, whose tag is gone.")
                continue
            if field == "merodVersion":
                self.check_merod(key, tag, commit, repository, source)

    def check_merod(self, key: str, tag: str, commit: str, repository: str, source: str) -> None:
        """The merod the image bakes was built by core's release workflow from its tagged commit."""
        try:
            lock = json.loads(self.src.file(commit, "mero-tee/build-inputs.lock.json"))
        except NotFound:
            return  # releases before the lock file did not pin what they baked
        archive = lock["merod"]["sha256"][MEROD_ARCHIVE]
        workflow = f"https://github.com/{repository}", ".github/workflows/release.yml", "refs/heads/master"
        try:
            found = self.src.github(f"attestations/sha256:{archive}", repository)["attestations"]
        except NotFound:
            found = []
        for attestation in found:
            build = json.loads(base64.b64decode(attestation["bundle"]["dsseEnvelope"]["payload"]))["predicate"]
            build = build["buildDefinition"]
            by = build["externalParameters"]["workflow"]
            commits = [d["digest"].get("gitCommit") for d in build["resolvedDependencies"]]
            if (by["repository"], by["path"], by["ref"]) == workflow and source in commits:
                return
        self.fail(key, f"{tag} bakes a merod that {repository}'s release workflow did not build from commit {source}.")

    def check_record(self, series: Dict[str, Any], release: Dict[str, Any], body: bytes) -> None:
        if not self.records:
            return
        copy = self.records / "releases" / release["tag_name"] / series["asset"]
        if copy.is_file() and copy.read_bytes() != body:
            tag = release["tag_name"]
            self.fail(f"release:{tag}", f"{tag}: {series['asset']} changed since it was recorded.")


def write_once(path: pathlib.Path, content: bytes) -> bool:
    """Write a record. An existing one is left as it is: `check` compares it."""
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return True


def record(config: Dict[str, Any], src: Sources, out: pathlib.Path) -> int:
    """Copy what a release or a run cannot be rebuilt from, once deleted."""
    added = 0
    wanted: List[Tuple[pathlib.Path, Dict[str, Any], str]] = []
    for series in config["series"]:
        for run in src.pages(f"actions/workflows/{series['workflow']}/runs", "workflow_runs"):
            if run["run_number"] < series["firstRun"] or run["status"] != "completed":
                continue
            kept = {k: run[k] for k in ("id", "run_number", "head_branch", "head_sha", "event", "created_at")}
            path = out / "runs" / series["workflow"] / f"{run['run_number']}.json"
            added += write_once(path, (json.dumps(kept, indent=2) + "\n").encode())
        for release in src.pages("releases"):
            tag = release["tag_name"]
            names = {a["name"] for a in release["assets"]}
            if release["draft"] or not tag.startswith(series["tagPrefix"]) or series["asset"] not in names:
                continue
            for name in series["records"]:
                for file in (name, f"{name}.bundle.json"):
                    path = out / "releases" / tag / file
                    if file in names and not path.exists():
                        wanted.append((path, release, file))
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for new in pool.map(lambda w: write_once(w[0], src.asset(w[1], w[2])), wanted):
            added += new
    return added


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("check", "record"))
    parser.add_argument("--records", type=pathlib.Path, help="a checkout of the release-records branch")
    parser.add_argument("--report", type=pathlib.Path, help="also write the check's report to this file")
    args = parser.parse_args()
    config = json.loads((HERE / "config.json").read_text())
    src = Sources(config["repository"])

    if args.command == "record":
        if not args.records:
            parser.error("record needs --records")
        print(f"{record(config, src, args.records)} files added")
        return 0
    report = Checker(config, src, dt.datetime.now(dt.timezone.utc), args.records).check()
    print(report.markdown())
    if args.report:
        args.report.write_text(report.markdown() + "\n")
    return report.exit_status()


if __name__ == "__main__":
    sys.exit(main())
