#!/usr/bin/env python3
"""The release log check finds each way a signed release can disappear.

Every case starts from a world where all is well, takes one thing away, and
expects the check to say so. The services are stubbed; the signing certificate
is a real one made by openssl with Fulcio's extensions.
"""

import base64
import copy
import datetime as dt
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "release-log"))
import release_log as rl  # noqa: E402

NOW = dt.datetime(2026, 12, 22, tzinfo=dt.timezone.utc)
OLD = "2026-12-01T00:00:00Z"
COMMIT, SOURCE = "a" * 40, "b" * 40
WORKFLOW = "release.yaml"
IDENTITY = f"https://github.com/o/r/.github/workflows/{WORKFLOW}@refs/heads/master"
CONFIG = {
    "repository": "o/r",
    "branch": "master",
    "releaseGraceHours": 24,
    "series": [
        {
            "name": "node image",
            "workflow": WORKFLOW,
            "signStep": "Sign",
            "tagPrefix": "v",
            "asset": "m.json",
            "records": ["m.json"],
            "firstRun": 5,
        }
    ],
    "sourceOf": {"merodVersion": "o/core"},
    "explained": {},
}


def certificate(identity: str = IDENTITY) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
            + ["-keyout", f"{d}/k", "-out", f"{d}/c", "-days", "1", "-subj", "/CN=t"]
            + ["-addext", f"subjectAltName=URI:{identity}"]
            + ["-addext", f"1.3.6.1.4.1.57264.1.13=ASN1:UTF8String:{COMMIT}"],
            check=True,
            capture_output=True,
        )
        return pathlib.Path(d, "c").read_bytes()


CERT, OTHER_CERT = certificate(), certificate("https://github.com/o/r/.github/workflows/other.yaml@refs/heads/master")


def b64(value) -> str:
    return base64.b64encode(value if isinstance(value, bytes) else json.dumps(value).encode()).decode()


def entry(body: bytes, cert: bytes = CERT) -> dict:
    spec = {
        "data": {"hash": {"value": hashlib.sha256(body).hexdigest()}},
        "signature": {"publicKey": {"content": b64(cert)}},
    }
    return {"body": b64({"spec": spec}), "logID": "log", "logIndex": 7}


class World:
    """The answers of GitHub and Rekor, by URL."""

    def __init__(self):
        self.runs = [self.run(5), self.run(6, "c" * 40)]
        self.steps = {5: "success", 6: "skipped"}
        self.releases = [self.release("v1.0.0")]
        self.workflow = "- name: Sign"
        self.file = b"measurements"
        self.entry = entry(self.file)
        self.bundle = {"rekorBundle": {"Payload": copy.deepcopy(self.entry)}}
        self.compare = "ahead"
        self.tag = SOURCE
        self.attempts = [1]
        self.builder = "https://github.com/o/core"
        self.down = ""

    @staticmethod
    def run(number, sha=COMMIT):
        return {
            "id": number, "run_number": number, "head_branch": "master", "head_sha": sha, "event": "push",
            "status": "completed", "created_at": OLD, "updated_at": OLD, "html_url": f"https://run/{number}",
        }  # fmt: skip

    @staticmethod
    def release(tag, assets=("m.json", "m.json.bundle.json")):
        files = [{"name": a, "browser_download_url": f"https://asset/{a}"} for a in assets]
        return {"tag_name": tag, "draft": False, "published_at": OLD, "assets": files}

    def fetch(self, url, data=None, headers=None):
        if self.down and self.down in url:
            raise rl.Unreachable(url)
        answer = self.answer(url)
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    def answer(self, url):
        if "/jobs?" in url:
            number = int(url.split("/runs/")[1].split("/")[0])
            steps = [{"name": "Sign", "conclusion": self.steps[number]}]
            return {"jobs": [{"run_attempt": a, "steps": steps} for a in self.attempts]}
        if f"/{WORKFLOW}/runs?" in url:
            return {"workflow_runs": self.runs}
        if "/releases?" in url:
            return self.releases
        if "raw.githubusercontent.com" in url and ".github/workflows" in url:
            return self.workflow.encode()
        if "build-inputs.lock.json" in url:
            return {"merod": {"sha256": {rl.MEROD_ARCHIVE: "d" * 64}}}
        if "/attestations/" in url:
            by = {"repository": self.builder, "path": ".github/workflows/release.yml", "ref": "refs/heads/master"}
            commits = [{"digest": {"gitCommit": SOURCE}}]
            build = {"externalParameters": {"workflow": by}, "resolvedDependencies": commits}
            payload = b64({"predicate": {"buildDefinition": build}})
            return {"attestations": [{"bundle": {"dsseEnvelope": {"payload": payload}}}]}
        if "versions.json" in url:
            return {"imageVersion": "1.0.0", "merodVersion": "9"}
        if "/compare/" in url:
            if self.compare is None:
                raise rl.NotFound(url)
            return {"status": self.compare}
        if "/git/ref/tags/" in url:
            if self.tag is None:
                raise rl.NotFound(url)
            return {"object": {"type": "commit", "sha": self.tag}}
        if url == "https://asset/m.json":
            return self.file
        if url == "https://asset/m.json.bundle.json":
            return self.bundle
        if "rekor" in url:
            if self.entry is None:
                raise rl.NotFound(url)
            return {"uuid": self.entry}
        raise AssertionError(url)


class ReleaseLogTest(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.config = copy.deepcopy(CONFIG)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.records = pathlib.Path(tmp.name)

    def sources(self):
        return rl.Sources("o/r", self.world.fetch)

    def check(self, records=None):
        return rl.Checker(self.config, self.sources(), NOW, records).check()

    def finds(self, text, records=None):
        report = self.check(records)
        self.assertEqual(report.exit_status(), 1, report)
        self.assertIn(text, "\n".join(report.failures))
        return report

    def test_all_well(self):
        report = self.check()
        self.assertEqual((report.exit_status(), report.passed), (0, ["v1.0.0"]), report)

    def test_deleted_release(self):
        self.world.releases = []
        self.finds("signed v1.0.0, which is not published")

    def test_draft_release_is_not_public(self):
        self.world.releases[0]["draft"] = True
        self.finds("signed v1.0.0, which is not published")

    def test_new_release_has_time_to_publish(self):
        self.world.releases = []
        self.world.runs[0]["updated_at"] = "2026-12-21T12:00:00Z"
        self.assertEqual(self.check().exit_status(), 0)

    def test_deleted_run_in_the_middle(self):
        self.world.runs.append(self.world.run(8))
        self.world.steps[8] = "skipped"
        self.finds("Run 7 of release.yaml was deleted")

    def test_deleted_first_run(self):
        del self.world.runs[0]
        self.finds("Run 5 of release.yaml was deleted")

    def test_renamed_signing_step(self):
        self.world.workflow = "- name: Something else"
        self.finds("whether it signed is not known")

    def test_deleted_commit(self):
        self.world.compare = None
        self.finds("gone from GitHub")

    def test_commit_off_the_branch(self):
        self.world.compare = "diverged"
        self.finds("not on master")

    def test_deleted_merod_tag(self):
        self.world.tag = None
        self.finds("whose tag is gone")

    def test_signed_twice(self):
        self.world.attempts = [1, 2]
        self.finds("v1.0.0 was signed 2 times")

    def test_merod_built_elsewhere(self):
        self.world.builder = "https://github.com/someone/else"
        self.finds("release workflow did not build")

    def test_merod_built_from_another_commit(self):
        self.world.tag = "e" * 40
        self.finds("release workflow did not build")

    def test_replaced_file(self):
        self.world.file = b"other measurements"
        self.finds("is not the file Rekor's entry 7 records")

    def test_rekor_entry_missing(self):
        self.world.entry = None
        self.finds("Rekor has no entry 7")

    def test_rekor_entry_differs(self):
        self.world.entry = entry(b"something else")
        self.finds("is not the one the release shows")

    def test_other_signer(self):
        self.world.entry = entry(self.world.file, OTHER_CERT)
        self.world.bundle = {"rekorBundle": {"Payload": self.world.entry}}
        self.finds("was signed by https://github.com/o/r/.github/workflows/other.yaml")

    def test_outage_is_not_a_finding(self):
        for service in ("rekor", "/releases?"):
            with self.subTest(service):
                self.world.down = service
                report = self.check()
                self.assertEqual((report.exit_status(), report.failures), (2, []), report)

    def test_explained_only_by_its_own_key(self):
        self.world.releases = []
        self.config["explained"] = {f"unpublished:{WORKFLOW}:6": "another run"}
        self.finds("signed v1.0.0")
        self.config["explained"] = {f"unpublished:{WORKFLOW}:5": "a public reason"}
        report = self.check()
        self.assertEqual(report.exit_status(), 0)
        self.assertIn("a public reason", report.explained[0])

    def test_records_outlive_a_deleted_release_and_an_expired_run(self):
        self.assertEqual(rl.record(self.config, self.sources(), self.records), 4)
        self.assertEqual(rl.record(self.config, self.sources(), self.records), 0)
        self.assertEqual(self.check(self.records).exit_status(), 0)
        del self.world.runs[0]  # GitHub forgets old runs: recorded, so not a finding
        self.assertEqual(self.check(self.records).exit_status(), 0)
        self.world.releases = []
        self.finds("v1.0.0 was published and recorded, and is gone", self.records)

    def test_deleted_newest_run_is_found_from_the_records(self):
        self.world.runs.append(self.world.run(7))
        self.world.steps[7] = "skipped"
        rl.record(self.config, self.sources(), self.records)
        (self.records / "runs" / WORKFLOW / "6.json").unlink()
        self.world.runs = self.world.runs[:1]
        self.finds("Run 6 of release.yaml was deleted", self.records)

    def test_a_record_is_never_changed(self):
        rl.record(self.config, self.sources(), self.records)
        self.world.file = b"other"
        self.world.entry = entry(b"other")
        self.world.bundle = {"rekorBundle": {"Payload": self.world.entry}}
        rl.record(self.config, self.sources(), self.records)
        self.finds("changed since it was recorded", self.records)


if __name__ == "__main__":
    unittest.main()
