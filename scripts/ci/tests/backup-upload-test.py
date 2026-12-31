#!/usr/bin/env python3
"""Tests of the node's backup uploader
(mero-tee/ansible/roles/merotee/files/calimero-backup-upload.py) against a
stand-in for mdma and the bucket over real HTTP: only finished, regular files
leave; a file counts as uploaded only when mdma confirms the object; and a
crash or an outage at any point neither loses nor repeats one.

  python3 scripts/ci/tests/backup-upload-test.py
"""

import base64
import contextlib
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROLE = Path(__file__).resolve().parents[3] / "mero-tee/ansible/roles/merotee"
spec = importlib.util.spec_from_file_location("backup_upload", ROLE / "files/calimero-backup-upload.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.log = lambda _: None

REFRESH = m.REFRESH_SECONDS
BUCKET_DAYS, RESTORABLE_DAYS = 45, 35
EXAMPLE = Path(__file__).parent / "fixtures/backup-upload-state.json"  # core's tests hold a copy


class Cloud:
    """mdma and the bucket. `fail` maps a step to the status it answers instead."""

    def __init__(self):
        self.objects, self.puts, self.reports, self.links = {}, 0, [], 0
        self.fail, self.told, self.link_host, self.bucket = {}, {}, m.BUCKET_HOST, "bucket"
        self.never = {}  # {object: the status every report of it gets}
        self.last_issued = 0
        self.renewed, self.gone = [], set()  # objects, one list for each request; those the bucket lost
        self.refused = set()  # objects the bucket does not keep for longer
        self.old = False  # mdma from before it had state backups kept for longer
        self.kept = {}  # {object: until when}
        self.link = None  # answered to a request for a link, instead of one
        cloud = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, body=b"", headers=()):
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                step = self.path.rsplit("/", 1)[1]
                if step in cloud.fail:
                    return self.answer(cloud.fail[step], b"{}")
                cloud.check_signature(self.headers, body)
                said = json.loads(body)
                if said["action"] != {"uploads": "upload"}.get(step, step):
                    return self.answer(422, b"{}")
                if step == "uploads":
                    cloud.links += 1
                    if cloud.link is not None:
                        return self.answer(200, json.dumps(cloud.link).encode())
                    folder = "parts/" if said.get("parts") else ""
                    name = f"{folder}day{cloud.links}/{said['sha256']}.tar"
                    url = f"https://{cloud.link_host}/bucket/{name}?signed=1"
                    return self.answer(200, json.dumps({"object": name, "url": url}).encode())
                if step == "renew":
                    if not 1 <= len(said["objects"]) <= 16:
                        return self.answer(422, b"{}")
                    cloud.renewed.append(said["objects"])
                    gone = [name for name in said["objects"] if name in cloud.gone or cloud.old and not name.startswith("parts/")]
                    failed = [name for name in said["objects"] if name in cloud.refused]
                    kept = set(said["objects"]) - set(gone) - set(failed)
                    cloud.kept |= dict.fromkeys(kept, time.time() + BUCKET_DAYS * 86400)
                    return self.answer(200, json.dumps({"gone": gone, "failed": failed}).encode())
                claim = said["uploaded"]
                if claim and claim["object"] in cloud.never:
                    return self.answer(cloud.never[claim["object"]], b"{}")
                # As mdma does: a report no newer than the last one is a replay.
                if said["issuedAt"] <= cloud.last_issued or abs(said["issuedAt"] - time.time() * 1000) > 300_000:
                    return self.answer(409, b"{}")
                cloud.last_issued = said["issuedAt"]
                cloud.reports.append(said)
                held = claim and cloud.objects.get(claim["object"])
                confirmed = bool(held) and len(held) == claim["size"]
                return self.answer(200, json.dumps({"confirmed": confirmed, "bucket": cloud.bucket}).encode())

            def do_PUT(self):
                cloud.puts += 1
                size = int(self.headers["Content-Length"])
                if "put" in cloud.fail:
                    self.rfile.read(size)
                    return self.answer(cloud.fail["put"])
                body = self.rfile.read(size)
                if len(body) < size:
                    return None
                name = self.path.split("?")[0].removeprefix("/bucket/")
                md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
                assert self.headers["Content-MD5"] == md5
                assert self.headers["x-goog-if-generation-match"] == "0"
                assert self.headers["x-goog-content-length-range"] == f"{size},{size}"
                if name in cloud.objects:
                    return self.answer(412)
                cloud.objects[name], cloud.kept[name] = body, time.time() + BUCKET_DAYS * 86400
                if "after-put" in cloud.fail:
                    self.close_connection = True
                    return None
                told = {"md5": md5, "size": size, **cloud.told}
                headers = {
                    "x-goog-hash": f"crc32c=AAAAAA==,md5={told['md5']}",
                    "x-goog-stored-content-length": str(told["size"]),
                }
                return self.answer(200, headers=headers.items())

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def check_signature(self, headers, body):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "key").write_bytes(base64.b64decode(headers["X-Node-Key"]))
            Path(folder, "sig").write_bytes(base64.b64decode(headers["X-Node-Signature"]))
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", f"{folder}/key", "-keyform", "DER", "-signature", f"{folder}/sig"],
                input=b" " * 64 + b"calimero.node-backup.v1\n" + body, check=True, stdout=subprocess.DEVNULL,
            )

    def holding(self, path):
        """The objects `path` is in."""
        return [name for name, body in self.objects.items() if path in tarfile.open(fileobj=io.BytesIO(body)).getnames()]

    def members(self):
        """Every (path, content) in the bucket, one entry per object it is in."""
        out = []
        for body in self.objects.values():
            with tarfile.open(fileobj=io.BytesIO(body)) as tar:
                out += [(e.name, tar.extractfile(e).read()) for e in tar.getmembers()]
        return sorted(out)


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(os.path.realpath(folder.name))
        self.root = self.home / "backup"
        self.root.mkdir()
        self.key = self.home / "key.pem"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key)], check=True
        )
        self.cloud = Cloud()
        self.addCleanup(self.cloud.server.server_close)
        self.addCleanup(self.cloud.server.shutdown)
        port = self.cloud.server.server_port
        # The helper speaks HTTPS only; here every host is the stand-in, without TLS.
        patch = mock.patch.object(
            http.client, "HTTPSConnection",
            lambda _host, _port, timeout: http.client.HTTPConnection("127.0.0.1", port, timeout=timeout),
        )
        patch.start()
        self.addCleanup(patch.stop)
        # No test can set a change time: here a file of any `age` got its name at that age too.
        self.named = mock.patch.object(m, "written", lambda info: int(info.st_mtime))
        self.named.start()
        self.addCleanup(self.named.stop)
        # However full the disk is that the tests run on.
        self.reserve = mock.patch.object(m, "DATA_FREE_PERCENT", 0)
        self.reserve.start()
        self.addCleanup(self.reserve.stop)

    def put(self, path, content=b"sealed", age=60):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
        os.utime(file, (time.time() - age, time.time() - age))
        return file

    def uploader(self, url="https://mdma.example.test"):
        return m.Uploader(str(self.root), str(self.home / "state.json"), m.Mdma(url, str(self.key)))

    def run_pass(self, up=None):
        return (up or self.uploader()).run_pass()

    def paths(self):
        return [p for p, _ in self.cloud.members()]


class WhatLeaves(Case):
    def test_many_files_go_into_one_object_and_are_not_sent_again(self):
        long_name = "app/" + "x" * 150
        for path in ("app/a.snap", "app/a.snap.manifest", "cluster-key/1.0", long_name):
            self.put(path, path.encode())
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.run_pass())  # a restart, from the saved state
        self.assertEqual(self.cloud.puts, 1)
        want = sorted((p, p.encode()) for p in ("app/a.snap", "app/a.snap.manifest", "cluster-key/1.0", long_name))
        self.assertEqual(self.cloud.members(), want)

    def test_unfinished_hidden_and_planted_entries_stay(self):
        self.put("ok")
        self.put("half.tmp")
        self.put(".hidden")
        self.put(".dir/file")
        self.put(".restore/app/00000000000000000001.5.s.snap")  # a founding's old files, uploaded before
        self.put("fresh", age=0)
        secret = self.home / "secret"
        secret.write_bytes(b"plain")
        os.utime(secret, (1, 1))
        (self.root / "link").symlink_to(secret)
        (self.root / "dirlink").symlink_to(self.home)
        os.mkfifo(self.root / "fifo")
        for name in ("link", "dirlink", "fifo"):
            os.utime(self.root / name, (1, 1), follow_symlinks=False)
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.paths(), ["ok"])

    def test_a_file_written_during_the_scan_is_not_finished_yet(self):
        self.put("app/1.snap", age=1.1)
        self.put("app/1.snap.manifest", age=0)
        self.put("clock-was-wrong", age=-3600)
        found = m.scan(self.root, time.time() - 1, set())
        self.assertEqual([path for path, *_ in found], ["clock-was-wrong"])

    def test_a_file_mdma_gives_no_link_for_is_an_error_and_holds_up_nothing(self):
        self.put("big", b"x" * 11, age=900)
        self.put("1.snap", b"x" * 6, age=800)
        self.put("1.snap.manifest", b"x" * 5, age=800)
        self.put("2.snap", b"x" * 6, age=700)
        self.put("2.snap.manifest", b"x" * 4, age=700)
        self.put("small")
        up = self.uploader()
        with mock.patch.object(m, "MAX_BYTES", 10):
            for _ in range(2):
                self.assertEqual(self.run_pass(up), "file-too-large")
        self.assertEqual(self.paths(), ["2.snap", "2.snap.manifest", "small"])
        self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 900, delta=5)

    def test_mdmas_limit_holds_the_largest_tar(self):
        name = "x" * m.MAX_PATH
        size = m.MAX_BYTES // 2
        header = tarfile.TarInfo(name)
        header.size = size
        tar = 2 * (len(header.tobuf(tarfile.PAX_FORMAT)) + size + tarfile.BLOCKSIZE) + 2 * tarfile.BLOCKSIZE
        self.assertLessEqual(tar, 300 * 2**30)

    def test_a_file_swapped_for_a_link_after_the_scan_is_not_followed(self):
        secret = self.home / "secret"
        secret.write_bytes(b"sealed")
        self.put("app/a")
        info = os.stat(self.root / "app/a")
        os.utime(secret, ns=(info.st_mtime_ns, info.st_mtime_ns))
        batch = {"app/a": [info.st_size, info.st_mtime_ns]}
        (self.root / "app/a").unlink()
        (self.root / "app/a").symlink_to(secret)
        with self.assertRaises(m.FileChanged):
            list(m.tar_stream(str(self.root), batch))
        (self.root / "app/a").unlink()
        (self.root / "app").rmdir()
        secret.rename(self.home / "a")
        (self.root / "app").symlink_to(self.home)
        with self.assertRaises(m.FileChanged):
            list(m.tar_stream(str(self.root), batch))

    def test_files_over_the_batch_size_are_split_and_a_larger_one_goes_alone(self):
        with mock.patch.object(m, "BATCH_BYTES", 10):
            for name, size, age in (("a", 6, 90), ("b", 6, 80), ("c", 30, 70), ("d", 1, 60)):
                self.put(name, b"x" * size, age=age)
            self.assertIsNone(self.run_pass())
        self.assertEqual(self.cloud.puts, 4)
        self.assertEqual(self.paths(), ["a", "b", "c", "d"])

    def test_a_changed_file_is_sent_again(self):
        self.put("a", b"one")
        self.run_pass()
        self.put("a", b"two!", age=30)
        self.run_pass()
        self.assertEqual(self.cloud.members(), [("a", b"one"), ("a", b"two!")])

    def test_everything_still_there_is_sent_again_in_time(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.state.done["a"][2] -= REFRESH - 100
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 1)
        up.state.done["a"][2] -= 200
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 2)

    def test_a_clock_that_went_back_does_not_stop_the_repeated_copy(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.state.done["a"][2] += 10 * REFRESH
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 2)

    def test_a_file_that_changes_while_read_does_not_hold_up_the_rest(self):
        self.put("a", b"12345")
        self.put("b")
        up, scan = self.uploader(), m.scan

        def stale(*args):
            for path, seen, *rest in scan(*args):
                yield path, [4, 1] if path == "a" else seen, *rest

        with mock.patch.object(m, "scan", stale):
            self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual(self.paths(), ["b"])
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a", "b"])

    def test_a_clock_that_went_back_during_an_upload_lists_no_time_to_come(self):
        self.put("a")
        up, real = self.uploader(), m.Mdma.report

        def report(mdma, *said):
            up.inflight["at"] = ahead.pop() if ahead else up.inflight["at"]
            return real(mdma, *said)

        ahead = [int(time.time()) + 3600]
        with mock.patch.object(m.Mdma, "report", report):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual((ahead, self.cloud.puts), ([], 1))
        self.assertAlmostEqual(up.state.done["a"][2], time.time(), delta=5)

    def test_an_uploaded_file_core_removed_is_no_error(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        (self.root / "a").unlink()
        self.assertIsNone(self.run_pass(up))

    def test_a_file_core_removed_during_its_repeated_copy_is_no_error(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.state.done["a"][2] -= REFRESH
        self.cloud.fail["put"] = 503
        self.assertEqual(self.run_pass(up), "bucket-refused")
        self.assertEqual(list(up.inflight["files"]), ["a"])
        self.cloud.fail.clear()
        (self.root / "a").unlink()
        self.assertIsNone(self.run_pass(up))

    def test_a_snapshot_goes_only_with_its_manifest(self):
        self.put("app/1.snap", age=600)
        self.put("app/2")
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["app/2"])
        self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 600, delta=5)
        self.put("app/1.snap.manifest", age=0)  # may still be written
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["app/2"])
        self.put("app/1.snap.manifest")
        with mock.patch.object(m, "BATCH_BYTES", 1):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 2)
        self.assertEqual(self.paths(), ["app/1.snap", "app/1.snap.manifest", "app/2"])

    def test_a_file_stays_restorable_after_its_last_upload(self):
        # merod goes by an entry of `done` as long as REFRESH_SECONDS, and by `parts.at` for 7 days.
        spare = (BUCKET_DAYS - RESTORABLE_DAYS) * 86400
        self.assertLess(m.REFRESH_SECONDS, spare)
        self.assertLessEqual(7 * 86400 + m.LATE_SECONDS + 12 * 3600, spare)

    def test_the_changes_of_each_minute_go_once_when_they_are_finished(self):
        up = self.uploader()
        self.put("pieces/.29448000.1.9f2c.pack.tmp")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 0)
        self.put("pieces/29448000.1.9f2c.pack", b"one")
        self.assertIsNone(self.run_pass(up))
        self.put("pieces/29448001.1.03ab.pack", b"two")
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.run_pass())
        names = ["pieces/29448000.1.9f2c.pack", "pieces/29448001.1.03ab.pack"]
        self.assertEqual((self.cloud.puts, self.paths()), (2, names))
        done = json.loads((self.home / "state.json").read_text())["done"]
        self.assertEqual(sorted(done), names)

    def test_a_full_copy_waits_for_its_manifest_but_not_for_its_proof(self):
        copy = "app/00000000000000004211.7.9f2c03ab.snap"
        self.put(copy)
        for up in (self.uploader(), self.uploader()):  # also after a restart
            self.assertIsNone(self.run_pass(up))
            self.assertEqual(self.cloud.puts, 0)
            self.assertEqual(json.loads((self.home / "state.json").read_text())["done"], {})
        self.put(f"{copy}.manifest")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), [copy, f"{copy}.manifest"])
        self.put(f"{copy}.proof")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), [copy, f"{copy}.manifest", f"{copy}.proof"])
        self.assertEqual((self.cloud.puts, sorted(up.state.done)), (2, self.paths()))

    def test_a_full_copy_replaced_after_a_week_is_sent_only_once(self):
        up = self.uploader()
        self.put("app/1.7.a.snap")
        self.put("app/1.7.a.snap.manifest")
        self.assertIsNone(self.run_pass(up))
        for entry in up.state.done.values():
            entry[2] -= 8 * 86400
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 1)

    def test_a_snapshot_waits_when_its_manifest_cannot_be_read(self):
        self.put("app/1.snap")
        self.put("app/1.snap.manifest").chmod(0)
        self.assertEqual(self.run_pass(), "file-changed")
        self.assertEqual(self.cloud.puts, 0)

    def test_a_manifest_waits_for_its_snapshot_and_both_go_as_one(self):
        self.put("app/1.snap.manifest", b"first", age=600)
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 0)
        self.assertIsNone(self.cloud.reports[-1]["pendingSince"])  # no backup yet
        self.put("app/1.snap.manifest", b"again")
        self.put("app/1.snap", age=0)  # may still be written
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 0)
        self.put("app/1.snap")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 1)
        self.assertEqual(self.cloud.members(), [("app/1.snap", b"sealed"), ("app/1.snap.manifest", b"again")])
        self.put("app/1.snap.manifest", b"changed")
        self.assertIsNone(self.run_pass(up))
        self.assertIn(("app/1.snap.manifest", b"changed"), self.cloud.members())

    def test_a_manifest_left_behind_is_not_lost_a_second_time(self):
        self.put("app/1.snap")
        self.put("app/1.snap.manifest")
        self.cloud.fail["uploads"] = 503
        up = self.uploader()
        self.run_pass(up)
        (self.root / "app/1.snap").unlink()
        self.assertEqual(self.run_pass(up), "file-lost")
        up.lost_at = None
        (self.root / "app/1.snap.manifest").unlink()
        self.assertIsNone(self.run_pass(up))

    def test_a_manifest_left_behind_stays_uploaded(self):
        self.put("app/1.snap")
        self.put("app/1.snap.manifest")
        up = self.uploader()
        self.run_pass(up)
        (self.root / "app/1.snap").unlink()
        later = time.time() + REFRESH
        with mock.patch.object(m.time, "time", lambda: later), mock.patch.object(m.time, "time_ns", lambda: int(later * 10**9)):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 2)
        self.assertEqual(list(up.state.done), ["app/1.snap.manifest"])

    def test_a_file_that_ends_early_is_refused(self):
        file = self.put("a", b"12345")
        info = file.stat()

        class Short(io.BytesIO):
            def fileno(self):
                return fd

        fd = os.open(file, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with mock.patch.object(m, "open_under", lambda *_: Short(b"123")), self.assertRaises(m.FileChanged):
            list(m.tar_stream(str(self.root), {"a": [5, info.st_mtime_ns]}))


class WhenThingsFail(Case):
    def down_then_up(self, step, status, error):
        self.put("a", age=600)
        self.cloud.fail[step] = status
        up = self.uploader()
        self.assertEqual(self.run_pass(up), error)
        self.assertEqual(up.state.done, {})
        self.cloud.fail.clear()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a"])

    def test_mdma_refusing_a_link(self):
        self.down_then_up("uploads", 401, "mdma-refused")

    def test_the_bucket_refusing(self):
        self.down_then_up("put", 503, "bucket-refused")

    def test_a_report_that_fails_after_the_upload_is_settled_without_a_second_upload(self):
        self.down_then_up("report", 503, "mdma-refused")
        self.assertEqual(self.cloud.puts, 1)

    def test_an_upload_whose_answer_was_lost_is_not_repeated(self):
        self.down_then_up("after-put", 0, "bucket-unreachable")
        self.assertEqual(self.cloud.puts, 1)

    def test_nothing_listening_is_an_error_not_a_crash(self):
        self.put("a")
        up = self.uploader()
        with mock.patch.object(
            http.client, "HTTPSConnection", lambda *_a, **_k: http.client.HTTPConnection("127.0.0.1", 1)
        ):
            self.assertEqual(self.run_pass(up), "mdma-unreachable")

    def test_the_error_and_the_age_are_reported(self):
        self.put("a", age=600)
        self.cloud.fail["put"] = 403
        self.run_pass()
        said = self.cloud.reports[-1]
        self.assertEqual((said["error"], said["uploaded"]), ("bucket-refused", None))
        self.assertAlmostEqual(said["pendingSince"], time.time() - 600, delta=5)

    def test_silence_never_stands_for_nothing_to_do(self):
        self.assertIsNone(self.run_pass())
        said = self.cloud.reports[-1]
        self.assertEqual((said["pendingSince"], said["error"], said["uploaded"]), (None, None, None))

    def test_after_an_upload_nothing_is_reported_as_waiting(self):
        self.put("a", age=600)
        self.run_pass()
        self.assertEqual([r["pendingSince"] for r in self.cloud.reports], [None])

    def test_the_free_space_of_the_backup_disk_is_reported(self):
        disk = {"f_blocks": 1000, "f_bavail": 375, "f_files": 100, "f_favail": 40}
        for changes, percent in (({}, 37), ({"f_favail": 3}, 3), ({"f_bavail": 0}, 0), ({"f_files": 0, "f_favail": 0}, 37)):
            now = mock.Mock(**disk | changes)
            with mock.patch.object(m.os, "statvfs", lambda _path, now=now: now):
                self.run_pass()
            self.assertEqual(self.cloud.reports[-1]["diskFreePercent"], percent)
        with mock.patch.object(m.os, "statvfs", side_effect=OSError):
            self.run_pass()
        self.assertEqual(self.cloud.reports[-1]["diskFreePercent"], 0)

    def test_a_bucket_that_stored_something_else_is_not_believed(self):
        self.put("a")
        for told in ({"md5": "AAAA"}, {"size": 1}):
            self.cloud.told = told
            up = self.uploader()
            self.assertEqual(self.run_pass(up), "bucket-mismatch")
            self.assertEqual(up.state.done, {})
            (self.home / "state.json").unlink()

    def test_mdma_not_seeing_the_object_leaves_the_file_waiting(self):
        self.put("a")
        up = self.uploader()
        up.mdma.report = lambda *_a, **_k: (False, "bucket")
        self.assertEqual(self.run_pass(up), "not-confirmed")
        self.assertEqual((up.state.done, up.inflight), ({}, None))

    def test_a_link_to_another_host_is_not_used(self):
        self.put("a")
        self.cloud.link_host = "storage.googleapis.com.example.test"
        self.assertEqual(self.run_pass(), "bad-url")
        self.assertEqual(self.cloud.puts, 0)

    def test_plain_http_is_never_spoken(self):
        with self.assertRaisesRegex(m.Failed, "bad-url"):
            m.request("GET", "http://mdma.example.test/", {}, None, "x")

    def test_a_missing_directory_is_an_error(self):
        up = self.uploader()
        self.root.rmdir()
        self.assertEqual(self.run_pass(up), "backup-dir-unreadable")

    def test_a_state_that_cannot_be_kept_stops_before_the_upload(self):
        self.put("a")
        up = self.uploader()
        up.state_file = str(self.home / "missing/state.json")
        self.assertEqual(self.run_pass(up), "state-unwritable")
        self.assertEqual(self.cloud.puts, 0)

    def test_an_unreadable_state_starts_over(self):
        self.put("a")
        (self.home / "state.json").write_text("{half")
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.paths(), ["a"])


    def test_an_upload_mdma_will_never_confirm_is_forgotten(self):
        for status in (403, 422):
            with self.subTest(status):
                self.put(f"a{status}")
                self.cloud.fail["report"] = 503
                up = self.uploader()
                self.assertEqual(self.run_pass(up), "mdma-refused")
                self.cloud.fail.clear()
                self.cloud.never[up.inflight["object"]] = status
                self.put(f"b{status}")
                self.assertIsNone(self.run_pass(up))
                self.assertEqual(up.state.waiting, [])

    def test_a_malformed_link_is_an_error_not_a_crash(self):
        self.put("a")
        good = f"https://{m.BUCKET_HOST}/bucket/x"
        for link in (
            {"object": "x", "url": 5}, {"object": "x", "url": "https://[bad"}, {"object": "x"}, [], 5,
            {"object": "x", "url": good + "\u00e9"}, {"object": "x", "url": good + " y\r\nHost: z"},
        ):
            with self.subTest(link):
                self.cloud.link = link
                self.assertIn(self.run_pass(), ("mdma-refused", "bad-url", "bucket-unreachable"))
        self.assertEqual(self.cloud.puts, 0)

    def test_a_link_whose_object_is_no_name_is_refused(self):
        self.put("app/segments/0")
        for name in (["x"], {"x": 1}, 5, True, None, "", "x" * 513, "\ud800"):
            with self.subTest(name):
                self.cloud.link = {"object": name, "url": f"https://{m.BUCKET_HOST}/bucket/x"}
                for file in self.home.glob("*.*[!m]"):  # each from the start; the key stays
                    file.unlink()
                self.assertEqual(self.run_pass(), "mdma-refused")
        self.assertEqual(self.cloud.puts, 0)
        self.cloud.link = {"object": "x" * 512, "url": f"https://{m.BUCKET_HOST}/bucket/{'x' * 512}"}
        self.assertIsNone(self.run_pass())

    def test_an_answer_without_the_bucket_is_refused(self):
        self.put("a")
        self.cloud.bucket = None
        self.assertEqual(self.run_pass(), "mdma-refused")

    def test_over_its_limit_a_node_waits_and_then_sends_the_rest(self):
        for n in range(6):
            self.put(f"file{n}", b"12345", age=100 - n)
        up, link, given = self.uploader(), m.Mdma.upload_link, []

        def limited(mdma, *wanted):
            if len(given) == 2:
                raise m.Refused(429)
            given.append(1)
            return link(mdma, *wanted)

        days = 0
        with mock.patch.object(m, "BATCH_BYTES", 5), mock.patch.object(m.Mdma, "upload_link", limited):
            while (error := self.run_pass(up)) is not None:
                self.assertEqual((error, self.cloud.reports[-1]["error"]), ("over-limit", "over-limit"))
                given.clear()
                days += 1
                self.assertLess(days, 9)
        self.assertEqual((days, self.paths()), (2, [f"file{n}" for n in range(6)]))

    def test_a_large_file_over_what_is_left_of_the_day_waits_a_day_and_holds_up_nothing(self):
        real, noon = time.time, time.time() // 86400 * 86400 + 43200
        days, asked, link, up = 0, [], m.Mdma.upload_link, self.uploader()

        def put(path, size, age):
            os.utime(self.put(path, b"x" * size), (noon - age, noon - age))

        def limited(mdma, sha256, md5, size, parts):
            asked.append(size)
            self.assertLess(len(asked), 9)
            if days == 0 and size > 2048:
                raise m.Refused(429)
            return link(mdma, sha256, md5, size, parts)

        def clock():
            return noon + days * 86400 + real() - began

        def run_pass():
            asked.clear()
            return self.run_pass(up), len(asked)

        put("large", 2000, 900)
        put("1.snap", 600, 800)
        put("1.snap.manifest", 600, 800)
        put("small", 5, 100)
        began = real()
        with mock.patch.object(m, "BATCH_BYTES", 1000), mock.patch.object(m.Mdma, "upload_link", limited), \
                mock.patch.object(m.time, "time", clock), \
                mock.patch.object(m.time, "time_ns", lambda: int(clock() * 10**9)):
            self.assertEqual(run_pass(), ("over-limit", 3))
            self.assertEqual(self.paths(), ["small"])
            for _ in range(2):  # not read again that day, and still an error with its age
                self.assertEqual(run_pass(), ("over-limit", 0))
                last = self.cloud.reports[-1]
                self.assertEqual((last["error"], last["pendingSince"]), ("over-limit", noon - 900))
            put("large", 2001, 700)  # another file by that name
            self.assertEqual(run_pass(), ("over-limit", 1))
            days = 1
            self.assertEqual(run_pass(), (None, 2))
            self.assertEqual(up.state.refused, {})
        self.assertEqual(self.paths(), ["1.snap", "1.snap.manifest", "large", "small"])

    def test_a_large_file_mdma_refuses_for_another_reason_ends_the_pass(self):
        self.put("large", b"x" * 11, age=900)
        self.put("small", b"12345", age=100)
        up = self.uploader()
        with mock.patch.object(m, "BATCH_BYTES", 10):
            self.cloud.fail["uploads"] = 503
            self.assertEqual(self.run_pass(up), "mdma-refused")
            self.cloud.fail = {"report": 429}
            self.assertEqual(self.run_pass(up), "over-limit")
            self.assertEqual((self.cloud.puts, self.paths()), (1, ["large"]))  # sent, and to be settled
            self.cloud.fail.clear()
            self.assertIsNone(self.run_pass(up))
        self.assertEqual((self.cloud.puts, self.paths()), (2, ["large", "small"]))

    def test_a_long_upload_is_reported_while_it_runs(self):
        self.put("a", b"x" * 3 * m.CHUNK)
        clock = [0.0]

        def sleep(seconds):
            clock[0] += max(seconds, 0) + 200

        with mock.patch.object(m.time, "monotonic", lambda: clock[0]), mock.patch.object(m.time, "sleep", sleep):
            self.assertIsNone(self.run_pass())
        early = [r for r in self.cloud.reports if r["uploaded"] is None]
        self.assertEqual({r["error"] for r in early}, {None})
        self.assertGreaterEqual(len(early), 2)
        self.assertTrue(all(r["pendingSince"] for r in early))
        self.assertEqual(self.cloud.puts, 1)

    def test_a_report_that_fails_during_an_upload_does_not_stop_it(self):
        self.put("a")
        with mock.patch.object(m, "REPORT_SECONDS", -1):
            up, report = self.uploader(), m.Mdma.report

            def failing(mdma, *said):
                if len(said) < 4 or said[3] is None:
                    raise m.Failed("mdma-unreachable")
                return report(mdma, *said)

            with mock.patch.object(m.Mdma, "report", failing):
                self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a"])

    def test_the_disk_is_read_no_faster_than_allowed(self):
        slept = []
        with mock.patch.object(m.time, "sleep", slept.append), mock.patch.object(m.time, "monotonic", lambda: 0):
            list(self.uploader().paced([b"x" * m.BYTES_PER_SECOND, b"x" * m.BYTES_PER_SECOND]))
        self.assertEqual(slept, [1, 2])


class WhatMdmaIsTold(Case):
    """An error or a waiting file must stay visible: mdma alerts once either has lasted 15 minutes."""

    def test_a_file_that_can_never_be_read_stays_an_error_on_a_busy_node(self):
        self.put("idle", age=600).chmod(0)
        up = self.uploader()
        self.assertEqual(self.run_pass(up), "file-changed")
        for n in range(3):
            self.cloud.reports.clear()
            self.put(f"busy{n}", age=5000)  # uploaded before the bad one is read again
            with mock.patch.object(m, "BATCH_BYTES", 1), mock.patch.object(m, "REPORT_SECONDS", -1):
                self.assertEqual(self.run_pass(up), "file-changed")
            self.assertGreaterEqual(len(self.cloud.reports), 2)
            self.assertEqual({r["error"] for r in self.cloud.reports}, {"file-changed"})
            self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 600, delta=5)
        (self.root / "idle").chmod(0o600)
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.cloud.reports[-1]["error"])

    def test_a_waiting_file_that_disappears_is_an_error_for_a_while(self):
        self.put("a")
        self.cloud.fail["uploads"] = 503
        up = self.uploader()
        self.run_pass(up)
        (self.root / "a").unlink()
        self.cloud.fail.clear()
        for _ in range(2):
            self.assertEqual(self.run_pass(up), "file-lost")
            self.assertEqual(self.cloud.reports[-1]["error"], "file-lost")
        up.lost_at -= m.LOST_SECONDS
        self.assertIsNone(self.run_pass(up))

    def test_a_file_that_disappears_with_its_upload_unconfirmed_is_an_error(self):
        self.put("a")
        self.cloud.fail["after-put"] = 0
        up = self.uploader()
        self.assertEqual(self.run_pass(up), "bucket-unreachable")
        (self.root / "a").unlink()
        self.cloud.fail.clear()
        held = dict(self.cloud.objects)
        self.cloud.objects.clear()
        self.assertEqual(self.run_pass(up), "file-lost")
        # The same, but the object did arrive.
        self.put("b")
        up = self.uploader()
        self.cloud.fail["after-put"] = 0
        self.run_pass(up)
        (self.root / "b").unlink()
        self.cloud.fail.clear()
        self.assertIsNone(self.run_pass(up))
        self.assertTrue(held)

    def test_one_damaged_entry_does_not_stop_the_rest(self):
        for path in ("good", "bad", "broken/file", "fine/file"):
            self.put(path)
        real_stat, real_open = os.stat, os.open

        def stat(path, *args, **kwargs):
            if path == "bad":
                raise OSError(5, "Input/output error")
            return real_stat(path, *args, **kwargs)

        def open_(path, *args, **kwargs):
            if path == "broken":
                raise OSError(117, "Structure needs cleaning")
            return real_open(path, *args, **kwargs)

        up = self.uploader()
        with mock.patch.object(m.os, "stat", stat), mock.patch.object(m.os, "open", open_):
            self.assertEqual(self.run_pass(up), "file-unreadable")
            self.assertEqual(self.run_pass(up), "file-unreadable")
        self.assertEqual(self.paths(), ["fine/file", "good"])
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["bad", "broken/file", "fine/file", "good"])

    def test_a_file_merod_cannot_be_told_of_is_an_error_and_is_not_uploaded(self):
        longest = f"{'a' * 22}/{'9' * 155}.snap.manifest"  # by merod's own limits
        self.put(longest)
        self.put(longest.removesuffix(".manifest"))
        self.put("d" * 100 + "/" + "x" * (m.MAX_PATH - 103))
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(up.state.done), 3)
        for path in ("d" * 100 + "/" + "x" * (m.MAX_PATH - 102), "\x01" * 40, "e" * 238 + "/file"):
            file = self.put(path)
            self.assertEqual(self.run_pass(up), "file-unreadable")
            file.unlink()
        (self.root / ("\x01" * 40)).mkdir()
        self.assertEqual(self.run_pass(up), "file-unreadable")
        (self.root / ("\x01" * 40)).rmdir()
        snapshot = "s" * (m.MAX_PATH - 12) + ".snap"
        for path in (snapshot, snapshot + ".manifest"):
            self.put(path)
        self.assertEqual(self.run_pass(up), "file-unreadable")
        for path in (snapshot, snapshot + ".manifest"):
            (self.root / path).unlink()
        old = self.put("old")
        os.utime(old, ns=(-1, -1))
        self.assertEqual(self.run_pass(up), "file-unreadable")
        old.unlink()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(self.paths()), 3)

    @unittest.skipUnless(sys.platform == "linux", "only Linux allows these names")
    def test_a_name_that_is_no_utf8_is_an_error_and_never_listed(self):
        self.put("good")
        for path in (b"bad\xff", b"dir\xff/file"):
            self.put(os.fsdecode(path))
        up = self.uploader()
        self.assertEqual(self.run_pass(up), "file-unreadable")
        self.assertEqual((self.paths(), list(up.state.done)), (["good"], ["good"]))

    def test_the_largest_time_merod_can_read_is_the_last_one_listed(self):
        """Not with a file: most disks keep no time that late."""
        info = mock.Mock(st_mode=0o100600, st_size=1, st_mtime=0, st_mtime_ns=2**63 - 1)
        self.assertEqual(m.finished(info, 10**11), [1, 2**63 - 1])
        self.assertTrue(m.listable("a", [1, 2**63 - 1]))
        self.assertFalse(m.listable("a", [1, 2**63]))

    def test_more_folders_than_are_kept_are_an_error(self):
        for n in range(4):
            self.put(f"app{n}/file")
        up = self.uploader()
        with mock.patch.object(m, "MAX_FOLDERS", 3):
            self.assertEqual(self.run_pass(up), "file-unreadable")
        self.assertEqual(len(self.paths()), 3)
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(self.paths()), 4)

    def test_a_file_in_a_folder_that_cannot_be_read_now_is_not_lost(self):
        self.put("app/a")
        self.cloud.fail["uploads"] = 503
        up, real_open, real_lstat = self.uploader(), os.open, os.lstat
        self.run_pass(up)
        self.cloud.fail.clear()

        def open_(path, *args, **kwargs):
            if path == "app":
                raise OSError(5, "Input/output error")
            return real_open(path, *args, **kwargs)

        def lstat(path, *args, **kwargs):
            if str(path).endswith("app/a"):
                raise OSError(5, "Input/output error")
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(m.os, "open", open_), mock.patch.object(m.os, "lstat", lstat):
            for _ in range(2):
                self.assertEqual(self.run_pass(up), "file-unreadable")
        (self.root / "app/a").unlink()
        self.assertEqual(self.run_pass(up), "file-lost")

    def test_more_waiting_files_than_are_remembered_are_an_error(self):
        for n in range(3):
            self.put(f"file{n}")
        self.cloud.fail["uploads"] = 503
        up = self.uploader()
        self.run_pass(up)
        for n in range(3):
            self.put(f"file{n}", age=0)  # still there, though not found among the finished ones
        with mock.patch.object(m, "MAX_EXPECTED", 3):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(up.state.expected), 3)
        self.put("file3")
        self.run_pass(up)
        with mock.patch.object(m, "MAX_EXPECTED", 3):
            self.put("file3", age=0)
            self.assertEqual(self.run_pass(up), "too-many-files")
        self.assertEqual(len(up.state.expected), 3)

    def test_every_error_is_logged_and_one_is_reported(self):
        self.put("big", b"x" * 11)
        self.put("\x01" * 40)
        logged = []
        with mock.patch.object(m, "MAX_BYTES", 10), mock.patch.object(m, "log", logged.append):
            self.assertEqual(self.run_pass(), "file-too-large")
        self.assertIn("file-too-large, file-unreadable", " ".join(logged))

    def test_a_node_starts_at_a_moment_of_its_own(self):
        """Or all nodes of a cluster that boot together would report in the same second every minute."""
        slept = []

        def run_pass(_):
            raise KeyboardInterrupt

        said = {"BACKUP_UPLOAD_URL": "https://mdma.example.test", "NODE_KEY_FILE": str(self.key),
                "BACKUP_DIR": str(self.root), "STATE_FILE": str(self.home / "state.json")}
        with mock.patch.dict(os.environ, said), mock.patch.object(m.time, "sleep", slept.append), \
                mock.patch.object(m.Uploader, "run_pass", run_pass):
            for _ in range(20):
                self.assertRaises(KeyboardInterrupt, m.main)
        self.assertEqual(len(slept), 20)
        self.assertTrue(all(0 <= seconds <= m.PASS_SECONDS for seconds in slept))
        self.assertGreater(max(slept) - min(slept), m.PASS_SECONDS / 4)

    def test_a_surprise_is_a_fixed_code_and_names_no_file(self):
        self.put("secret-name")
        logged = []
        with mock.patch.object(m, "log", logged.append), mock.patch.object(
            m, "scan", side_effect=RuntimeError("secret-name")
        ):
            self.assertEqual(self.run_pass(), "internal")
        self.assertEqual(self.cloud.reports[-1]["error"], "internal")
        self.assertNotIn("secret-name", " ".join(logged))
        with mock.patch.object(m, "log", logged.append), mock.patch.object(
            m.Mdma, "report", side_effect=RuntimeError("secret-name")
        ):
            self.run_pass()
        self.assertNotIn("secret-name", " ".join(logged))

    def test_too_many_files_are_an_error_and_are_still_uploaded(self):
        for n in range(3):
            self.put(f"file{n}")
        up = self.uploader()
        with mock.patch.object(m, "MANY_FILES", 3):
            self.assertIsNone(self.run_pass(up))
        with mock.patch.object(m, "MANY_FILES", 2):
            self.put("file3")
            self.assertEqual(self.run_pass(up), "too-many-files")
        self.assertEqual(len(self.paths()), 4)


class ManyFiles(Case):
    """More files than are kept in memory: all are uploaded in the end, oldest first, and none twice."""

    def setUp(self):
        super().setUp()
        self.limit("MAX_WAITING", 3)

    def limit(self, name, value):
        patch = mock.patch.object(m, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def test_they_go_in_parts_oldest_first(self):
        self.limit("BATCH_BYTES", 12)
        ages = {n: 1000 - 10 * (n * 7 % 20) for n in range(20)}
        for n, age in ages.items():
            self.put(f"app{n % 3}/{n:02}.snap", age=age)
            self.put(f"app{n % 3}/{n:02}.snap.manifest", age=age - 1)
        up, sizes, real = self.uploader(), [], m.Queue.keep_oldest

        def keep_oldest(self):
            sizes.append(len(self.waiting))
            real(self)
            sizes.append(-len(self.waiting))

        with mock.patch.object(m.Queue, "keep_oldest", keep_oldest):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual((max(sizes), min(sizes)), (6, -3))
        went = [int(tarfile.open(fileobj=io.BytesIO(o)).getnames()[0][5:7]) for o in self.cloud.objects.values()]
        self.assertEqual(went, sorted(ages, key=lambda n: -ages[n]))
        now, left = time.time(), [ages[n] for n in went[1:]]
        for report, age in zip(self.cloud.reports, left):
            self.assertAlmostEqual(report["pendingSince"], now - age, delta=5)
        self.assertIsNone(self.cloud.reports[-1]["pendingSince"])
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 20)

    def test_what_cannot_go_does_not_keep_the_rest_from_going(self):
        for n in range(5):
            self.put(f"no-manifest{n}.snap", age=900)
            self.put(f"unreadable{n}", age=800).chmod(0)
            self.put(f"good{n}", age=100)
        up = self.uploader()
        self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual(self.paths(), [f"good{n}" for n in range(5)])
        self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 900, delta=5)

    def test_new_ones_wait_while_too_many_uploaded_ones_are_there(self):
        self.limit("MAX_DONE", 4)
        self.limit("MAX_WAITING", 5)
        self.limit("MANY_FILES", 3)
        for n in range(12):
            self.put(f"file{n:02}", age=1000 - n)
        up, rounds = self.uploader(), 0
        while True:
            self.assertEqual(self.run_pass(up), "too-many-files")
            self.assertLessEqual(len(up.state.done), 4)
            done = json.loads((self.home / "state.json").read_text())["done"]
            self.assertLessEqual(set(done), set(self.paths()))
            if len(self.paths()) == 12:
                break
            self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 1000 + len(self.paths()), delta=5)
            for path in done:  # as merod does
                (self.root / path).unlink(missing_ok=True)
            rounds += 1
        self.assertEqual(rounds, 2)
        self.assertEqual(self.paths(), [f"file{n:02}" for n in range(12)])

    def test_the_repeated_copy_goes_on_while_new_ones_wait(self):
        self.limit("MAX_DONE", 3)
        for path in ("a", "b"):
            self.put(path)
        up = self.uploader()
        self.run_pass(up)
        for n in range(4):
            self.put(f"new{n}.snap", age=5000)
            self.put(f"new{n}.snap.manifest", age=5000)
        up.state.done["a"][2] -= REFRESH
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a", "a", "b"])

    def test_a_file_core_removes_when_its_repeated_copy_is_due_is_no_error(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.state.done["a"][2] -= REFRESH
        self.cloud.fail["uploads"] = 503
        self.assertEqual(self.run_pass(up), "mdma-refused")
        (self.root / "a").unlink()
        self.assertIsNone(self.run_pass(up))


class FileParts(Case):
    """`{app}/segments/{name}`: any number of them, and none ever holds up a state backup."""

    def parts(self, count, age=1000, size=6):
        for n in range(count):
            self.put(f"app/segments/{n:03}", b"x" * size, age=age - n)

    def snapshot(self, name, age=60):
        self.put(f"app/{name}.snap", age=age)
        self.put(f"app/{name}.snap.manifest", age=age)

    def tars(self):
        return [sorted(tarfile.open(fileobj=io.BytesIO(body)).getnames()) for body in self.cloud.objects.values()]

    def test_their_number_stops_no_state_backup_and_is_no_error(self):
        self.parts(12)
        up = self.uploader()
        with mock.patch.object(m, "MAX_DONE", 4), mock.patch.object(m, "MANY_FILES", 4), \
                mock.patch.object(m, "MAX_WAITING", 5):
            self.assertIsNone(self.run_pass(up))
            self.snapshot("1")
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(self.paths()), 14)
        self.assertIsNone(self.cloud.reports[-1]["pendingSince"])

    def test_a_state_backup_goes_before_older_parts(self):
        self.parts(3)
        self.snapshot("1")
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.tars(), [["app/1.snap", "app/1.snap.manifest"], [f"app/segments/{n:03}" for n in range(3)]])

    def test_a_state_backup_written_during_a_long_upload_of_parts_goes_next(self):
        self.parts(5)
        up, upload = self.uploader(), m.Uploader.upload

        def then_a_snapshot(self_, *args):
            upload(self_, *args)
            if len(self.cloud.objects) == 2:
                self.snapshot("1")

        with mock.patch.object(m, "BATCH_BYTES", 6), mock.patch.object(m.Uploader, "upload", then_a_snapshot):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual([tar[0] for tar in self.tars()], [
            "app/segments/000", "app/segments/001", "app/1.snap",
            "app/segments/002", "app/segments/003", "app/segments/004",
        ])

    def test_a_state_backup_goes_next_also_after_a_part_that_cannot_be_read(self):
        self.parts(2)
        up, stream = self.uploader(), m.tar_stream

        def broken(root, batch):
            if "app/segments/000" in batch:
                self.snapshot("1")
                raise m.FileChanged("app/segments/000")
            return stream(root, batch)

        with mock.patch.object(m, "BATCH_BYTES", 6), mock.patch.object(m, "tar_stream", broken):
            self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual([tar[0] for tar in self.tars()], ["app/1.snap", "app/segments/001"])

    def test_a_state_backup_that_was_changing_goes_before_the_next_parts(self):
        self.parts(3)
        self.snapshot("1", age=2000)
        up, stream, left = self.uploader(), m.tar_stream, [1]

        def changing(root, batch):
            if "app/1.snap" in batch and left:
                left.clear()
                raise m.FileChanged("app/1.snap")
            return stream(root, batch)

        with mock.patch.object(m, "BATCH_BYTES", 6), mock.patch.object(m, "tar_stream", changing):
            self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual([tar[0] for tar in self.tars()][:2], ["app/segments/000", "app/1.snap"])

    def test_a_state_backup_that_cannot_be_read_is_tried_once_more_not_after_every_tar(self):
        self.parts(6)
        self.snapshot("1")
        up, stream, tries = self.uploader(), m.tar_stream, []

        def broken(root, batch):
            if "app/1.snap" in batch:
                tries.append(1)
                raise m.FileChanged("app/1.snap")
            return stream(root, batch)

        with mock.patch.object(m, "BATCH_BYTES", 6), mock.patch.object(m, "tar_stream", broken):
            self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual((len(tries), self.cloud.puts), (2, 6))

    def test_new_parts_now_and_then_do_not_keep_a_pass_from_ending(self):
        self.parts(1)
        up, upload = self.uploader(), m.Uploader.upload

        def then_another(self_, *args):
            upload(self_, *args)
            if len(self.cloud.objects) < 5:
                self.put(f"app/segments/new{len(self.cloud.objects)}")

        with mock.patch.object(m.Uploader, "upload", then_another):
            self.assertIsNone(self.run_pass(up))
            self.assertEqual(self.cloud.puts, 1)
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.cloud.puts, 2)

    def test_the_list_merod_reads_names_none_and_a_restart_sends_none_again(self):
        self.parts(3)
        self.snapshot("1")
        self.assertIsNone(self.run_pass())
        done = json.loads((self.home / "state.json").read_text())["done"]
        self.assertEqual(sorted(done), ["app/1.snap", "app/1.snap.manifest"])
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.cloud.puts, 2)

    def test_one_written_again_is_sent_again(self):
        self.parts(2)
        up = self.uploader()
        self.run_pass(up)
        self.put("app/segments/001", b"other")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.tars()[1], ["app/segments/001"])

    def test_those_merod_removed_are_taken_off_the_list(self):
        self.parts(5)
        up = self.uploader()
        self.run_pass(up)
        for n in (0, 2, 4):
            (self.root / f"app/segments/{n:03}").unlink()
        with mock.patch.object(m, "ROWS", 2):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual([n for n in range(5) if f"app/segments/{n:03}" in up.parts.done], [1, 3])
        self.assertEqual(len(up.parts.done), 2)

    def test_one_that_disappears_before_its_upload_is_an_error(self):
        self.parts(1)
        self.cloud.fail["uploads"] = 503
        up = self.uploader()
        self.run_pass(up)
        self.cloud.fail.clear()
        (self.root / "app/segments/000").unlink()
        self.assertEqual(self.run_pass(up), "file-lost")

    def test_a_damaged_list_is_started_anew(self):
        self.parts(2)
        self.run_pass()
        (self.home / "parts.db").write_bytes(b"no database" * 1000)
        self.snapshot("1")
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertIn("app/1.snap", self.paths())
        self.assertEqual(self.paths().count("app/segments/000"), 2)

    def test_a_list_damaged_inside_is_started_anew(self):
        self.parts(200)
        self.run_pass()
        file = self.home / "parts.db"
        file.write_bytes(file.read_bytes()[:4096] + b"\xff" * (file.stat().st_size - 4096))
        up = self.uploader()
        self.assertEqual(self.run_pass(up), "state-unwritable")
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths().count("app/segments/000"), 2)

    def test_an_error_that_is_no_damage_keeps_the_list(self):
        self.parts(2)
        up = self.uploader()
        self.run_pass(up)
        for query, values in (("SELECT ?", ([],)), ("SELECT ?", ()), ("INSERT INTO done SELECT * FROM done", ())):
            with self.subTest(query), self.assertRaisesRegex(m.Failed, "state-unwritable"):
                up.parts.done._run(lambda db, query=query, values=values: db.execute(query, values))
            self.assertEqual(len(up.parts.done), 2)

    def test_no_part_leaves_while_the_data_disk_is_nearly_full(self):
        self.parts(1)
        up, real = self.uploader(), os.statvfs

        def nearly_full(path):
            if path == str(self.root):
                return real(path)
            self.assertEqual(path, str(self.home))
            return mock.Mock(f_blocks=100, f_bavail=free, f_files=100, f_favail=100)

        self.reserve.stop()
        self.addCleanup(self.reserve.start)
        with mock.patch.object(m.os, "statvfs", nearly_full):
            free = m.DATA_FREE_PERCENT - 1
            for name in ("1", "2"):
                self.snapshot(name)
                self.assertEqual(self.run_pass(up), "data-disk-full")
                self.assertEqual(self.cloud.reports[-1]["error"], "data-disk-full")
            self.assertEqual(self.paths(), ["app/1.snap", "app/1.snap.manifest", "app/2.snap", "app/2.snap.manifest"])
            free += 1
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.tars()[2:], [["app/segments/000"]])

    def test_a_list_that_cannot_be_kept_stops_the_parts_alone(self):
        self.parts(2)
        (self.home / "parts.db").mkdir()
        up = self.uploader()
        for name in ("1", "2"):
            self.snapshot(name)
            self.assertEqual(self.run_pass(up), "state-unwritable")
            self.assertEqual(self.cloud.reports[-1]["error"], "state-unwritable")
        self.assertEqual(self.paths(), ["app/1.snap", "app/1.snap.manifest", "app/2.snap", "app/2.snap.manifest"])
        (self.home / "parts.db").rmdir()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(len(self.paths()), 6)

    def test_a_list_that_cannot_be_written_now_is_kept_and_no_part_leaves(self):
        self.parts(2)
        self.run_pass()
        (self.home / "parts.db").chmod(0o400)
        self.put("app/segments/new")
        up = self.uploader()
        for _ in range(2):
            self.assertEqual(self.run_pass(up), "state-unwritable")
        self.assertEqual(self.cloud.puts, 1)
        (self.home / "parts.db").chmod(0o600)
        self.run_pass(up)  # still has it open as it was
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.tars()[1:], [["app/segments/new"]])

    def test_one_upload_that_cannot_be_noted_does_not_hold_up_state_backups(self):
        self.parts(1)
        up = self.uploader()
        with mock.patch.object(m.TarList, "add", side_effect=m.Failed("state-unwritable")):
            self.assertEqual(self.run_pass(up), "state-unwritable")
            self.snapshot("1")
            self.assertEqual(self.run_pass(up), "state-unwritable")
        self.assertIn("app/1.snap", self.paths())
        self.assertIsNone(self.run_pass(up))

    def test_a_long_look_at_them_is_not_repeated_at_once_and_what_it_found_stands(self):
        self.put("app/segments/bad" + "\x01" * 40, age=700)
        self.put("app/segments/1.snap", age=600)  # waits for a manifest
        up, clock, looks, real = self.uploader(), [1000.0], [], m.scan

        def scan(root, now, errors, parts=False):
            if parts:
                looks.append(clock[0])
                clock[0] += 10
            return real(root, now, errors, parts)

        with mock.patch.object(m, "scan", scan), mock.patch.object(m.time, "monotonic", lambda: clock[0]):
            for _ in range(4):
                self.assertEqual(self.run_pass(up), "file-unreadable")
                self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time() - 600, delta=5)
                clock[0] += m.PASS_SECONDS
        self.assertEqual(looks, [1000, 1000 + 10 + 3 * m.PASS_SECONDS])

    def test_only_what_is_in_an_apps_segments_folder_is_one(self):
        for path in ("segments/a", "app/segments", "x/y/segments/b", "app2/segments/deeper/c"):
            self.put(path)
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.tars(), [["app/segments", "segments/a", "x/y/segments/b"], ["app2/segments/deeper/c"]])

    def test_a_planted_segments_link_is_not_followed(self):
        (self.home / "outside").mkdir()
        (self.home / "outside/secret").write_bytes(b"plain")
        os.utime(self.home / "outside/secret", (1, 1))
        (self.root / "app").mkdir()
        (self.root / "app/segments").symlink_to(self.home / "outside")
        self.run_pass()
        self.assertEqual(self.paths(), [])


class Shifted(Case):
    """The program's clock is `ahead` seconds."""

    def setUp(self):
        super().setUp()
        self.ahead, real, real_ns = 0, time.time, time.time_ns
        for name, clock in (("time", lambda: real() + self.ahead), ("time_ns", lambda: real_ns() + self.ahead * 10**9)):
            patch = mock.patch.object(m.time, name, clock)
            patch.start()
            self.addCleanup(patch.stop)

    def days(self, count):
        self.ahead += count * 86400


class SentOnce(Shifted):
    """State backups over 30 days, as merod keeps them: a full copy is replaced after a week and goes, with the packs
    before the next one, a week later. The newest copy of an app stays as long as it is that."""

    COPY, PACK = 40_000, 2_000

    def copy(self, app, day):
        for suffix, size in ((".snap", self.COPY), (".snap.manifest", 10)):
            self.put(f"{app}/{day:020}{suffix}", b"x" * size)

    def sent(self, busy):
        """The bytes sent over 30 days and those written, checking each day what merod may delete."""
        up, written, deleted_on = self.uploader(), 0, {}
        for day in range(30):
            if day == 0 or (busy and day % 7 == 0):
                self.copy("app", day)
                written += self.COPY
            if busy:
                self.put(f"pieces/{day}", b"x" * self.PACK)
                written += self.PACK
            self.assertIsNone(self.run_pass(up))
            self.assertIsNone(self.run_pass(up))
            done = json.loads((self.home / "state.json").read_text())["done"]
            there = {str(file.relative_to(self.root)) for file in self.root.rglob("*") if file.is_file()}
            self.assertEqual(done.keys(), there)
            for path, (_, _, at) in done.items():
                self.assertLessEqual(time.time() - at, 9 * 86400)
                kept = max(self.cloud.kept[name] for name in self.cloud.holding(path))
                self.assertGreaterEqual(kept, at + BUCKET_DAYS * 86400 - 5)
            first = (day // 7 - 1) * 7  # the older of the two copies there are
            for file in list(self.root.rglob("*")) if busy and day % 7 == 0 and day else []:
                if file.is_file() and int(file.name.split(".")[0]) < first:
                    file.unlink()
            self.days(1)
        return sum(len(content) for path, content in self.cloud.members()), written

    def test_an_idle_apps_copy(self):
        sent, written = self.sent(busy=False)
        self.assertEqual(sent, written + 10)

    def test_a_busy_app(self):
        sent, written = self.sent(busy=True)
        self.assertLessEqual(sent, 1.1 * written)


class StatesKept(Shifted):
    """The tar of a state backup that is still there is kept for longer. What cannot be is sent again."""

    def setUp(self):
        super().setUp()
        for path in ("app/a", "app/b"):
            self.put(path, b"x" * 5000)
        self.up = self.uploader()
        self.assertIsNone(self.run_pass(self.up))
        self.tar = next(iter(self.cloud.objects))

    def done(self):
        return json.loads((self.home / "state.json").read_text())["done"]

    def test_only_once_it_is_time_and_also_after_a_restart(self):
        self.days(7.9)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [])
        self.days(-7.9)
        for _ in range(20):
            self.days(8)
            self.assertIsNone(self.run_pass())
            self.assertIsNone(self.run_pass())
            self.assertAlmostEqual(self.done()["app/a"][2], time.time(), delta=60)
        self.assertEqual((self.cloud.renewed, self.cloud.puts), ([[self.tar]] * 20, 1))

    def test_an_mdma_that_keeps_only_parts_has_them_sent_again(self):
        self.cloud.old = True
        for _ in range(3):
            self.days(8)
            for _ in range(2):
                self.assertIsNone(self.run_pass(self.up))
            self.assertAlmostEqual(self.done()["app/a"][2], time.time(), delta=60)
        self.assertEqual(self.cloud.puts, 4)

    def test_merod_goes_by_no_file_the_bucket_lost(self):
        self.cloud.gone.add(self.tar)
        self.cloud.fail["uploads"] = 503
        self.days(8)
        self.run_pass(self.up)
        self.assertEqual(self.done(), {})
        self.cloud.fail.clear()
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.done().keys(), {"app/a", "app/b"})
        self.assertEqual(self.cloud.puts, 2)

    def test_nor_when_that_cannot_be_written(self):
        self.cloud.gone.add(self.tar)
        self.days(8)
        with mock.patch.object(m.Uploader, "save", side_effect=m.Failed("state-unwritable")):
            self.run_pass(self.up)
        self.assertFalse((self.home / "state.json").exists())

    def test_what_is_refused_or_unanswered_is_no_error_and_is_sent_again_in_time(self):
        for refuse in (lambda: self.cloud.refused.add(self.tar), lambda: self.cloud.fail.update(renew=503)):
            puts, sent = self.cloud.puts, self.done()["app/a"][2]
            refuse()
            self.days(8)
            self.assertIsNone(self.run_pass(self.up))
            self.assertEqual((self.cloud.puts, self.done()["app/a"][2]), (puts, sent))
            self.days(1)
            self.assertIsNone(self.run_pass(self.up))
            self.assertEqual(self.cloud.puts, puts + 1)

    def test_one_that_is_refused_is_asked_for_once_a_pass_and_keeps_no_other_from_it(self):
        self.put("app/c", b"x" * 5000)
        self.assertIsNone(self.run_pass(self.up))
        other = list(self.cloud.objects)[-1]
        self.cloud.refused.add(self.tar)
        self.days(8)
        with mock.patch.object(m, "RENEW_OBJECTS", 1):
            for _ in range(2):
                self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [[self.tar], [other], [self.tar]])

    def test_each_tar_has_its_own_time(self):
        self.days(4)
        self.put("app/c", b"x" * 5000)
        self.assertIsNone(self.run_pass(self.up))
        for _ in range(3):
            self.days(4)
            self.assertIsNone(self.run_pass(self.up))
        other = list(self.cloud.objects)[-1]
        self.assertEqual(self.cloud.renewed, [[self.tar], [other], [self.tar]])

    def test_a_surprise_ends_nothing_else(self):
        self.days(8)
        self.put("app/c")
        with mock.patch.object(m.Mdma, "renew", side_effect=ValueError):
            self.assertIsNone(self.run_pass(self.up))
        self.assertIn("app/c", self.paths())

    def test_it_goes_on_while_nothing_new_can_leave(self):
        self.put("app/c")
        self.days(8)
        self.cloud.fail["uploads"] = 503
        self.assertEqual(self.run_pass(self.up), "mdma-refused")
        self.assertEqual(self.cloud.renewed, [[self.tar]])
        with mock.patch.object(m.Uploader, "look", side_effect=ValueError):
            self.days(8)
            self.assertEqual(self.run_pass(self.up), "internal")
        self.assertEqual(self.cloud.renewed, [[self.tar]] * 2)

    def test_of_a_tar_of_which_little_is_there_the_rest_goes_into_a_new_one(self):
        for n in range(3):
            self.put(f"app/{n}", b"x" * 5000)
        self.assertIsNone(self.run_pass(self.up))
        for path in ("app/a", "app/0", "app/1"):  # half of the first is left, a third of the second
            (self.root / path).unlink()
        self.days(8)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.cloud.renewed, self.cloud.puts), ([[self.tar]], 2))
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.cloud.puts, self.paths().count("app/2"), self.paths().count("app/b")), (3, 2, 1))

    def test_a_file_put_back_since_is_sent_again(self):
        """merod does not count it as uploaded, and what is there now may be something else."""
        info = (self.root / "app/a").stat()
        with mock.patch.object(m, "written", lambda i: int(time.time()) if i.st_ino == info.st_ino else 1):
            self.days(8)
            self.assertIsNone(self.run_pass(self.up))
        self.assertLess(self.done()["app/a"][2], time.time() - 7 * 86400)
        self.assertAlmostEqual(self.done()["app/b"][2], time.time(), delta=60)
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.paths().count("app/a"), self.paths().count("app/b")), (2, 1))

    def test_a_tar_says_nothing_of_a_newer_version_of_its_file(self):
        self.put("app/a", b"new")
        with mock.patch.object(m.TarList, "add", side_effect=m.Failed("state-unwritable")):
            self.assertIsNone(self.run_pass(self.up))  # it is uploaded, and only that is not listed
        sent = self.done()["app/a"]
        self.days(8)
        self.run_pass(self.up)
        self.assertEqual(self.done()["app/a"], sent)

    def test_a_lost_list_has_them_sent_once_more(self):
        (self.home / "states.db").unlink()
        up = self.uploader()
        self.days(9)
        self.assertIsNone(self.run_pass(up))
        self.days(8)
        self.assertIsNone(self.run_pass(up))
        self.assertEqual((self.cloud.puts, len(self.cloud.renewed)), (2, 1))

    def test_the_list_is_emptied_for_another_bucket(self):
        self.cloud.bucket = "new"
        self.assertIsNone(self.run_pass(self.up))
        self.assertIsNone(self.run_pass(self.up))
        self.days(8)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [[list(self.cloud.objects)[-1]]])

    def test_mdma_hears_of_no_renewed_part_for_them(self):
        self.days(8)
        self.assertIsNone(self.run_pass(self.up))
        self.assertIsNone(self.cloud.reports[-1]["partsRenewedAt"])

    def test_after_a_crash_before_it_was_noted_it_is_asked_for_again(self):
        self.days(8)
        with mock.patch.object(m.TarList, "renewed", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.run_pass(self.up)
        self.assertIsNone(self.run_pass())
        self.assertEqual((len(self.cloud.renewed), self.cloud.puts), (2, 1))


class Renewal(Shifted):
    """The bucket keeps a tar of parts for 45 days from its last renewal, so its bytes are sent once."""

    def setUp(self):
        super().setUp()
        for n in range(4):
            self.put(f"app/segments/{n}", b"x" * 100, age=7200)
        self.up = self.uploader()
        self.assertIsNone(self.run_pass(self.up))
        self.tar = next(iter(self.cloud.objects))
        self.assertTrue(self.tar.startswith("parts/"))

    def saved(self):
        return json.loads((self.home / "state.json").read_text())["parts"]

    def remove(self, *numbers):
        for n in numbers:
            (self.root / f"app/segments/{n}").unlink()

    def test_once_a_day_and_never_sent_again(self):
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [])
        for _ in range(60):
            self.days(1)
            self.assertIsNone(self.run_pass(self.up))
            self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.cloud.renewed, self.cloud.puts), ([[self.tar]] * 60, 1))

    def test_a_clock_that_went_back_does_not_stop_it(self):
        self.days(-30)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_a_tar_nothing_of_is_wanted_is_let_go(self):
        self.remove(0, 1, 2, 3)
        self.assertIsNone(self.run_pass(self.up))
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.cloud.renewed, self.cloud.puts), ([], 1))
        self.assertIsNone(self.cloud.reports[-1]["partsRenewedAt"])

    def test_half_a_tar_is_renewed_and_of_less_the_rest_goes_into_a_new_one(self):
        self.remove(0, 1)
        self.run_pass(self.up)
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((self.cloud.renewed, self.cloud.puts), ([[self.tar]], 1))
        self.remove(2)
        self.run_pass(self.up)
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual((len(self.cloud.renewed), self.cloud.puts), (1, 2))
        self.assertEqual(self.paths().count("app/segments/3"), 2)
        self.days(1)
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed[1:], [[name for name in self.cloud.objects if name != self.tar]])

    def test_moving_an_old_part_is_not_told_as_an_old_wait(self):
        self.remove(0, 1, 2)
        self.run_pass(self.up)
        self.days(20)
        self.cloud.fail["uploads"] = 503
        self.run_pass(self.up)
        self.run_pass(self.up)
        self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], time.time(), delta=60)

    def test_a_tar_the_bucket_lost_is_sent_again(self):
        self.days(1)
        self.cloud.gone.add(self.tar)
        self.cloud.objects.clear()
        self.assertIsNone(self.run_pass(self.up))
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(len(self.paths()), 4)

    def test_a_renewal_that_fails_is_an_error_and_holds_up_nothing(self):
        self.days(1)
        self.cloud.fail["renew"] = 503
        self.put("app/1.snap")
        self.put("app/1.snap.manifest")
        self.put("app/segments/new")
        self.assertEqual(self.run_pass(self.up), "renewal-failed")
        self.assertEqual(len(self.paths()), 7)
        self.cloud.fail.clear()
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_one_the_bucket_refuses_does_not_keep_the_others_from_a_renewal(self):
        with mock.patch.object(m, "BATCH_BYTES", 100):
            for n in range(10, 20):
                self.put(f"app/segments/{n}", b"x" * 100)
            self.run_pass(self.up)
        self.cloud.refused.add(self.tar)
        with mock.patch.object(m, "RENEW_OBJECTS", 1), mock.patch.object(m, "RENEW_REQUESTS", 3):
            for _ in range(3):
                self.days(1)
                for _ in range(6):
                    self.assertEqual(self.run_pass(self.up), "renewal-failed")
            self.assertEqual({len([o for [o] in self.cloud.renewed if o == n]) for n in self.cloud.objects if n != self.tar}, {3})
            self.assertGreaterEqual(self.cloud.renewed.count([self.tar]), 3)
            self.cloud.refused.clear()
            for _ in range(6):
                self.run_pass(self.up)
        self.assertIsNone(self.run_pass(self.up))

    def test_a_refused_one_is_asked_for_once_in_a_pass(self):
        self.days(1)
        self.cloud.refused.add(self.tar)
        self.assertEqual(self.run_pass(self.up), "renewal-failed")
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_renewals_go_on_while_no_state_backup_can_leave(self):
        self.days(1)
        self.put("app/1")
        self.cloud.fail["uploads"] = 429
        self.assertEqual(self.run_pass(self.up), "over-limit")
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_a_state_backup_goes_before_a_renewal(self):
        self.days(1)
        self.put("app/1")
        seen, renew = [], m.Mdma.renew
        with mock.patch.object(m.Mdma, "renew", lambda *a: seen.append(self.cloud.puts) or renew(*a)):
            self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(seen, [2])

    def test_slow_renewals_make_room_for_other_work(self):
        with mock.patch.object(m, "BATCH_BYTES", 100):
            for n in range(10, 15):
                self.put(f"app/segments/{n}", b"x" * 100)
            self.run_pass(self.up)
        self.days(1)
        clock, renew = [time.monotonic()], m.Mdma.renew

        def slow(*args):
            clock[0] += 40
            return renew(*args)

        with mock.patch.object(m, "RENEW_OBJECTS", 1), mock.patch.object(m.Mdma, "renew", slow), \
                mock.patch.object(m.time, "monotonic", lambda: clock[0]):
            self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(len(self.cloud.renewed), 2)

    def test_renewals_go_on_in_a_pass_of_many_days(self):
        with mock.patch.object(m, "BATCH_BYTES", 100):
            for n in range(10, 14):
                self.put(f"app/segments/{n}", b"x" * 100)
            upload = m.Uploader.upload

            def slow(*args):
                upload(*args)
                self.days(1)

            with mock.patch.object(m.Uploader, "upload", slow):
                self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(len([r for r in self.cloud.renewed if self.tar in r]), 4)

    def test_an_unexpected_error_in_a_renewal_ends_nothing_else(self):
        self.days(1)
        self.put("app/1")
        for uploads in (None, 503):
            self.cloud.fail = {"uploads": uploads} if uploads else {}
            with mock.patch.object(m.Mdma, "renew", side_effect=OSError):
                self.assertEqual(self.run_pass(self.up), "mdma-refused" if uploads else "internal")
            self.put("app/2")
        self.assertIn("app/1", self.paths())

    def test_renewals_go_on_after_an_unexpected_error(self):
        self.days(1)
        with mock.patch.object(m.Uploader, "look", side_effect=ValueError):
            self.assertEqual(self.run_pass(self.up), "internal")
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_small_tars_stay_while_nothing_can_replace_them(self):
        self.days(1)
        self.put("app/1")
        self.cloud.fail["uploads"] = 503
        with mock.patch.object(m, "MANY_SMALL", 1):
            self.assertEqual(self.run_pass(self.up), "mdma-refused")
        self.assertEqual(self.cloud.renewed, [[self.tar]])

    def test_a_tar_full_of_tiny_parts_is_not_a_small_one(self):
        with mock.patch.object(m, "MANY_SMALL", 1), mock.patch.object(m, "SMALL_TAR", 4 * m.MEMBER_BYTES):
            self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.puts, 1)

    def test_many_small_tars_are_packed_into_one(self):
        with mock.patch.object(m, "MANY_SMALL", 4):
            for n in range(10, 13):
                self.assertEqual(len(self.cloud.objects), n - 9)
                self.put(f"app/segments/{n}")
                self.assertIsNone(self.run_pass(self.up))
            self.assertIsNone(self.run_pass(self.up))
            self.assertIsNone(self.run_pass(self.up))
            self.assertEqual(len(self.cloud.objects), 5)
            self.days(1)
            self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.cloud.renewed, [[list(self.cloud.objects)[-1]]])
        self.assertEqual(len(self.up.parts.done), 7)

    def test_a_failed_renewal_is_not_tried_again_in_the_same_pass(self):
        self.days(1)
        for n in range(10, 13):
            self.put(f"app/segments/{n}", b"x" * 100)
        with mock.patch.object(m, "BATCH_BYTES", 100), \
                mock.patch.object(m.Mdma, "renew", side_effect=m.Failed("mdma-unreachable")) as renew:
            self.assertEqual(self.run_pass(self.up), "renewal-failed")
        self.assertEqual((renew.call_count, self.cloud.puts), (1, 4))

    def test_a_tar_noted_twice_is_one(self):
        """As after a crash between noting it here and in state.json."""
        done, seen = self.up.parts.done, {"app/segments/0": [100, 1]}
        for _ in range(2):
            done.add("parts/x", seen, 5)
        tars, _ = done.due(int(time.time()))
        self.assertEqual((list(tars), done.oldest_renewal()), (["parts/x"], 5))
        done.renewed(tars, [], [], int(time.time()))
        self.assertGreater(done.oldest_renewal(), 5)

    def test_a_malformed_answer_renews_nothing(self):
        self.days(1)
        for answer in ([], {}, {"gone": 5, "failed": []}, {"gone": []}):
            with mock.patch.object(m.Mdma, "_post", lambda *_, answer=answer: answer), self.assertRaises(m.Failed):
                self.up.mdma.renew([self.tar])

    def test_many_are_asked_for_in_turn_oldest_first_also_during_a_long_upload(self):
        with mock.patch.object(m, "BATCH_BYTES", 100):
            for n in range(10, 15):
                self.put(f"app/segments/{n}", b"x" * 100)
            self.run_pass(self.up)
            self.days(1)
            for n in range(20, 23):
                self.put(f"app/segments/{n}", b"x" * 100)
            with mock.patch.object(m, "RENEW_OBJECTS", 2), mock.patch.object(m, "RENEW_REQUESTS", 1):
                self.assertIsNone(self.run_pass(self.up))
        self.assertEqual([len(names) for names in self.cloud.renewed], [2, 2, 2])
        self.assertEqual(len(set(sum(self.cloud.renewed, []))), 6)
        self.assertEqual(self.cloud.renewed[0][0], self.tar)

    def test_no_request_names_more_than_mdma_takes(self):
        self.up.parts.done.add("parts/x", {}, 5)
        for n in range(20):
            self.up.parts.done.add(f"parts/{n}", {f"app/segments/x{n}": [1, 1]}, 5)
        self.up.renewing = True
        self.up.renew()
        self.assertIsNone(self.up.error)
        self.assertEqual([len(names) for names in self.cloud.renewed], [15, 5])  # and one was let go

    def test_mdma_is_told_how_old_the_oldest_renewal_is(self):
        began = time.time()
        self.cloud.fail["renew"] = 503
        self.days(4)
        self.run_pass(self.up)
        self.assertAlmostEqual(self.cloud.reports[-1]["partsRenewedAt"], began, delta=60)
        self.cloud.fail.clear()
        self.run_pass(self.up)
        self.assertAlmostEqual(self.cloud.reports[-1]["partsRenewedAt"], began + self.ahead, delta=60)

    def test_a_list_that_cannot_be_read_does_not_stop_the_reports(self):
        self.run_pass(self.up)
        with mock.patch.object(m.TarList, "_run", side_effect=m.Failed("state-unwritable")):
            self.assertEqual(self.run_pass(self.up), "state-unwritable")
        self.assertIsNotNone(self.cloud.reports[-1]["partsRenewedAt"])

    def test_merod_is_told_which_parts_it_may_delete(self):
        now = time.time()
        self.run_pass(self.up)
        self.assertAlmostEqual(self.saved()["keptBefore"], now - m.PARTS_MARGIN, delta=60)
        self.assertAlmostEqual(self.saved()["at"], now, delta=60)
        self.ahead += m.KEPT_SECONDS // 2
        self.run_pass(self.up)
        self.assertAlmostEqual(self.saved()["at"], now, delta=60)  # not written every minute
        self.ahead -= m.KEPT_SECONDS // 2
        self.put("app/segments/old", age=9000)
        self.cloud.fail["uploads"] = 503
        self.run_pass(self.up)
        self.assertAlmostEqual(self.saved()["keptBefore"], now - 9000, delta=60)
        self.cloud.fail.clear()
        self.days(1)
        for _ in range(2):
            self.run_pass(self.up)
            self.ahead += m.KEPT_SECONDS
        self.assertAlmostEqual(self.saved()["keptBefore"], now + 86400 + m.KEPT_SECONDS - m.PARTS_MARGIN, delta=60)

    def test_merod_may_delete_none_once_a_renewal_is_late_or_the_bucket_is_another(self):
        self.run_pass(self.up)
        self.cloud.fail["renew"] = 503
        self.days(2)
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.days(0.6)
        self.run_pass(self.up)
        self.assertEqual(self.saved()["keptBefore"], 0)
        self.cloud.fail.clear()
        self.run_pass(self.up)
        self.ahead += m.KEPT_SECONDS
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.cloud.bucket = "new"
        self.cloud.fail["uploads"] = 503
        self.run_pass(self.up)
        self.assertEqual(self.saved()["keptBefore"], 0)

    def test_a_part_written_during_a_long_look_is_not_told_as_kept(self):
        real = m.scan

        def long(*args):
            yield from real(*args)
            self.ahead += 2 * m.PARTS_MARGIN if args[3] else 0

        self.ahead += m.KEPT_SECONDS
        began = time.time()
        with mock.patch.object(m, "scan", long):
            self.assertIsNone(self.run_pass(self.up))
        self.assertAlmostEqual(self.saved()["keptBefore"], began - m.PARTS_MARGIN, delta=60)

    def merods_time(self, path):
        info = (self.root / path).stat()
        return max(info.st_ctime, info.st_mtime)

    def test_a_part_named_during_a_look_is_not_told_as_kept(self):
        self.named.stop()
        real = m.scan

        def look(*args):
            yield from real(*args)
            if args[3]:
                self.put("app/segments/.new.tmp", age=7200).rename(self.root / "app/segments/new")
                self.ahead += 2 * m.PARTS_MARGIN

        self.ahead += m.KEPT_SECONDS
        with mock.patch.object(m, "scan", look):
            self.assertIsNone(self.run_pass(self.up))
        self.assertNotIn("app/segments/new", self.paths())
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.assertGreaterEqual(self.merods_time("app/segments/new"), self.saved()["keptBefore"])

    def test_a_part_copied_in_with_an_old_time_counts_from_when_it_came(self):
        self.named.stop()
        now = time.time()
        self.ahead += m.KEPT_SECONDS
        self.put("app/segments/copied", age=30 * 86400)
        self.cloud.fail["uploads"] = 503
        self.run_pass(self.up)
        self.assertGreaterEqual(self.merods_time("app/segments/copied"), self.saved()["keptBefore"])
        self.assertAlmostEqual(self.saved()["keptBefore"], now + m.KEPT_SECONDS - m.PARTS_MARGIN, delta=60)
        self.assertAlmostEqual(self.cloud.reports[-1]["pendingSince"], now, delta=60)

    def test_a_part_is_from_the_later_of_its_two_times(self):
        self.named.stop()
        for changed, modified in ((5, 9), (9, 5)):
            info = mock.Mock(st_ctime_ns=changed * 10**9, st_mtime_ns=modified * 10**9)
            self.assertEqual(m.written(info), 9)

    def test_every_part_that_is_not_uploaded_holds_merods_time_back(self):
        for name, age, change in (
            ("skipped", 9000, lambda: self.up.parts.skipped.add("app/segments/skipped")),
            ("large", 10000, lambda: None),
        ):
            self.put(f"app/segments/{name}", b"x" * (5000 if name == "large" else 1), age=age)
            change()
            with mock.patch.object(m, "MAX_BYTES", 4000):
                self.up.look(self.up.parts)
            self.assertAlmostEqual(self.saved()["keptBefore"], time.time() - age, delta=60)

    def test_a_part_that_vanishes_during_a_look_hides_no_other(self):
        self.put("app/segments/old", age=9000)
        self.put("app/segments/gone", age=9500)
        self.cloud.fail["uploads"] = 503
        real = os.stat

        def stat(path, *args, **kwargs):
            if path == "gone":
                (self.root / "app/segments/gone").unlink(missing_ok=True)
            return real(path, *args, **kwargs)

        def scandir(fd, listing=os.scandir):
            return contextlib.nullcontext(sorted(listing(fd), key=lambda entry: entry.name))  # "gone" before "old"

        with mock.patch.object(m.os, "stat", stat), mock.patch.object(m.os, "scandir", scandir):
            self.run_pass(self.up)
        self.assertAlmostEqual(self.saved()["keptBefore"], time.time() - 9000, delta=60)

    def test_merods_time_is_taken_back_with_the_clock_before_the_next_look(self):
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.up.parts.due = float("inf")
        self.ahead -= 2 * m.PARTS_MARGIN
        self.assertIsNone(self.run_pass(self.up))
        self.assertEqual(self.saved()["keptBefore"], 0)
        self.assertAlmostEqual(self.saved()["at"], time.time(), delta=60)

    def test_a_clock_that_goes_back_during_a_long_look_does_not_move_merods_time_on(self):
        self.ahead += m.RENEW_SECONDS // 2
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        real, monotonic, passed, during = m.scan, time.monotonic, [0], []

        def look(*args):
            for found in real(*args):
                yield found
                if args[3] and not passed[0]:
                    self.ahead -= 5 * 3600
                    during.append(time.time())
                    passed[0] = 2 * 3600
                elif args[3] and len(during) == 1:
                    during.append(self.saved()["keptBefore"])
                    self.ahead += passed[0]

        with mock.patch.object(m, "scan", look), \
                mock.patch.object(m.time, "monotonic", lambda: monotonic() + passed[0]):
            self.run_pass(self.up)
        named, told = during
        self.assertEqual(told, 0)  # also while the look goes on
        self.assertLess(self.saved()["keptBefore"], named)

    def test_a_clock_that_goes_back_and_returns_during_a_look_does_not_move_merods_time_on(self):
        real = m.scan
        for hours in (1, 10):  # since the look before: the clock goes back to before that, or not
            self.run_pass(self.up)
            self.ahead += hours * 3600
            named = []

            def look(*args, named=named):
                for n, found in enumerate(real(*args)):
                    if args[3] and n == 1:
                        self.ahead -= 3 * 3600
                        named.append(time.time())
                    elif args[3] and n == 2:
                        self.ahead += 3 * 3600
                    yield found

            with mock.patch.object(m, "scan", look):
                self.run_pass(self.up)
            self.assertLess(self.saved()["keptBefore"], named[0])

    def test_an_older_part_that_waits_does_not_renew_what_a_look_could_not_read(self):
        self.run_pass(self.up)
        before = self.saved()
        self.ahead += 2 * m.KEPT_SECONDS
        self.put("app/segments/bad" + "\x01" * 40)
        self.put("app/segments/old", age=9000)
        self.cloud.fail["uploads"] = 503
        self.run_pass(self.up)
        self.assertLess(self.saved()["keptBefore"], before["keptBefore"])
        self.assertEqual(self.saved()["at"], before["at"])

    def test_a_clock_that_goes_back_after_the_last_part_of_a_look_counts_too(self):
        real, named = m.scan, []

        def look(*args):
            yield from real(*args)
            if args[3]:
                self.ahead -= 5 * 3600
                named.append(time.time())

        self.ahead += m.RENEW_SECONDS // 2
        with mock.patch.object(m, "scan", look):
            self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.assertLess(self.saved()["keptBefore"], named[0])

    def test_a_small_step_of_the_clock_does_not_let_an_error_move_merods_time_on(self):
        self.put("app/segments/bad" + "\x01" * 40)
        self.up.kept = {"keptBefore": 5, "at": int(time.time()) + 60}
        self.assertEqual(self.run_pass(self.up), "file-unreadable")
        self.assertEqual(self.saved()["keptBefore"], 5)

    def test_a_restart_with_a_clock_that_went_back_takes_merods_time_back(self):
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.ahead -= 3 * 3600
        self.uploader()
        self.assertEqual(self.saved()["keptBefore"], 0)

    def test_a_small_step_of_the_clock_stops_no_clean_up(self):
        self.run_pass(self.up)
        before = self.saved()["keptBefore"]
        self.put("app/segments/bad" + "\x01" * 40)
        self.ahead -= 2
        self.assertEqual(self.run_pass(self.up), "file-unreadable")
        self.assertAlmostEqual(self.saved()["keptBefore"], before, delta=60)

    def test_a_renewal_noted_by_a_clock_that_was_ahead_does_not_count(self):
        self.put("app/segments/later")
        self.days(30)
        self.run_pass(self.up)
        self.days(-30)
        self.cloud.fail["renew"] = 503
        self.run_pass(self.up)
        self.assertEqual(self.saved()["keptBefore"], 0)

    def test_merod_hears_of_a_lost_tar_before_anything_else(self):
        self.run_pass(self.up)
        self.assertGreater(self.saved()["keptBefore"], 0)
        self.days(1)
        self.cloud.gone.add(self.tar)
        self.cloud.fail["uploads"] = 503
        self.put("app/1")
        self.up.parts.due = float("inf")
        self.assertEqual(self.run_pass(self.up), "mdma-refused")
        self.assertEqual(self.saved()["keptBefore"], 0)

    def test_an_earlier_time_reaches_merod_also_when_nothing_can_be_written(self):
        self.run_pass(self.up)
        self.put("app/segments/old", age=9000)
        self.cloud.fail["uploads"] = 503
        with mock.patch.object(m.os, "fsync", side_effect=OSError):
            self.assertEqual(self.run_pass(self.up), "state-unwritable")
        self.assertFalse((self.home / "state.json").exists())
        self.run_pass(self.up)
        self.assertAlmostEqual(self.saved()["keptBefore"], time.time() - 9000, delta=60)

    def full_disk(self):
        return mock.patch.object(m.os, "fsync", side_effect=OSError)

    def test_a_time_that_could_not_be_moved_on_does_not_hide_a_lost_tar(self):
        self.run_pass(self.up)
        self.ahead += 2 * m.KEPT_SECONDS
        with self.full_disk():
            self.assertEqual(self.run_pass(self.up), "state-unwritable")
            self.assertGreater(self.saved()["keptBefore"], 0)
            self.days(1)
            self.cloud.gone.add(self.tar)
            self.assertEqual(self.run_pass(self.up), "state-unwritable")
        self.assertFalse((self.home / "state.json").exists())

    def test_a_time_only_the_folder_did_not_take_does_not_hide_a_lost_tar(self):
        self.up.kept = {"keptBefore": 0, "at": 0}
        with mock.patch.object(m.os, "fsync", side_effect=[None, OSError]), self.assertRaises(m.Failed):
            self.up.keep_before(5, 5)
        self.assertEqual(self.saved()["keptBefore"], 5)
        with self.full_disk(), self.assertRaises(m.Failed):
            self.up.keep_before(0, 6)
        self.assertFalse((self.home / "state.json").exists())

    def test_a_lost_tar_that_could_not_be_noted_is_not_told_as_kept(self):
        for broken in (mock.patch.object(m.Uploader, "keep_before", side_effect=m.Failed("state-unwritable")),
                       mock.patch.object(m.TarList, "renewed", side_effect=m.Failed("state-unwritable"))):
            self.setUp()
            self.run_pass(self.up)
            self.days(1)
            self.cloud.gone.add(self.tar)
            self.up.kept = {"keptBefore": 0, "at": 0}
            with broken:
                self.run_pass(self.up)
            self.cloud.fail["renew"] = 503
            self.ahead += 2 * m.KEPT_SECONDS
            self.run_pass(self.uploader())
            self.run_pass(self.up)
            self.assertEqual(self.up.kept["keptBefore"], 0)

    def test_what_a_look_could_not_read_does_not_move_merods_time_on(self):
        self.run_pass(self.up)
        before = self.saved()  # `at` too: it says when all of it was found so
        self.ahead += 2 * m.KEPT_SECONDS
        self.put("app/segments/bad" + "\x01" * 40)
        self.assertEqual(self.run_pass(self.up), "file-unreadable")
        self.assertEqual(self.saved(), before)

    def test_merod_is_told_nothing_before_the_bucket_is_known(self):
        (self.home / "state.json").unlink()
        up = self.uploader()
        up.look(up.parts)
        self.assertEqual(up.kept["keptBefore"], 0)


class AnotherDestination(Case):
    def test_another_mdma_or_bucket_gets_the_parts_again(self):
        self.put("app/segments/a")
        up = self.uploader()
        self.run_pass(up)
        self.cloud.bucket = "new"
        for _ in range(2):
            self.run_pass(up)
        self.assertEqual(self.paths(), ["app/segments/a"] * 2)
        self.run_pass()
        self.assertEqual(self.cloud.puts, 2)
        self.run_pass(self.uploader("https://other.example.test"))
        self.assertEqual(self.cloud.puts, 3)

    def test_a_lost_state_file_sends_no_part_again(self):
        self.put("app/segments/a")
        self.run_pass()
        (self.home / "state.json").unlink()
        self.assertIsNone(self.run_pass())
        self.assertIsNone(self.run_pass())
        self.assertEqual(self.cloud.puts, 1)

    def test_another_mdma_gets_everything_again(self):
        self.put("a")
        self.run_pass()
        other = self.uploader("https://other.example.test")
        self.assertEqual(other.answered_at, 0)
        self.assertIsNone(self.run_pass(other))
        self.assertEqual(self.paths(), ["a", "a"])

    def test_another_bucket_that_could_not_be_noted_leaves_merod_nothing_to_go_by(self):
        self.put("a")
        self.put("app/segments/b")
        up = self.uploader()
        for _ in range(2):
            self.run_pass(up)
        file, blocked = self.home / "state.json", self.home / "state.json.tmp"
        self.assertEqual(list(json.loads(file.read_text())["done"]), ["a"])
        self.assertGreater(up.kept["keptBefore"], 0)
        up.answered_at, self.cloud.bucket = 5, "new"
        blocked.mkdir()
        with self.assertRaisesRegex(m.Failed, "state-unwritable"):
            up.tell(None)
        self.assertFalse(file.exists())
        self.assertEqual(up.answered_at, 5)  # it counts as no answer
        # What is saved next, before mdma is asked again, must not bring the old bucket's list back.
        blocked.rmdir()
        up.tell_merod()
        up.save()
        saved = json.loads(file.read_text())
        self.assertEqual((saved["bucket"], saved["done"], saved["parts"]["keptBefore"]), (None, {}, 0))
        for later in (lambda: up, self.uploader):  # also after a restart
            self.assertIsNone(self.run_pass(later()))
            self.assertEqual(sorted(self.paths()), ["a", "a", "app/segments/b", "app/segments/b"])
        self.assertEqual((json.loads(file.read_text())["bucket"], list(up.state.done)), ("new", ["a"]))

    def test_another_bucket_gets_everything_again(self):
        self.put("a")
        self.put("b")
        self.run_pass()
        for new_file in (None, "c"):
            with self.subTest(new_file):
                self.cloud.bucket += "-new"
                self.cloud.objects.clear()
                if new_file:
                    self.put(new_file, age=30)
                up = self.uploader()
                self.run_pass(up)
                self.run_pass(up)
                self.assertEqual(sorted(set(self.paths())), ["a", "b"] + ([new_file] if new_file else []))
                puts = self.cloud.puts
                self.run_pass(self.uploader())
                self.assertEqual(self.cloud.puts, puts)

    def test_a_bucket_changed_during_an_upload_gets_everything_again(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        self.put("b")
        self.cloud.fail["report"] = 503
        self.run_pass(up)
        self.cloud.fail.clear()
        self.cloud.objects.clear()
        self.cloud.bucket = "new"
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a", "b"])

    def test_the_signed_prefix_is_the_one_mdma_uses(self):
        # mdma's tests/test_node_backups.py pins the same digest.
        self.assertEqual(hashlib.sha256(m.SIGNED_PREFIX).hexdigest(), "73bdf28abde12ca044d5f762f84b77da28eba7319fb17e8c67e5cb33e623697f")


class WhatCoreReads(Case):
    """merod removes a local backup only when the state file lists it as uploaded."""

    def saved(self):
        return json.loads((self.home / "state.json").read_text())

    def test_the_example_is_what_the_helper_writes(self):
        # core's tests pin the same digest: a change here is a change of the format.
        self.assertEqual(hashlib.sha256(EXAMPLE.read_bytes()).hexdigest(), "1b5c30c6545c1f83427da7f63c78f703008185f60751e3d28bb5f53832acdca2")
        example = json.loads(EXAMPLE.read_text())
        for path, (size, mtime_ns, _) in example["done"].items():
            file = self.put(path, bytes(size))
            os.utime(file, ns=(mtime_ns, mtime_ns))
        self.cloud.bucket = example["bucket"]
        self.assertIsNone(self.run_pass(self.uploader(example["url"])))
        saved = self.saved()
        saved["parts"] = example["parts"]
        self.assertAlmostEqual(saved["answeredAt"], time.time(), delta=60)
        saved["answeredAt"] = example["answeredAt"]
        for path, entry in saved["done"].items():
            self.assertAlmostEqual(entry[2], time.time(), delta=60)
            entry[2] = example["done"][path][2]
        self.assertEqual(saved, {**example, "inflight": None})
        (self.home / "state.json").write_text(json.dumps(example))
        up = self.uploader(example["url"])
        up.save()
        self.assertEqual(self.saved(), example)

    def test_it_is_written_also_when_nothing_is_uploaded(self):
        file, up = self.home / "state.json", self.uploader()
        self.put("app/segments/bad" + "\x01" * 40)  # then `parts` stays as it is
        self.run_pass(up)
        old, puts, now = file.stat().st_mtime_ns, self.cloud.puts, time.time()
        self.assertAlmostEqual(self.saved()["answeredAt"], now, delta=60)
        self.run_pass(up)
        self.assertEqual(file.stat().st_mtime_ns, old)  # not every minute
        later = now + 2 * m.KEPT_SECONDS
        with mock.patch.object(m.time, "time", lambda: later), \
                mock.patch.object(m.time, "time_ns", lambda: int(later * 10**9)):
            self.cloud.fail["report"] = 503
            self.run_pass(up)
            self.assertEqual(file.stat().st_mtime_ns, old)  # nor when mdma did not answer
            self.cloud.fail.clear()
            for _ in range(2):  # an answer is written before the next report
                self.run_pass(up)
        self.assertEqual(self.saved()["answeredAt"], int(later))
        self.assertEqual(self.cloud.puts, puts)
        self.cloud.last_issued = 0  # the clock went back, and mdma takes reports again
        for _ in range(2):
            self.run_pass(up)
        self.assertAlmostEqual(self.saved()["answeredAt"], now, delta=60)

    def test_a_save_while_mdma_does_not_answer_says_so(self):
        up = self.uploader()
        self.run_pass(up)
        answered, later = self.saved()["answeredAt"], time.time() + 8 * 86400
        self.cloud.fail["report"] = 503
        with mock.patch.object(m.time, "time", lambda: later):
            for helper in (up, self.uploader()):  # also after a restart
                self.run_pass(helper)
                self.assertGreater(self.saved()["parts"]["at"], answered + 7 * 86400)
                self.assertEqual(self.saved()["answeredAt"], answered)

    def test_a_list_from_before_this_was_said_is_kept(self):
        self.put("a")
        self.run_pass()
        state = self.saved()
        del state["answeredAt"]
        (self.home / "state.json").write_text(json.dumps(state))
        up = self.uploader()
        up.save()
        self.assertEqual((self.saved()["answeredAt"], list(self.saved()["done"])), (0, ["a"]))

    def test_that_it_could_not_be_written_is_an_error_and_tried_again(self):
        up = self.uploader()
        for _ in range(2):  # then nothing else is to be saved
            self.run_pass(up)
        up.saved_answer = 0
        with mock.patch.object(m.Uploader, "save", side_effect=m.Failed("state-unwritable")):
            self.assertEqual(self.run_pass(up), "state-unwritable")
        self.assertEqual(self.cloud.reports[-1]["error"], "state-unwritable")
        self.assertIsNone(self.run_pass(up))
        self.assertGreater(up.saved_answer, 0)

    def test_the_largest_list_is_one_merod_reads(self):
        up = self.uploader()
        seen = [m.MAX_BYTES, 2**63 - 1]

        def path(n):
            return f"{n:06}".ljust(m.MAX_PATH - 2, "x")

        up.state.done = {path(n): [*seen, 10**10] for n in range(m.MAX_DONE)}
        up.bucket = "b" * 63
        files = {path(n): seen for n in range(m.BATCH_FILES)}
        up.inflight = {"object": "o" * 512, "md5": "m" * 24, "size": seen[0], "files": files, "at": 10**10}
        up.save()
        self.assertLess((self.home / "state.json").stat().st_size, 62 * 2**20)  # of the 64 MiB merod reads

    def test_one_object_holds_no_more_files_than_the_list_has_room_for(self):
        for n in range(5):
            self.put(f"{n}.snap")
            self.put(f"{n}.snap.manifest")
        with mock.patch.object(m, "BATCH_FILES", 5):
            self.assertIsNone(self.run_pass())
        self.assertEqual((self.cloud.puts, len(self.paths())), (3, 10))

    def test_what_is_gone_is_taken_off_the_list_at_once(self):
        for path in ("a", "b"):
            self.put(path)
        up = self.uploader()
        self.run_pass(up)
        (self.root / "a").unlink()
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(list(json.loads((self.home / "state.json").read_text())["done"]), ["b"])

    def test_nothing_is_listed_before_mdma_confirms_it(self):
        """Also not in a save while mdma is asked, which a report during an upload could make."""
        self.put("a")
        up, report, listed = self.uploader(), m.Mdma.report, []

        def asked(mdma, *said):
            up.save()
            listed.append(self.saved()["done"])
            return report(mdma, *said)

        with mock.patch.object(m.Mdma, "report", asked):
            self.assertIsNone(self.run_pass(up))
        self.assertEqual(listed, [{}])
        self.assertEqual(list(self.saved()["done"]), ["a"])

    def test_another_bucket_empties_the_list_before_anything_reaches_it(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        self.cloud.bucket = "new"
        self.cloud.fail["uploads"] = 503
        self.put("b")
        self.run_pass(up)
        self.assertEqual((self.saved()["bucket"], self.saved()["done"]), ("new", {}))

    def test_a_new_bucket_that_cannot_be_noted_is_noted_later(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        self.cloud.bucket, up.state_file = "new", str(self.home / "missing/state.json")
        self.cloud.fail["uploads"] = 503
        up.last_error = "x"
        self.run_pass(up)
        self.assertEqual((up.bucket, list(up.state.done)), (None, []))
        up.state_file, up.last_error = str(self.home / "state.json"), "x"
        self.run_pass(up)
        self.assertEqual((self.saved()["bucket"], self.saved()["done"]), ("new", {}))

    def test_another_mdma_or_format_removes_the_list_at_once(self):
        self.put("a")
        for change in ({"url": "https://old.example.test"}, {"format": 2}, {"format": None}):
            with self.subTest(change):
                self.run_pass()
                (self.home / "state.json").write_text(json.dumps({**self.saved(), **change}))
                self.assertEqual(self.uploader().state.done, {})
                self.assertFalse((self.home / "state.json").exists())


class Killed(Case):
    def test_killed_at_every_step_nothing_is_lost_or_doubled(self):
        """The process ends before each step of an upload in turn; a new one finishes the work."""

        class Death(BaseException):
            pass

        steps = ("upload_link", "save", "PUT", "after PUT", "report", "save done")
        steps = [(step, folder) for step in steps for folder in ("", "app/segments/")]
        for at, (step, folder) in enumerate(steps):
            with self.subTest(step, folder=folder):
                self.put(f"{folder}file{at:02}", step.encode())
                up = self.uploader()
                real_request, real_save, saves = m.request, up.save, []

                def request(method, url, *rest):
                    if step == "upload_link" and url.endswith("/uploads") or step == "PUT" and method == "PUT":
                        raise Death
                    if step == "report" and url.endswith("/report"):
                        raise Death
                    answer = real_request(method, url, *rest)
                    if step == "after PUT" and method == "PUT":
                        raise Death
                    return answer

                def save():
                    saves.append(1)
                    if (step, len(saves)) in (("save", 1), ("save done", 2)):
                        raise Death
                    real_save()

                up.save = save
                with mock.patch.object(m, "request", request), self.assertRaises(Death):
                    up.run_pass()
                self.assertIsNone(self.run_pass())
                self.assertEqual(self.cloud.members(), sorted((f"{f}file{i:02}", s.encode()) for i, (s, f) in enumerate(steps[: at + 1])))


if __name__ == "__main__":
    unittest.main()
