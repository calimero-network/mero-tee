#!/usr/bin/env python3
"""Tests of the node's backup uploader
(mero-tee/ansible/roles/merotee/files/calimero-backup-upload.py) against a
stand-in for mdma and the bucket over real HTTP: only finished, regular files
leave; a file counts as uploaded only when mdma confirms the object; and a
crash or an outage at any point neither loses nor repeats one.

  python3 scripts/ci/tests/backup-upload-test.py
"""

import base64
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import subprocess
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

WEEK = m.REFRESH_SECONDS


class Cloud:
    """mdma and the bucket. `fail` maps a step to the status it answers instead."""

    def __init__(self):
        self.objects, self.puts, self.reports, self.links = {}, 0, [], 0
        self.fail, self.told, self.link_host = {}, {}, m.BUCKET_HOST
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
                if step == "uploads":
                    cloud.links += 1
                    name = f"day{cloud.links}/{said['sha256']}.tar"
                    url = f"https://{cloud.link_host}/bucket/{name}?signed=1"
                    return self.answer(200, json.dumps({"object": name, "url": url}).encode())
                cloud.reports.append(said)
                claim = said["uploaded"]
                held = claim and cloud.objects.get(claim["object"])
                return self.answer(200, json.dumps({"confirmed": bool(held) and len(held) == claim["size"]}).encode())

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
                cloud.objects[name] = body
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
                input=b"calimero.node-backup.v1\n" + body, check=True, stdout=subprocess.DEVNULL,
            )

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

    def put(self, path, content=b"sealed", age=60):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
        os.utime(file, (time.time() - age, time.time() - age))
        return file

    def uploader(self):
        return m.Uploader(str(self.root), str(self.home / "state.json"), m.Mdma("https://mdma.example.test", str(self.key)))

    def run_pass(self, up=None):
        return (up or self.uploader()).run_pass()

    def paths(self):
        return [p for p, _ in self.cloud.members()]


class WhatLeaves(Case):
    def test_many_files_go_into_one_object_and_are_not_sent_again(self):
        long_name = "app/" + "x" * 150 + ".snap"
        for path in ("app/a.snap", "app/a.manifest", "cluster-key/1.0", long_name):
            self.put(path, path.encode())
        up = self.uploader()
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.run_pass(up))
        self.assertIsNone(self.run_pass())  # a restart, from the saved state
        self.assertEqual(self.cloud.puts, 1)
        want = sorted((p, p.encode()) for p in ("app/a.snap", "app/a.manifest", "cluster-key/1.0", long_name))
        self.assertEqual(self.cloud.members(), want)

    def test_unfinished_hidden_and_planted_entries_stay(self):
        self.put("ok")
        self.put("half.tmp")
        self.put(".hidden")
        self.put(".dir/file")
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

    def test_a_week_later_everything_still_there_is_sent_again(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.done["a"][2] -= WEEK - 100
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 1)
        up.done["a"][2] -= 200
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 2)

    def test_a_clock_that_went_back_does_not_stop_the_weekly_copy(self):
        self.put("a")
        up = self.uploader()
        self.run_pass(up)
        up.done["a"][2] += 10 * WEEK
        self.run_pass(up)
        self.assertEqual(self.cloud.puts, 2)

    def test_a_file_that_changes_while_read_does_not_hold_up_the_rest(self):
        self.put("a", b"12345")
        self.put("b")
        up, scan = self.uploader(), m.scan

        def stale(root, now):
            return {**scan(root, now), "a": [4, 1]}

        with mock.patch.object(m, "scan", stale):
            self.assertEqual(self.run_pass(up), "file-changed")
        self.assertEqual(self.paths(), ["b"])
        self.assertIsNone(self.run_pass(up))
        self.assertEqual(self.paths(), ["a", "b"])

    def test_a_file_core_removed_meanwhile_is_no_error(self):
        up, scan = self.uploader(), m.scan
        with mock.patch.object(m, "scan", lambda r, n: {**scan(r, n), "gone": [4, 1]}):
            self.assertIsNone(self.run_pass(up))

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
        self.assertEqual(up.done, {})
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

    def test_a_bucket_that_stored_something_else_is_not_believed(self):
        self.put("a")
        for told in ({"md5": "AAAA"}, {"size": 1}):
            self.cloud.told = told
            up = self.uploader()
            self.assertEqual(self.run_pass(up), "bucket-mismatch")
            self.assertEqual(up.done, {})
            (self.home / "state.json").unlink()

    def test_mdma_not_seeing_the_object_leaves_the_file_waiting(self):
        self.put("a")
        up = self.uploader()
        up.mdma.report = lambda *_a, **_k: False
        self.assertEqual(self.run_pass(up), "not-confirmed")
        self.assertEqual((up.done, up.inflight), ({}, None))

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


class Killed(Case):
    def test_killed_at_every_step_nothing_is_lost_or_doubled(self):
        """The process ends before each step of an upload in turn; a new one finishes the work."""

        class Death(BaseException):
            pass

        steps = ("upload_link", "save", "PUT", "after PUT", "report", "save done")
        for at, step in enumerate(steps):
            with self.subTest(step):
                self.put(f"file{at}", step.encode())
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
                self.assertEqual(self.cloud.members(), sorted((f"file{i}", s.encode()) for i, s in enumerate(steps[: at + 1])))


if __name__ == "__main__":
    unittest.main()
