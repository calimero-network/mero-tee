#!/usr/bin/env python3
"""Tests of how a node brings its uploaded backups back (`calimero-backup-upload.py fetch`)
against a stand-in for mdma and the bucket over real HTTP: only the files the asked state is
built from come back, from whole and unchanged tars of the bucket alone; a crash at any
point is made good; and nothing stays that mdma does not ask for any more.

  python3 scripts/ci/tests/backup-fetch-test.py
"""

import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("backup_upload_test", Path(__file__).with_name("backup-upload-test.py"))
upload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upload)
m = upload.m

APP = "app-1"
MINUTE = 29_000_000
DAY = m.DAY_MINUTES
SAID = {
    "action", "audience", "issuedAt", "request", "what", "step", "error",
    "tarsRead", "files", "bytes", "bytesFetched", "diskFreePercent", "skipped",
}  # fmt: skip


class Cloud:
    """mdma and the bucket, as the node sees them when it fetches."""

    check_signature = upload.Cloud.check_signature

    def __init__(self):
        self.request, self.tars, self.objects = None, [], {}  # tars: (sha256, size, url path, node)
        self.said, self.links, self.reads = [], 0, []  # reads: (path, Range)
        self.fail = {}  # {step: status}, a step being a route or "get"
        self.host = f"https://{m.BUCKET_HOST}"
        self.before_get = lambda path: None
        self.bad = {}  # {path: status}
        self.unpacked = set()  # paths answered in full whatever part is asked for, and without a length
        self.given, self.is_old = 0, lambda link, asked: False  # links given, and whether one is too old by now
        self.cut = ()  # "tar" or "list": the connection ends before the last byte of such an answer
        cloud = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, body=b"", headers=(), sent=None):
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body[:sent])

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                step = self.path.removeprefix("/api/node-backups/")
                if step in cloud.fail:
                    return self.answer(cloud.fail[step], b"{}")
                cloud.check_signature(self.headers, body)
                said = json.loads(body)
                assert said["action"] == step
                if step == "fetch":
                    assert set(said) == SAID, said
                    cloud.said.append(said)
                    return self.answer(200, json.dumps({"request": cloud.request}).encode())
                assert step == "fetch-links"
                assert (said["request"], said["what"]) == (cloud.request["id"], cloud.request["what"])
                assert 1 <= len(said["tars"]) <= 40
                cloud.links += 1
                tars = []
                for n in said["tars"]:
                    sha256, size, path, node = cloud.tars[n]
                    cloud.given += 1
                    url = f"{cloud.host}{path}?link={cloud.given}&asked={len(said['tars'])}"
                    tars.append({"tar": n, "sha256": sha256, "size": size, "url": url, "node": node})
                return self.answer(200, json.dumps({"tars": tars}).encode())

            def do_GET(self):
                part = self.headers["Range"]
                path, _, query = self.path.partition("?")
                cloud.reads.append((path, part))
                if query and (status := cloud.is_old(*(int(one.split("=")[1]) for one in query.split("&")))):
                    return self.answer(status)
                cloud.before_get(path)
                if path in cloud.bad:
                    return self.answer(cloud.bad[path])
                if "get" in cloud.fail:
                    return self.answer(cloud.fail["get"], headers=[("Location", "/elsewhere")])
                body = cloud.objects.get(path)
                if body is None:
                    return self.answer(404)
                if path in cloud.unpacked:
                    self.send_response(200)
                    self.end_headers()
                    return self.wfile.write(body)
                if part is None:
                    return self.answer(200, body, sent=-1 if "tar" in cloud.cut else None)
                first, last = (int(n) for n in re.fullmatch(r"bytes=(\d+)-(\d+)", part).groups())
                if first >= len(body):
                    return self.answer(416)
                body, size = body[first : last + 1], len(body)
                headers = [("Content-Range", f"bytes {first}-{first + len(body) - 1}/{size}")]
                return self.answer(206, body, headers, sent=-1 if "list" in cloud.cut else None)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def hold(self, body, node=1, sha256=None):
        """Put a tar into the bucket, of which mdma says these."""
        path = f"/bucket/{len(self.tars)}.tar"
        self.objects[path] = body
        self.tars.append((sha256 or hashlib.sha256(body).hexdigest(), len(body), path, node))


def tar_of(files):
    """The very tar the uploader makes of {path: (content, minute)}."""
    with tempfile.TemporaryDirectory() as folder:
        batch = {}
        for path, (content, minute) in files.items():
            file = Path(folder, path)
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(content)
            os.utime(file, (minute * 60, minute * 60))
            batch[path] = [len(content), minute * 60 * 10**9]
        return b"".join(m.tar_stream(folder, batch))


def raw(files, **more):
    """A tar of {path: content} by this machine's `tarfile`, with these fields in each header."""
    out = b""
    for path, content in files.items():
        info = tarfile.TarInfo(path)
        info.size, info.mtime = len(content), (MINUTE - 5) * 60
        for field, value in more.items():
            setattr(info, field, value)
        out += info.tobuf(tarfile.PAX_FORMAT) + content + bytes(-len(content) % 512)
    return out + bytes(1024)


def copy(index, minute, app=APP, proof=True):
    """A full copy with its manifest, and its proof: {path: (content, minute)}."""
    name = f"{app}/{index:020}.5.{index}-{index:032x}.snap"
    ends = ("", ".manifest", ".proof") if proof else ("", ".manifest")
    return {name + end: (f"{name}{end}".encode() * 50, minute) for end in ends}


def pack(minute, node=1):
    return {f"pieces/{minute}.{node}.{minute:016x}.pack": (b"pack %d %d" % (minute, node), minute)}


def segment(number, app=APP):
    return {f"{app}/segments/{number:064x}": (b"segment %d" % number, 1)}


def below(node, *files):
    """{path in the folder of a request: content} of files that `node` uploaded."""
    return {
        path if path.startswith("pieces/") else f"{node}/{path}": content
        for group in files
        for path, (content, _) in group.items()
    }


class Case(upload.Case):
    def setUp(self):
        with mock.patch.object(upload, "Cloud", Cloud):
            super().setUp()
        self.room = mock.patch.object(m, "FETCH_FREE_PERCENT", 0)  # however full this disk is
        self.room.start()
        self.addCleanup(self.room.stop)
        pause = mock.patch.object(m, "PAUSE_SECONDS", 0, create=True)
        pause.start()
        self.addCleanup(pause.stop)
        self.back = self.root / ".brought-back"
        self.back.mkdir()
        self.logged = []
        patch = mock.patch.object(m, "log", self.logged.append)
        patch.start()
        self.addCleanup(patch.stop)

    def ask(self, id="r-1", what="state", app=APP, minute=MINUTE):
        self.cloud.request = {"id": id, "app": app, "minute": minute, "what": what, "tars": len(self.cloud.tars)}

    def fetcher(self):
        return m.Fetcher(str(self.root), m.Mdma("https://mdma.example.test", str(self.key)))

    def there(self, id="r-1"):
        """{path: content} of what was brought back, without the markers. A copy is below its node."""
        folder = self.back / id
        files = {str(f.relative_to(folder)): f.read_bytes() for f in folder.rglob("*") if f.is_file()}
        return {path: content for path, content in files.items() if path not in ("state.json", "files.json")}

    def assert_there(self, *files, id="r-1", of=None):
        """`files` came from node 1, those in `of` from the node named there."""
        want = below(1, *files)
        for node, group in (of or {}).items():
            want |= below(node, *group)
        self.assertEqual(self.there(id), want)

    def assert_nothing(self):
        self.assertEqual(list(self.back.iterdir()), [])

    def last(self, *fields):
        said = self.cloud.said[-1]
        return tuple(said[field] for field in fields)

    def disk(self, free):
        return lambda _: mock.Mock(f_bavail=free, f_blocks=10_000, f_frsize=4096, f_favail=9, f_files=10)

    @contextlib.contextmanager
    def room_for(self, blocks):
        with (
            mock.patch.object(m, "FETCH_FREE_PERCENT", 25),
            mock.patch.object(m.os, "statvfs", self.disk(free=2500 + blocks)),
        ):
            yield

    def small(self):
        """A state that can be built, from two tars."""
        self.files = [copy(16, MINUTE - 9), pack(MINUTE)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()


class WhatComesBack(Case):
    def test_only_what_the_state_is_built_from(self):
        newest, older = copy(48, MINUTE - 5, proof=False), copy(32, MINUTE - 3000)
        edge = MINUTE - 3000 - DAY
        packs = [pack(edge), pack(MINUTE), pack(MINUTE, node=3), pack(MINUTE + DAY)]
        others = {
            "cluster-key/1.0": (b"key", 1),
            "code/" + "a" * 64: (b"code", 1),
            f"{APP}/{64:020}.5.1-64-9-k.snap": (b"whole state", MINUTE - 1),
            f"{APP}/{64:020}.5.1-64-9-k.snap.manifest": (b"whole state", MINUTE - 1),
            **{f"{of}/{16:020}.5.16-{16:032x}.snap{end}": (b"x", MINUTE - 1)
               for of in ("system", "session-0", "tenant-acme", "app-12", f"x/{APP}") for end in ("", ".manifest")},
            f"{APP}/{80:020}.5.80-{80:032x}.snap": (b"no manifest", MINUTE - 1),
            "pieces/notes": (b"x", MINUTE),
            f"{APP}/other": (b"x", MINUTE),
            **segment(1),
        }  # fmt: skip
        # One of the first tar is larger than a piece that is read at once.
        first = {**newest, **others, f"app-0/{16:020}.5.16-{16:032x}.snap": (b"x" * 200_000, MINUTE - 1)}
        self.cloud.hold(tar_of(first))
        self.cloud.hold(tar_of({**older, **copy(16, MINUTE - 6000), **packs[0], **pack(edge - 1)}))
        self.cloud.hold(tar_of({**packs[1], **copy(64, MINUTE + 1)}))
        self.cloud.hold(tar_of({**packs[1], **packs[3], **pack(MINUTE + DAY + 1)}))
        self.cloud.hold(tar_of(packs[2]), node=3)
        self.ask()
        fetcher = self.fetcher()
        fetcher.run_pass()
        self.assert_there(newest, older, *packs)
        self.assertEqual(json.loads((self.back / "r-1/state.json").read_text()), self.cloud.request | {"skipped": []})
        self.assertFalse((self.back / "r-1" / m.UNFINISHED).exists())
        size = sum(len(content) for content in self.there().values())
        self.assertEqual(self.last("request", "what", "step", "error", "tarsRead"), ("r-1", "state", "done", None, 5))
        self.assertEqual(self.last("files", "bytes", "bytesFetched"), (len(self.there()), size, size))
        # Once it is there, neither this process nor the next one reads anything again.
        reads = len(self.cloud.reads)
        fetcher.run_pass()
        self.fetcher().run_pass()
        self.assertEqual((len(self.cloud.reads), self.last("step")), (reads, ("done",)))

    def test_many_tars_and_long_names(self):
        app = "a" * 100
        self.files = [copy(16, MINUTE - 9, app)] + [pack(MINUTE - n) for n in range(90)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask(app=app)
        self.fetcher().run_pass()
        self.assert_there(*self.files)
        self.assertEqual(self.cloud.links, 6)

    def test_the_last_proof_of_a_copy_counts(self):
        files = copy(16, MINUTE - 9)
        proof = next(path for path in files if path.endswith(".proof"))
        later = {proof: (b"a later proof", MINUTE + 5)}
        for id, tars in (("r-1", (later, files)), ("r-2", (files, later))):
            self.cloud.tars = []
            for tar in tars:
                self.cloud.hold(tar_of(tar))
            self.ask(id)
            with mock.patch.object(m, "MAX_LINKS", 1):  # one after the other
                self.fetcher().run_pass()
            self.assert_there(files, later, id=id)

    def test_no_copy_from_before_the_minute(self):
        self.cloud.hold(tar_of({**copy(16, MINUTE + 1), **pack(MINUTE)}))
        self.ask()
        self.fetcher().run_pass()
        self.assertEqual(self.last("step", "error"), (None, "no-copy"))
        self.assert_nothing()

    def test_bytes_of_files_only_where_the_node_lacks_them(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        self.cloud.tars = []
        self.cloud.hold(tar_of({**segment(1), **segment(2), **segment(3), **segment(4, "app-2")}))
        for number, content in ((1, segment(1)[f"{APP}/segments/{1:064x}"][0]), (2, b"cut")):
            self.put(f"{APP}/segments/{number:064x}", content)
        self.ask(what="files")
        fetcher.run_pass()
        self.assert_there(*self.files, segment(2), segment(3))
        self.assertEqual(self.last("what", "step"), ("files", "done"))
        self.assertTrue((self.back / "r-1/state.json").exists() and (self.back / "r-1/files.json").exists())

    def test_bytes_of_files_alone_are_not_brought(self):
        self.cloud.hold(tar_of(segment(1)))
        self.ask(what="files")
        self.fetcher().run_pass()
        self.assertEqual((self.last("error"), self.cloud.reads), (("state-missing",), []))
        self.assert_nothing()

    def test_nothing_brought_back_is_uploaded(self):
        self.small()
        self.fetcher().run_pass()
        self.put("own")
        for file in self.back.rglob("*"):
            os.utime(file, (1, 1))
        found = [path for parts in (False, True) for path, *_ in m.scan(self.root, time.time(), set(), parts)]
        self.assertEqual(found, ["own"])


class WhereFrom(Case):
    def test_links_lead_to_the_bucket_only(self):
        self.small()
        for host in (
            "http://storage.googleapis.com",
            "https://storage.googleapis.com.example.test",
            "https://storage.googleapis.com:444",
            "https://storage.googleapis.com@example.test",
            "https://example.test",
            "file://",
        ):
            with self.subTest(host):
                self.cloud.host = host
                self.fetcher().run_pass()
                self.assertEqual((self.last("error"), self.cloud.reads), (("bad-url",), []))
                self.assertEqual(self.there(), {})

    def test_no_redirect_is_followed(self):
        self.small()
        for status in (301, 302, 307, 308):
            self.cloud.reads, self.cloud.fail = [], {"get": status}
            self.fetcher().run_pass()
            self.assertEqual(self.last("error"), ("bucket-refused",))
            self.assertNotIn("/elsewhere", [path for path, _ in self.cloud.reads])
            self.assertEqual(self.there(), {})

    def test_an_answer_about_other_tars_is_refused(self):
        self.small()
        for wrong in ([("0" * 64, 5, "/x", None)], [("0" * 64, 5, "/x", -1)], [("0" * 64, 5, "/x", "1")], [("0" * 64, 5)], [("0" * 63, 5, "/x")], [("0" * 64, True, "/x")], [("0" * 64, 0, "/x")], [(1, 5, "/x")]):
            with self.subTest(wrong), mock.patch.object(m.Mdma, "_post", self.answer_links(wrong)):
                with self.assertRaises(m.Failed) as failed:
                    self.fetcher().mdma.fetch_links(self.cloud.request, [0])
                self.assertEqual(str(failed.exception), "mdma-refused")
        with mock.patch.object(m.Mdma, "_post", self.answer_links([("0" * 64, 5, "/x")])), self.assertRaises(m.Failed):
            self.fetcher().mdma.fetch_links(self.cloud.request, [1])

    def answer_links(self, tars):
        keys = ("sha256", "size", "url", "node")
        answer = [{"node": 1} | dict(zip(keys, tar, strict=False)) | {"tar": n} for n, tar in enumerate(tars)]
        for tar in answer:
            if "url" in tar:
                tar["url"] = self.cloud.host + tar["url"]
        return lambda *_: {"tars": answer}


class BadTars(Case):
    def skipped(self, error, damage):
        """The tar that `damage` leaves is left out and told, once and after a restart, and the other one comes back."""
        self.cloud.tars, self.cloud.objects, self.cloud.said = [], {}, []
        self.number += 1
        id = f"r-{self.number}"
        self.small()
        self.ask(id)
        damage()
        self.ask(id)
        fetcher = self.fetcher()
        fetcher.run_pass()
        told = ("done", None, [{"node": 1, "error": error, "tars": 1}])
        self.assertEqual(self.last("step", "error", "skipped"), told)
        self.assert_there(self.files[0], id=id)
        reads = len(self.cloud.reads)
        fetcher.run_pass()
        self.fetcher().run_pass()
        self.assertEqual((len(self.cloud.reads), self.last("step", "error", "skipped")), (reads, told))

    number = 0

    def object(self, number=1):
        return self.cloud.tars[number][2]

    def change(self, body):
        """The bucket holds `body` as the last tar; mdma still gives the checksum it was uploaded with."""
        self.cloud.objects[self.object()] = body

    def test_a_missing_tar(self):
        self.skipped("tar-missing", lambda: self.cloud.objects.pop(self.object()))

    def test_when_nothing_is_left_it_stops_and_is_not_tried_again(self):
        self.small()
        for fail in ({"get": 403}, {}):  # the second time, the copy is the only one missing
            self.cloud.objects.pop(self.object(0), None)
            self.cloud.fail = fail
            fetcher = self.fetcher()
            fetcher.run_pass()
            told = [{"node": 1, "error": "tar-missing", "tars": 2 if fail else 1}]
            self.assertEqual(self.last("request", "step", "error", "skipped"), ("r-1", None, "tar-missing", told))
            self.assert_nothing()
            reads = len(self.cloud.reads)
            fetcher.run_pass()
            self.assertEqual((len(self.cloud.reads), self.last("error")), (reads, ("tar-missing",)))

    def test_when_no_bytes_of_files_are_left_it_stops(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        self.cloud.tars = []
        self.cloud.hold(b"x" * 4096)
        self.ask(what="files")
        fetcher.run_pass()
        self.assertEqual(self.last("step", "error"), (None, "tar-damaged"))

    def test_a_tar_that_is_gone_once_its_list_was_read(self):
        def damage():
            whole = self.cloud.objects[self.object()]
            self.cloud.before_get = lambda path: (
                self.cloud.reads[-1][1] is None and self.cloud.objects.pop(self.object(), None)
            )
            assert whole

        self.skipped("tar-missing", damage)

    def test_a_tar_of_another_size(self):
        self.skipped("tar-wrong-size", lambda: self.change(self.cloud.objects[self.object()][:-512]))
        self.skipped("tar-wrong-size", lambda: self.change(self.cloud.objects[self.object()] + bytes(512)))
        self.skipped("tar-wrong-size", lambda: self.change(b""))

    def test_a_tar_of_another_size_once_its_list_was_read(self):
        def damage():
            whole = self.cloud.objects[self.object()]
            self.cloud.before_get = lambda path: self.cloud.reads[-1][1] is None and self.change(whole + b"x")

        self.skipped("tar-wrong-size", damage)
        self.cloud.before_get = lambda path: None

    def test_a_tar_answered_in_full(self):
        self.skipped("tar-wrong-size", lambda: self.cloud.unpacked.add(self.object()))

    def test_a_tar_answered_in_full_once_its_list_was_read(self):
        def damage():
            self.cloud.unpacked = set()
            self.cloud.before_get = lambda path: (
                self.cloud.reads[-1][1] is None and self.cloud.unpacked.add(self.object())
            )

        self.skipped("tar-wrong-size", damage)

    def test_a_tar_the_bucket_refuses(self):
        for status in (401, 410, 412):
            with self.subTest(status, of="list"):
                self.skipped("tar-missing", lambda status=status: self.cloud.bad.update({self.object(): status}))
            self.cloud.bad = {}
            with self.subTest(status, of="content"):

                def damage(status=status):
                    self.cloud.before_get = lambda path: (
                        self.cloud.reads[-1][1] is None and self.cloud.bad.update({self.object(): status})
                    )

                self.skipped("tar-missing", damage)
            self.cloud.bad, self.cloud.before_get = {}, lambda path: None

    def test_an_answer_that_may_pass_costs_no_tar(self):
        for status in (400, 408, 429, 500, 503):
            with self.subTest(status):
                self.cloud.tars, self.cloud.objects = [], {}
                self.small()
                self.ask(f"r-{status}")
                self.cloud.bad = {self.object(): status}
                fetcher = self.fetcher()
                fetcher.run_pass()
                self.assertEqual(self.last("step", "error", "skipped"), (None, "bucket-refused", []))
                self.cloud.bad = {}
                fetcher.run_pass()
                self.assert_there(*self.files, id=f"r-{status}")

    def test_a_tar_with_another_checksum(self):
        def damage():
            whole = bytearray(self.cloud.objects[self.object()])
            whole[whole.index(b"pack %d" % MINUTE)] ^= 1
            self.change(bytes(whole))

        self.skipped("tar-damaged", damage)
        self.assertIn((self.object(), None), self.cloud.reads)  # its list told nothing

    def test_a_tar_that_became_another_one(self):
        self.small()
        real = m.Fetcher.fetch

        def fetch(fetcher):
            self.cloud.tars.pop()
            self.cloud.hold(tar_of(pack(MINUTE, node=2)))
            real(fetcher)

        with mock.patch.object(m.Fetcher, "fetch", fetch):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("mdma-refused",))
        self.assertNotIn(next(iter(pack(MINUTE))), self.there())

    def test_a_tar_that_is_not_whole(self):
        whole = tar_of(pack(MINUTE))
        header = bytearray(tar_of({**pack(MINUTE), **pack(MINUTE + 1)}))
        header[1024 + 5] ^= 1  # the second file's: `tarfile` takes it for the end
        for body in (whole[:-1024], whole[:-1025], whole + bytes(1024), whole[:600], b"x" * 4096, bytes(header)):
            with self.subTest(len(body)):
                self.cloud.reads = []
                self.skipped("tar-damaged", lambda body=body: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_a_tar_with_anything_but_plain_files(self):
        name = next(iter(pack(MINUTE)))
        kinds = (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.GNUTYPE_SPARSE)
        for kind in kinds:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, "/etc/passwd"
            body = info.tobuf(tarfile.PAX_FORMAT) + bytes(1024)
            with self.subTest(kind):
                self.skipped("tar-damaged", lambda body=body: (self.cloud.tars.pop(), self.cloud.hold(body)))
        info = tarfile.TarInfo(name)
        info.size, info.pax_headers = 512, {"GNU.sparse.map": "0,512", "GNU.sparse.size": "512"}
        body = info.tobuf(tarfile.PAX_FORMAT) + bytes(512 + 1024)
        self.skipped("tar-damaged", lambda: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_a_tar_of_more_files_than_the_uploader_puts_in_one(self):
        with mock.patch.object(m, "BATCH_FILES", 3):  # the copy's tar has three
            body = tar_of({f"x/{n}": (b"x", 1) for n in range(4)})
            self.skipped("tar-damaged", lambda: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_headers_without_end(self):
        info = tarfile.TarInfo("x")
        info.type = tarfile.GNUTYPE_LONGNAME
        body = info.tobuf(tarfile.GNU_FORMAT) * 5000 + bytes(1024)
        self.skipped("tar-damaged", lambda: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_a_header_that_asks_for_much_memory(self):
        info = tarfile.TarInfo("x")
        info.type, info.size = tarfile.XHDTYPE, 2**31
        body = info.tobuf(tarfile.PAX_FORMAT) + bytes(1024)
        self.skipped("tar-damaged", lambda: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_headers_the_uploader_never_writes(self):
        name = next(iter(pack(MINUTE)))
        extended = tarfile.TarInfo._create_pax_generic_header
        twice = extended({"path": name}, tarfile.XHDTYPE, "utf-8")
        whole = raw({name: b"x"})
        bodies = {
            "another key": raw({name: b"x"}, pax_headers={"comment": "x"}),
            "a long one": raw({f"{name}/{'a' * 2000}": b"x"}),
            "one after another": twice + twice + whole,
            "for all files": extended({"path": name}, tarfile.XGLTYPE, "utf-8") + whole,
            "of no file": whole[:-1024] + twice + bytes(1024),
            "a number that is none": raw({name: b"x"}, pax_headers={"size": "1e1"}),
            **{f"time {time}": raw({name: b"x"}, pax_headers={"mtime": time}) for time in ("-inf", "nan", "1e400", "-1")},
            "a size below nothing": raw({name: b""}, pax_headers={"size": "-512"}),  # back to its own header
        }
        for time_ in (2**62, -5):  # in the header's own field, as other programs write them
            info = tarfile.TarInfo(name)
            info.size, info.mtime = 1, time_
            bodies[f"time field {time_}"] = info.tobuf(tarfile.GNU_FORMAT) + b"x" + bytes(511 + 1024)
        for what, body in bodies.items():
            with self.subTest(what):
                self.skipped("tar-damaged", lambda body=body: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_a_file_larger_than_its_own_header_can_say(self):
        info = tarfile.TarInfo("large")
        info.size = 9 * 2**30
        header = info.tobuf(tarfile.PAX_FORMAT)
        size = len(header) + info.size + 1024
        read = lambda at, count: (header + bytes(count))[at : at + count] if at < len(header) else bytes(count)
        self.assertEqual(list(m.members(read, size)), [("large", len(header), info.size, 0)])

    def test_a_size_below_nothing(self):
        info = tarfile.TarInfo(next(iter(pack(MINUTE))))
        info.pax_headers = {"size": "-1536"}  # back to its own header
        body = info.tobuf(tarfile.PAX_FORMAT) + bytes(1024)
        self.skipped("tar-damaged", lambda: (self.cloud.tars.pop(), self.cloud.hold(body)))

    def test_no_path_leaves_the_folder(self):
        self.small()
        copies = copy(32, MINUTE - 2)
        planted = {}
        for path, (content, _) in copies.items():
            name = path.split("/")[1]
            for wrong in (f"../{path}", f"/{path}", f"{APP}/../../{path}", f"./{path}", f"{APP}//{name}", f"{path}\n"):
                planted[wrong] = content
        planted[f"pieces/../{MINUTE}.1.{1:016x}.pack"] = b"x"
        out = io.BytesIO()
        for path, content in planted.items():
            info = tarfile.TarInfo(path)
            info.size, info.mtime = len(content), (MINUTE - 2) * 60
            out.write(info.tobuf(tarfile.PAX_FORMAT) + content + bytes(-len(content) % 512))
        self.cloud.hold(out.getvalue() + bytes(1024))
        self.ask()
        self.fetcher().run_pass()
        self.assertEqual(self.last("step"), ("done",))
        self.assert_there(*self.files)
        self.assertEqual([p.name for p in self.home.iterdir() if p.name not in ("backup", "key.pem")], [])

    def test_no_link_on_the_disk_is_followed(self):
        self.small()
        outside = self.home / "outside"
        outside.mkdir()
        (self.back / "r-1").symlink_to(outside)
        self.fetcher().run_pass()
        self.assert_there(*self.files)
        self.assertFalse((self.back / "r-1").is_symlink())
        for plant in (os.mkfifo, lambda path: os.symlink(outside / "state.json", path)):
            (self.back / "r-1/state.json").rename(outside / "state.json")
            plant(self.back / "r-1/state.json")
            self.cloud.reads = []
            self.fetcher().run_pass()
            self.assertEqual((self.last("step"), len(self.cloud.reads)), (("done",), 2))
            self.assertTrue(stat.S_ISREG(os.lstat(self.back / "r-1/state.json").st_mode))
        (outside / "state.json").unlink()
        self.ask("r-2")
        (self.back / "r-2").mkdir()
        (self.back / "r-2/pieces").symlink_to(outside)
        self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("disk-unwritable",))
        self.assertEqual(list(outside.iterdir()), [])


class EachNode(Case):
    """Nothing that node 2 uploads takes away what node 1 did."""

    def with_false(self, *files):
        self.small()
        for group in files:
            self.cloud.hold(tar_of(group), node=2)
        self.ask()
        self.fetcher().run_pass()
        self.assertEqual(self.last("step"), ("done",))

    def test_newer_copies(self):
        false = [copy(32, MINUTE - 1), copy(48, MINUTE - 1), copy(64, MINUTE)]
        self.with_false(*false)
        self.assert_there(*self.files, of={2: false[1:]})

    def test_a_copy_of_the_same_name(self):
        for minute, comes in ((MINUTE - 1, True), (MINUTE - 100, True), (MINUTE + 1, False)):
            with self.subTest(minute):
                self.cloud.tars = []
                name = next(iter(copy(16, 1)))
                false = {name + end: (b"false", minute) for end in ("", ".manifest", ".proof")}
                self.with_false(false)
                self.assert_there(*self.files, of={2: [false] if comes else []})
                self.cloud.request = None
                self.fetcher().run_pass()

    def test_a_manifest_or_proof_goes_with_no_other_node_s_copy(self):
        files = copy(32, MINUTE - 1)
        name = next(iter(files))
        self.small()
        self.cloud.hold(tar_of({name: files[name]}))
        self.cloud.hold(tar_of({path: file for path, file in files.items() if path != name}), node=2)
        self.ask()
        self.fetcher().run_pass()
        self.assert_there(*self.files)

    def test_a_pack_of_another_node(self):
        (name, _), = pack(MINUTE).items()
        self.with_false({name: (b"false", MINUTE + 5)}, pack(MINUTE - 1, node=1), pack(MINUTE, node=22), pack(MINUTE, node=2))
        self.assert_there(*self.files, pack(MINUTE, node=2))

    def test_a_segment_of_the_same_name(self):
        self.with_false()
        fetcher = self.fetcher()
        self.cloud.tars = []
        name = next(iter(segment(1)))
        self.cloud.hold(tar_of(segment(1)))
        self.cloud.hold(tar_of({name: (b"false", 5)}), node=2)
        self.ask(what="files")
        fetcher.run_pass()
        self.assert_there(*self.files, segment(1), of={2: [{name: (b"false", 5)}]})

    def test_a_tar_that_is_not_what_was_said(self):
        self.small()
        self.cloud.hold(tar_of({**copy(32, MINUTE - 1), **pack(MINUTE, 2)}), node=2, sha256="0" * 64)
        self.cloud.hold(tar_of(copy(48, MINUTE - 2)), node=2, sha256="0" * 64)
        older = copy(20, MINUTE - 50)
        self.cloud.hold(tar_of(older), node=2)
        self.ask()
        self.fetcher().run_pass()
        # Its next copy comes instead.
        self.assert_there(*self.files, of={2: [older]})
        self.assertEqual(self.last("step", "skipped"), ("done", [{"node": 2, "error": "tar-damaged", "tars": 2}]))
        self.assertIn("2 tars of node 2 were left out: tar-damaged", self.logged)

    def test_many_tars_that_are_not_what_was_said_cost_little_time(self):
        self.small()
        for n in range(40):
            self.cloud.hold(tar_of(copy(100 + n, MINUTE - 100 + n)), node=2, sha256="0" * 64)
        self.ask()
        fetcher = self.fetcher()
        finish, left = fetcher.finish, []
        fetcher.finish = lambda: (left.extend((self.back / "r-1" / m.UNFINISHED).iterdir()), finish())
        with mock.patch.object(m, "MAX_LIES", 3):
            fetcher.run_pass()
        self.assertEqual(left, [], "they take no room")
        self.assert_there(*self.files)
        self.assertEqual(self.last("skipped"), ([{"node": 2, "error": "tar-damaged", "tars": 40}],))
        self.assertEqual(sum(part is None for _, part in self.cloud.reads), 2 + 4)

    def test_the_files_of_two_nodes_are_counted_apart(self):
        self.cloud.hold(tar_of(copy(32, MINUTE - 1)), node=2)
        with mock.patch.object(m, "MAX_WANTED", 4):
            self.with_false()
        self.assert_there(*self.files, of={2: [copy(32, MINUTE - 1)]})

    def test_more_files_than_are_taken_of_one_node(self):
        for files in (copy(32, MINUTE - 1), {**pack(MINUTE, 2), **pack(MINUTE - 1, 2)}, pack(MINUTE - 2, 2)):
            self.cloud.hold(tar_of(files), node=2)
        with mock.patch.object(m, "MAX_WANTED", 4):  # as many as node 1 has
            self.with_false()
        self.assert_there(*self.files)
        self.assertEqual(self.last("skipped"), ([{"node": 2, "error": "too-many-files", "tars": 3}],))

    def test_more_bytes_than_there_is_room_for(self):
        large = {path: (content * 1000, at) for path, (content, at) in copy(32, MINUTE - 1).items()}
        blocks = sum(m.on_blocks(len(content)) for content, _ in large.values()) // m.DISK_BLOCK
        # Alone they would fit. Node 1 has four files of a block each.
        with self.room_for(blocks + 1 + 3):
            self.with_false(large, pack(MINUTE, 2))
        self.assert_there(*self.files)
        self.assertEqual(self.last("skipped"), ([{"node": 2, "error": "no-room", "tars": 2}],))


    def test_names_no_disk_takes(self):
        numbers = ("5" * 220, "\N{ARABIC-INDIC DIGIT FIVE}" * 100, "\N{ARABIC-INDIC DIGIT FIVE}")
        names = [f"{APP}/{32:020}.{number}.32-{32:032x}.snap" for number in numbers]
        self.small()
        for name in names:
            self.cloud.hold(raw({name + end: b"false" for end in ("", ".manifest")}), node=2)
        self.cloud.hold(raw({f"pieces/{MINUTE}.{'0' * 230}2.{1:016x}.pack": b"false"}), node=2)
        self.ask()
        self.fetcher().run_pass()
        self.assertEqual(self.last("step", "error"), ("done", None))
        self.assert_there(*self.files)

    def test_a_time_that_is_none(self):
        name = next(iter(copy(32, 1)))
        self.small()
        for number, time_ in enumerate(("-inf", "nan")):
            self.cloud.hold(raw({name + end: b"false" for end in ("", ".manifest")}, pax_headers={"mtime": time_}), node=2 + number)
        self.ask()
        self.fetcher().run_pass()
        self.assert_there(*self.files)
        self.assertEqual([(one["node"], one["error"]) for one in self.last("skipped")[0]], [(2, "tar-damaged"), (3, "tar-damaged")])

    def test_packs_go_with_their_own_node_s_copies(self):
        """An old copy brings no more of the others' packs, but for a node without a copy."""
        old = MINUTE - 100_000
        self.small()
        self.cloud.hold(tar_of(pack(old)))
        self.cloud.hold(tar_of({**copy(8, old), **pack(old, 2)}), node=2)
        self.cloud.hold(tar_of(pack(old, 3)), node=3)
        self.ask()
        self.fetcher().run_pass()
        self.assert_there(*self.files, of={2: [copy(8, old), pack(old, 2)], 3: [pack(old, 3)]})

    def busy(self, of_list):
        """Node 2's tars, which come first, give nothing until all of node 1's were read."""
        for n in range(3 * m.AT_ONCE):
            self.cloud.hold(tar_of(pack(MINUTE - n, 2)), node=2)
        self.files = [copy(16, MINUTE - 9), *(pack(MINUTE - n) for n in range(5))]
        first = len(self.cloud.tars)
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()
        left, over, waited = {tar[2] for tar in self.cloud.tars[first:]}, threading.Event(), []

        def before(path):
            if (self.cloud.reads[-1][1] is not None) != of_list:
                return
            if path in left:
                left.discard(path)
                if not left:
                    over.set()
            elif not over.wait(3):
                waited.append(path)

        self.cloud.before_get = before
        with mock.patch.object(m, "MAX_LINKS", 4):  # the first of them all lead to node 2's
            self.fetcher().run_pass()
        self.assertEqual((self.last("step"), waited), (("done",), []))

    def test_the_lists_of_one_node_hold_up_no_other(self):
        self.busy(of_list=True)

    def test_the_tars_of_one_node_hold_up_no_other(self):
        self.busy(of_list=False)

    def test_bytes_read_in_vain_count(self):
        for n in range(10):
            large = {path: (content * 20, at) for path, (content, at) in copy(100 + n, MINUTE - 100 + n).items()}
            self.cloud.hold(tar_of(large), node=2, sha256="0" * 64)
        with mock.patch.object(m, "MAX_SPARE", 50_000):
            self.with_false()
        self.assert_there(*self.files)
        self.assertEqual(sum(part is None for _, part in self.cloud.reads), 2 + m.COPIES)

    def test_lists_that_take_many_reads(self):
        wide = {f"x/{n}": (b"x" * 70_000, 1) for n in range(6)}  # each header lies beyond what is read at once
        for n in range(20):
            self.cloud.hold(tar_of({**wide, **pack(MINUTE - n, 2)}), node=2)
        with mock.patch.object(m, "MAX_READS", 10, create=True):
            self.with_false()
        self.assert_there(*self.files)
        self.assertEqual(self.last("skipped"), ([{"node": 2, "error": "too-much-to-read", "tars": 20}],))
        self.assertLess(len(self.cloud.reads), 8 * 7 + 20)  # not the 140 of all of them

    def test_many_files_that_take_a_read_each_are_not_too_much(self):
        """Files of 300 KB, whose headers each take a read: one tar is read, and counted for all of them."""
        each, count = 30, 90 * DAY
        self.cloud.hold(tar_of({path: (bytes(300_000), at) for n in range(each) for path, (_, at) in pack(MINUTE - n).items()}))
        self.ask()
        fetcher = self.fetcher()
        fetcher.begin(self.cloud.request)
        fetcher.ask()
        fetcher.look()
        wanted = fetcher.wanted
        reads, (_, sha256, offset, size, at) = wanted.reads[1], next(iter(wanted.found.values()))
        self.assertGreaterEqual(reads, each)
        for tar in range(1, count // each):
            files = [(path, offset, size, at) for n in range(each) for path in pack(MINUTE - tar * each - n)]
            wanted.add(mock.Mock(tar=tar, node=1, sha256=sha256, size=each * size, reads=reads), files)
        self.assertGreater(wanted.reads[1], 100_000)
        self.assertEqual((len(wanted.found), wanted.told()), (count, []))

    def test_tars_that_hold_little_of_what_is_wanted(self):
        for n in range(3):
            self.cloud.hold(tar_of({"x/other": (b"x" * 100_000, 1), **pack(MINUTE - n, 2)}), node=2)
        for limit, comes in ((400_000, True), (200_000, False)):
            with self.subTest(limit), mock.patch.object(m, "MAX_SPARE", limit, create=True):
                self.cloud.reads = []
                self.with_false()
                self.assert_there(*self.files, of={2: [pack(MINUTE - n, 2) for n in range(3)] if comes else []})
                self.assertEqual(self.last("skipped"), ([] if comes else [{"node": 2, "error": "too-much-to-read", "tars": 3}],))
                self.assertEqual(sum(part is None for _, part in self.cloud.reads), 2 + 3 * comes)
                self.cloud.request, self.cloud.tars = None, self.cloud.tars[:3]
                self.fetcher().run_pass()


class Links(Case):
    def test_one_that_is_too_old_is_asked_for_again(self):
        for status in (400, 403):
            with self.subTest(status):
                self.cloud.tars = []
                self.small()
                self.ask(f"r-{status}")
                self.cloud.is_old = lambda link, asked, status=status: asked > 1 and status
                self.fetcher().run_pass()
                self.assertEqual(self.last("step", "error", "skipped"), ("done", None, []))
                self.assert_there(*self.files, id=f"r-{status}")

    def test_one_is_asked_for_again_before_it_is_too_old(self):
        self.small()
        old = []
        self.cloud.is_old = lambda link, asked: old.append(asked > 1)
        with mock.patch.object(m, "LINK_SECONDS", -1, create=True):
            self.fetcher().run_pass()
        self.assertEqual((self.last("step"), any(old), len(old)), (("done",), False, 4))

    def test_the_next_ones_are_asked_for_with_it(self):
        self.files = [copy(16, MINUTE - 9)] + [pack(MINUTE - n) for n in range(59)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()
        self.cloud.before_get = lambda path: time.sleep(0.01)
        with mock.patch.object(m, "AT_ONCE", 1), mock.patch.object(m, "LINK_SECONDS", 0.3):
            self.fetcher().run_pass()
        self.assert_there(*self.files)
        self.assertLess(self.cloud.links, 30)

    def test_an_outage_is_not_met_with_every_tar(self):
        for n in range(100):
            self.cloud.hold(tar_of(pack(MINUTE - n)))
        self.ask()
        self.cloud.fail = {"get": 503}
        self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("bucket-refused",))
        self.assertLess(len(self.cloud.reads), 3 * m.AT_ONCE)

    def test_a_tar_that_became_another_node_s(self):
        self.small()
        real = m.Fetcher.fetch

        def fetch(fetcher):
            self.cloud.tars[1] = (*self.cloud.tars[1][:3], 2)
            return real(fetcher)

        with mock.patch.object(m.Fetcher, "fetch", fetch):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("mdma-refused",))

    def test_another_tar_by_the_same_number_is_refused(self):
        self.small()
        self.cloud.is_old = lambda link, asked: asked > 1 and (self.cloud.tars.reverse() or 403)
        with mock.patch.object(m, "AT_ONCE", 1):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("mdma-refused",))

    def test_one_read_that_fails_ends_no_other(self):
        self.files = [copy(16, MINUTE - 9)] + [pack(MINUTE - n) for n in range(20)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()
        fetcher, bad = self.fetcher(), self.cloud.tars[3][2]
        self.cloud.before_get = lambda path: self.cloud.reads[-1][1] is None and path != bad and time.sleep(0.05)
        self.cloud.bad = {bad: 503}
        fetcher.run_pass()
        self.assertEqual(self.last("error", "tarsRead"), ("bucket-refused", 20))
        real = m.Fetcher.choose
        with mock.patch.object(m.Fetcher, "choose", lambda self_: (real(self_), self.cloud.bad.update({bad: 503}))):
            self.cloud.bad = {}
            fetcher.run_pass()
        self.assertEqual(self.last("error"), ("bucket-refused",))
        self.assertEqual({path for path in self.there() if not path.startswith(m.UNFINISHED)}, below(1, *self.files).keys() - pack(MINUTE - 2).keys())
        self.cloud.bad, self.cloud.reads = {}, []
        fetcher.run_pass()
        self.assertEqual((self.last("step"), self.cloud.reads), (("done",), [(bad, None)]))
        self.assert_there(*self.files)

    def test_an_mdma_that_fails_ends_no_read(self):
        self.small()
        real, pages = m.Mdma.fetch_links, []

        def fetch_links(mdma, asked, numbers):
            pages.append(numbers)
            if len(pages) >= 4:
                raise m.Failed("mdma-unreachable")
            return real(mdma, asked, numbers)

        self.cloud.before_get = lambda path: self.cloud.reads[-1][1] is None and time.sleep(0.3)
        with mock.patch.object(m, "MAX_LINKS", 1), mock.patch.object(m.Mdma, "fetch_links", fetch_links):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("mdma-unreachable",))
        self.assertEqual({path for path in self.there() if not path.startswith(m.UNFINISHED)}, below(1, self.files[0]).keys())


    def test_a_request_for_links_that_fails_is_made_once_more(self):
        """However many follow: a pass that ended at each would never come to the last tar."""
        self.files = [copy(16, MINUTE - 9)] + [pack(MINUTE - n) for n in range(20)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()
        real, calls, naps = m.Mdma.fetch_links, [], []

        def fetch_links(mdma, asked, numbers):
            calls.append(numbers)
            if len(calls) % 3 == 0:
                raise m.Failed("mdma-unreachable")
            return real(mdma, asked, numbers)

        for seconds in (200, -1):  # the second time each link is asked for again too
            with (
                self.subTest(seconds),
                mock.patch.object(m, "LINK_SECONDS", seconds),
                mock.patch.object(m, "AT_ONCE", 1),
                mock.patch.object(m, "MAX_LINKS", 2),
                mock.patch.object(m, "PAUSE_SECONDS", 0.001, create=True),
                mock.patch.object(m.time, "sleep", naps.append),
                mock.patch.object(m.Mdma, "fetch_links", fetch_links),
            ):
                self.ask(f"r-{seconds}")
                self.fetcher().run_pass()
                self.assertEqual(self.last("step", "error"), ("done", None))
                self.assert_there(*self.files, id=f"r-{seconds}")
        self.assertEqual(naps, [0.001] * (len(calls) // 3))


class Room(Case):
    def test_what_is_there_already_needs_no_room(self):
        self.small()
        self.fetcher().run_pass()
        (self.back / "r-1/state.json").unlink()
        with self.room_for(0):
            self.fetcher().run_pass()
        self.assertEqual(self.last("step", "skipped"), ("done", []))

    def test_too_little_room_refuses_before_anything_is_fetched(self):
        self.small()
        with mock.patch.object(m, "FETCH_FREE_PERCENT", 25), mock.patch.object(m.os, "statvfs", self.disk(free=2606)):
            self.fetcher().run_pass()  # 4 files, of one block each
            self.assertEqual(self.last("step"), ("done",))
        self.ask("r-2")
        self.cloud.reads = []
        with mock.patch.object(m, "FETCH_FREE_PERCENT", 25), mock.patch.object(m.os, "statvfs", self.disk(free=2503)):
            self.fetcher().run_pass()
        self.assertEqual(self.last("step", "error", "bytesFetched"), (None, "no-room", 0))
        self.assertGreater(self.last("bytes")[0], 0)
        self.assertNotIn(None, [part for _, part in self.cloud.reads])
        self.assert_nothing()

    def test_room_that_goes_while_it_fetches(self):
        """The node that needs most is left out then, with what came of it, and the other one's files come back."""
        large = {path: (content * 100, at) for path, (content, at) in copy(32, MINUTE - 1).items()}
        needs = [sum(m.on_blocks(len(content)) for content, _ in files.values()) // m.DISK_BLOCK for files in (large, pack(MINUTE, 2))]
        for left, is_there in ((4 + sum(needs), True), (4 + needs[1], False), (0, None)):
            with self.subTest(left):
                self.cloud.tars, self.cloud.reads = [], []
                self.cloud.hold(tar_of(pack(MINUTE, 2)), node=2)
                self.small()
                self.cloud.hold(tar_of(large), node=2)
                self.ask(f"r-{left}")
                whole = 4 + sum(needs)

                def disk(_, left=left, whole=whole):
                    """Something else takes room once the first tar is there."""
                    here = sum(m.on_blocks(f.stat().st_size) for f in self.back.rglob("*") if f.is_file()) // 4096
                    now = left if any(part is None for _, part in self.cloud.reads) else whole
                    return self.disk(free=2500 + max(0, now - here))(_)

                naps = []
                with (
                    mock.patch.object(m, "AT_ONCE", 1),
                    mock.patch.object(m, "PAUSE_SECONDS", 0.001, create=True),
                    mock.patch.object(m.time, "sleep", naps.append),
                    mock.patch.object(m, "FETCH_FREE_PERCENT", 25),
                    mock.patch.object(m.os, "statvfs", disk),
                ):
                    self.fetcher().run_pass()
                self.assertEqual(set(naps), set() if is_there else {0.001}, "it waits before it chooses again")
                if is_there is None:
                    self.assertEqual(self.last("step", "error"), (None, "no-room"))
                    self.assert_nothing()
                    continue
                self.assertEqual(self.last("step"), ("done",))
                self.assert_there(*self.files, id=f"r-{left}", of={2: [large, pack(MINUTE, 2)] if is_there else []})
                self.assertEqual([one["error"] for one in self.last("skipped")[0]], [] if is_there else ["no-room"])

    def test_too_many_files(self):
        self.small()
        with mock.patch.object(m, "MAX_WANTED", 3):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("too-many-files",))
        self.assert_nothing()


class Interrupted(Case):
    def test_a_marker_that_is_gone_is_noticed(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        (self.back / "r-1/state.json").unlink()
        said = len(self.cloud.said)
        fetcher.run_pass()
        self.assertEqual([one["step"] for one in self.cloud.said[said:]], [None, "done"])
        self.assertTrue((self.back / "r-1/state.json").exists())
        self.cloud.tars = []
        self.cloud.hold(tar_of(segment(1)))
        self.ask(what="files")
        fetcher.run_pass()
        (self.back / "r-1/state.json").unlink()
        fetcher.run_pass()
        self.assertEqual(self.last("step", "error"), (None, "state-missing"))

    def test_killed_at_every_step_it_is_whole_afterwards(self):
        class Death(BaseException):
            pass

        def killer(real, at, before):
            calls = []

            def step(*args, **kwargs):
                calls.append(1)
                if before and len(calls) == at:
                    raise Death
                answer = real(*args, **kwargs)
                if not before and len(calls) == at:
                    raise Death
                return answer

            return step

        steps = [(m.os, "replace", n) for n in range(1, 6)] + [(m.os, "fsync", n) for n in (1, 3, 5, 7, 8)]
        steps += [(m.Mdma, "fetch_links", n) for n in (1, 2)] + [(m.Fetcher, "sync", n) for n in (1, 2, 3)]
        self.small()
        for number, (of, name, at) in enumerate(steps):
            for before in (True, False):
                with self.subTest(name, at=at, before=before):
                    id = f"r-{number}-{before}"
                    self.ask(id)
                    with (
                        mock.patch.object(m, "AT_ONCE", 1),
                        mock.patch.object(of, name, killer(getattr(of, name), at, before)),
                        self.assertRaises(Death),
                    ):
                        self.fetcher().run_pass()
                    whole = below(1, *self.files)
                    for path, content in self.there(id).items():
                        if not path.startswith(m.UNFINISHED):
                            self.assertEqual(content, whole[path])
                    if (self.back / id / "state.json").exists():
                        self.assertEqual(whole.items() - self.there(id).items(), set())
                    again = self.fetcher()
                    again.run_pass()
                    self.assertEqual(self.last("request", "step"), (id, "done"))
                    self.assertEqual(whole.items() - self.there(id).items(), set())

    def test_what_is_there_already_is_not_read_again(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        (self.back / "r-1/state.json").unlink()
        (self.back / "r-1/pieces" / next(iter(pack(MINUTE))).split("/")[1]).write_bytes(b"cut")
        (self.back / "r-1" / m.UNFINISHED).mkdir()
        (self.back / "r-1" / m.UNFINISHED / "1-0").write_bytes(b"half")
        self.cloud.reads = []
        self.fetcher().run_pass()
        self.assert_there(*self.files)
        self.assertEqual([path for path, part in self.cloud.reads if part is None], [self.cloud.tars[1][2]])

    def test_a_connection_that_ends_early_is_tried_again(self):
        self.small()
        fetcher = self.fetcher()
        for cut in ("list", "tar"):
            self.cloud.cut = (cut,)
            fetcher.run_pass()
            self.assertEqual(self.last("step", "error"), (None, "bucket-unreachable"))
            self.assertEqual([p for p in self.there() if not p.startswith(m.UNFINISHED)], [])
        self.cloud.cut = ()
        fetcher.run_pass()
        self.assertEqual(self.last("step", "error"), ("done", None))
        self.assert_there(*self.files)

    def test_an_outage_while_the_lists_are_read_loses_only_the_last_ones(self):
        self.files = [copy(16, MINUTE - 9)] + [pack(MINUTE - n) for n in range(60)]
        for files in self.files:
            self.cloud.hold(tar_of(files))
        self.ask()
        fetcher = self.fetcher()
        self.cloud.before_get = lambda path: path == "/bucket/50.tar" and self.cloud.fail.update(get=503)
        fetcher.run_pass()
        self.assertEqual(self.last("step", "error", "files"), (None, "bucket-refused", None))
        read, = self.last("tarsRead")
        self.assertGreater(read, 50 - 2 * m.AT_ONCE)
        self.cloud.fail, self.cloud.reads, self.cloud.before_get = {}, [], lambda path: None
        fetcher.run_pass()
        self.assertEqual(sum(part is not None for _, part in self.cloud.reads), 61 - read)
        self.assert_there(*self.files)

    def test_an_unexpected_error_names_no_file(self):
        self.small()
        with mock.patch.object(m, "size_at", side_effect=RuntimeError("secret-name")):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("internal",))
        self.assertNotIn("secret-name", " ".join(self.logged))


class Removal(Case):
    def test_gone_once_mdma_does_not_name_it(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        self.cloud.request = None
        fetcher.run_pass()
        self.assert_nothing()
        fetcher.run_pass()
        self.assertEqual(self.last("request", "step", "error", "files"), (None, None, None, None))

    def test_gone_after_a_restart_too_with_whatever_lies_there(self):
        self.small()
        self.fetcher().run_pass()
        (self.back / "planted").write_bytes(b"x")
        outside = self.put("own")
        (self.back / "link").symlink_to(self.root)
        self.cloud.request = None
        self.fetcher().run_pass()
        self.assert_nothing()
        self.assertTrue(outside.exists())

    def test_another_request_takes_its_place(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        self.ask("r-2")
        fetcher.run_pass()
        self.assertEqual([p.name for p in self.back.iterdir()], ["r-2"])
        self.assert_there(*self.files, id="r-2")

    def test_it_ends_at_once_when_mdma_takes_it_back_meanwhile(self):
        self.small()
        fetcher = self.fetcher()
        began = time.monotonic()
        with mock.patch.object(m, "PASS_SECONDS", 0), mock.patch.object(m, "BYTES_PER_SECOND", m.BYTES_PER_SECOND):

            def taken_back(_):
                if self.cloud.reads[-1][1] is None:
                    self.cloud.request, m.BYTES_PER_SECOND = None, 10

            self.cloud.before_get = taken_back
            fetcher.run_pass()
        self.assertLess(time.monotonic() - began, 20)
        self.assertFalse((self.back / "r-1/state.json").exists())
        fetcher.run_pass()
        self.assert_nothing()

    def test_mdma_silent_for_days(self):
        for status in (404, 401, 503):
            with self.subTest(status):
                self.cloud.fail = {}
                self.cloud.tars = []
                self.small()
                fetcher = self.fetcher()
                fetcher.run_pass()
                self.cloud.fail = {"fetch": status}
                for age, stays in ((60, True), (3 * 86400 - 100, True), (-3600, True), (3 * 86400 + 100, False)):
                    answered_at = time.time() - age
                    os.utime(self.back / "r-1", (answered_at, answered_at))
                    fetcher.run_pass()
                    self.assertEqual((self.back / "r-1").exists(), stays, age)
                # It comes back as if it had never been there, should mdma ask again.
                self.cloud.fail = {}
                fetcher.run_pass()
                self.assert_there(*self.files)

    def test_each_answer_counts_from_then_on(self):
        self.small()
        fetcher = self.fetcher()
        fetcher.run_pass()
        os.utime(self.back / "r-1", (1, 1))
        fetcher.run_pass()
        self.cloud.fail = {"fetch": 503}
        fetcher.run_pass()
        self.assertTrue((self.back / "r-1").exists())


class NothingAsked(Case):
    def test_an_mdma_without_the_route_is_asked_in_silence(self):
        self.cloud.fail = {"fetch": 404}
        fetcher = self.fetcher()
        for _ in range(3):
            fetcher.run_pass()
        self.assertEqual((self.logged, self.cloud.reads, self.cloud.links), ([], [], 0))
        self.assert_nothing()

    def test_no_request(self):
        self.fetcher().run_pass()
        self.assertEqual((self.logged, self.cloud.reads, self.cloud.links), ([], [], 0))
        self.assertEqual(self.last("request", "what", "step", "error", "files", "bytes"), (None,) * 6)
        self.assertEqual(self.last("skipped"), ([],))
        self.assert_nothing()

    def test_a_request_that_is_none(self):
        self.small()
        good = self.cloud.request
        for key, values in {
            "id": ("../x", "", ".", "a/b", "a" * 65, 5, None),
            "app": ("system", "pieces", "code", "cluster-key", "session-0", "tenant-acme", "../x", ".restore", "a/b", "", None),
            "what": ("cluster-key", None, []),
            "minute": (-1, 0, True, 1.5, "5", 10**9),
            "tars": (-1, 10**9, "5", None),
        }.items():
            for value in values:
                with self.subTest(key, value=value):
                    self.cloud.request = {**good, key: value}
                    fetcher = self.fetcher()
                    fetcher.run_pass()
                    fetcher.run_pass()
                    self.assertEqual(self.last("request", "error"), (None, "bad-request"))
                    self.assertEqual((self.cloud.reads, self.cloud.links), ([], 0))
                    self.assert_nothing()
        self.cloud.request = {"id": "r-1"}
        self.fetcher().run_pass()
        self.assertEqual(self.logged[-1], "could not ask mdma what to bring back: bad-request")

    def test_the_program_fetches_only_when_told_to(self):
        class Slept(Exception):
            pass

        environ = {"BACKUP_UPLOAD_URL": "https://mdma.example.test", "NODE_KEY_FILE": str(self.key),
                   "BACKUP_DIR": str(self.root), "STATE_FILE": str(self.home / "state.json")}  # fmt: skip
        for args, kind in ((["fetch"], m.Fetcher), ([], m.Uploader)):
            with (
                mock.patch.dict(os.environ, environ),
                mock.patch.object(sys, "argv", ["backup-upload.py", *args]),
                mock.patch.object(m.time, "sleep", side_effect=[None, Slept]),
                mock.patch.object(kind, "run_pass") as run_pass,
                self.assertRaises(Slept),
            ):
                m.main()
            run_pass.assert_called_once()


if __name__ == "__main__":
    unittest.main()
