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
                tars = [
                    {"tar": n, "sha256": cloud.tars[n][0], "size": cloud.tars[n][1], "url": cloud.host + cloud.tars[n][2],
                     "node": cloud.tars[n][3]}
                    for n in said["tars"]
                ]
                return self.answer(200, json.dumps({"tars": tars}).encode())

            def do_GET(self):
                part = self.headers["Range"]
                cloud.reads.append((self.path, part))
                cloud.before_get(self.path)
                if "get" in cloud.fail:
                    return self.answer(cloud.fail["get"], headers=[("Location", "/elsewhere")])
                body = cloud.objects.get(self.path)
                if body is None:
                    return self.answer(404)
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

    def test_room_that_goes_while_it_fetches_ends_it(self):
        self.small()
        free = iter([3000, 3000, 3000])
        with (
            mock.patch.object(m, "AT_ONCE", 1),
            mock.patch.object(m, "FETCH_FREE_PERCENT", 25),
            mock.patch.object(m.os, "statvfs", lambda _: self.disk(next(free, 2500))(_)),
        ):
            self.fetcher().run_pass()
        self.assertEqual(self.last("error"), ("no-room",))
        self.assert_nothing()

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
        self.assertEqual(self.last("step", "error", "tarsRead", "files"), (None, "bucket-refused", 40, None))
        self.cloud.fail, self.cloud.reads, self.cloud.before_get = {}, [], lambda path: None
        fetcher.run_pass()
        self.assertEqual(sum(part is not None for _, part in self.cloud.reads), 21)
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
        self.cloud.before_get = lambda path: self.cloud.reads[-1][1] is None and setattr(self.cloud, "request", None)
        began = time.monotonic()
        with mock.patch.object(m, "PASS_SECONDS", 0), mock.patch.object(m, "BYTES_PER_SECOND", 10):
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
