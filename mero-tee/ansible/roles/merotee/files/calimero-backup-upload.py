#!/usr/bin/env python3
"""Copies the sealed files merod writes to its backup directory off the machine.

Once a minute every finished file not uploaded yet goes into one tar, for which
mdma gives a link that creates one new object of exactly that size and
checksum. The node holds no cloud credential: it signs its requests to mdma
with its TLS key, which mdma has checked against this TD's quote. A file counts
as uploaded only once the bucket and then mdma confirm the object.

The host can write to the backup disk and choose BACKUP_UPLOAD_URL, and mdma
may lie: nothing but regular files under BACKUP_DIR, which merod has sealed,
ever leaves. Error codes and counts are logged, never a file's name or a link.

merod removes files it no longer needs. It reads STATE_FILE to know which it may
remove, so `done` there holds confirmed uploads to that `url` and `bucket` only,
at any moment. scripts/ci/tests/fixtures/ has an example. Another layout needs
another STATE_FORMAT. `answeredAt` there is when mdma last took a report, written
at least every KEPT_SECONDS, or once the upload under way ends: merod sees from it
that this gets through.

The directory may hold any number of files: only the MAX_WAITING that wait the
longest are kept in memory, and the next ones once those are uploaded. New state
backups wait while MAX_DONE uploaded ones are still there; merod removing some
ends that.

The bytes of apps' files, `{app}/segments/{name}`, are parts: one file for each
16 MiB, and at least one for every file of an app. There may be far more of them
than of state backups, so they go after those, in tars of their own, and are
listed in PARTS_FILE beside STATE_FILE, which has no limit and merod never reads.
They never change, so they are sent once: each day mdma is asked to keep the tars
still wanted for 45 days more. A tar of which less than half is wanted is let go,
as are the small ones once they are many, and what is left goes into a new one.

The tar of a state backup that is still there is kept for longer in the same way, after
KEEP_SECONDS, and its time in `done` moves on: `done` says since when the bucket keeps a
file for 45 days. What cannot be kept is sent again after REFRESH_SECONDS. Which tar
holds which is in STATES_FILE, also beside STATE_FILE and safe to lose.

merod may delete a part whose change time and modification time are both before
`parts.keptBefore` of STATE_FILE, while `parts.at` is not in the future and at
most 7 days old: every such part is in the bucket, in a tar renewed within 2.5
days before `at`.

Environment: BACKUP_DIR, BACKUP_UPLOAD_URL, STATE_FILE, NODE_KEY_FILE.

Run as `backup-upload.py fetch` it does the opposite, as another unit and user: when
mdma names an app and a minute, it brings the files that core builds the app's state
of that minute from back into BACKUP_DIR/.brought-back/{id}, and removes them once
mdma does not name them any more. What came back is not to be trusted for that: merod
opens each file under the cluster's key. STATE_FILE is not used.
"""

import base64
import collections
import concurrent.futures
import contextlib
import hashlib
import http.client
import itertools
import json
import math
import os
import random
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
import time
from urllib.parse import urlsplit

PASS_SECONDS = 60
SETTLE_SECONDS = 5  # merod writes some files in place: one still changing is left for the next pass
# When a file still there goes again, if its tar could not be kept for longer since KEEP_SECONDS.
# Less than the bucket's 45 days minus the 35 a file must stay restorable.
REFRESH_SECONDS = 9 * 86400
KEEP_SECONDS = 8 * 86400  # more than merod's 7 days between full copies: one it replaced and deleted needs none
BATCH_BYTES = 256 * 2**20
BATCH_FILES = 10_000
# Of one file, or a snapshot with its manifest: mdma gives no link above 300 GiB, for the whole tar.
MAX_BYTES = 300 * 2**30 - 2**20
CHUNK = 2**20
# Each file is read twice, once for its checksum, so it leaves at half this rate.
# That is still more than a day's limit in mdma, and leaves merod most of the disk.
BYTES_PER_SECOND = 64 * 2**20
REPORT_SECONDS = 300  # a report this often also while one large file is on its way
LOST_SECONDS = 3600  # how long a file lost before its upload stays an error: mdma's alert needs 30 minutes
MANY_FILES = 100_000  # state backups, an error from here on: merod is not removing what it should
MAX_WAITING = 50_000
MAX_EXPECTED = 100_000  # paths: MAX_WAITING snapshots, each with its manifest
MAX_FOLDERS = 100_000  # waiting to be read: merod makes one for each app
# merod reads at most 64 MiB of STATE_FILE, and this unit has a MemoryMax.
MAX_DONE = 200_000
MAX_PATH = 240  # as written there, quotes included: merod's longest is 194
HTTP_TIMEOUT_SECONDS = 60
STATE_FORMAT = 1  # merod removes nothing for a number it does not know
SEGMENTS = "segments"  # merod's name for the folder of an app's parts
PARTS_FILE = "parts.db"
STATES_FILE = "states.db"
PARTS_REST = 20  # times as long as reading the parts' folders took, until about when they are read again
ROWS = 10_000  # of the parts' list, read at once
RENEW_SECONDS = 86400
RENEW_OBJECTS = 16  # in one request: what mdma takes
RENEW_REQUESTS = 10  # in a row, or for a minute, before other work goes on
# merod goes by `at` for 7 days, mdma skips a renewal within 12 hours of the last one, and
# what merod deletes must stay restorable for 35 of the bucket's 45.
LATE_SECONDS = 60 * 3600
SMALL_TAR, MANY_SMALL = 8 * 2**20, 500  # so many tars below that size are packed into fewer
MEMBER_BYTES = 1024  # of a tar for each file beside its content, so one full of tiny files is not small
PARTS_MARGIN = 3600  # far longer than merod takes from a part's last byte to its final name
DATA_FREE_PERCENT = 10  # of the data disk, which merod's store needs: below it no part leaves, as PARTS_FILE would grow
KEPT_SECONDS = 600  # how often STATE_FILE is written when only its times are new
MAX_ANSWER_BYTES = 65536
BUCKET_HOST = "storage.googleapis.com"
# 64 fixed bytes first, as in TLS 1.3, so no TLS handshake can pass as a request.
SIGNED_PREFIX = b" " * 64 + b"calimero.node-backup.v1\n"
SNAPSHOT, MANIFEST = ".snap", ".manifest"
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

BROUGHT_BACK = ".brought-back"  # merod and the uploader pass over names with a dot
UNFINISHED = ".unfinished"
FETCH_FREE_PERCENT = 25  # merod deletes backups early below 20, and stops its packs below 15
DISK_BLOCK = 4096
UNANSWERED_SECONDS = 3 * 86400
MAX_LINKS = 40  # in one answer of MAX_ANSWER_BYTES
LINK_SECONDS = 200  # after which one is asked for again: it is good for 300
MAX_HEADER = 1024  # of a file's extended header, which holds no more than its path and size
PAUSE_SECONDS = 5  # before links are asked for once more, or files chosen again as room went
MAX_READS = 1_000_000  # of the lists of one node's tars: a file over MAX_ANSWER_BYTES takes about one
MAX_SPARE = 512 * 2**30  # read of one node's tars beside what is wanted: over two hours' worth
MAX_TARS = 1_000_000
MAX_WANTED = 200_000  # files of one node: their names are kept in memory
MAX_LIES = 20  # tars of one node that were read whole and are not what was said: then nothing of it is taken
MAX_SKIPPED = 500  # told of at most, each a node and an error: they fit in one answer's size
AT_ONCE = 8  # requests to the bucket
COPIES = 2  # the newest one may have no proof
DAY_MINUTES = 1440
STATE, FILES = "state", "files"  # what mdma asks for: the files to build from, or the bytes of the app's files
REQUEST_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
APP = re.compile(r"(?!(?:system|pieces|code|cluster-key)$|session-|tenant-)[A-Za-z0-9_-]{1,128}")
SHA256 = re.compile(r"[0-9a-f]{64}")
# As merod names a full copy; a whole state, which nothing is built from, has another name.
COPY = re.compile(r"[0-9]{20}\.[0-9]{1,20}\.[0-9]{1,20}-[0-9a-f]{32}\.snap")
PACK = re.compile(r"([0-9]{1,12})\.([0-9]{1,20})\.[0-9a-f]{16}\.pack")
PROOF = ".proof"


class Failed(Exception):
    """A pass that cannot go on; the argument is the code reported to mdma."""


class Refused(Failed):
    """mdma answered with an error `status`."""

    def __init__(self, status):
        super().__init__("over-limit" if status == 429 else "mdma-refused")
        self.status = status


class RouteUnknown(Failed):
    """An mdma that knows nothing of bringing files back."""


class Stopped(Failed):
    """What mdma asked for cannot be brought back. Trying again would not help."""


class BadTar(Failed):
    """A tar that gives nothing. The others still do."""


class NoRoom(Exception):
    """Something else took room of the disk since the files were chosen."""


class NotNamed(Exception):
    """mdma does not ask for this any more."""


class FileChanged(Exception):
    """A file that is not as `scan` saw it; the argument is its path."""


def log(message):
    print(message, file=sys.stderr, flush=True)


def open_folder(root, folder):
    """Open `folder` under `root` one component at a time, so no link the host planted is followed."""
    fd = os.open(root, OPEN_FLAGS | os.O_DIRECTORY)
    for name in folder.split("/") if folder else ():
        try:
            inner = os.open(name, OPEN_FLAGS | os.O_DIRECTORY, dir_fd=fd)
        finally:
            os.close(fd)
        fd = inner
    return fd


def open_under(root, path):
    folder, _, name = path.rpartition("/")
    fd = open_folder(root, folder)
    try:
        return os.fdopen(os.open(name, OPEN_FLAGS, dir_fd=fd), "rb", buffering=0)
    finally:
        os.close(fd)


def finished(info, now):
    """[size, mtime_ns] of a regular file that is not being written any more, else None."""
    # Later than `now` is a file written during this scan, unless the clock was wrong.
    settled = now - info.st_mtime >= SETTLE_SECONDS or info.st_mtime > time.time()
    return [info.st_size, info.st_mtime_ns] if stat.S_ISREG(info.st_mode) and settled else None


def written(info):
    """When merod takes a part to be from: a rename or a copy may leave it an older modification time."""
    return max(info.st_ctime_ns, info.st_mtime_ns) // 10**9


def listable(path, seen):
    """Whether STATE_FILE can name the file so that merod can read it: not a name that is no UTF-8."""
    try:
        path.encode()
    except UnicodeEncodeError:
        return False
    return len(json.dumps(path)) <= MAX_PATH and 0 <= seen[1] < 2**63


def is_part(path):
    """Whether the file is in an app's folder of parts. A file by that folder's own name is none."""
    app, folder, name = (path.split("/", 2) + ["", ""])[:3]
    return folder == SEGMENTS and path != f"{app}/{folder}"


def scan(root, now, errors, parts=False):
    """Each finished file under `root`: its relative path, [size, mtime_ns], the same of its other half, `written`.

    Only the apps' `parts`, or only what is none. A snapshot and its manifest are halves of one backup.
    What is wrong with others is added to `errors`."""
    folders = [""]
    while folders:
        folder = folders.pop()
        try:
            fd = open_folder(root, folder)
            try:
                with os.scandir(fd) as entries:
                    for name in (entry.name for entry in entries):
                        if name.startswith(".") or name.endswith(".tmp") or name == "lost+found":
                            continue
                        if parts and not folder:
                            name += f"/{SEGMENTS}"
                        path = f"{folder}/{name}" if folder else name
                        try:
                            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        except (FileNotFoundError, NotADirectoryError):
                            continue
                        except OSError:
                            errors.add("file-unreadable")
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if not parts and is_part(f"{path}/"):
                                continue
                            if listable(path, [0, 0]) and len(folders) < MAX_FOLDERS:
                                folders.append(path)
                            else:
                                errors.add("file-unreadable")
                        elif parts and not folder:
                            continue
                        elif seen := finished(info, now):
                            if listable(path, seen):
                                yield path, seen, other_half(fd, path, now), written(info)
                            else:
                                errors.add("file-unreadable")
            finally:
                os.close(fd)
        except OSError as error:
            if not folder:
                raise Failed("backup-dir-unreadable") from error
            if not isinstance(error, FileNotFoundError):
                errors.add("file-unreadable")


def other_half(fd, path, now):
    if path.endswith(SNAPSHOT):
        other = path + MANIFEST
    elif path.endswith(SNAPSHOT + MANIFEST):
        other = path.removesuffix(MANIFEST)
    else:
        return None
    try:
        seen = finished(os.stat(other.rpartition("/")[2], dir_fd=fd, follow_symlinks=False), now)
    except OSError:
        return None
    return seen if seen and listable(other, seen) else None


def free_percent(folder):
    """Of the disk `folder` is on, by space or by number of files, whichever is less."""
    try:
        disk = os.statvfs(folder)
    except OSError:
        return 0
    shares = ((disk.f_bavail, disk.f_blocks), (disk.f_favail, disk.f_files))
    return min((100 * free // total for free, total in shares if total), default=0)


def tar_stream(root, batch):
    """The tar of `batch` ({path: [size, mtime_ns]}), the same bytes every time, in chunks of about CHUNK."""
    kept = bytearray()
    for piece in tar_pieces(root, batch):
        kept += piece
        if len(kept) >= CHUNK:
            yield kept
            kept = bytearray()
    yield kept


def tar_pieces(root, batch):
    for path, (size, mtime_ns) in sorted(batch.items()):
        header = tarfile.TarInfo(path)
        header.size, header.mtime, header.mode = size, mtime_ns // 10**9, 0o600
        yield header.tobuf(tarfile.PAX_FORMAT)
        try:
            with open_under(root, path) as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode) or [info.st_size, info.st_mtime_ns] != [size, mtime_ns]:
                    raise FileChanged(path)
                left = size
                while left:
                    chunk = file.read(min(CHUNK, left))
                    if not chunk:
                        raise FileChanged(path)
                    left -= len(chunk)
                    yield chunk
        except OSError as error:
            raise FileChanged(path) from error
        yield bytes(-size % tarfile.BLOCKSIZE)
    yield bytes(2 * tarfile.BLOCKSIZE)


@contextlib.contextmanager
def answered(method, url, headers, body, unreachable):
    """The answer to one HTTPS request, no redirects."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise Failed("bad-url")
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        connection.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), body, headers)
        yield connection.getresponse()
    except (OSError, http.client.HTTPException) as error:
        raise Failed(unreachable) from error
    except UnicodeError as error:
        raise Failed("bad-url") from error
    finally:
        connection.close()


def request(method, url, headers, body, unreachable):
    """(status, headers, answer) of one HTTPS request."""
    with answered(method, url, headers, body, unreachable) as answer:
        return answer.status, answer.headers, answer.read(MAX_ANSWER_BYTES)


def in_bucket(url):
    """`url`, unless it leads anywhere but to the bucket's host."""
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc) != ("https", BUCKET_HOST):
        raise Failed("bad-url")
    return url


class Mdma:
    """mdma's `/api/node-backups/*`, signed with the node's TLS key."""

    def __init__(self, url, key_file):
        self.url, self.key_file = url, key_file
        self.public_key = base64.b64encode(self._openssl("pkey", "-in", key_file, "-pubout", "-outform", "DER"))

    @staticmethod
    def _openssl(*args, stdin=None):
        return subprocess.run(["openssl", *args], input=stdin, stdout=subprocess.PIPE, check=True).stdout

    def _post(self, action, path, fields):
        body = json.dumps({"action": action, "audience": self.url, "issuedAt": time.time_ns() // 10**6, **fields}).encode()
        signature = self._openssl("dgst", "-sha256", "-sign", self.key_file, stdin=SIGNED_PREFIX + body)
        headers = {
            "Content-Type": "application/json",
            "X-Node-Key": self.public_key.decode(),
            "X-Node-Signature": base64.b64encode(signature).decode(),
        }
        status, _, answer = request(
            "POST", f"{self.url}/api/node-backups/{path}", headers, body, "mdma-unreachable"
        )
        if status == 404 and action == "fetch":
            raise RouteUnknown("mdma-refused")
        if status != 200:
            log(f"mdma answered {status} to {action}")
            raise Refused(status)
        try:
            return json.loads(answer)
        except (ValueError, RecursionError) as error:
            raise Failed("mdma-refused") from error

    def upload_link(self, sha256, md5, size, parts):
        answer = self._post("upload", "uploads", {"sha256": sha256, "md5": md5, "size": size, "parts": parts})
        try:
            name, url = answer["object"], in_bucket(answer["url"])
            if not 1 <= len(name.encode()) <= 512:
                raise ValueError("no object name")
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise Failed("mdma-refused") from error
        return name, url

    def renew(self, objects):
        """Have the bucket keep `objects` for 45 days from now. Those it does not hold any more, and those it refused."""
        answer = self._post("renew", "renew", {"objects": objects})
        if not isinstance(answer, dict) or not all(isinstance(answer.get(k), list) for k in ("gone", "failed")):
            raise Failed("mdma-refused")
        return answer["gone"], answer["failed"]

    def report(self, pending_since, error, disk_free_percent, uploaded=None, parts_renewed_at=None):
        """Whether `uploaded` is confirmed, and the bucket mdma uses."""
        said = {
            "pendingSince": pending_since,
            "error": error,
            "diskFreePercent": disk_free_percent,
            "uploaded": uploaded,
            "partsRenewedAt": parts_renewed_at,
        }
        answer = self._post("report", "report", said)
        if not isinstance(answer, dict) or not isinstance(answer.get("bucket"), str):
            raise Failed("mdma-refused")
        return answer.get("confirmed") is True, answer["bucket"]

    def fetch(self, said):
        """What mdma wants brought back, {id, app, minute, what, tars}, or None. `said`: how it stands."""
        answer = self._post("fetch", "fetch", said)
        try:
            asked = answer["request"]
            if asked is None:
                return None
            asked = {key: asked[key] for key in ("id", "app", "minute", "what", "tars")}
            good = (
                REQUEST_ID.fullmatch(asked["id"])
                and APP.fullmatch(asked["app"])
                and asked["what"] in (STATE, FILES)
                and type(asked["minute"]) is int
                and 0 < asked["minute"] < 10**9
                and type(asked["tars"]) is int
                and 0 <= asked["tars"] <= MAX_TARS
            )
        except (KeyError, TypeError) as error:
            raise Failed("bad-request") from error
        if not good:
            raise Failed("bad-request")
        return asked

    def fetch_links(self, asked, numbers):
        """[(number, node, sha256, size, url)] of the tars `numbers`, to read each. `node` uploaded it."""
        fields = {"request": asked["id"], "what": asked["what"], "tars": numbers}
        answer = self._post("fetch-links", "fetch-links", fields)
        try:
            links = [
                (tar["tar"], tar["node"], tar["sha256"], tar["size"], in_bucket(tar["url"])) for tar in answer["tars"]
            ]
            good = [link[0] for link in links] == numbers and all(
                type(node) is int and 0 <= node < 2**64 and SHA256.fullmatch(sha256) and type(size) is int and size > 0
                for _, node, sha256, size, _ in links
            )
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise Failed("mdma-refused") from error
        if not good:
            raise Failed("mdma-refused")
        return links


class TarList:
    """The uploaded files of one kind, {path: [size, mtime_ns, tar]}, and their tars, on disk.

    Safe to lose: they are uploaded once more. `tar` is None for a file that is to go into a new one."""

    def __init__(self, file, url, bucket, renew_after=RENEW_SECONDS):
        self.file, self.url, self.db, self.renew_after = file, url, None, renew_after
        self.uploads_to(bucket)

    def uploads_to(self, bucket):
        """What another bucket or mdma holds is taken off the list before it is next read. None: not known yet."""
        self.bucket, self.checked = bucket, False

    def _run(self, work):
        try:
            if self.db is None:
                self.db, self.checked = sqlite3.connect(self.file), False
            with self.db:
                if not self.checked:
                    self._check()
                result = work(self.db)
            self.checked = True
            return result
        except sqlite3.Error as error:
            log(f"a list of uploaded files: {type(error).__name__}")
            if self.db is not None:
                self.db.close()
                self.db = None
            if getattr(error, "sqlite_errorcode", 0) & 0xFF in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
                with contextlib.suppress(OSError):
                    os.unlink(self.file)
            raise Failed("state-unwritable") from error

    def _check(self):
        for table in (
            "TABLE IF NOT EXISTS place (url TEXT, bucket TEXT)",
            "TABLE IF NOT EXISTS tar (id INTEGER PRIMARY KEY, object TEXT, bytes INTEGER, renewed_at INTEGER)",
            "TABLE IF NOT EXISTS done (path TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, tar INTEGER) WITHOUT ROWID",
            "INDEX IF NOT EXISTS done_by_tar ON done (tar)",
            "INDEX IF NOT EXISTS tar_by_renewal ON tar (renewed_at)",
        ):
            self.db.execute(f"CREATE {table}")
        url, bucket = self.db.execute("SELECT url, bucket FROM place").fetchone() or (None, None)
        if url != self.url or self.bucket not in (None, bucket):
            for table in ("done", "tar", "place"):
                self.db.execute(f"DELETE FROM {table}")
            self.db.execute("INSERT INTO place VALUES (?, ?)", (self.url, self.bucket))

    def get(self, path):
        query = "SELECT size, mtime_ns, tar FROM done WHERE path = ?"
        row = self._run(lambda db: db.execute(query, (path,)).fetchone())
        return row and list(row)

    def __contains__(self, path):
        return self.get(path) is not None

    def __len__(self):
        return self._run(lambda db: db.execute("SELECT count(*) FROM done").fetchone()[0])

    def check_writable(self):
        if free_percent(os.path.dirname(self.file)) < DATA_FREE_PERCENT:
            raise Failed("data-disk-full")
        self._run(lambda db: db.execute("UPDATE place SET url = url"))

    def add(self, name, files, at):
        """The object `name`, uploaded `at`, holds `files`. Of the same twice, after a crash, `due` lets one go."""

        def work(db):
            row = (name, sum(size + MEMBER_BYTES for size, _ in files.values()), at)
            tar = db.execute("INSERT INTO tar (object, bytes, renewed_at) VALUES (?, ?, ?)", row).lastrowid
            rows = [(path, *seen, tar) for path, seen in files.items()]
            db.executemany("INSERT OR REPLACE INTO done VALUES (?, ?, ?, ?)", rows)

        self._run(work)

    @staticmethod
    def let_go(db, tar):
        """Its files wait for a new tar; until that is there they are only in the old one."""
        db.execute("UPDATE done SET tar = NULL WHERE tar = ?", (tar,))
        db.execute("DELETE FROM tar WHERE id = ?", (tar,))

    def merge(self):
        """Let the small tars go once they are many."""

        def work(db):
            small = db.execute("SELECT id FROM tar WHERE bytes < ?", (SMALL_TAR,)).fetchall()
            for (tar,) in small if len(small) >= MANY_SMALL else ():
                self.let_go(db, tar)

        self._run(work)

    def due(self, now, refused=frozenset()):
        """{object: id} of the tars to renew next, but for the `refused`. Those too little of is wanted are let go."""

        def work(db):
            found = {}
            tars = db.execute(
                "SELECT id, object, bytes FROM tar WHERE renewed_at NOT BETWEEN ? AND ? ORDER BY renewed_at LIMIT ?",
                (now - self.renew_after + 1, now, RENEW_OBJECTS + len(refused)),
            ).fetchall()
            tars = [row for row in tars if row[1] not in refused][:RENEW_OBJECTS]
            for tar, name, size in tars:
                query = "SELECT coalesce(sum(size + ?), 0) FROM done WHERE tar = ?"
                wanted = db.execute(query, (MEMBER_BYTES, tar)).fetchone()[0]
                if wanted and 2 * wanted >= size:
                    found[name] = tar
                else:
                    self.let_go(db, tar)
            return found, len(tars)

        return self._run(work)

    def files(self, tar):
        """{path: [size, mtime_ns]}"""
        query = "SELECT path, size, mtime_ns FROM done WHERE tar = ?"
        return {path: seen for path, *seen in self._run(lambda db: db.execute(query, (tar,)).fetchall())}

    def renewed(self, tars, gone, failed, at):
        """Those of `tars` are kept from `at` on, but for `failed`, and `gone`, whose files are not uploaded any more."""

        def work(db):
            for name, tar in tars.items():
                if name in failed:
                    continue
                if name in gone:
                    db.execute("DELETE FROM done WHERE tar = ?", (tar,))
                    db.execute("DELETE FROM tar WHERE id = ?", (tar,))
                else:
                    db.execute("UPDATE tar SET renewed_at = ? WHERE id = ?", (at, tar))

        self._run(work)

    def late(self, now):
        """Whether a tar was not renewed within LATE_SECONDS, or by a clock that was ahead."""
        query = "SELECT 1 FROM tar WHERE renewed_at NOT BETWEEN ? AND ? LIMIT 1"
        return self._run(lambda db: db.execute(query, (now - LATE_SECONDS, now)).fetchone()) is not None

    def oldest_renewal(self):
        return self._run(lambda db: db.execute("SELECT min(renewed_at) FROM tar").fetchone()[0])

    def drop(self, gone):
        """Take those off the list whose path is `gone`."""
        after, query = "", "SELECT path FROM done WHERE path > ? ORDER BY path LIMIT ?"
        while rows := self._run(lambda db, after=after: db.execute(query, (after, ROWS)).fetchall()):
            paths = [row for row in rows if gone(*row)]
            self._run(lambda db, paths=paths: db.executemany("DELETE FROM done WHERE path = ?", paths))
            after = rows[-1][0]


class Queue:
    """The files of one kind, state backups or parts: which are uploaded, and which wait."""

    def __init__(self, root, done, parts=False):
        self.root, self.done, self.parts = root, done, parts
        self.waiting = []  # (since when, path, {path: [size, mtime_ns]} of what goes together), oldest first
        self.more = math.inf  # since when files wait that only the next look finds
        self.held = math.inf  # since when files wait that cannot go now
        self.skipped = set()
        self.refused = {}  # {path: ([size, mtime_ns], UTC day)}: over what mdma still allowed that day
        self.expected = set()  # not uploaded when last seen: must still be there
        self.errors = set()  # what the last look found wrong
        self.looked = False  # since anything of it was uploaded
        self.due = -math.inf  # when to look again
        self.began = 0  # when the last look did
        self.loose = math.inf  # from when the oldest part is that is not uploaded

    def since(self, entry, seen, now):
        """Since when a file waits: not uploaded as it is now, or not for REFRESH_SECONDS. None when it does not."""
        if entry is None or entry[:2] != seen:
            return seen[1] // 10**9
        if self.parts:
            return int(now) if entry[2] is None else None  # it is in the bucket until its new tar is
        return None if 0 <= now - entry[2] < REFRESH_SECONDS else entry[2] + REFRESH_SECONDS

    def oldest(self, leaving):
        waits = (since for since, path, files in self.waiting if leaving.get(path) != files[path])
        return min(min(waits, default=math.inf), self.more, self.held)

    def room(self):
        return math.inf if self.parts else MAX_DONE - len(self.done)

    def full(self):
        return self.room() < 2  # none for a snapshot and its manifest

    def next_batch(self):
        """The longest-waiting files that fit in one object; a larger file goes alone."""
        batch, total, room = {}, 0, self.room()
        for _, _, files in self.waiting:
            if batch and len(batch) + len(files) > BATCH_FILES:
                break
            if any(path in self.skipped for path in files):
                continue
            new = 0 if self.parts else sum(path not in self.done for path in files)
            if new > max(0, room):
                continue
            size = sum(seen[0] for seen in files.values())
            if batch and total + size > BATCH_BYTES:
                break
            batch |= files
            total += size
            room -= new
        return batch

    def uploaded(self, name, files, at, now):
        if self.parts:
            self.done.add(name, files, at)
        else:
            self.done.update({path: [*seen, at] for path, seen in files.items()})
        self.waiting = [w for w in self.waiting if self.since(self.done.get(w[1]), w[2][w[1]], now) is not None]

    def unconfirmed(self, path, seen):
        return (self.done.get(path) or [])[:2] != seen

    def gone(self, path):
        """Whether the file is not there any more, rather than unreadable now."""
        try:
            os.lstat(os.path.join(self.root, path))
        except (FileNotFoundError, NotADirectoryError):
            return True
        except OSError:
            pass
        return False

    def look(self, inflight, check_clock):
        """Read the backup directory: what waits the longest, and what is wrong with it (`errors`).

        Whether a file disappeared that was not uploaded, and whether files left `done`."""
        now, began, errors, count, listed, here = time.time(), time.monotonic(), set(), 0, 0, set()
        self.expected |= {
            path
            for _, _, files in self.waiting
            for path, seen in files.items()
            if path not in inflight and self.unconfirmed(path, seen)
        }
        if len(self.expected) > MAX_EXPECTED:
            errors.add("too-many-files")
            self.expected = set(itertools.islice(self.expected, MAX_EXPECTED))
        self.began, today = now, int(now // 86400)
        self.refused = {path: refusal for path, refusal in self.refused.items() if refusal[1] == today}
        self.waiting, self.more, self.held, self.loose = [], math.inf, math.inf, math.inf
        full = self.full()
        for path, seen, other, at in scan(self.root, now, errors, self.parts):
            check_clock()
            self.began = min(self.began, time.time() - (time.monotonic() - began))  # by the clock as it is now
            count += 1
            entry = self.done.get(path)
            if entry is not None:
                listed += 1
                if not self.parts:
                    here.add(hash(path))  # not the path, of which there may be MAX_DONE
            since = self.since(entry, seen, now)
            if since is None:
                continue
            if self.parts:
                since, self.loose = max(since, at), min(self.loose, at)
            files = {path: seen}
            if path.endswith(SNAPSHOT):
                # Only together: without its manifest a restore cannot check it.
                files[path + MANIFEST] = other
            elif path.endswith(SNAPSHOT + MANIFEST) and other is None and self.unconfirmed(path, seen):
                self.expected.discard(path)
                continue  # no backup, and not final, before its snapshot is there
            elif other and self.since(self.done.get(path.removesuffix(MANIFEST)), other, now) is not None:
                continue  # goes with its snapshot
            large = None not in files.values() and sum(half[0] for half in files.values()) > MAX_BYTES
            if large:
                errors.add("file-too-large")
            refused = any(self.refused.get(path) == (seen, today) for path, seen in files.items())
            if refused:
                errors.add("over-limit")
            unfit = large or refused or None in files.values()
            if unfit or (full and entry is None) or not self.skipped.isdisjoint(files):
                self.held = min(self.held, since)
                continue
            self.waiting.append((since, path, files))
            if len(self.waiting) == 2 * MAX_WAITING:
                self.keep_oldest()
        self.keep_oldest()
        left = listed < len(self.done)
        if left and self.parts:
            self.done.drop(self.gone)
        elif left:
            self.done = {p: entry for p, entry in self.done.items() if hash(p) in here or p in inflight}
        self.looked = True
        if full and not self.full():
            self.more, self.looked = min(self.more, self.held), False
        if count > MANY_FILES and not self.parts:
            errors.add("too-many-files")
        found = {path for _, _, files in self.waiting for path in files}
        missing = {path for path in self.expected if path not in found}
        self.expected = {path for path in missing if not self.gone(path)}
        self.errors = errors
        if self.parts:
            ended = time.monotonic()
            self.began = min(self.began, time.time() - (ended - began))
            self.due = ended + PARTS_REST * (ended - began) - PASS_SECONDS  # every pass while it is quick
        return len(self.expected) < len(missing), left

    def keep_oldest(self):
        self.waiting.sort(key=lambda w: w[:2])
        if len(self.waiting) > MAX_WAITING:
            self.more = min(self.more, self.waiting[MAX_WAITING][0])
            del self.waiting[MAX_WAITING:]


class Uploader:
    def __init__(self, root, state_file, mdma):
        self.root, self.state_file, self.mdma = root, state_file, mdma
        try:
            with open(state_file, encoding="utf-8") as file:
                state = json.load(file)
            if (state["format"], state["url"]) != (STATE_FORMAT, mdma.url):
                raise ValueError("another format or mdma")
            done, self.inflight, self.bucket = state["done"], state["inflight"], state["bucket"]
            self.kept = {"keptBefore": state["parts"]["keptBefore"], "at": state["parts"]["at"]}
            self.answered_at = state.get("answeredAt", 0)
        except (OSError, ValueError, KeyError, TypeError):
            # Safe to lose: every file still there is uploaded once more.
            log("no upload state for this mdma; starting from none")
            done, self.inflight, self.bucket = {}, None, None
            self.kept = {"keptBefore": 0, "at": 0}
            self.answered_at = 0  # when mdma last took a report
            # Now, not with the first save: merod must not go by it meanwhile.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(state_file)
        self.state = Queue(root, done)
        beside = os.path.dirname(state_file)
        self.states = TarList(os.path.join(beside, STATES_FILE), mdma.url, self.bucket, KEEP_SECONDS)
        self.parts = Queue(root, TarList(os.path.join(beside, PARTS_FILE), mdma.url, self.bucket), parts=True)
        self.renewed_at = None  # the oldest renewal of a tar of parts, as last read
        self.renewing = True  # False for the rest of a pass in which it failed
        self.unsure = False  # what the bucket still holds could not be found out in this pass
        self.unkept = set()  # tars refused a renewal: tried again once every other had its turn
        self.unkept_states = set()  # and those of state backups, tried once a pass
        self.parts_seen = False  # looked at in this pass
        self.lost_at = None
        self.saved_answer = 0  # `answered_at` as last written
        self.error = self.last_error = None
        self.told, self.told_at = False, time.monotonic()
        self.check_clock()

    def check_clock(self):
        """Once the clock went back, merod may delete no part until the next look."""
        if time.time() < self.kept["at"] - PARTS_MARGIN // 2:  # `keptBefore` is a whole one before `at`
            with contextlib.suppress(Failed):  # merod is then told so by the file being gone
                self.keep_before(0, int(time.time()))

    def save(self):
        temporary = f"{self.state_file}.tmp"
        state = {
            "format": STATE_FORMAT,
            "url": self.mdma.url,
            "bucket": self.bucket,
            "answeredAt": self.answered_at,
            "parts": self.kept,
            "done": self.state.done,
            "inflight": self.inflight,
        }
        try:
            with open(temporary, "w", encoding="utf-8") as file:
                json.dump(state, file, separators=(",", ":"))
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.state_file)
            folder = os.open(os.path.dirname(self.state_file), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        except OSError as error:
            raise Failed("state-unwritable") from error
        self.saved_answer = self.answered_at

    def pending_since(self, now, leaving):
        oldest = min(self.state.oldest(leaving), self.parts.oldest(leaving))
        return None if oldest == math.inf else max(0, min(int(now), oldest))

    def tell(self, error, uploaded=None, leaving=None):
        """Report how it stands. Whether mdma confirms `uploaded`, whose files `leaving` do not count as waiting."""
        self.check_clock()
        with contextlib.suppress(Failed):  # said as an error by what needs the list
            self.renewed_at = self.parts.done.oldest_renewal()
        waits = self.pending_since(time.time(), leaving or {})
        confirmed, bucket = self.mdma.report(waits, error, free_percent(self.root), uploaded, self.renewed_at)
        self.told, self.told_at = True, time.monotonic()
        answered_before, self.answered_at = self.answered_at, int(time.time())
        if bucket != self.bucket:
            if self.state.done:
                self.state.more, self.state.looked = int(time.time()), False
                log("mdma uses another bucket; uploading everything to it")
            self.bucket, self.state.done, self.kept = bucket, {}, {"keptBefore": 0, "at": 0}
            try:
                self.save()  # merod must not go by what another bucket holds
            except Failed:
                # Unknown until mdma answers again: no save before that may bring back the old list.
                self.bucket, self.answered_at = None, answered_before
                with contextlib.suppress(OSError):
                    os.unlink(self.state_file)
                raise
            self.parts.done.uploads_to(bucket)
            self.states.uploads_to(bucket)
        return confirmed

    def paced(self, chunks):
        """`chunks` at BYTES_PER_SECOND at most, with a report to mdma now and then."""
        started, passed = time.monotonic(), 0
        for chunk in chunks:
            yield chunk
            passed += len(chunk)
            time.sleep(max(0, started + passed / BYTES_PER_SECOND - time.monotonic()))
            if time.monotonic() - self.told_at > REPORT_SECONDS:
                self.told_at = time.monotonic()
                try:
                    self.tell(self.error or self.last_error)
                except Failed as failure:
                    log(f"could not report to mdma: {failure}")

    def settle(self):
        """Whether the object last sent is in the bucket, as mdma sees it; its files are then done."""
        sent, files = self.inflight, self.inflight["files"]
        queue = self.parts if is_part(next(iter(files))) else self.state
        try:
            confirmed = self.tell(
                self.error or self.last_error, {k: sent[k] for k in ("object", "md5", "size")}, files
            )
        except Failed as failure:
            # Not this node's object, or not one at all, to this mdma: it never will be.
            if getattr(failure, "status", None) not in (403, 422):
                raise
            confirmed = False
        self.inflight = None  # also when the list of parts fails next, or no state backup would go any more
        if confirmed:
            now = time.time()
            at = min(sent["at"], int(now))  # the clock may have been set back since
            queue.uploaded(sent["object"], files, at, now)
            if queue is self.state:
                with contextlib.suppress(Failed):  # they are then sent again
                    self.states.add(sent["object"], files, at)
        # merod may remove a file once an earlier upload of it was confirmed.
        if any(queue.gone(path) and queue.unconfirmed(path, seen) for path, seen in files.items()):
            self.lost()
        self.save()
        return confirmed

    def lost(self):
        log("a file disappeared before it was uploaded")
        self.lost_at = time.monotonic()
        self.error = "file-lost"

    def look(self, queue):
        lost, left = queue.look(self.inflight["files"] if self.inflight else {}, self.check_clock)
        if queue is self.parts:
            self.tell_merod()
        elif left:
            self.save()  # a restart, and merod, see the same
        if queue.errors:
            log(f"in the backup directory: {', '.join(sorted(queue.errors))}")
            self.error = min(queue.errors)
        if lost:
            self.lost()
        elif self.lost_at is not None and time.monotonic() - self.lost_at < LOST_SECONDS:
            self.error = "file-lost"

    def tell_merod(self):
        """Up to which time every part is in the bucket and stays there, after a look at them."""
        now = int(time.time())
        late = self.parts.done.late(now)
        # One written while the look went on may be in a folder it had already read.
        before = min(int(self.parts.began) - PARTS_MARGIN, self.parts.loose)
        if self.bucket is None or late:
            before = 0
        if self.parts.errors or self.unsure:
            # There may be parts the look did not see, or whose tar is lost: `at` stays too.
            before, now = min(before, self.kept["keptBefore"]), min(now, self.kept["at"])
        if before < self.kept["keptBefore"] or not 0 <= now - self.kept["at"] < KEPT_SECONDS:
            self.keep_before(before, now)

    def keep_before(self, before, at):
        """Tell merod. An earlier time than it was told must reach it, also when nothing can be written."""
        told, self.kept = self.kept, {"keptBefore": before, "at": at}
        try:
            self.save()
        except Failed:
            self.kept = told
            if not before or before < told["keptBefore"]:  # `told` may be older than what the file says
                self.kept = {"keptBefore": 0, "at": 0}
                with contextlib.suppress(OSError):
                    os.unlink(self.state_file)
            raise

    def renew(self):
        """Have the tars of parts kept that were not renewed for a day. A failure is an error and stops nothing else."""
        began = time.monotonic()
        try:
            for _ in range(RENEW_REQUESTS if self.renewing else 0):
                at = int(time.time())
                tars, looked_at = self.parts.done.due(at, self.unkept)
                if tars:
                    gone, failed = self.mdma.renew(list(tars))
                    if gone:
                        self.keep_before(0, at)  # before its parts leave the list, as only a look finds them
                    self.parts.done.renewed(tars, gone, failed, at)
                    self.unkept |= tars.keys() & set(failed)
                if self.unkept:
                    self.error = self.error or "renewal-failed"
                if not looked_at:
                    self.unkept, self.renewing = set(), not self.unkept
                    break
                if time.monotonic() - began > PASS_SECONDS:
                    break
        except Failed as failure:
            log(f"could not renew what the bucket keeps: {failure}")
            self.renewing, self.unsure = False, True
            self.error = self.error or (str(failure) if failure.args == ("state-unwritable",) else "renewal-failed")
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            log(f"unexpected {type(failure).__name__} in a renewal")
            self.renewing, self.unsure = False, True
            self.error = self.error or "internal"

    def renew_states(self):
        """Have the tars of state backups still there kept for longer. Those that cannot be are sent again in time."""
        try:
            for _ in range(RENEW_REQUESTS):
                at, oldest = int(time.time()), self.states.oldest_renewal()
                if oldest is None or at - oldest < KEEP_SECONDS:
                    break
                self.states.drop(lambda path: path not in self.state.done)
                tars, looked_at = self.states.due(at, self.unkept_states)
                if tars:
                    gone, failed = self.mdma.renew(list(tars))
                    self.keep_states(tars, gone, failed, at)
                    self.unkept_states |= tars.keys() & set(failed)
                if not looked_at:
                    break
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            reason = failure if isinstance(failure, Failed) else type(failure).__name__
            log(f"could not have state backups kept for longer: {reason}")

    def keep_states(self, tars, gone, failed, at):
        """Move the times in `done` on, for merod too, of what is in `tars`; what was in `gone` leaves it."""
        for name in tars.keys() - set(failed):
            for path, seen in self.states.files(tars[name]).items():
                entry = self.state.done[path]
                if entry[:2] != seen:
                    continue
                if name in gone:
                    del self.state.done[path]
                elif self.is_as_uploaded(path, entry):
                    entry[2] = at
        try:
            self.save()
        except Failed:
            if gone:  # merod must not go by what the bucket lost
                with contextlib.suppress(OSError):
                    os.unlink(self.state_file)
            raise
        self.states.renewed(tars, gone, failed, at)  # last: after a crash they are asked for once more

    def is_as_uploaded(self, path, entry):
        """Whether the file was not written or put back since. One that was goes again, as merod may not go by it."""
        try:
            info = os.lstat(os.path.join(self.root, path))
        except OSError:
            return False
        return [info.st_size, info.st_mtime_ns] == entry[:2] and written(info) <= entry[2]

    def next_batch(self):
        """What to upload next, and from which queue: parts only while no state backup can go."""
        for queue in (self.state, self.parts):
            if queue is self.parts:
                self.renew_states()
                self.renew()
                if not self.parts_seen and time.monotonic() >= queue.due:
                    queue.done.merge()
                    self.parts_seen = True  # or a new part now and then would never let a pass end
                    self.look(queue)
                elif queue.errors:
                    self.error = min(queue.errors)
            batch = queue.next_batch()
            if not batch and queue.more != math.inf and not queue.looked:
                self.look(queue)
                batch = queue.next_batch()
            if batch:
                return queue, batch
        return None, {}

    def upload(self, batch, now):
        sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
        for chunk in self.paced(tar_stream(self.root, batch)):
            sha256.update(chunk)
            md5.update(chunk)
            size += len(chunk)
        checksum = base64.b64encode(md5.digest()).decode()
        name, url = self.mdma.upload_link(sha256.hexdigest(), checksum, size, is_part(next(iter(batch))))
        # Kept before the first byte is sent: after a crash, or an answer that never
        # came, mdma is asked about this object before anything is sent again.
        self.inflight = {"object": name, "md5": checksum, "size": size, "files": batch, "at": int(now)}
        self.save()
        headers = {
            "Content-Length": str(size),
            "Content-MD5": checksum,
            "x-goog-content-length-range": f"{size},{size}",
            "x-goog-if-generation-match": "0",
        }
        status, answer, _ = request(
            "PUT", url, headers, self.paced(tar_stream(self.root, batch)), "bucket-unreachable"
        )
        # 412: the object is already there, which mdma confirms or not.
        if status not in (200, 412):
            log(f"the bucket answered {status}")
            raise Failed("bucket-refused")
        if status == 200:
            held = [v.strip() for h in answer.get_all("x-goog-hash", []) for v in h.split(",")]
            if f"md5={checksum}" not in held or answer.get("x-goog-stored-content-length") != str(size):
                raise Failed("bucket-mismatch")
        if not self.settle():
            raise Failed("not-confirmed")
        log(f"uploaded {len(batch)} files, {size} bytes")

    def run_pass(self):
        """Upload everything due, then tell mdma how it stands, also when nothing was."""
        self.error, self.told, self.renewing, self.parts_seen = None, False, True, False
        self.state.skipped, self.parts.skipped, self.unsure = set(), set(), False
        self.unkept_states = set()
        retried = set()
        try:
            self.look(self.state)
            if self.inflight:
                self.settle()
            while True:
                queue, batch = self.next_batch()
                if not batch:
                    break
                queue.looked = False
                if queue is self.parts:
                    self.parts.done.check_writable()  # or the same parts would leave again every minute
                try:
                    self.upload(batch, time.time())
                except Refused as refusal:
                    size = sum(seen[0] for seen in batch.values())
                    if refusal.status != 429 or self.inflight or size <= BATCH_BYTES:
                        raise
                    # Read again only tomorrow, when mdma counts anew; what is smaller may still go today.
                    log(f"{size} bytes are over what mdma still allows today")
                    queue.refused |= {path: (seen, int(time.time() // 86400)) for path, seen in batch.items()}
                    queue.skipped |= batch.keys()
                    self.error = str(refusal)
                except FileChanged as changed:
                    # Left for the next pass, so one unreadable file never holds up the rest.
                    log("a file changed or could not be read")
                    self.inflight = None
                    path = changed.args[0]
                    queue.skipped.add(path)
                    if os.path.lexists(os.path.join(self.root, path)):
                        self.error = "file-changed"
                if queue is self.parts:
                    again = self.state.skipped - retried  # one that was changing may be finished
                    self.state.skipped -= again
                    retried |= again
                    self.look(self.state)  # merod may have written some meanwhile
        except Failed as failure:
            self.error = str(failure)
            self.renew_states()
            self.renew()  # what is uploaded must stay, also while nothing new can leave
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            self.error = "internal"
            log(f"unexpected {type(failure).__name__}")
            self.renew_states()
            self.renew()
        if not 0 <= self.answered_at - self.saved_answer < KEPT_SECONDS:
            try:
                self.save()  # merod goes by `answeredAt`, also when nothing was uploaded
            except Failed as failure:
                self.error = self.error or str(failure)
        # A report during the pass carries the last pass's error too; only this one can take it back.
        if self.error or self.last_error or not self.told:
            try:
                self.tell(self.error)
            except Failed as failure:
                log(f"could not report to mdma: {failure}")
            except Exception as failure:  # noqa: BLE001 - as above
                log(f"could not report to mdma: {type(failure).__name__}")
        if self.error:
            log(f"backup upload failed: {self.error}")
        self.last_error = self.error
        return self.error


@contextlib.contextmanager
def on_disk():
    """An error of the disk is not the bucket's."""
    try:
        yield
    except OSError as error:
        raise Failed("disk-unwritable") from error


def check_answer(answer, status, header, value):
    """That the bucket gives a tar, or the part of it asked for."""
    # 403 too for a missing one, to an account that may not list. The three others may pass.
    if 400 <= answer.status < 500 and answer.status not in (400, 408, 416, 429):
        raise BadTar("tar-missing")
    if answer.status not in (200, 416, status):
        log(f"the bucket answered {answer.status}")
        raise Failed("bucket-refused")
    # 200 where a part was asked for: the bucket gives this one only in full.
    if answer.status != status or answer.headers.get(header) != value:
        raise BadTar("tar-wrong-size")


class Link:
    """A tar of the bucket and the link to read it by, asked for again when that is old."""

    def __init__(self, mdma, asked, said, given_at):
        self.mdma, self.asked, self.said, self.given_at, self.reads = mdma, asked, said, given_at, 0
        self.tar, self.node, self.sha256, self.size, self.url = said

    def renew(self):
        renew([self])

    def is_old(self):
        return time.monotonic() - self.given_at > LINK_SECONDS

    @contextlib.contextmanager
    def get(self, headers):
        """The bucket's answer. One that may be about an old link counts only with a new one."""
        if self.is_old():
            self.renew()
        for is_new in (False, True):
            self.reads += 1
            with answered("GET", self.url, headers, None, "bucket-unreachable") as answer:
                if is_new or answer.status not in (400, 403):
                    yield answer
                    return
            self.renew()


def ask_links(mdma, asked, numbers):
    """The links of the tars `numbers`. One request that fails is not the end of a pass, which may make many."""
    try:
        return mdma.fetch_links(asked, numbers)
    except Failed as failure:
        log(f"asking for links once more: {failure}")
    time.sleep(PAUSE_SECONDS)
    return mdma.fetch_links(asked, numbers)


def renew(links):
    """New links for the same tars, MAX_LINKS at most."""
    now = time.monotonic()
    for link, said in zip(links, ask_links(links[0].mdma, links[0].asked, [link.tar for link in links]), strict=True):
        if said[:-1] != link.said[:-1]:
            raise Failed("mdma-refused")
        link.url, link.given_at = said[-1], now


class RemoteTar:
    """A tar in the bucket, read a little at a time where its headers are."""

    def __init__(self, link, pace):
        self.link, self.pace, self.start, self.held = link, pace, 0, b""

    def read(self, at, count):
        """`count` bytes from `at` on, all of them within the tar."""
        if not self.start <= at <= at + count <= self.start + len(self.held):
            last = min(at + MAX_ANSWER_BYTES, self.link.size) - 1
            self.pace(last + 1 - at)
            with self.link.get({"Range": f"bytes={at}-{last}"}) as answer:
                check_answer(answer, 206, "Content-Range", f"bytes {at}-{last}/{self.link.size}")
                self.start, self.held = at, answer.read(MAX_ANSWER_BYTES)
            if len(self.held) != last + 1 - at:
                raise Failed("bucket-unreachable")
        return self.held[at - self.start : at - self.start + count]


def extended(header):
    """What an extended header says: the path and the size are all that the uploader ever writes there."""
    said = {}
    while header:
        count = int(header.partition(b" ")[0])
        record = header[:count]
        key, _, value = record.partition(b" ")[2].partition(b"=")
        if len(record) != count or record[-1:] != b"\n" or key not in (b"path", b"size"):
            raise BadTar("tar-damaged")
        said[key], header = value[:-1].decode(), header[count:]
    return said


def members(read, size):
    """(path, offset, size, mtime) of each file in a tar, which must be whole and as `tar_pieces` makes it.

    `tarfile` itself would keep every header of the whole tar, however many and large."""
    at, end, count, said = 0, size - 2 * tarfile.BLOCKSIZE, 0, None
    while at < end:
        info = tarfile.TarInfo.frombuf(read(at, tarfile.BLOCKSIZE), "utf-8", "strict")
        at += tarfile.BLOCKSIZE
        length = info.size if said is None else int(said.get(b"size", info.size))
        after = at + length + -length % tarfile.BLOCKSIZE
        if length < 0:
            raise BadTar("tar-damaged")
        if info.type == tarfile.XHDTYPE and said is None and length <= MAX_HEADER:
            said = extended(read(at, length))
        elif info.type == tarfile.REGTYPE and count < BATCH_FILES and 0 <= info.mtime < 8**11:  # what fits its field
            yield info.name if said is None else said.get(b"path", info.name), at, length, info.mtime
            count, said = count + 1, None
        else:
            raise BadTar("tar-damaged")
        at = after
    if at != end or said is not None or any(read(end, size - end)):
        raise BadTar("tar-damaged")


def contents(link, pace):
    """The `members` of a tar in the bucket."""
    try:
        yield from members(RemoteTar(link, pace).read, link.size)
    except Failed:
        raise
    except Exception as error:  # noqa: BLE001 - whatever a made-up header leads to, only this tar is bad
        raise BadTar("tar-damaged") from error


def size_at(root, path):
    """The size of the regular file at `path`, reached over no link; None: there is none."""
    try:
        with open_under(root, path) as file:
            info = os.fstat(file.fileno())
    except OSError:
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


def place(node, path):
    """Where a file that `node` uploaded goes in a request's folder. A pack's name says its node."""
    return path if path.startswith("pieces/") else f"{node}/{path}"


class Wanted:
    """Which files of the tars are wanted, and where they are: {(node, path): (tar, sha256, offset, size, mtime)}.

    Any node may upload anything under any name, so each node's files are chosen and counted by themselves.
    """

    def __init__(self, asked):
        self.app, self.minute, self.what = asked["app"], asked["minute"], asked["what"]
        self.found = {}
        # {node: how many} files, tars that were not what was said, reads of lists, and bytes read in vain.
        self.counts, self.lies, self.reads, self.spent = {}, {}, {}, {}
        self.sizes = {}  # {tar: size}
        self.left_out = {}  # {node: error}
        self.skipped = {}  # {(node, error): tars}

    def wants(self, node, path):
        folder, _, name = path.rpartition("/")
        if self.what == FILES:
            return folder == f"{self.app}/{SEGMENTS}" and SHA256.fullmatch(name)
        if folder == "pieces":
            pack = PACK.fullmatch(name)
            return pack and pack[2] == str(node) and int(pack[1]) <= self.minute + DAY_MINUTES
        return folder == self.app and COPY.fullmatch(name.removesuffix(MANIFEST).removesuffix(PROOF))

    def skip(self, node, error, tar):
        self.skipped.setdefault((node, error), set()).add(tar)

    def add(self, link, files):
        """Take of `files`, which the list of a tar names, what is wanted."""
        tar, node, self.sizes[link.tar] = link.tar, link.node, link.size
        self.reads[node] = self.reads.get(node, 0) + link.reads
        if self.reads[node] > MAX_READS and node not in self.left_out:
            self.leave_out(node, "too-much-to-read")
        for path, offset, size, mtime in files:
            if not size or not self.wants(node, path):
                continue
            if node in self.left_out:
                self.skip(node, self.left_out[node], tar)
                return
            key = (node, sys.intern(path))  # the nodes have many of one name
            old = self.found.get(key)
            if old is None or old[4] < mtime:  # only a proof is ever written again
                self.found[key] = (tar, link.sha256, offset, size, mtime)
            if old is None:
                self.counts[node] = self.counts.get(node, 0) + 1
                if self.counts[node] > MAX_WANTED:
                    self.leave_out(node, "too-many-files")

    def leave_out(self, node, error):
        """Take nothing of `node`."""
        self.left_out[node] = error
        for key in [key for key in self.found if key[0] == node]:
            self.skip(node, error, self.found.pop(key)[0])

    def drop(self, bad):
        """Take nothing of the tars `bad`, {tar: (node, error)}: they were read, and gave nothing."""
        for tar, (node, error) in bad.items():
            self.skip(node, error, tar)
            self.lies[node] = self.lies.get(node, 0) + 1
            self.spent[node] = self.spent.get(node, 0) + self.sizes[tar]
        for key in [key for key, found in self.found.items() if found[0] in bad]:
            del self.found[key]
        for node, error in dict(bad.values()).items():
            if self.lies[node] > MAX_LIES:
                self.leave_out(node, error)

    def told(self):
        """What was skipped, as mdma is told."""
        return [
            {"node": node, "error": error, "tars": len(tars)} for (node, error), tars in sorted(self.skipped.items())
        ][:MAX_SKIPPED]

    def nothing(self, error):
        """Nothing is left: for what was skipped, if anything was."""
        most = max(self.skipped, key=lambda key: len(self.skipped[key]), default=(None, error))
        return Stopped(most[1])

    def chosen(self):
        """Of what was found, what the state is built from."""
        if self.what == FILES:
            if self.skipped and not self.found:
                raise self.nothing(None)
            return self.found
        before, copies = (self.minute + 1) * 60, {}
        for (node, path), found in self.found.items():
            if path.endswith(SNAPSHOT) and (node, path + MANIFEST) in self.found and found[4] < before:
                copies.setdefault(node, []).append((found[4], path))
        copies = [(at, node, path) for node, own in copies.items() for at, path in sorted(own)[-COPIES:]]
        if not copies:
            raise self.nothing("no-copy")
        names = {(node, path + end) for _, node, path in copies for end in ("", MANIFEST, PROOF)}
        # A new leader begins with a copy, so a node's packs go with its own copies, and the time of
        # another node's says nothing of them. A copy is of a time before its file was written.
        first = {}
        for at, node, _ in sorted(copies, reverse=True):
            first[node] = at // 60 - DAY_MINUTES
        any_first = min(first.values())
        return {
            (node, path): found
            for (node, path), found in self.found.items()
            if (node, path) in names
            or (path.startswith("pieces/") and int(PACK.fullmatch(path[7:])[1]) >= first.get(node, any_first))
        }


def on_blocks(size):
    """What a file of `size` takes of the disk."""
    return -(-size // DISK_BLOCK) * DISK_BLOCK


class Fetcher:
    def __init__(self, backup, mdma):
        self.backup, self.mdma = backup, mdma
        self.root = os.path.join(backup, BROUGHT_BACK)
        self.lock, self.free_at, self.halted = threading.Lock(), 0, threading.Event()
        self.begin(None)

    def begin(self, asked):
        """Work on `asked`, of which nothing is known yet."""
        self.asked, self.step, self.error, self.stopped = asked, None, None, False
        self.wanted, self.skipped = asked and Wanted(asked), []
        self.chosen, self.listed, self.fetched = None, set(), 0

    def ask(self):
        """Tell mdma how it stands. What it wants now."""
        self.asked_at = time.monotonic()
        asked = self.mdma.fetch(
            {
                "request": self.asked and self.asked["id"],
                "what": self.asked and self.asked["what"],
                "step": self.step,
                "error": self.error,
                "tarsRead": len(self.listed),
                "files": None if self.chosen is None else len(self.chosen),
                "bytes": None if self.chosen is None else sum(found[3] for found in self.chosen.values()),
                "bytesFetched": self.fetched,
                "diskFreePercent": free_percent(self.root),
                "skipped": self.skipped,
            }
        )
        if asked:
            with on_disk(), contextlib.suppress(FileNotFoundError):
                os.utime(os.path.join(self.root, asked["id"]))  # `forget_old` goes by it
        return asked

    def keep_asking(self):
        """During long work: that mdma still wants it."""
        if time.monotonic() - self.asked_at < PASS_SECONDS:
            return
        try:
            asked = self.ask()
        except Failed as failure:
            log(f"could not tell mdma how the fetch goes: {failure}")
            return
        if asked != self.asked:
            raise NotNamed

    def remove(self, but=None):
        """Every folder but the one of the request `but`."""
        with on_disk(), os.scandir(self.root) as entries:
            for entry in entries:
                if entry.name == but and entry.is_dir(follow_symlinks=False):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path)
                else:
                    os.unlink(entry.path)

    def forget_old(self):
        """mdma did not answer. After UNANSWERED_SECONDS nobody comes for the files any more."""
        with on_disk(), os.scandir(self.root) as entries:
            times = [entry.stat(follow_symlinks=False).st_mtime for entry in entries]
        if any(abs(time.time() - answered_at) > UNANSWERED_SECONDS for answered_at in times):
            self.remove()
            self.begin(None)
            log("mdma did not answer for days; what was brought back is removed")

    def pace(self, count):
        """BYTES_PER_SECOND at most, for all requests together."""
        with self.lock:
            now = time.monotonic()
            self.free_at = max(self.free_at, now) + count / BYTES_PER_SECOND
            wait = self.free_at - now
        if self.halted.wait(wait):
            raise Failed("halted")

    def next_link(self, numbers, waiting, busy):
        """The tar to read next, one of the node that is read from least.

        Half the requests at most go to one node, until it is known that no other has any: what one
        uploaded may take long. {node: links}: `waiting`; {node: how many}: `busy`."""
        while True:
            nodes = [node for node, links in waiting.items() if links]
            least = min(nodes, key=lambda node: busy[node], default=None)
            page = []
            if least is None or busy[least] >= (AT_ONCE + 1) // 2:
                page = list(itertools.islice(numbers, MAX_LINKS))
            if not page:
                if least is None:
                    return None
                links = waiting[least]
                if links[0].is_old():
                    renew(list(itertools.islice(links, MAX_LINKS)))
                return links.popleft()
            now = time.monotonic()
            for said in ask_links(self.mdma, self.asked, page):
                waiting.setdefault(said[1], collections.deque()).append(Link(self.mdma, self.asked, said, now))
            self.keep_asking()

    def each(self, numbers, work, take):
        """`take` what `work` answers for each of the tars `numbers`, AT_ONCE of them at a time.

        One that fails ends no other, and none is begun once many did."""
        self.halted.clear()
        numbers, waiting, running, failures = iter(numbers), {}, {}, []
        with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as pool:
            try:
                while True:
                    try:
                        while len(running) < AT_ONCE and len(failures) < AT_ONCE:
                            link = self.next_link(numbers, waiting, collections.Counter(running.values()))
                            if link is None:
                                break
                            running[pool.submit(work, link)] = link.node
                    except Failed as failure:
                        failures += [failure] * AT_ONCE
                    if not running:
                        break
                    for one in concurrent.futures.wait(running, 1, concurrent.futures.FIRST_COMPLETED).done:
                        del running[one]
                        try:
                            take(*one.result())
                        except Failed as failure:
                            failures.append(failure)
                    self.keep_asking()
            finally:
                self.halted.set()
        if failures:
            raise failures[0]

    def look(self):
        """Read every tar's list of contents, but those that were read before a failure."""
        self.step, wanted = "listing", self.wanted

        def listed(link):
            if link.node in wanted.left_out:
                return link, [], wanted.left_out[link.node]
            try:
                return link, [file for file in contents(link, self.pace) if wanted.wants(link.node, file[0])], None
            except BadTar as bad:
                return link, [], str(bad)

        def take(link, files, error):
            if error:
                wanted.skip(link.node, error, link.tar)
            wanted.add(link, files)
            self.listed.add(link.tar)

        self.each([tar for tar in range(self.asked["tars"]) if tar not in self.listed], listed, take)

    def choose(self):
        """Choose of what was found, leaving out the nodes whose files do not fit."""
        while True:
            chosen = self.wanted.chosen()
            if self.asked["what"] == FILES:
                chosen = {key: found for key, found in chosen.items() if size_at(self.backup, key[1]) != found[3]}
            self.chosen = chosen
            out, error = self.too_slow(), "too-much-to-read"
            if not out:
                out, error = self.too_large(chosen), "no-room"
            if not out:
                break
            for node in out:
                self.wanted.leave_out(node, error)
                self.unlink(key for key in chosen if key[0] == node)
        self.skipped = self.wanted.told()

    def missing(self):
        """{tar: what is to come of it}, in its order there: what was chosen and is not in the folder."""
        out = {}
        for key, found in self.chosen.items():
            if size_at(self.folder, place(*key)) != found[3]:
                out.setdefault(found[0], []).append((key, found))
        for files in out.values():
            files.sort(key=lambda file: file[1][2])
        return out

    def too_slow(self):
        """The nodes of which too much would be read beside what is wanted."""
        spare = dict(self.wanted.spent)
        for tar, files in self.missing().items():
            node = files[0][0][0]
            spare[node] = spare.get(node, 0) + self.wanted.sizes[tar] - sum(found[3] for _, found in files)
        return [node for node, count in spare.items() if count > MAX_SPARE and node not in self.wanted.left_out]

    def unlink(self, keys):
        """Remove these files, as far as they are there: they would take the others' room."""
        for key in keys:
            folder, _, last = place(*key).rpartition("/")
            with on_disk(), contextlib.suppress(FileNotFoundError):
                fd = open_folder(self.folder, folder)
                try:
                    os.unlink(last, dir_fd=fd)
                finally:
                    os.close(fd)

    def too_large(self, chosen):
        """The nodes whose files do not fit. The one that needs least goes first, so none gets less than an even share."""
        room, needs = self.room(), {}
        for (node, path), (*_, size, _) in chosen.items():
            needs[node] = needs.get(node, 0) + on_blocks(size)
            if size_at(self.folder, place(node, path)) == size:
                room += on_blocks(size)
        out = []
        for need, node in sorted((need, node) for node, need in needs.items()):
            if need <= room:
                room -= need
            else:
                out.append(node)
        return out

    def room(self):
        """What may still be written to the disk."""
        with on_disk():
            disk = os.statvfs(self.root)
        return disk.f_bavail * disk.f_frsize - FETCH_FREE_PERCENT * disk.f_blocks * disk.f_frsize // 100

    def check_room(self, files):
        if sum(on_blocks(size) for *_, size, _ in files) > self.room():
            raise NoRoom

    def bring(self, link):
        """Read one tar to its end, as only that shows its checksum, and keep what is wanted of it."""
        try:
            return link, self.keep(link), None
        except NoRoom:
            return link, 0, "no-room"
        except BadTar as bad:
            with on_disk():
                for number in range(len(self.by_tar[link.tar])):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(os.path.join(self.folder, UNFINISHED, f"{link.tar}-{number}"))
            return link, 0, str(bad)

    def keep(self, link):
        """The bytes of the files that a tar brought."""
        files = self.by_tar[link.tar]
        if any(key[0] != link.node or found[1] != link.sha256 for key, found in files):
            raise Failed("mdma-refused")
        self.check_room([found for _, found in files])
        digest, at, waiting, out = hashlib.sha256(), 0, list(enumerate(files)), None
        name = os.path.join(self.folder, UNFINISHED, f"{link.tar}-{{}}")
        try:
            with link.get({}) as answer:
                check_answer(answer, 200, "Content-Length", str(link.size))
                while chunk := answer.read(CHUNK):
                    self.pace(len(chunk))
                    digest.update(chunk)
                    while waiting:
                        number, (_, (_, _, offset, length, _)) = waiting[0]
                        if offset >= at + len(chunk):
                            break
                        with on_disk():
                            out = out or open(name.format(number), "xb")  # noqa: SIM115
                            out.write(chunk[max(0, offset - at) : offset + length - at])
                            if offset + length > at + len(chunk):
                                break
                            out.flush()
                            os.fsync(out.fileno())
                            out.close()
                        out = None
                        waiting.pop(0)
                    at += len(chunk)
            if at != link.size:
                raise Failed("bucket-unreachable")
        finally:
            if out:
                out.close()
        if waiting or digest.hexdigest() != link.sha256:
            raise BadTar("tar-damaged")
        with on_disk():
            for number, (key, _) in enumerate(files):
                folder, _, last = place(*key).rpartition("/")
                os.makedirs(os.path.join(self.folder, folder), exist_ok=True)
                fd = open_folder(self.folder, folder)
                try:
                    os.replace(name.format(number), last, dst_dir_fd=fd)
                finally:
                    os.close(fd)
        return sum(found[3] for _, found in files)

    def fetch(self):
        """Bring back what was chosen and is not there yet. Whether to choose again, as a tar was bad or room went."""
        self.step, self.by_tar = "fetching", self.missing()
        missing = sum(found[3] for files in self.by_tar.values() for _, found in files)
        self.fetched = sum(found[3] for found in self.chosen.values()) - missing
        bad, short = {}, []

        def take(link, count, error):
            self.fetched += count
            if error == "no-room":
                short.append(link.tar)
            elif error:
                bad[link.tar] = link.node, error

        self.each(sorted(self.by_tar), self.bring, take)
        self.wanted.drop(bad)
        if short:
            time.sleep(PAUSE_SECONDS)
        return bool(bad or short)

    def finish(self):
        """Say on the disk that everything is there, once it is sure to stay."""
        with on_disk():
            unfinished, marker = os.path.join(self.folder, UNFINISHED), f"{self.asked['what']}.json"
            temporary = os.path.join(unfinished, marker)
            with open(temporary, "w", encoding="utf-8") as file:
                json.dump(self.asked | {"skipped": self.skipped}, file)
                file.flush()
                os.fsync(file.fileno())
            # Every folder's new names, before the one that vouches for them.
            for folder in {place(*key).rpartition("/")[0] for key in self.chosen}:
                self.sync(folder)
            os.replace(temporary, os.path.join(self.folder, marker))
            self.sync("")
            shutil.rmtree(unfinished)

    def sync(self, folder):
        fd = open_folder(self.folder, folder)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def finished(self, what):
        """What the marker of `what` says, if it is one of this request."""
        try:
            with open_under(self.folder, f"{what}.json") as file:
                said = json.loads(file.read(MAX_ANSWER_BYTES))
        except (OSError, ValueError, RecursionError):
            return None
        same = ("id", "app", "minute")
        return said if isinstance(said, dict) and [said.get(k) for k in same] == [self.asked[k] for k in same] else None

    def work(self):
        self.folder = os.path.join(self.root, self.asked["id"])
        if self.asked["what"] == FILES and not self.finished(STATE):
            raise Stopped("state-missing")
        if said := self.finished(self.asked["what"]):
            self.step, self.skipped = "done", said.get("skipped", [])
            return
        with on_disk():
            shutil.rmtree(os.path.join(self.folder, UNFINISHED), ignore_errors=True)
            os.makedirs(os.path.join(self.folder, UNFINISHED))
        if self.chosen is None:
            self.look()
            self.choose()
        while self.fetch():
            self.choose()
        self.finish()
        self.step = "done"
        log(f"brought back {len(self.chosen)} files, {self.fetched} bytes")
        for one in self.skipped:
            log(f"{one['tars']} tars of node {one['node']} were left out: {one['error']}")

    def run_pass(self):
        """Ask mdma what it wants, do that, and tell it how that ended."""
        if self.step == "done" and not all(self.finished(what) for what in (STATE, self.asked["what"])):
            self.begin(self.asked)
        try:
            try:
                asked = self.ask()
            except Failed as failure:
                if not isinstance(failure, RouteUnknown):
                    log(f"could not ask mdma what to bring back: {failure}")
                if str(failure) == "bad-request":
                    self.begin(None)
                    self.error = str(failure)
                self.forget_old()
                return
            if asked is None or asked != self.asked:
                self.begin(asked)
            self.remove(but=asked and asked["id"])
            if asked is None or self.stopped or self.step == "done":
                return
            self.error = None
            self.work()
        except NotNamed:
            log("mdma does not want this back any more")
            return
        except Failed as failure:
            self.fail(str(failure), isinstance(failure, Stopped))
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            log(f"unexpected {type(failure).__name__}")
            self.fail("internal", False)
        with contextlib.suppress(Failed):  # told again in a minute
            self.ask()

    def fail(self, error, stopped):
        log(f"bringing files back failed: {error}")
        self.step, self.error, self.stopped = None, error, stopped
        self.skipped = self.wanted.told() if self.wanted else []
        if stopped:
            self.fetched = 0
            with contextlib.suppress(Failed):  # the next pass that is asked for nothing removes them
                self.remove()


def main():
    mdma = Mdma(os.environ["BACKUP_UPLOAD_URL"], os.environ["NODE_KEY_FILE"])
    if sys.argv[1:] == ["fetch"]:
        worker = Fetcher(os.environ["BACKUP_DIR"], mdma)
    else:
        worker = Uploader(os.environ["BACKUP_DIR"], os.environ["STATE_FILE"], mdma)
    time.sleep(random.uniform(0, PASS_SECONDS))  # so nodes that boot together do not report together
    while True:
        started = time.monotonic()
        worker.run_pass()
        time.sleep(max(0, started + PASS_SECONDS - time.monotonic()))


if __name__ == "__main__":
    main()
