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

merod may delete a part whose change time and modification time are both before
`parts.keptBefore` of STATE_FILE, while `parts.at` is not in the future and at
most 7 days old: every such part is in the bucket, in a tar renewed within 2.5
days before `at`.

Environment: BACKUP_DIR, BACKUP_UPLOAD_URL, STATE_FILE, NODE_KEY_FILE.
"""

import base64
import contextlib
import hashlib
import http.client
import itertools
import json
import math
import os
import random
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

PASS_SECONDS = 60
SETTLE_SECONDS = 5  # merod writes some files in place: one still changing is left for the next pass
# When a file still there goes again. More than merod's 7 days between full copies, or each
# would go twice. Less than the bucket's 45 days minus the 35 a file must stay restorable.
REFRESH_SECONDS = 9 * 86400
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


class Failed(Exception):
    """A pass that cannot go on; the argument is the code reported to mdma."""


class Refused(Failed):
    """mdma answered with an error `status`."""

    def __init__(self, status):
        super().__init__("over-limit" if status == 429 else "mdma-refused")
        self.status = status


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


def request(method, url, headers, body, unreachable):
    """One HTTPS request, no redirects: (status, headers, answer)."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise Failed("bad-url")
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        connection.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), body, headers)
        answer = connection.getresponse()
        return answer.status, answer.headers, answer.read(MAX_ANSWER_BYTES)
    except (OSError, http.client.HTTPException) as error:
        raise Failed(unreachable) from error
    except UnicodeError as error:
        raise Failed("bad-url") from error
    finally:
        connection.close()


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
            name, url = answer["object"], answer["url"]
            parts = urlsplit(url)
            if not 1 <= len(name.encode()) <= 512:
                raise ValueError("no object name")
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise Failed("mdma-refused") from error
        if (parts.scheme, parts.netloc) != ("https", BUCKET_HOST):
            raise Failed("bad-url")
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


class PartList:
    """The uploaded parts, {path: [size, mtime_ns, tar]}, and their tars, on disk.

    Safe to lose: they are uploaded once more. `tar` is None for a part that is to go into a new one."""

    def __init__(self, file, url, bucket):
        self.file, self.url, self.db = file, url, None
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
            log(f"the list of uploaded parts: {type(error).__name__}")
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
        """Its parts wait for a new tar; until that is there they are only in the old one."""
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
                (now - RENEW_SECONDS + 1, now, RENEW_OBJECTS + len(refused)),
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

    def renewed(self, tars, gone, failed, at):
        """Those of `tars` are kept from `at` on, but for `failed`, and `gone`, whose parts are not uploaded any more."""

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
        parts_file = os.path.join(os.path.dirname(state_file), PARTS_FILE)
        self.parts = Queue(root, PartList(parts_file, mdma.url, self.bucket), parts=True)
        self.renewed_at = None  # the oldest renewal of a tar of parts, as last read
        self.renewing = True  # False for the rest of a pass in which it failed
        self.unsure = False  # what the bucket still holds could not be found out in this pass
        self.unkept = set()  # tars refused a renewal: tried again once every other had its turn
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

    def next_batch(self):
        """What to upload next, and from which queue: parts only while no state backup can go."""
        for queue in (self.state, self.parts):
            if queue is self.parts:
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
            self.renew()  # what is uploaded must stay, also while nothing new can leave
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            self.error = "internal"
            log(f"unexpected {type(failure).__name__}")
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


def main():
    mdma = Mdma(os.environ["BACKUP_UPLOAD_URL"], os.environ["NODE_KEY_FILE"])
    uploader = Uploader(os.environ["BACKUP_DIR"], os.environ["STATE_FILE"], mdma)
    time.sleep(random.uniform(0, PASS_SECONDS))  # so nodes that boot together do not report together
    while True:
        started = time.monotonic()
        uploader.run_pass()
        time.sleep(max(0, started + PASS_SECONDS - time.monotonic()))


if __name__ == "__main__":
    main()
