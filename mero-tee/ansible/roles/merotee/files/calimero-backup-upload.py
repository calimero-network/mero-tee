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

merod must remove files it no longer needs: with over MAX_FILES in the
directory nothing is uploaded, and an error says so from MANY_FILES on. It reads
STATE_FILE to know which it may remove, so `done` there holds confirmed uploads
to that `url` and `bucket` only, at any moment. scripts/ci/tests/fixtures/ has
an example. Another layout needs another STATE_FORMAT.

Environment: BACKUP_DIR, BACKUP_UPLOAD_URL, STATE_FILE, NODE_KEY_FILE.
"""

import base64
import contextlib
import hashlib
import http.client
import json
import os
import stat
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

PASS_SECONDS = 60
SETTLE_SECONDS = 5  # merod writes some files in place: one still changing is left for the next pass
# Uploaded again after a week, so the bucket's 45 days always cover a file merod
# wrote once, and one it replaced for the 35 days it must stay restorable.
REFRESH_SECONDS = 7 * 86400
BATCH_BYTES = 256 * 2**20
CHUNK = 2**20
# Each file is read twice, once for its checksum, so it leaves at half this rate.
# That is still more than a day's limit in mdma, and leaves merod most of the disk.
BYTES_PER_SECOND = 64 * 2**20
REPORT_SECONDS = 300  # a report this often also while one large file is on its way
LOST_SECONDS = 3600  # how long a file lost before its upload stays an error: mdma's alert needs 30 minutes
MANY_FILES = 100_000
MAX_FILES = 250_000
HTTP_TIMEOUT_SECONDS = 60
STATE_FORMAT = 1  # merod removes nothing for a number it does not know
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


def scan(root, now):
    """The finished files under `root` as {relative path: [size, mtime_ns]}, and the paths that cannot be read."""
    found, unreadable, folders = {}, set(), [""]
    while folders:
        folder = folders.pop()
        try:
            fd = open_folder(root, folder)
            try:
                names = os.listdir(fd)
                for name in names:
                    if name.startswith(".") or name.endswith(".tmp") or name == "lost+found":
                        continue
                    path = f"{folder}/{name}" if folder else name
                    try:
                        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        unreadable.add(path)
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        folders.append(path)
                    # Later than `now` is a file written during this scan, unless the clock was wrong.
                    elif stat.S_ISREG(info.st_mode) and (
                        now - info.st_mtime >= SETTLE_SECONDS or info.st_mtime > time.time()
                    ):
                        found[path] = [info.st_size, info.st_mtime_ns]
                    if len(found) > MAX_FILES:
                        raise Failed("too-many-files")
            finally:
                os.close(fd)
        except OSError as error:
            if not folder:
                raise Failed("backup-dir-unreadable") from error
            if not isinstance(error, FileNotFoundError):
                unreadable.add(folder)
    return found, unreadable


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

    def upload_link(self, sha256, md5, size):
        answer = self._post("upload", "uploads", {"sha256": sha256, "md5": md5, "size": size})
        try:
            name, url = answer["object"], answer["url"]
            parts = urlsplit(url)
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise Failed("mdma-refused") from error
        if (parts.scheme, parts.netloc) != ("https", BUCKET_HOST):
            raise Failed("bad-url")
        return name, url

    def report(self, pending_since, error, disk_free_percent, uploaded=None):
        """Whether `uploaded` is confirmed, and the bucket mdma uses."""
        said = {
            "pendingSince": pending_since,
            "error": error,
            "diskFreePercent": disk_free_percent,
            "uploaded": uploaded,
        }
        answer = self._post("report", "report", said)
        if not isinstance(answer, dict) or not isinstance(answer.get("bucket"), str):
            raise Failed("mdma-refused")
        return answer.get("confirmed") is True, answer["bucket"]


class Uploader:
    def __init__(self, root, state_file, mdma):
        self.root, self.state_file, self.mdma = root, state_file, mdma
        try:
            with open(state_file, encoding="utf-8") as file:
                state = json.load(file)
            if (state["format"], state["url"]) != (STATE_FORMAT, mdma.url):
                raise ValueError("another format or mdma")
            self.done, self.inflight, self.bucket = state["done"], state["inflight"], state["bucket"]
        except (OSError, ValueError, KeyError, TypeError):
            # Safe to lose: every file still there is uploaded once more.
            log("no upload state for this mdma; starting from none")
            self.done, self.inflight, self.bucket = {}, None, None
            # Now, not with the first save: merod must not go by it meanwhile.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(state_file)
        self.present, self.unreadable, self.skipped = {}, set(), set()
        self.expected = set()  # not uploaded when last seen: must still be there
        self.lost_at = None
        self.error = self.last_error = None
        self.told, self.told_at = False, time.monotonic()

    def save(self):
        temporary = f"{self.state_file}.tmp"
        state = {
            "format": STATE_FORMAT,
            "url": self.mdma.url,
            "bucket": self.bucket,
            "done": self.done,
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

    def sent(self, path):
        """Whether the file as it is now was uploaded, at any time."""
        return path in self.done and self.done[path][:2] == self.present[path]

    def due(self, now):
        """{path: since when it has been waiting}, for every file not uploaded as it is now, or not for a week."""
        waiting = {}
        for path, (_, mtime_ns) in self.present.items():
            if not self.sent(path):
                waiting[path] = mtime_ns // 10**9
            elif not 0 <= now - self.done[path][2] < REFRESH_SECONDS:
                waiting[path] = self.done[path][2] + REFRESH_SECONDS
        return waiting

    def pending_since(self, now, leaving):
        waiting = [since for path, since in self.due(now).items() if leaving.get(path) != self.present[path]]
        return max(0, min(int(now), *waiting)) if waiting else None

    def disk_free_percent(self):
        """Of the backup disk, by space or by number of files, whichever is less."""
        try:
            disk = os.statvfs(self.root)
        except OSError:
            return 0
        shares = ((disk.f_bavail, disk.f_blocks), (disk.f_favail, disk.f_files))
        return min((100 * free // total for free, total in shares if total), default=0)

    def tell(self, error, uploaded=None, leaving=None):
        """Report how it stands. Whether mdma confirms `uploaded`, whose files `leaving` do not count as waiting."""
        confirmed, bucket = self.mdma.report(
            self.pending_since(time.time(), leaving or {}), error, self.disk_free_percent(), uploaded
        )
        self.told, self.told_at = True, time.monotonic()
        if bucket != self.bucket:
            before = self.bucket, self.done
            if self.done:
                log("mdma uses another bucket; uploading everything to it")
            self.bucket, self.done = bucket, {}
            try:
                self.save()  # merod must not go by what another bucket holds
            except Failed:
                self.bucket, self.done = before
                raise
        return confirmed

    def next_batch(self, waiting):
        """The longest-waiting files that fit in one object; a larger file goes alone.

        A snapshot goes only together with its manifest: without one a restore cannot check it."""
        batch, total = {}, 0
        for path in sorted(waiting, key=lambda p: (waiting[p], p)):
            together = [path, path + MANIFEST] if path.endswith(SNAPSHOT) else [path]
            if any(p not in self.present or p in self.skipped for p in together):
                continue
            size = sum(self.present[p][0] for p in together if p not in batch)
            if batch and total + size > BATCH_BYTES:
                break
            batch |= {p: self.present[p] for p in together}
            total += size
        return batch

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
        try:
            confirmed = self.tell(
                self.error or self.last_error, {k: sent[k] for k in ("object", "md5", "size")}, files
            )
        except Failed as failure:
            # Not this node's object, or not one at all, to this mdma: it never will be.
            if getattr(failure, "status", None) not in (403, 422):
                raise
            confirmed = False
        if confirmed:
            self.done = self.done | {path: [*seen, sent["at"]] for path, seen in files.items()}
        self.inflight = None
        # merod may remove a file once an earlier upload of it was confirmed.
        if any(self.gone(path) and self.done.get(path, [])[:2] != seen for path, seen in files.items()):
            self.lost()
        self.save()
        return confirmed

    def gone(self, path):
        """Whether the file is not there any more, rather than in a folder that cannot be read now."""
        if path in self.present:
            return False
        return not any(path == broken or path.startswith(broken + "/") for broken in self.unreadable)

    def lost(self):
        log("a file disappeared before it was uploaded")
        self.lost_at = time.monotonic()
        self.error = "file-lost"

    def look(self):
        """Read the backup directory, and note what is wrong with it."""
        inflight = self.inflight["files"] if self.inflight else {}
        self.expected |= {path for path in self.present if path not in inflight and not self.sent(path)}
        self.present = {}
        self.present, self.unreadable = scan(self.root, time.time())
        if len(self.present) > MANY_FILES:
            self.error = "too-many-files"
        if self.unreadable:
            self.error = "file-unreadable"
        missing = {path for path in self.expected if path not in self.present}
        self.expected = {path for path in missing if not self.gone(path)}
        if len(self.expected) < len(missing):
            self.lost()
        elif self.lost_at is not None and time.monotonic() - self.lost_at < LOST_SECONDS:
            self.error = "file-lost"

    def upload(self, batch, now):
        sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
        for chunk in self.paced(tar_stream(self.root, batch)):
            sha256.update(chunk)
            md5.update(chunk)
            size += len(chunk)
        checksum = base64.b64encode(md5.digest()).decode()
        name, url = self.mdma.upload_link(sha256.hexdigest(), checksum, size)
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
        self.error, self.told, self.skipped = None, False, set()
        try:
            self.look()
            if self.inflight:
                self.settle()
            self.done = {path: seen for path, seen in self.done.items() if path in self.present}
            while batch := self.next_batch(self.due(now := time.time())):
                try:
                    self.upload(batch, now)
                except FileChanged as changed:
                    # Left for the next pass, so one unreadable file never holds up the rest.
                    log("a file changed or could not be read")
                    self.inflight = None
                    path = changed.args[0]
                    self.skipped.add(path)
                    if os.path.lexists(os.path.join(self.root, path)):
                        self.error = "file-changed"
        except Failed as failure:
            self.error = str(failure)
        except Exception as failure:  # noqa: BLE001 - the text may hold a file's name
            self.error = "internal"
            log(f"unexpected {type(failure).__name__}")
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
    while True:
        started = time.monotonic()
        uploader.run_pass()
        time.sleep(max(0, started + PASS_SECONDS - time.monotonic()))


if __name__ == "__main__":
    main()
