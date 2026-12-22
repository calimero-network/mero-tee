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

Environment: BACKUP_DIR, BACKUP_UPLOAD_URL, STATE_FILE, NODE_KEY_FILE.
"""

import base64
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
HTTP_TIMEOUT_SECONDS = 60
MAX_ANSWER_BYTES = 65536
BUCKET_HOST = "storage.googleapis.com"
SIGNED_PREFIX = b"calimero.node-backup.v1\n"
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Failed(Exception):
    """A pass that cannot go on; the argument is the code reported to mdma."""


class FileChanged(Exception):
    """A file that is not as `scan` saw it; the argument is its path."""


def log(message):
    print(message, file=sys.stderr, flush=True)


def scan(root, now):
    """{relative path: [size, mtime_ns]} of the finished files under `root`, following no link."""
    found = {}

    def unreadable(error):
        if not isinstance(error, FileNotFoundError):
            raise Failed("backup-dir-unreadable") from error

    if not os.path.isdir(root):
        raise Failed("backup-dir-unreadable")
    for _, folders, names, fd in os.fwalk(root, onerror=unreadable, follow_symlinks=False):
        folder = os.path.relpath(_, root)
        folders[:] = [f for f in folders if not f.startswith(".") and f != "lost+found"]
        for name in names:
            if name.startswith(".") or name.endswith(".tmp"):
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and not 0 <= now - info.st_mtime < SETTLE_SECONDS:
                found[os.path.normpath(os.path.join(folder, name))] = [info.st_size, info.st_mtime_ns]
    return found


def open_under(root, path):
    """Open `path` under `root` one component at a time, so no link the host planted is followed."""
    fd = os.open(root, OPEN_FLAGS | os.O_DIRECTORY)
    try:
        *folders, name = path.split("/")
        for folder in folders:
            inner = os.open(folder, OPEN_FLAGS | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = inner
        return os.fdopen(os.open(name, OPEN_FLAGS, dir_fd=fd), "rb", buffering=0)
    finally:
        os.close(fd)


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
        body = json.dumps({"action": action, "audience": self.url, "issuedAt": int(time.time()), **fields}).encode()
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
            raise Failed("mdma-refused")
        try:
            return json.loads(answer)
        except ValueError as error:
            raise Failed("mdma-refused") from error

    def upload_link(self, sha256, md5, size):
        answer = self._post("upload", "uploads", {"sha256": sha256, "md5": md5, "size": size})
        try:
            name, url = answer["object"], answer["url"]
            parts = urlsplit(url)
        except (KeyError, TypeError, ValueError) as error:
            raise Failed("mdma-refused") from error
        if (parts.scheme, parts.netloc) != ("https", BUCKET_HOST):
            raise Failed("bad-url")
        return name, url

    def report(self, pending_since, error=None, uploaded=None):
        said = {"pendingSince": pending_since, "error": error, "uploaded": uploaded}
        answer = self._post("report", "report", said)
        return isinstance(answer, dict) and answer.get("confirmed") is True


class Uploader:
    def __init__(self, root, state_file, mdma):
        self.root, self.state_file, self.mdma = root, state_file, mdma
        try:
            with open(state_file, encoding="utf-8") as file:
                state = json.load(file)
            self.done, self.inflight = state["done"], state["inflight"]
        except (OSError, ValueError, KeyError, TypeError):
            # Safe to lose: every file still there is uploaded once more.
            log("no readable upload state; starting from none")
            self.done, self.inflight = {}, None
        self.present = {}

    def save(self):
        temporary = f"{self.state_file}.tmp"
        try:
            with open(temporary, "w", encoding="utf-8") as file:
                json.dump({"done": self.done, "inflight": self.inflight}, file, separators=(",", ":"))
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

    def due(self, now):
        """{path: since when it has been waiting}, for every file not uploaded as it is now, or not for a week."""
        waiting = {}
        for path, (size, mtime_ns) in self.present.items():
            done = self.done.get(path)
            if done is None or done[:2] != [size, mtime_ns]:
                waiting[path] = mtime_ns // 10**9
            elif not 0 <= now - done[2] < REFRESH_SECONDS:
                waiting[path] = done[2] + REFRESH_SECONDS
        return waiting

    def pending_since(self, now):
        waiting = self.due(now)
        return max(0, min(int(now), *waiting.values())) if waiting else None

    def next_batch(self, waiting):
        """The longest-waiting files that fit in one object; a larger file goes alone."""
        batch, total = {}, 0
        for path in sorted(waiting, key=lambda p: (waiting[p], p)):
            size = self.present[path][0]
            if batch and total + size > BATCH_BYTES:
                break
            batch[path] = self.present[path]
            total += size
        return batch

    def settle(self, now):
        """Whether the object last sent is in the bucket, as mdma sees it; its files are then done."""
        sent, before = self.inflight, self.done
        self.done = before | {path: [*seen, sent["at"]] for path, seen in sent["files"].items()}
        try:
            waiting = self.pending_since(now)
            confirmed = self.mdma.report(waiting, uploaded={k: sent[k] for k in ("object", "md5", "size")})
        except Failed:
            self.done = before
            raise
        if not confirmed:
            self.done = before
        self.inflight = None
        self.save()
        return confirmed

    def upload(self, batch, now):
        sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
        for chunk in tar_stream(self.root, batch):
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
        status, answer, _ = request("PUT", url, headers, tar_stream(self.root, batch), "bucket-unreachable")
        # 412: the object is already there, which mdma confirms or not.
        if status not in (200, 412):
            log(f"the bucket answered {status}")
            raise Failed("bucket-refused")
        if status == 200:
            held = [v.strip() for h in answer.get_all("x-goog-hash", []) for v in h.split(",")]
            if f"md5={checksum}" not in held or answer.get("x-goog-stored-content-length") != str(size):
                raise Failed("bucket-mismatch")
        if not self.settle(now):
            raise Failed("not-confirmed")
        log(f"uploaded {len(batch)} files, {size} bytes")

    def run_pass(self):
        """Upload everything due, then tell mdma how it stands, also when nothing was."""
        error, told = None, False
        try:
            self.present = scan(self.root, time.time())
            if self.inflight:
                told = self.settle(time.time())
            self.done = {path: seen for path, seen in self.done.items() if path in self.present}
            while waiting := self.due(now := time.time()):
                try:
                    self.upload(self.next_batch(waiting), now)
                    told = True
                except FileChanged as changed:
                    # Left for the next pass, so one unreadable file never holds up the rest.
                    log("a file changed while it was read")
                    self.inflight = None
                    path = changed.args[0]
                    del self.present[path]
                    if os.path.lexists(os.path.join(self.root, path)):
                        error = "file-changed"
        except Failed as failure:
            error = str(failure)
            log(f"backup upload failed: {error}")
        if told and not error:
            return None
        try:
            self.mdma.report(self.pending_since(time.time()), error=error)
        except Failed as failure:
            log(f"could not report to mdma: {failure}")
        return error


def main():
    mdma = Mdma(os.environ["BACKUP_UPLOAD_URL"], os.environ["NODE_KEY_FILE"])
    uploader = Uploader(os.environ["BACKUP_DIR"], os.environ["STATE_FILE"], mdma)
    while True:
        started = time.monotonic()
        uploader.run_pass()
        time.sleep(max(0, started + PASS_SECONDS - time.monotonic()))


if __name__ == "__main__":
    main()
