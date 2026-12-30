#!/usr/bin/env bash
# calimero-backup-upload.service and calimero-backup-fetch.service as systemd runs them, and
# calimero-init's setup.
#
# The unit gives the uploader an empty root with only what it needs. A typo in
# that sandbox would leave it unable to read its key, resolve a name or keep its
# state, or let it read merod's store and root's secrets, and a locked node has no
# shell to find out. So systemd itself starts a unit with this sandbox and a probe
# in place of the uploader, and another with that of the service that brings backups back, which
# may write to one folder of the backup disk. Then calimero-init's block runs against stub metadata.
#
# Needs root through sudo and a running systemd (GitHub's runners have both).
#
# Usage: scripts/ci/tests/backup-upload-unit-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ROLE="${REPO_ROOT}/mero-tee/ansible/roles/merotee"
UNIT="${ROLE}/files/calimero-backup-upload.service"
FETCH_UNIT="${ROLE}/files/calimero-backup-fetch.service"
TEMPLATE="${ROLE}/templates/calimero-init.sh.j2"
PROBE_UNIT="calimero-backup-upload-probe"

fail() { echo "FAIL: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
DATA="${WORK}/data"
LIB="/usr/local/lib/calimero-backup-upload-probe"
cleanup() {
  sudo systemctl stop "$PROBE_UNIT" "${PROBE_UNIT}-fetch" 2>/dev/null || true
  sudo rm -rf "$WORK" "$LIB" "/run/systemd/system/${PROBE_UNIT}.service" "/run/systemd/system/${PROBE_UNIT}-fetch.service"
  sudo systemctl daemon-reload
}
trap cleanup EXIT

# --- the sandbox
# As the role makes it.
for user in calimero-backup calimero-backup-fetch; do
  getent passwd "$user" >/dev/null \
    || sudo useradd --user-group --system --shell /usr/sbin/nologin --no-create-home "$user"
done
mkdir -p "$DATA/backup-upload" "$DATA/tls" "$DATA/merod" "$WORK/backup/.brought-back" "$WORK/recovery" "$WORK/root" "$WORK/fetcher-root"
openssl ecparam -name prime256v1 -genkey -noout -out "$DATA/tls/key.pem"
echo store >"$DATA/merod/db"
echo sealed >"$WORK/backup/file"
chmod 0600 "$DATA/tls/key.pem" "$WORK/backup/file"
chmod 0700 "$DATA/backup-upload" "$WORK/backup" "$WORK/recovery"
# shellcheck disable=SC2033  # the stub chown further down is not meant here
{
  sudo chown -R root:root "$DATA" "$WORK/backup" "$WORK/recovery"
  sudo chown calimero-backup: "$DATA/backup-upload"
  sudo chown calimero-backup-fetch: "$WORK/backup/.brought-back"
}
echo 'BACKUP_UPLOAD_URL="https://github.com"' >"$WORK/env"
sudo mkdir -p "$LIB"
sudo cp "${ROLE}/files/calimero-backup-upload.py" "$LIB/uploader.py"
sudo tee "$LIB/probe.py" >/dev/null <<'PY'
import ctypes
import errno
import importlib.util
import os

state, backup, data = os.environ["STATE_FILE"], os.environ["BACKUP_DIR"], os.environ["DATA"]
assert os.getuid() != 0, "runs as root"
assert open(backup + "/file").read() == "sealed\n", "cannot read a backup"
assert os.listdir(data) == ["backup-upload"], f"sees more of the data disk: {os.listdir(data)}"
assert sorted(os.listdir(os.path.dirname(data))) == ["backup", "data"], "sees another disk"
empty = {"root", "var"}  # systemd makes these two itself
top = {"usr", "bin", "lib", "lib64", "etc", "run", "tmp", "proc", "dev", "sys"} | empty
assert set(os.listdir("/")) <= top, f"sees more of the root: {os.listdir('/')}"
assert not [name for name in empty if os.path.isdir(f"/{name}") and os.listdir(f"/{name}")], "sees /root or /var"
etc = {"ssl", "resolv.conf", "hosts", "nsswitch.conf"}
assert set(os.listdir("/etc")) <= etc, f"sees more of /etc: {os.listdir('/etc')}"
assert not os.path.exists("/proc/1/environ"), "sees other users' processes"
open(state, "w").write("kept")
for planted in (backup + "/planted", backup + "/.brought-back/planted", "/planted"):
    try:
        open(planted, "w")
    except OSError:
        continue
    raise SystemExit(f"can write {planted}")

class Handle(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint), ("type", ctypes.c_int), ("handle", ctypes.c_ubyte * 128)]


libc = ctypes.CDLL(None, use_errno=True)
handle, mount, disk = Handle(128), ctypes.c_int(), os.open(backup, os.O_RDONLY)
assert libc.name_to_handle_at(disk, b"file", ctypes.byref(handle), ctypes.byref(mount), 0) == 0, "no handle to try"
opened = libc.open_by_handle_at(disk, ctypes.byref(handle), os.O_RDONLY)
assert (opened, ctypes.get_errno()) == (-1, errno.EPERM), "opens files by handle, past its root"
spec = importlib.util.spec_from_file_location("uploader", os.path.dirname(__file__) + "/uploader.py")
uploader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uploader)
parts = uploader.PartList(os.path.dirname(state) + "/parts.db", "https://mdma.example.test", None)
parts.add("parts/x.tar", {"app/segments/a": [1, 2]}, 3)
assert parts.get("app/segments/a") == [1, 2, 1], "cannot keep the list of uploaded parts"
# Reads the key, signs, resolves a name and checks a public certificate: a server that
# is no mdma refuses the request, which "mdma-unreachable" would not show.
mdma = uploader.Mdma(os.environ["BACKUP_UPLOAD_URL"], os.environ["NODE_KEY_FILE"])
try:
    mdma.report(None, None, 100)
except uploader.Refused:
    print("sandbox ok")
PY
sudo tee "$LIB/probe-fetch.py" >/dev/null <<'PY'
import importlib.util
import os
import sys

backup, data = os.environ["BACKUP_DIR"], os.environ["DATA"]
assert sys.argv[1:] == ["fetch"], "not told to fetch"
assert os.getuid() != 0, "runs as root"
assert open(backup + "/file").read() == "sealed\n", "cannot see which backups are there"
assert not os.path.exists(data), "sees the data disk"
assert os.listdir(os.path.dirname(backup)) == ["backup"], "sees another disk"
os.mkdir(backup + "/.brought-back/r-1")
open(backup + "/.brought-back/r-1/file", "w").write("back")
for planted in (backup + "/planted", backup + "/file", "/planted"):
    try:
        open(planted, "a")
    except OSError:
        continue
    raise SystemExit(f"can write {planted}")
try:
    os.rename(backup + "/.brought-back/r-1/file", backup + "/moved")
except OSError:
    pass
else:
    raise SystemExit("can move a file into the backups")
spec = importlib.util.spec_from_file_location("uploader", os.path.dirname(__file__) + "/uploader.py")
uploader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uploader)
fetcher = uploader.Fetcher(backup, uploader.Mdma(os.environ["BACKUP_UPLOAD_URL"], os.environ["NODE_KEY_FILE"]))
# As in the uploader's probe: only a server that was reached refuses.
try:
    fetcher.ask()
except (uploader.Refused, uploader.RouteUnknown):
    print("sandbox ok")
PY
probe() { # UNIT PROBE PROBE_UNIT: the real unit, with this test's paths, the probe, and one run instead of a loop
  sed -e "s#/mnt/data#${DATA}#g" -e "s#/run/calimero/backup-upload.env#${WORK}/env#" \
      -e "s#/run/calimero/backup#${WORK}/backup#" -e "s#/run/calimero/uploader-root#${WORK}/root#" \
      -e "s#/run/calimero/fetcher-root#${WORK}/fetcher-root#" \
      -e "s#/usr/local/lib/calimero/backup-upload.py#${LIB}/$2#" \
      -e '/calimero-init.service/d' -e '/^Restart/d' \
      -e "s#^\[Service\]\$#[Service]\nType=oneshot\nEnvironment=DATA=${DATA}#" "$1" \
    | sudo tee "/run/systemd/system/$3.service" >/dev/null
  sudo systemctl daemon-reload
  sudo systemd-analyze verify "/run/systemd/system/$3.service" || fail "systemd refuses $1"
  sudo systemctl start "$3" \
    || { sudo journalctl -u "$3" --no-pager | tail -20 >&2; fail "the sandbox of $1 does not work"; }
}
probe "$UNIT" probe.py "$PROBE_UNIT"
[[ "$(sudo cat "$DATA/backup-upload/state.json")" == kept ]] || fail "its state was not kept"
probe "$FETCH_UNIT" probe-fetch.py "${PROBE_UNIT}-fetch"
[[ "$(sudo cat "$WORK/backup/.brought-back/r-1/file")" == back ]] || fail "what was brought back is not on the disk"

# --- calimero-init's block
block="$(sed -n '/^BACKUP_UPLOAD_URL=/,/^fi$/p' "$TEMPLATE")"
[[ -n "$block" ]] || fail "could not find the backup-upload-url block in calimero-init"
run_block() { # URL BACKUP_DIR
  rm -rf "$WORK/init"
  boot_again "$@"
}
DISK=1111-aaaa
boot_again() { # URL BACKUP_DIR, on what the last boot left
  mkdir -p "$WORK/init"
  rm -f "$WORK/init/did"
  (
    # The block reads and calls all of these.
    # shellcheck disable=SC2032,SC2034,SC2329
    {
      BACKUP_DIR="$2" DATA_MOUNT="$WORK/init"
      get_meta() { [[ "$1" == backup-upload-url ]] && printf '%s' "$URL"; }
      fatal() { echo "$*" >&2; exit 9; }
      mountpoint() { return 1; }
      mount() { echo "mount $*" >>"$WORK/init/did"; [[ "$2" != /unmountable ]]; }
      blkid() { [[ "${*: -1}" == /dev/disk/by-id/google-backup && -n "$DISK" ]] && printf '%s\n' "$DISK"; }
      chown() { echo "chown $*" >>"$WORK/init/did"; }
      URL="$1"
    }
    block="${block//\/run\/calimero/$WORK/init}"
    eval "${block//\/etc\/calimero/$WORK/init}"
  ) 2>/dev/null
}
DIR="$WORK/disk"
mkdir "$DIR"
run_block "https://manager.example.test" "$DIR" || fail "a good URL was refused"
[[ "$(cat "$WORK/init/backup-upload.env")" == 'BACKUP_UPLOAD_URL="https://manager.example.test"' ]] \
  || fail "the env file is not what the unit reads"
state="$(sed -n "s#^Environment=STATE_FILE=/mnt/data#${WORK}/init#p" "$UNIT")"
# merod goes by the list only when the URL in it, which the uploader takes from its env file, is this one.
[[ "$(cat "$WORK/init/merod.env")" == "MEROD_BACKUP_UPLOAD_STATE=\"${state}\"
MEROD_$(cat "$WORK/init/backup-upload.env")" ]] \
  || fail "merod is not told where the uploader keeps its state, and the same URL"
[[ "$(cat "$WORK/init/did")" == "mount --bind $DIR $WORK/init/backup
chown -Rh calimero-backup-fetch: $DIR/.brought-back
chown -R calimero-backup: $WORK/init/backup-upload" ]] || fail "the units are not given their disk, folder and state"
[[ -n "$(find "$DIR/.brought-back" -maxdepth 0 -type d -perm 0700)" ]] || fail "others may read what is brought back"
touch "$DIR/.brought-back/kept"
boot_again "https://manager.example.test" "$DIR"
[[ -e "$DIR/.brought-back/kept" ]] || fail "a boot removed what was brought back"
# The host can plant anything on that disk.
rm -r "$DIR/.brought-back"
mkdir "$WORK/planted"
touch "$WORK/planted/stays"
for planted in "ln -s $WORK/planted" "ln -s /nowhere" "touch"; do
  $planted "$DIR/.brought-back"
  boot_again "https://manager.example.test" "$DIR" || fail "$planted: the boot stopped"
  [[ -d "$DIR/.brought-back" && ! -L "$DIR/.brought-back" ]] || fail "$planted: it stayed"
  rm -r "$DIR/.brought-back"
done
[[ -e "$WORK/planted/stays" ]] || fail "what a planted link names went"
# The list merod goes by stays only while it is of this URL and this disk.
list_after() { # WHAT, "kept" or "removed"
  local now=removed
  boot_again "https://manager.example.test" "$DIR" || fail "$1: the boot stopped"
  [[ ! -e "$state" ]] || now=kept
  [[ "$now" == "$2" ]] || fail "$1: the list was $now"
}
write_list() { printf '{"format": 1, "url": "%s", "done": {}}' "${1:-https://manager.example.test}" >"$state"; }
write_list
list_after "the same disk and URL" kept
list_after "the same disk and URL once more" kept
DISK=2222-bbbb
list_after "another disk" removed
write_list
list_after "that other disk again" kept
write_list "https://other.example.test"
list_after "another URL" removed
for damaged in '' '{"format": 1, "url": "https://manager.exam' '[]' '{"url": ["https://manager.example.test"]}'; do
  printf '%s' "$damaged" >"$state"
  list_after "a damaged list ($damaged)" removed
done
write_list
DISK=""
list_after "a disk whose UUID cannot be read" removed
write_list
list_after "a disk whose UUID cannot be read, again" removed
DISK=2222-bbbb
write_list
list_after "a disk that can be read again" removed
write_list
rm "$WORK/init/backup-disk"
list_after "no note of the disk" removed
# The folder belongs to the uploader's user, so nothing in it is followed or waited for.
write_list
mv "$state" "$WORK/init/elsewhere"
ln -s "$WORK/init/elsewhere" "$state"
list_after "a list that is a link" removed
[[ ! -L "$state" && -s "$WORK/init/elsewhere" ]] || fail "the link stayed, or what it named went"
ln -sf "$WORK/init/elsewhere" "$WORK/init/backup-upload/disk"
cp "$WORK/init/elsewhere" "$WORK/init/before"
list_after "a link beside the list" removed
cmp -s "$WORK/init/elsewhere" "$WORK/init/before" || fail "a file was written through a link in the uploader's folder"
mkdir -p "$state/folder"
list_after "a list that is a folder" removed
mkfifo "$state"
list_after "a list that is a pipe" removed &
for _ in $(seq 100); do kill -0 $! 2>/dev/null && sleep 0.1; done
if kill -0 $! 2>/dev/null; then
  : <>"$state" # lets go whoever waits for it
  fail "the boot waits for a list that is a pipe"
fi
wait $! || exit 1
{ printf '{"url": "https://manager.example.test"'; head -c 64M /dev/zero | tr '\0' ' '; printf '}'; } >"$state"
list_after "a list larger than merod reads" removed
run_block "https://manager.example.test" /unmountable && fail "went on without the backup disk"
[[ -d "$WORK/init/uploader-root" && -d "$WORK/init/fetcher-root" ]] || fail "no root for each service"
mkdir -p "$DIR/.brought-back/r-1"
run_block "" "$DIR" || fail "no URL must be fine"
[[ ! -e "$DIR/.brought-back" ]] || fail "what was brought back stays though nothing would remove it"
run_block "" "" || fail "neither setting must be fine"
[[ ! -e "$WORK/init/backup-upload.env" ]] || fail "configured without a URL"
[[ ! -e "$WORK/init/merod.env" ]] || fail "merod is told of a state nothing writes"
run_block "https://manager.example.test" "" && fail "accepted without backup-dir"
for bad in "http://manager.example.test" "https://a.test/path" $'https://a.test"\nX="1' "https://u@a.test"; do
  run_block "$bad" "$DIR" && fail "accepted the URL ${bad@Q}"
done
grep -qF 'systemctl start --no-block calimero-backup-upload calimero-backup-fetch' "$TEMPLATE" \
  || fail "calimero-init never starts them"

echo "OK: both services run in their sandbox and only where both settings are present"
