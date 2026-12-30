#!/usr/bin/env bash
# calimero-init's mount_app_disk and mount_restore_folder with a real disk and the real findmnt.
#
# calimero-init-app-disks-test.sh runs the same function against a stand-in mount
# table. If the real findmnt answered differently, a node with a backup or recovery
# disk would not boot, or would go on with something else mounted there.
#
# Needs Linux and root through sudo. All mounts are made in a mount namespace of its own.
#
# Usage: scripts/ci/tests/calimero-init-app-disks-mount-test.sh
set -euo pipefail

if [[ "${1:-}" != --in-namespace ]]; then
  exec sudo unshare --mount --propagation private bash "${BASH_SOURCE[0]}" --in-namespace
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TEMPLATE="${REPO_ROOT}/mero-tee/ansible/roles/merotee/templates/calimero-init.sh.j2"

fail() { echo "FAIL: $*" >&2; [[ ! -s "$LOG" ]] || tail -5 "$LOG" >&2; exit 1; }

for dir in /backup /restore; do
  [[ ! -e "$dir" ]] || { echo "FAIL: $dir exists on this machine" >&2; exit 1; }
done
WORK="$(mktemp -d)"
LOG="${WORK}/log"
LOOPS=()
cleanup() {
  for dir in /restore /backup; do
    while mountpoint -q "$dir"; do umount "$dir"; done
    [[ ! -d "$dir" ]] || rmdir "$dir"
  done
  (( ${#LOOPS[@]} == 0 )) || losetup -d "${LOOPS[@]}"
  rm -rf "$WORK"
}
trap cleanup EXIT

fn="$(sed -n '/^mount_app_disk() {$/,/^}$/p' "$TEMPLATE")"
[[ -n "$fn" ]] || fail "could not find mount_app_disk in calimero-init"
restore_fn="$(sed -n '/^mount_restore_folder() {$/,/^}$/p' "$TEMPLATE")"
[[ -n "$restore_fn" ]] || fail "could not find mount_restore_folder in calimero-init"

for disk in backup other; do
  truncate -s 64M "$WORK/$disk"
  LOOPS+=("$(losetup --find --show "$WORK/$disk")")
done
mkfs.ext4 -q "${LOOPS[1]}"
# As udev links a disk on GCP, but seen by nothing outside this namespace.
mkdir -p /dev/disk/by-id
mount -t tmpfs tmpfs /dev/disk/by-id
ln -s "../../${LOOPS[0]##*/}" /dev/disk/by-id/google-backup

boot() { # mount_app_disk with calimero-init's shell options; 9 when it stops the boot
  # shellcheck disable=SC2016
  WORK="$WORK" LOG="$LOG" bash -euo pipefail -c '
    log() { :; }
    fatal() { echo "$*" >"$WORK/refused"; exit 9; }
    eval "$0"
    mount_app_disk backup /backup calimero-backup' "$fn"
}
accepted() { # WHAT
  boot || fail "$1: refused: $(cat "$WORK/refused" 2>/dev/null)"
  [[ "$(findmnt -n -o SOURCE --mountpoint /backup)" == "${LOOPS[0]}" ]] || fail "$1: the disk is not mounted once at /backup"
}
refused() { # WHAT
  local rc=0
  rm -f "$WORK/refused"
  boot || rc=$?
  (( rc == 9 )) || fail "$1: not refused"
  [[ "$(cat "$WORK/refused")" == "what is mounted at /backup is not the backup disk" ]] \
    || fail "$1: refused for another reason: $(cat "$WORK/refused")"
}

accepted "a blank disk on the first boot"
for option in nosuid nodev noexec; do
  findmnt -n -o OPTIONS --mountpoint /backup | tr , '\n' | grep -qx "$option" || fail "the disk is mounted without $option"
done
mkdir /backup/app
echo sealed >/backup/app/1.snap
accepted "the same disk, mounted already"
umount /backup
accepted "the same disk after a restart"
[[ "$(cat /backup/app/1.snap)" == sealed ]] || fail "the disk was formatted again"

mount "${LOOPS[1]}" /backup
refused "another disk over the right one"
umount /backup
umount /backup

mount "${LOOPS[1]}" /backup
refused "another disk"
umount /backup

mount -t tmpfs tmpfs /backup
refused "a tmpfs"
umount /backup

mkdir "$WORK/whole"
mount "${LOOPS[0]}" "$WORK/whole"
mount --bind "$WORK/whole/app" /backup
refused "a folder of the right disk"
umount /backup "$WORK/whole"

restore() { # mount_restore_folder as a boot runs it; 9 when it stops the boot
  rm -f "$WORK/refused"
  # shellcheck disable=SC2016
  WORK="$WORK" LOG="$LOG" BACKUP_DIR=/backup bash -euo pipefail -c '
    log() { :; }
    fatal() { echo "$*" >"$WORK/refused"; exit 9; }
    eval "$0"
    mount_restore_folder /backup/.restore' "$restore_fn"
}
restore_refused() { # WHAT WHY
  local rc=0
  restore || rc=$?
  (( rc == 9 )) || fail "$1: not refused"
  grep -qF -- "$2" "$WORK/refused" || fail "$1: refused for another reason: $(cat "$WORK/refused")"
}
accepted "the backup disk, for a founding from a folder of it"
restore_refused "no folder" "is no folder on the backup disk"
ln -s app /backup/.restore
restore_refused "a link" "is no folder on the backup disk"
rm /backup/.restore
mkdir -p /backup/.restore/system
echo old >/backup/.restore/system/1.snap
restore || fail "the folder was refused: $(cat "$WORK/refused" 2>/dev/null)"
[[ "$(cat /restore/system/1.snap)" == old ]] || fail "/restore does not show the folder"
for option in ro nosuid nodev noexec nosymfollow; do
  findmnt -n -o VFS-OPTIONS --mountpoint /restore | tr , '\n' | grep -qx "$option" || fail "/restore is mounted without $option"
done
ln -s /etc/passwd /backup/.restore/link
if cat /restore/link >/dev/null 2>&1; then fail "a link in the folder leads out of it"; fi
if touch /restore/new 2>/dev/null; then fail "/restore can be written"; fi
touch /backup/new || fail "the rest of the disk became read-only"
restore || fail "the folder, mounted already, was refused: $(cat "$WORK/refused" 2>/dev/null)"
umount /restore
mount --bind /backup/app /restore
restore_refused "another folder of the disk" "what is mounted at /restore is not"
umount /restore
mount -t tmpfs tmpfs /restore
restore_refused "a tmpfs at /restore" "what is mounted at /restore is not"
umount /restore /backup

echo "OK: with a real disk, calimero-init goes on only with the attached disk at its mount point"
