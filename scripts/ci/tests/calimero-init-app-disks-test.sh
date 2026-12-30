#!/usr/bin/env bash
# The recovery and backup disks: where merod --recovery-dir writes backups
# sealed to the key of whoever upgrades each app (core
# `calimero_node::recovery_disk`), and merod --backup-dir writes app snapshots
# sealed under the cluster key (core `calimero_node::backup`).
#
# What fails quietly without this test:
#   * a disk is found by "the one blank disk" fallback, which can be the data
#     disk, so backups land on it (or the data disk is formatted as a backup);
#   * a disk holding another filesystem is formatted, losing someone's backups;
#   * a disk is mounted with exec, or merod never learns the path;
#   * a job node, which holds no app data, mounts one;
#   * it is mounted anywhere but at its known mount point;
#   * the node goes on with something else mounted there;
#   * merod founds a cluster from anything but the backup disk's one folder for that.
#
# Usage: scripts/ci/tests/calimero-init-app-disks-test.sh
# shellcheck disable=SC2016
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TEMPLATE="${REPO_ROOT}/mero-tee/ansible/roles/merotee/templates/calimero-init.sh.j2"

fail() { echo "FAIL: $*" >&2; exit 1; }
[[ -r "$TEMPLATE" ]] || fail "cannot read ${TEMPLATE}"
body="$(cat "$TEMPLATE")"
start=$(grep -nF '# --- The recovery and backup disks' <<<"$body" | head -1 | cut -d: -f1 || true)
end=$(grep -nF '# --- merod 1.0: storage key' <<<"$body" | head -1 | cut -d: -f1 || true)
[[ -n "$start" && -n "$end" ]] || fail "could not locate the recovery and backup disks block"
block="$(sed -n "${start},${end}p" <<<"$body")"
code="$(grep -vE '^[[:space:]]*#' <<<"$block")"
fn="$(sed -n '/^mount_app_disk() {$/,/^}$/p' <<<"$code")"
[[ -n "$fn" ]] || fail "the disks must be mounted by one function, mount_app_disk"

grep -qF 'device="/dev/disk/by-id/google-$name"' <<<"$fn" \
  || fail "a disk must be addressed by its by-id link (its deviceName)"
grep -qE 'nvme|/dev/sd|DATA_DEVICE' <<<"$code" \
  && fail "the disks block must not probe devices or touch the data disk's device"
grep -qF 'mount -t ext4 -o nosuid,nodev,noexec' <<<"$fn" \
  || fail "a disk must be mounted nosuid,nodev,noexec"
grep -qF '!= ext4 ]]' <<<"$fn" \
  || fail "a disk holding another filesystem must be refused, never formatted"
grep -qF 'lsblk -nro NAME' <<<"$fn" \
  || fail "a disk with partitions must not count as blank"
grep -qF 'JOB_NODE:-}" != true' <<<"$fn" \
  || fail "a job node must refuse a disk"

# Each disk: its metadata key, its deviceName, and the variable merod reads.
for disk in recovery:RECOVERY backup:BACKUP; do
  name="${disk%%:*}" var="${disk##*:}"
  grep -qF "${var}_DIR=\"\$(get_meta ${name}-dir | tr -d '\\r\\n')\"" <<<"$code" \
    || fail "the $name disk must be driven by '${name}-dir' metadata"
  grep -qE "^  mount_app_disk ${name} \"\\\$${var}_DIR\" " <<<"$code" \
    || fail "the $name disk must be mounted by mount_app_disk as deviceName '$name'"
  grep -qF "MEROD_${var}_DIR=" <<<"$code" \
    || fail "merod must learn the $name path (MEROD_${var}_DIR in merod.env)"
done

# The function itself, run with a file as the mount table and files as the disks.
WORK="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/by-id" "$WORK/dev"
touch "$WORK/dev/sdb" "$WORK/dev/sdc" "$WORK/dev/sdd"
ln -s ../dev/sdb "$WORK/by-id/google-backup"
ln -s ../dev/sdc "$WORK/by-id/google-recovery"
run_fn="${fn//\/dev\/disk\/by-id/$WORK/by-id}"
run_fn="${run_fn//-b \"\$device\"/-e \"\$device\"}"
mount_disk() { # NAME DIR ["DIR DEVICE" already mounted...]
  local name="$1" dir="$2"
  shift 2
  : >"$WORK/mounts"
  (( $# == 0 )) || printf '%s\n' "$@" >"$WORK/mounts"
  : >"$WORK/did"
  (
    # The function reads and calls all of these.
    # shellcheck disable=SC2030,SC2034,SC2329
    {
      DATA_MOUNT=/mnt/data LOG=/dev/null JOB_NODE=""
      log() { :; }
      fatal() { echo "$*" >"$WORK/refused"; exit 9; }
      blkid() { echo ext4; }
      sleep() { :; }
      mkdir() { :; }
      chmod() { :; }
      df() { :; }
      mountpoint() { grep -q "^${*: -1} " "$WORK/mounts"; }
      findmnt() { sed -n "s#^${*: -1} ##p" "$WORK/mounts"; }
      mount() { echo "${*: -1} ${*: -2:1}" | tee -a "$WORK/mounts" >>"$WORK/did"; }
    }
    eval "$run_fn"
    mount_app_disk "$name" "$dir" label
  )
}
refused() { # WHAT, then mount_disk's arguments
  local what="$1" rc=0
  shift
  rm -f "$WORK/refused"
  mount_disk "$@" || rc=$?
  (( rc == 9 )) || fail "$what: not refused"
}
for name in backup recovery; do
  mount_disk "$name" "/$name" || fail "the $name disk was refused at /$name"
  [[ "$(cat "$WORK/did")" == "/$name $WORK/by-id/google-$name" ]] || fail "the $name disk was not mounted at /$name"
done
mount_disk backup /backup "/backup $WORK/dev/sdb" || fail "a second boot with the backup disk mounted was refused"
[[ ! -s "$WORK/did" ]] || fail "a disk that is mounted already was mounted again"
for dir in /mnt /mnt/data /mnt/data/backup /tmp / /home /backup/ /backup/x /backups /recovery backup; do
  refused "backup-dir $dir" backup "$dir"
  [[ ! -s "$WORK/did" ]] || fail "backup-dir $dir was refused only after the mount"
done
refused "recovery-dir /mnt" recovery /mnt
refused "recovery-dir /backup" recovery /backup
refused "/tmp, which is a mount point already" backup /tmp "/tmp tmpfs"
refused "another disk at /backup" backup /backup "/backup $WORK/dev/sdd"
refused "a tmpfs at /backup" backup /backup "/backup tmpfs"
refused "a folder of the disk at /backup" backup /backup "/backup $WORK/dev/sdb[/old]"
refused "two mounts at /backup" backup /backup "/backup $WORK/dev/sdb" "/backup $WORK/dev/sdd"

# --- restore-dir: a cluster founded again from a folder of the backup disk ---
restore="$(sed -n '/^RESTORE_DIR=/,/^fi$/p' <<<"$code")"
restore_fn="$(sed -n '/^mount_restore_folder() {$/,/^}$/p' <<<"$code")"
[[ -n "$restore" && -n "$restore_fn" ]] || fail "restore-dir must be read into RESTORE_DIR and mounted by mount_restore_folder"
backup_block=$(grep -nF 'mount_app_disk backup "$BACKUP_DIR"' <<<"$code" | cut -d: -f1)
(( backup_block < $(grep -n '^RESTORE_DIR=' <<<"$code" | cut -d: -f1) )) || fail "restore-dir must come after the backup disk is mounted"
DISK="$WORK/disk"
OWN="$WORK/dev/sdb[/.restore]"
restore_run="${restore_fn}"$'\n'"${restore}"
restore_run="${restore_run//\/dev\/disk\/by-id/$WORK/by-id}"
restore_run="${restore_run//\/etc\/calimero\/merod.env/$WORK/restore.env}"
# What is on the disk is looked for in a folder here; the value itself stays as the metadata has it.
restore_run="${restore_run//-d \"\$dir\"/-d \"$DISK\$dir\"}"
restore_run="${restore_run//-L \"\$dir\"/-L \"$DISK\$dir\"}"
restore_run="${restore_run//-e \/backup/-e $DISK/backup}"
boot_restore() { # RESTORE_DIR BACKUP_DIR JOB_NODE [what is mounted at /restore already]
  local value="$1"
  : >"$WORK/did"; : >"$WORK/restore.env"; rm -f "$WORK/refused"
  printf '%s' "${4:-}" >"$WORK/mounts"
  (
    # shellcheck disable=SC2030,SC2031,SC2034,SC2329
    {
      BACKUP_DIR="$2" JOB_NODE="$3" LOG=/dev/null CALIMERO_HOME="$WORK" CALIMERO_NODE=default
      log() { :; }
      fatal() { echo "$*" >"$WORK/refused"; exit 9; }
      get_meta() { [[ "$1" == restore-dir ]] && printf '%s\n' "$value"; }
      mkdir() { :; }
      chmod() { :; }
      mountpoint() { [[ -s "$WORK/mounts" ]]; }
      findmnt() { cat "$WORK/mounts"; }
      mount() { echo "$*" >>"$WORK/did"; echo "$OWN" >"$WORK/mounts"; }
    }
    eval "$restore_run"
  )
}
restore_refused() { # WHY boot_restore's arguments
  local why="$1" rc=0
  shift
  boot_restore "$@" || rc=$?
  (( rc == 9 )) || fail "restore-dir ${1@Q}, backup-dir ${2@Q}, job-node ${3@Q}: not refused"
  grep -qF -- "$why" "$WORK/refused" || fail "refused for another reason than '$why': $(cat "$WORK/refused")"
  [[ ! -s "$WORK/restore.env" ]] || fail "$why: merod is told of it all the same"
}
mkdir -p "$DISK/backup"
restore_refused "/backup/.restore is no folder" /backup/.restore /backup ""
touch "$DISK/backup/.restore"
restore_refused "/backup/.restore is no folder" /backup/.restore /backup ""
rm "$DISK/backup/.restore"
ln -s "$WORK/dev" "$DISK/backup/.restore"
restore_refused "/backup/.restore is no folder" /backup/.restore /backup ""
rm "$DISK/backup/.restore"
mkdir "$DISK/backup/.restore"
boot_restore /backup/.restore /backup "" || fail "the folder was refused: $(cat "$WORK/refused")"
[[ "$(cat "$WORK/did")" == "--bind -o ro,nosuid,nodev,noexec,nosymfollow /backup/.restore /restore" ]] || fail "the folder is not mounted read-only: $(cat "$WORK/did")"
[[ "$(cat "$WORK/restore.env")" == 'MEROD_RESTORE_FROM="/restore"' ]] || fail "merod must learn the path: $(cat "$WORK/restore.env")"
boot_restore /backup/.restore /backup "" "$OWN" || fail "the folder, mounted already, was refused"
[[ ! -s "$WORK/did" ]] || fail "the folder was mounted twice"
restore_refused "without 'restore-dir'" "" /backup ""
mkdir "$WORK/default"
touch "$WORK/default/config.toml"
boot_restore "" /backup "" || fail "a node set up before must start without restore-dir while the folder is still there"
[[ ! -s "$WORK/did" && ! -s "$WORK/restore.env" ]] || fail "something was mounted without restore-dir"
rm -r "$WORK/default" "$DISK/backup/.restore"
boot_restore "" /backup "" || fail "no restore-dir must be fine"
[[ ! -s "$WORK/did" && ! -s "$WORK/restore.env" ]] || fail "something was mounted without restore-dir"
mkdir "$DISK/backup/.restore"
for bad in / /backup /backup/ /backup/.restore/ /backup/.restore/x /backup/app /backup/../mnt/data /mnt/data /restore .restore; do
  restore_refused "must be /backup/.restore" "$bad" /backup ""
done
restore_refused "without 'backup-dir'" /backup/.restore "" ""
restore_refused "a job node" /backup/.restore "" true
restore_refused "a job node" /backup/.restore /backup true
for other in tmpfs "$WORK/dev/sdb" "$WORK/dev/sdb[/app]" "$WORK/dev/sdd[/.restore]" "$OWN"$'\n'tmpfs; do
  restore_refused "what is mounted at /restore is not" /backup/.restore /backup "" "$other"
done

# It runs after the data disk is settled, so that disk's own checks see it first.
data_check=$(grep -nF 'keeps node state only on an encrypted data disk' <<<"$body" | head -1 | cut -d: -f1)
(( data_check < start )) || fail "the disks block must come after the data disk checks"

# The env file it appends to is written (truncated) before it, every boot.
env_write=$(grep -nF '} > /etc/calimero/merod.env' <<<"$body" | head -1 | cut -d: -f1)
(( env_write < start )) || fail "merod.env must be written before the disks block appends to it"

echo "OK: calimero-init mounts the recovery and backup disks safely and hands merod their paths"
