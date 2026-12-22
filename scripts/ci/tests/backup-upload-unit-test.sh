#!/usr/bin/env bash
# calimero-backup-upload.service as systemd runs it, and calimero-init's setup.
#
# The unit hides the data disk from the uploader but for its own state. A typo
# in that sandbox would leave the uploader unable to read its key or keep its
# state, or let it read merod's store, and a locked node has no shell to find
# out. So systemd itself starts a unit with this sandbox and a probe in place
# of the uploader. Then calimero-init's block runs against stub metadata.
#
# Needs root through sudo and a running systemd (GitHub's runners have both).
#
# Usage: scripts/ci/tests/backup-upload-unit-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ROLE="${REPO_ROOT}/mero-tee/ansible/roles/merotee"
UNIT="${ROLE}/files/calimero-backup-upload.service"
TEMPLATE="${ROLE}/templates/calimero-init.sh.j2"
PROBE_UNIT="calimero-backup-upload-probe"

fail() { echo "FAIL: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
DATA="${WORK}/data"
cleanup() {
  sudo systemctl stop "$PROBE_UNIT" 2>/dev/null || true
  sudo rm -rf "$WORK" "/run/systemd/system/${PROBE_UNIT}.service"
  sudo systemctl daemon-reload
}
trap cleanup EXIT

# --- the sandbox
mkdir -p "$DATA/backup-upload" "$DATA/tls" "$DATA/merod" "$WORK/backup"
echo key >"$DATA/tls/key.pem"
echo store >"$DATA/merod/db"
echo sealed >"$WORK/backup/file"
chmod 0600 "$DATA/tls/key.pem" "$WORK/backup/file"
chmod 0700 "$DATA/backup-upload" "$WORK/backup"
sudo chown -R root:root "$DATA" "$WORK/backup"
printf 'BACKUP_DIR="%s"\n' "$WORK/backup" >"$WORK/env"
cat >"$WORK/probe.py" <<'PY'
import os
state = os.environ["STATE_FILE"]
data = os.path.dirname(os.path.dirname(state))
assert open(os.environ["NODE_KEY_FILE"]).read() == "key\n", "cannot read the node's key"
assert open(os.environ["BACKUP_DIR"] + "/file").read() == "sealed\n", "cannot read a backup"
assert os.listdir(data) == ["backup-upload"], f"sees more of the data disk: {os.listdir(data)}"
open(state, "w").write("kept")
try:
    open(os.environ["BACKUP_DIR"] + "/planted", "w")
except OSError:
    print("sandbox ok")
else:
    raise SystemExit("can write to the backup disk")
PY
# The real unit, with this test's paths, the probe, and one run instead of a loop.
sed -e "s#/mnt/data#${DATA}#g" -e "s#/run/calimero/backup-upload.env#${WORK}/env#" \
    -e "s#/usr/local/lib/calimero/backup-upload.py#${WORK}/probe.py#" \
    -e '/calimero-init.service/d' -e '/^Restart/d' -e 's/^PrivateTmp=yes$/PrivateTmp=no/' \
    -e 's/^\[Service\]$/[Service]\nType=oneshot/' "$UNIT" \
  | sudo tee "/run/systemd/system/${PROBE_UNIT}.service" >/dev/null
sudo systemctl daemon-reload
sudo systemd-analyze verify "/run/systemd/system/${PROBE_UNIT}.service" || fail "systemd refuses the unit"
sudo systemctl start "$PROBE_UNIT" \
  || { sudo journalctl -u "$PROBE_UNIT" --no-pager | tail -20 >&2; fail "the uploader's sandbox does not work"; }
[[ "$(sudo cat "$DATA/backup-upload/state.json")" == kept ]] || fail "its state was not kept"

# --- calimero-init's block
block="$(sed -n '/^BACKUP_UPLOAD_URL=/,/^fi$/p' "$TEMPLATE")"
[[ -n "$block" ]] || fail "could not find the backup-upload-url block in calimero-init"
run_block() { # URL BACKUP_DIR
  rm -rf "$WORK/init" && mkdir -p "$WORK/init"
  (
    # The block reads and calls all of these.
    # shellcheck disable=SC2034,SC2329
    {
      BACKUP_DIR="$2" DATA_MOUNT="$WORK/init"
      get_meta() { [[ "$1" == backup-upload-url ]] && printf '%s' "$URL"; }
      fatal() { echo "$*" >&2; exit 9; }
      URL="$1"
    }
    eval "${block//\/run\/calimero/$WORK/init}"
  ) 2>/dev/null
}
run_block "https://manager.example.test" /backup || fail "a good URL was refused"
[[ "$(cat "$WORK/init/backup-upload.env")" == $'BACKUP_DIR="/backup"\nBACKUP_UPLOAD_URL="https://manager.example.test"' ]] \
  || fail "the env file is not what the unit reads"
[[ -d "$WORK/init/backup-upload" ]] || fail "no state directory"
run_block "" /backup || fail "no URL must be fine"
[[ ! -e "$WORK/init/backup-upload.env" ]] || fail "configured without a URL"
run_block "https://manager.example.test" "" && fail "accepted without backup-dir"
for bad in "http://manager.example.test" "https://a.test/path" $'https://a.test"\nX="1' "https://u@a.test"; do
  run_block "$bad" /backup && fail "accepted the URL ${bad@Q}"
done
grep -qF 'systemctl start --no-block calimero-backup-upload' "$TEMPLATE" || fail "calimero-init never starts it"

echo "OK: the uploader runs in its sandbox and only where both settings are present"
