#!/usr/bin/env bash
# The unit, the helper and the paths exactly as in the image; the bucket and mdma on 127.0.0.1:443.
set -euo pipefail
cd "$(dirname "$0")"
F=../mero-tee/ansible/roles/merotee/files
go build -o standin .
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=bench \
  -addext "subjectAltName=DNS:storage.googleapis.com,DNS:mdma.bench.test,DNS:oauth2.bench.test" -keyout key.pem -out cert.pem 2>/dev/null
sudo cp cert.pem /usr/local/share/ca-certificates/bench.crt && sudo update-ca-certificates >/dev/null
echo "127.0.0.1 storage.googleapis.com mdma.bench.test oauth2.bench.test" | sudo tee -a /etc/hosts >/dev/null
sudo mkdir -p /mnt/data/tls /mnt/data/backup-upload /backup /usr/local/lib/calimero /run/calimero
sudo openssl ecparam -name prime256v1 -genkey -noout -out /mnt/data/tls/key.pem
printf 'BACKUP_DIR="/backup"\nBACKUP_UPLOAD_URL="https://mdma.bench.test"\n' | sudo tee /run/calimero/backup-upload.env >/dev/null
sudo install -m 755 $F/calimero-backup-upload.py /usr/local/lib/calimero/backup-upload.py
sudo cp $F/calimero-backup-upload.service /etc/systemd/system/
printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n' | sudo tee /etc/systemd/system/calimero-init.service >/dev/null
if [[ "${1:-}" == kill ]]; then # restart at once, or five minutes would hold ten kills
  sudo mkdir -p /etc/systemd/system/calimero-backup-upload.service.d
  printf '[Unit]\nStartLimitIntervalSec=0\n[Service]\nRestartSec=200ms\n' | sudo tee /etc/systemd/system/calimero-backup-upload.service.d/bench.conf >/dev/null
fi
sudo systemctl daemon-reload
sudo sh -c 'nohup ./standin -mdma >standin.log 2>&1 &'
sleep 1
curl -fsS http://127.0.0.1:9000/stats
