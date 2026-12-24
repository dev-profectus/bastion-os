#!/usr/bin/env bash
set -euo pipefail

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_REPO="/media/bastion-usb/bastion-restic"
LOCAL_REPO="/var/lib/bastion/backups/restic-repo"
STATUS_FILE="/var/lib/bastion/backup-status.json"
APPS_DIR="${BASTION_APPS_ROOT:-/srv/bastion/apps}"

if [[ -d "/media/bastion-usb" ]] && [[ -n "$(ls -A /media/bastion-usb 2>/dev/null || true)" ]]; then
  export RESTIC_REPOSITORY="$USB_REPO"
  TARGET="usb"
else
  mkdir -p "$LOCAL_REPO"
  export RESTIC_REPOSITORY="$LOCAL_REPO"
  TARGET="local"
fi

if ! restic snapshots >/dev/null 2>&1; then
  restic init
fi

# Atomic MariaDB dump before snapshot if bastion-nextcloud-db is running
DUMP_DIR="/var/lib/bastion/backups/dumps"
mkdir -p "$DUMP_DIR"
DUMP="$DUMP_DIR/nextcloud-db.sql.gz"
# The dump is written aside and renamed once whole: a failed one keeps the last good copy.
trap 'rm -f "$DUMP.tmp"' EXIT
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "bastion-nextcloud-db"; then
  DB_PASS="$(cat "$APPS_DIR/nextcloud/secrets/nc_db_pass" 2>/dev/null || true)"
  if [[ -n "$DB_PASS" ]]; then
    docker exec -e MYSQL_PWD="$DB_PASS" bastion-nextcloud-db mariadb-dump -unextcloud nextcloud \
      | gzip -c > "$DUMP.tmp"
    mv "$DUMP.tmp" "$DUMP"
  fi
fi

restic backup "$APPS_DIR" "$DUMP_DIR" --exclude "$APPS_DIR/nextcloud/db" --quiet
restic forget --keep-daily 7 --keep-weekly 4 --prune --quiet

SNAP_COUNT="$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
NOW_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "${STATUS_FILE}.tmp" <<EOF
{
  "target": "$TARGET",
  "last_snapshot_at": "$NOW_ISO",
  "last_status": "healthy",
  "encrypted_aes256": true,
  "snapshots_count": $SNAP_COUNT
}
EOF
mv "${STATUS_FILE}.tmp" "$STATUS_FILE"
chmod 0644 "$STATUS_FILE"
echo "BastionOS Restic backup OK (snapshots=$SNAP_COUNT)"
