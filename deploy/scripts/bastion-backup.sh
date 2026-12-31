#!/usr/bin/env bash
set -euo pipefail
umask 077  # the dumps hold whole databases

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_REPO="/media/bastion-usb/bastion-restic"
STATE_DIR="/var/lib/bastion"
BACKUPS_DIR="$STATE_DIR/backups"
STATUS_FILE="$STATE_DIR/backup-status.json"
APPS_DIR="${BASTION_APPS_ROOT:-/srv/bastion/apps}"

# One at a time with the check, which reads without restic's own lock: what is pruned here in the
# meantime would look damaged to it.
exec 9>/run/bastion-backup.lock
if ! flock --nonblock 9; then
  echo "Waiting for another backup or check to end" >&2
  flock 9
fi

# The core can rename and create entries in STATE_DIR, so this script, which runs as root, must
# not be led elsewhere. It enters the folder, checks where it landed, and writes only below it.
mkdir -p "$BACKUPS_DIR"
cd "$BACKUPS_DIR"
if [[ "$(pwd -P)" != "$(realpath "$STATE_DIR")/backups" || ! -O . ]]; then
  echo "Refusing to use $BACKUPS_DIR: it is a link or belongs to another user" >&2
  exit 1
fi
chmod 0700 .

if [[ -d "/media/bastion-usb" ]] && [[ -n "$(ls -A /media/bastion-usb 2>/dev/null || true)" ]]; then
  export RESTIC_REPOSITORY="$USB_REPO"
  TARGET="usb"
else
  mkdir -p restic-repo
  export RESTIC_REPOSITORY="./restic-repo"
  TARGET="local"
fi

if ! restic snapshots >/dev/null 2>&1; then
  restic init
fi

RUNNING="$(docker ps --format '{{.Names}}' 2>/dev/null || true)"

# Atomic MariaDB dump before snapshot if bastion-nextcloud-db is running
mkdir -p dumps
DUMP="dumps/nextcloud-db.sql.gz"
# The dump is written aside and renamed once whole: a failed one keeps the last good copy.
trap 'rm -f "$DUMP.tmp"' EXIT
if grep -qx "bastion-nextcloud-db" <<<"$RUNNING"; then
  DB_PASS="$(cat "$APPS_DIR/nextcloud/secrets/nc_db_pass" 2>/dev/null || true)"
  if [[ -n "$DB_PASS" ]]; then
    docker exec -e MYSQL_PWD="$DB_PASS" bastion-nextcloud-db mariadb-dump -unextcloud nextcloud \
      | gzip -c > "$DUMP.tmp"
    mv "$DUMP.tmp" "$DUMP"
  fi
fi

EXCLUDES=(--exclude "$APPS_DIR/nextcloud/db")

# Copying the database of a running vault can catch it half written. Vaultwarden makes a whole copy
# beside it (data/db_<date>.sqlite3), and only that one is kept. Everything runs in the container,
# as its own user: nothing here follows what it put in its folder. Stopped, the file is whole.
if grep -qx "bastion-vaultwarden" <<<"$RUNNING"; then
  docker exec bastion-vaultwarden sh -c 'rm -f /data/db_*.sqlite3 && exec /vaultwarden backup' >/dev/null
  EXCLUDES+=(--exclude "$APPS_DIR/vaultwarden/data/db.sqlite3*")
fi

# The same for the monitor, which writes to its database all the time. A new one may have none yet.
if grep -qx "bastion-uptime-kuma" <<<"$RUNNING"; then
  docker exec bastion-uptime-kuma sh -c 'cd /app/data && rm -f kuma-backup.db &&
    { [ ! -f kuma.db ] || exec sqlite3 -cmd ".timeout 10000" kuma.db "$1"; }' \
    sh "VACUUM INTO 'kuma-backup.db'" >/dev/null
  EXCLUDES+=(--exclude "$APPS_DIR/uptime-kuma/data/kuma.db*")
fi

restic backup "$APPS_DIR" "$BACKUPS_DIR/dumps" "${EXCLUDES[@]}" --quiet
restic forget --keep-daily 7 --keep-weekly 4 --prune --quiet

SNAP_COUNT="$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
NOW_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > status.json <<EOF
{
  "target": "$TARGET",
  "last_snapshot_at": "$NOW_ISO",
  "last_status": "healthy",
  "encrypted_aes256": true,
  "snapshots_count": $SNAP_COUNT
}
EOF
chmod 0644 status.json
mv -T status.json "$STATUS_FILE"  # replaces a link instead of following it
echo "BastionOS Restic backup OK (snapshots=$SNAP_COUNT)"
