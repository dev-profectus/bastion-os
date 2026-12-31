#!/usr/bin/env bash
# bastion-backup.sh usb|local
# Copies the data of the apps to one place: the USB drive or the disk of the box. It never goes to
# the other one instead. Without a place, it goes where the last backup went.
# Exit status, which bastion-agent turns into the result the owner sees:
#   0 done, 3 the USB drive is not connected, 4 there is no room, 5 the backups do not open,
#   6 the data of an app could not be copied whole, 7 some files could not be read,
#   8 it took too long, 1 anything else.
set -euo pipefail
umask 077  # the dumps hold whole databases

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_DIR="/media/bastion-usb"
STATE_DIR="/var/lib/bastion"
BACKUPS_DIR="$STATE_DIR/backups"
STATUS_FILE="$STATE_DIR/backup-status.json"
APPS_DIR="${BASTION_APPS_ROOT:-/srv/bastion/apps}"
TIME_LIMIT="${BASTION_BACKUP_LIMIT:-330m}"           # bastion-agent gives up after 6 hours
RESERVE_KB="${BASTION_BACKUP_RESERVE_KB:-2097152}"  # 2 GiB, left free on the disk

TARGET="${1:-}"
DUMP="dumps/nextcloud-db.sql.gz"
REASON=1

fail() {
  REASON="$1"
  echo "$2" >&2
  exit "$1"
}

usb_ready() {
  mountpoint -q "$USB_DIR" && ls "$USB_DIR" >/dev/null 2>&1
}

finish() {
  local code=$?
  rm -f "$DUMP.tmp"  # a dump is renamed once whole: a failed one keeps the last good copy
  if [[ "$code" != 0 && "$TARGET" == "usb" ]] && ! usb_ready; then
    exit 3  # whatever failed, failed because the drive went away
  fi
  # What another command exited with would mean something else here.
  [[ "$code" == 0 || "$code" == "$REASON" ]] || exit 1
}

# One at a time with the check, which reads without restic's own lock: what is pruned here in the
# meantime would look damaged to it.
exec 9>/run/bastion-backup.lock
if ! flock --nonblock 9; then
  echo "Waiting for another backup or check to end" >&2
  flock 9
fi

if [[ -z "$TARGET" && -f "$STATUS_FILE" ]]; then
  TARGET="$(sed -n 's/.*"target": "\([a-z]*\)".*/\1/p' "$STATUS_FILE")"
fi
if [[ "$TARGET" != "usb" && "$TARGET" != "local" ]]; then
  fail 1 "Usage: bastion-backup.sh usb|local"
fi

# The core can rename and create entries in STATE_DIR, so this script, which runs as root, must
# not be led elsewhere. It enters the folder, checks where it landed, and writes only below it.
mkdir -p "$BACKUPS_DIR"
cd "$BACKUPS_DIR"
if [[ "$(pwd -P)" != "$(realpath "$STATE_DIR")/backups" || ! -O . ]]; then
  fail 1 "Refusing to use $BACKUPS_DIR: it is a link or belongs to another user"
fi
chmod 0700 .
trap finish EXIT

if [[ "$TARGET" == "usb" ]]; then
  # An empty folder there is the disk of the box, not a drive.
  usb_ready || fail 3 "The USB drive is not connected"
  export RESTIC_REPOSITORY="$USB_DIR/bastion-restic"
else
  export RESTIC_REPOSITORY="./restic-repo"
fi
[[ ! -L "$RESTIC_REPOSITORY" ]] || fail 5 "Refusing to use $RESTIC_REPOSITORY: it is a link"
mkdir -p "$RESTIC_REPOSITORY" || fail 5 "Nothing can be written there"

size_kb() {
  local size
  size="$({ du -sk "$1" 2>/dev/null || true; } | tail -n 1 | cut -f 1)"  # files come and go
  echo "${size:-0}"
}

free_kb() {
  df --output=avail -k "$RESTIC_REPOSITORY" | tail -n 1 | tr -d ' '
}

# Room for the data as it is now, less what the backups already take: a disk that fills up half way
# stops the whole box, when it is the one of the box.
GROWTH=$(($(size_kb "$APPS_DIR") - $(size_kb "$RESTIC_REPOSITORY")))
if (($(free_kb) < RESERVE_KB + (GROWTH > 0 ? GROWTH : 0))); then
  fail 4 "There is no room for the backup"
fi

if [[ ! -f "$RESTIC_REPOSITORY/config" ]]; then
  restic init --quiet || fail 5 "The backups could not be started there"
fi
# Left by a backup that was cut short, such a lock stops the ones after it. This only removes the
# ones whose process has ended.
restic unlock --quiet || true
restic snapshots --quiet >/dev/null || fail 5 "The backups do not open"

RUNNING=""
if command -v docker >/dev/null; then
  RUNNING="$(docker ps --format '{{.Names}}')" || fail 6 "Docker does not say what is running"
fi
running() {
  grep -qx "$1" <<<"$RUNNING"
}

# Copying the database of a running app can catch it half written, so each one makes a whole copy
# first, and only that one is kept. Stopped, its own files are whole.
EXCLUDES=()
mkdir -p dumps
if running bastion-nextcloud-db; then
  MYSQL_PWD="$(cat "$APPS_DIR/nextcloud/secrets/nc_db_pass")" || fail 6 "No database password"
  export MYSQL_PWD
  docker exec -e MYSQL_PWD bastion-nextcloud-db mariadb-dump -unextcloud nextcloud \
    | gzip -c > "$DUMP.tmp" || fail 6 "The database of Nextcloud could not be copied"
  unset MYSQL_PWD
  mv "$DUMP.tmp" "$DUMP"
  EXCLUDES+=(--exclude "$APPS_DIR/nextcloud/db")
elif running bastion-nextcloud; then
  fail 6 "Nextcloud is running without its database"
fi

# Vaultwarden makes its copy beside the database (data/db_<date>.sqlite3). Everything runs in the
# container, as its own user: nothing here follows what it put in its folder.
if running bastion-vaultwarden; then
  docker exec bastion-vaultwarden sh -c 'rm -f /data/db_*.sqlite3 && exec /vaultwarden backup' \
    >/dev/null || fail 6 "The vault could not be copied"
  EXCLUDES+=(--exclude "$APPS_DIR/vaultwarden/data/db.sqlite3*")
fi

# The monitor writes to its database all the time. A new one may have none yet.
if running bastion-uptime-kuma; then
  docker exec bastion-uptime-kuma sh -c 'cd /app/data && rm -f kuma-backup.db &&
    { [ ! -f kuma.db ] || exec sqlite3 -cmd ".timeout 10000" kuma.db "$1"; }' \
    sh "VACUUM INTO 'kuma-backup.db'" >/dev/null || fail 6 "The monitor could not be copied"
  EXCLUDES+=(--exclude "$APPS_DIR/uptime-kuma/data/kuma.db*")
fi

CODE=0
# Interrupted, restic removes its lock; ended in any other way, it does not.
timeout --signal=INT --kill-after=60s "$TIME_LIMIT" \
  restic backup "$APPS_DIR" "$BACKUPS_DIR/dumps" "${EXCLUDES[@]}" --quiet || CODE=$?
case "$CODE" in
  0) ;;
  3) fail 7 "Some files could not be read, so the backup is not complete" ;;
  124 | 137) fail 8 "The backup took too long" ;;
  *)
    if (($(free_kb) < 102400)); then
      fail 4 "The disk filled up"
    fi
    fail 1 "The backup failed"
    ;;
esac

# The data is safe by now, so the date below is true even if the old backups stay.
CLEANED=1
restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune --quiet || CLEANED=0

SNAP_COUNT="$(restic snapshots --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
NOW_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > status.json <<JSON
{
  "target": "$TARGET",
  "last_snapshot_at": "$NOW_ISO",
  "last_status": "healthy",
  "encrypted_aes256": true,
  "snapshots_count": $SNAP_COUNT
}
JSON
chmod 0644 status.json
mv -T status.json "$STATUS_FILE"  # replaces a link instead of following it
[[ "$CLEANED" == 1 ]] || fail 1 "The backup is done, but the old ones could not be removed"
echo "BastionOS Restic backup OK (target=$TARGET, snapshots=$SNAP_COUNT)"
