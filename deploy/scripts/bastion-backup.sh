#!/usr/bin/env bash
# bastion-backup.sh usb|local
# Copies the data of the apps to one place: the USB drive or the disk of the box. It never goes to
# the other one instead. Without a place, it goes where the last backup went.
# Exit status, which bastion-agent turns into the result the owner sees:
#   0 done, 3 the USB drive is not connected, 4 there is no room, 5 the backups do not open,
#   6 the data of an app could not be copied whole, and everything else was, 7 some files could not
#   be read, 8 it took too long, 1 anything else.
set -euo pipefail
umask 077  # the dumps hold whole databases

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_DIR="/media/bastion-usb"
STATE_DIR="/var/lib/bastion"
BACKUPS_DIR="$STATE_DIR/backups"
STATUS_FILE="$STATE_DIR/backup-status.json"
APPS_DIR="${BASTION_APPS_ROOT:-/srv/bastion/apps}"
TIME_LIMIT="${BASTION_BACKUP_LIMIT:-20400}"  # seconds for all of it: bastion-agent waits 6 hours
APP_LIMIT="${BASTION_APP_LIMIT:-1800}"       # seconds for the data of one app
RESERVE_KB="${BASTION_BACKUP_RESERVE_KB:-2097152}"  # 2 GiB, left free on the disk

# How many old backups stay. bastion-agent writes it, with what the owner signed.
POLICY_FILE="${BASTION_BACKUP_POLICY:-/etc/bastion/backup-policy.conf}"
# All of those of the last days stay, whatever the file says. Without this, somebody who ruins the
# files and asks for the fewest backups has none of the good ones left after three nights.
ALWAYS_KEPT="14d"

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

same_drive() {
  usb_ready && [[ "$USB_DIR" -ef /proc/self/fd/8 ]]
}

# Nothing here may wait for ever, or no other action of the box would run: bounded SECONDS COMMAND...
# Interrupted, restic removes its lock; ended in any other way, it does not. In the foreground, all
# of it is one group of processes, which bastion-agent can end at once.
bounded() {
  local limit="$1" left=$((TIME_LIMIT - SECONDS))
  shift
  if ((left < limit)); then limit=$left; fi
  if ((limit <= 0)); then return 124; fi
  timeout --foreground --signal=INT --kill-after=60s "$limit" "$@"
}

repo() {
  bounded "$TIME_LIMIT" restic "$@"
}

finish() {
  local code=$?
  rm -f "$DUMP.tmp"  # a dump is renamed once whole: a failed one keeps the last good copy
  if [[ "$code" != 0 && "$TARGET" == "usb" ]] && ! same_drive; then
    exit 3  # whatever failed, failed because the drive went away
  fi
  if [[ "$code" != 0 ]] && ((SECONDS >= TIME_LIMIT)); then
    echo "The backup took too long" >&2
    exit 8
  fi
  # What another command exited with would mean something else here.
  [[ "$code" == 0 || "$code" == "$REASON" ]] || exit 1
}

# Sets KEEP to the daily, weekly and monthly backups that stay. The file is only ever compared with
# the one form that it can have, and never run: nothing else in it reaches restic.
read_policy() {
  local text form=$'^keep_daily=([1-9][0-9]?)\nkeep_weekly=([1-9][0-9]?)\nkeep_monthly=([1-9][0-9]?)\n\.$'
  KEEP=(7 4 6)
  if [[ ! -e "$POLICY_FILE" && ! -L "$POLICY_FILE" ]]; then return 0; fi
  if [[ -L "$POLICY_FILE" || ! -f "$POLICY_FILE" || ! -O "$POLICY_FILE" ]]; then return 1; fi
  # The dot keeps the ends of line before it, which the shell would take out.
  text="$(head -c 200 "$POLICY_FILE" | tr '\0' '?' && echo .)" || return 1
  [[ "$text" =~ $form ]] || return 1
  KEEP=("${BASH_REMATCH[@]:1}")
  ((KEEP[0] >= 3 && KEEP[0] <= 30 && KEEP[1] <= 12 && KEEP[2] <= 12))
}

# One at a time with the check, which reads without restic's own lock: what is pruned here in the
# meantime would look damaged to it.
exec 9>/run/bastion-backup.lock
if ! flock --nonblock 9; then
  echo "Waiting for another backup or check to end" >&2
  flock --timeout "$TIME_LIMIT" 9 || fail 8 "The other one did not end"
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
  # Held open until the end. When a drive goes away, what is left at its place is a folder of the
  # box, and restic makes there whatever it misses: through this, it can only get errors.
  exec 8<"$USB_DIR"
  same_drive || fail 3 "The USB drive was disconnected"
  export RESTIC_REPOSITORY="/proc/self/fd/8/bastion-restic"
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

# Room for what the data grew since it was last copied there: a disk that fills up half way stops
# the whole box, when it is the one of the box. The size of the backups does not tell, because they
# are compressed.
DATA_KB="$(size_kb "$APPS_DIR")"
if [[ ! -f "$RESTIC_REPOSITORY/config" ]]; then
  COPIED_KB=0
elif [[ -s "copied-$TARGET" ]]; then
  COPIED_KB="$(<"copied-$TARGET")"
elif [[ -f "$STATUS_FILE" ]] && grep -q "\"target\": \"$TARGET\"" "$STATUS_FILE"; then
  COPIED_KB="$DATA_KB"  # a whole one, made by a version that did not write it down
else
  COPIED_KB="$(size_kb "$RESTIC_REPOSITORY")"  # the first one was cut short
fi
GROWTH=$((DATA_KB - COPIED_KB))
FREE_KB="$(free_kb)" || fail 1 "The free space could not be read"
if ((FREE_KB < RESERVE_KB + (GROWTH > 0 ? GROWTH : 0))); then
  fail 4 "There is no room for the backup"
fi

if [[ ! -f "$RESTIC_REPOSITORY/config" ]]; then
  repo init --quiet || fail 5 "The backups could not be started there"
fi
# Left by a backup that was cut short, such a lock stops the ones after it. This only removes the
# ones whose process has ended.
repo unlock --quiet || true
repo snapshots --quiet >/dev/null || fail 5 "The backups do not open"

# An app that cannot be copied whole does not leave the others without a backup. Its files go in as
# they are, the backup counts as failed, and the good ones before it all stay.
BROKEN=""
broken() {
  BROKEN+=" $1"
  echo "$2" >&2
}

RUNNING=""
if command -v docker >/dev/null; then
  RUNNING="$(bounded 60 docker ps --format '{{.Names}}')" \
    || broken docker "Docker does not say what is running"
fi
running() {
  grep -qx "$1" <<<"$RUNNING"
}

# Copying the database of a running app can catch it half written, so each one makes a whole copy
# first, and only that one is kept. Stopped, its own files are whole.
EXCLUDES=()
mkdir -p dumps
dump_nextcloud() {
  local -x MYSQL_PWD
  MYSQL_PWD="$(cat "$APPS_DIR/nextcloud/secrets/nc_db_pass")" || return 1
  bounded "$APP_LIMIT" docker exec -e MYSQL_PWD bastion-nextcloud-db \
    mariadb-dump -unextcloud nextcloud | gzip -c > "$DUMP.tmp" || return 1
  mv "$DUMP.tmp" "$DUMP"
}
if running bastion-nextcloud-db; then
  if dump_nextcloud; then
    EXCLUDES+=(--exclude "$APPS_DIR/nextcloud/db")
  else
    rm -f "$DUMP.tmp"
    broken nextcloud "The database of Nextcloud could not be copied"
  fi
elif running bastion-nextcloud; then
  broken nextcloud "Nextcloud is running without its database"
fi

# Vaultwarden makes its copy beside the database (data/db_<date>.sqlite3). Everything runs in the
# container, as its own user: nothing here follows what it put in its folder.
if running bastion-vaultwarden; then
  if bounded "$APP_LIMIT" docker exec bastion-vaultwarden \
    sh -c 'rm -f /data/db_*.sqlite3 && exec /vaultwarden backup' >/dev/null; then
    EXCLUDES+=(--exclude "$APPS_DIR/vaultwarden/data/db.sqlite3*")
  else
    broken vaultwarden "The vault could not be copied"
  fi
fi

# The monitor writes to its database all the time. A new one may have none yet.
if running bastion-uptime-kuma; then
  # shellcheck disable=SC2016  # $1 is for the shell of the container
  if bounded "$APP_LIMIT" docker exec bastion-uptime-kuma \
    sh -c 'cd /app/data && rm -f kuma-backup.db &&
    { [ ! -f kuma.db ] || exec sqlite3 -cmd ".timeout 10000" kuma.db "$1"; }' \
    sh "VACUUM INTO 'kuma-backup.db'" >/dev/null; then
    EXCLUDES+=(--exclude "$APPS_DIR/uptime-kuma/data/kuma.db*")
  else
    broken uptime-kuma "The monitor could not be copied"
  fi
fi

# The budgets and the password of the page are SQLite files, one for each budget. All the copies are
# made with what the image has, into data/backup.
if running bastion-actual-budget; then
  # shellcheck disable=SC2016  # those are for JavaScript
  if bounded "$APP_LIMIT" docker exec bastion-actual-budget node -e '
    const Database = require("better-sqlite3");
    const fs = require("fs");
    fs.rmSync("/data/backup", { recursive: true, force: true });
    for (const folder of ["server-files", "user-files"]) {
      fs.mkdirSync(`/data/backup/${folder}`, { recursive: true });
      if (!fs.existsSync(`/data/${folder}`)) continue;
      for (const name of fs.readdirSync(`/data/${folder}`)) {
        if (!name.endsWith(".sqlite")) continue;
        const db = new Database(`/data/${folder}/${name}`, { fileMustExist: true, timeout: 10000 });
        db.prepare("VACUUM INTO ?").run(`/data/backup/${folder}/${name}`);
        db.close();
      }
    }' >/dev/null; then
    EXCLUDES+=(
      --exclude "$APPS_DIR/actual-budget/data/server-files/*.sqlite*"
      --exclude "$APPS_DIR/actual-budget/data/user-files/*.sqlite*"
    )
  else
    broken actual-budget "The budget could not be copied"
  fi
fi

# Syncthing makes its index again by reading the folders, and copied while it runs it would not be
# whole. What is still arriving has a temporary name, and is gone before the backup gets to it.
EXCLUDES+=(
  --exclude "$APPS_DIR/syncthing/data/config/index-*"
  --exclude "$APPS_DIR/syncthing/data/**/.syncthing.*.tmp"
)

# Writes down which backups there are, for bastion-agent to tell the app, and prints how many. Of each
# one: its short id, its date, whether it is whole and, when this script made it, the apps it has. The
# names, paths and users that restic keeps with it stay out. Each place has its own notes, so that a
# backup to the other one does not lose them.
list_backups() {
  repo snapshots --json | python3 -c '
import datetime, json, os, re, sys

new, whole, target, *apps = sys.argv[1:]
found = json.load(sys.stdin)
notes = f"snapshots-{target}.json"
known = {}
for name in ("snapshots.json", notes):  # the first one is all that a box up to 1.16.0 has
    try:
        with open(name, encoding="utf-8") as file:
            known |= {one["id"]: one for one in json.load(file)["snapshots"]}
    except (OSError, ValueError, KeyError, TypeError):
        pass
if new:
    known[new] = {"apps": apps, "incomplete": whole != "whole"}
listed = []
for one in found:
    try:
        name = re.fullmatch("[0-9a-f]{8}", one["short_id"])[0]
        taken = datetime.datetime.fromisoformat(re.sub("[.][0-9]+", "", one["time"]))
        taken = taken.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        tags = one.get("tags") or []
    except (KeyError, TypeError, ValueError, OverflowError):
        continue
    # A tag that was added later gives it another id.
    told = known.get(name) or known.get(str(one.get("original"))[:8], {})
    listed.append({
        "id": name,
        "taken_at": taken,
        "incomplete": "incomplete" in tags or told.get("incomplete") is True,
        "apps": told.get("apps"),
    })
listed.sort(key=lambda one: one["taken_at"], reverse=True)
for name in (notes, "snapshots.json"):
    with open("snapshots.tmp", "w", encoding="utf-8") as file:
        json.dump({"target": target, "snapshots": listed[:100]}, file)
    os.replace("snapshots.tmp", name)
print(len(found))
' "$NEW_ID" "$1" "$TARGET" "${APPS[@]}"
}

TAGS=()
if [[ -n "$BROKEN" ]]; then TAGS=(--tag incomplete); fi
APPS=()
for folder in "$APPS_DIR"/*/; do
  if [[ -d "$folder" ]]; then APPS+=("$(basename "$folder")"); fi
done
CODE=0
MADE="$(repo backup "$APPS_DIR" "$BACKUPS_DIR/dumps" "${EXCLUDES[@]}" "${TAGS[@]}" --quiet --json)" || CODE=$?
NEW_ID="$(sed -n 's/.*"snapshot_id": *"\([0-9a-f]\{8\}\).*/\1/p' <<<"$MADE" | tail -n 1)"
case "$CODE" in
  0) ;;
  3)
    # Only now is it known. Without the tag it could stay in place of the good one of its day.
    if [[ -n "$NEW_ID" && -z "$BROKEN" ]]; then
      repo tag --quiet --add incomplete "$NEW_ID" >/dev/null || true
    fi
    list_backups partial >/dev/null || true
    fail 7 "Some files could not be read, so the backup is not complete"
    ;;
  *)
    if FREE_KB="$(free_kb)" && ((FREE_KB < 102400)); then
      fail 4 "The disk filled up"
    fi
    fail 1 "The backup failed"
    ;;
esac

echo "$DATA_KB" > copied.tmp
mv copied.tmp "copied-$TARGET"
if [[ -n "$BROKEN" ]]; then
  list_backups partial >/dev/null || true
  fail 6 "Everything else was copied, but not whole:$BROKEN"
fi

# The data is safe by now, so the date below is true even if the old backups stay. By tags, so that
# an incomplete one never takes the place of the good one of its day.
CLEANED=1
if read_policy; then
  repo forget --group-by host,paths,tags --keep-within "$ALWAYS_KEPT" --keep-daily "${KEEP[0]}" --keep-weekly "${KEEP[1]}" \
    --keep-monthly "${KEEP[2]}" --prune --quiet || CLEANED=0
else
  # What is removed does not come back, so nothing is until the owner says again how many stay.
  echo "$POLICY_FILE is not valid: no old backup was removed" >&2
  CLEANED=0
fi

SNAP_COUNT="$(list_backups whole)"
if [[ "$TARGET" == "usb" ]]; then
  same_drive || fail 3 "The USB drive was disconnected"
fi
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
