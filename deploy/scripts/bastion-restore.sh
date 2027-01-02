#!/usr/bin/env bash
# bastion-restore.sh [ID]
# Copies one backup to a folder of its own, /srv/bastion/restores/ID, and never over the data of the
# apps. Without an ID, the newest one goes to /srv/bastion/restores/latest, in place of what is there.
# Exit status, which bastion-agent turns into the result the owner sees:
#   0 done, 2 that is not an ID, 3 the backups could not be opened, 4 there is no room, 5 there is no
#   such backup, 6 that one is already there, 7 a backup or a check is running, 8 it took too long,
#   1 anything else.
set -euo pipefail
umask 077  # restored files include the database and its passwords

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_DIR="/media/bastion-usb"
STATE_DIR="/var/lib/bastion"
BACKUPS_DIR="$STATE_DIR/backups"
RESTORES="/srv/bastion/restores"
RESTORES_UNIT="srv-bastion-restores.mount"
TIME_LIMIT="${BASTION_RESTORE_LIMIT:-20400}"  # seconds for all of it: bastion-agent waits 6 hours
RESERVE_KB="${BASTION_BACKUP_RESERVE_KB:-2097152}"  # 2 GiB, left free on the disk

ID="${1:-}"
TARGET=""
REASON=1

fail() {
  REASON="$1"
  echo "$2" >&2
  exit "$1"
}

# One letter at a time: what [a-f] means depends on the language of the box.
if (($# > 1)) || { (($# == 1)) && [[ ! "$ID" =~ ^[0123456789abcdef]{8}$ ]]; }; then
  fail 2 "Usage: bastion-restore.sh [the 8 characters that name a backup]"
fi
WHICH="${ID:-latest}"

usb_ready() {
  mountpoint -q "$USB_DIR" && [[ -d "$USB_DIR/bastion-restic" ]]
}

same_drive() {
  usb_ready && [[ "$USB_DIR" -ef /proc/self/fd/8 ]]
}

# See bastion-backup.sh. Without restic's own lock and cache, nothing here writes to the backups.
repo() {
  local left=$((TIME_LIMIT - SECONDS))
  if ((left <= 0)); then return 124; fi
  timeout --foreground --signal=INT --kill-after=60s "$left" restic "$@" --no-lock --no-cache
}

finish() {
  local code=$?
  rm -rf --one-file-system .partial
  if [[ "$code" != 0 && "$TARGET" == "usb" ]] && ! same_drive; then
    exit 3  # whatever failed, failed because the drive went away
  fi
  if [[ "$code" != 0 ]] && ((SECONDS >= TIME_LIMIT)); then
    echo "The restore took too long" >&2
    exit 8
  fi
  # What another command exited with would mean something else here.
  [[ "$code" == 0 || "$code" == "$REASON" ]] || exit 1
}

exec 9>/run/bastion-backup.lock
flock --nonblock 9 || fail 7 "A backup or a check is running"

# What was restored brings its links, programs and devices: from there, none of them works.
protected() {
  [[ ",$(findmnt -nro OPTIONS --mountpoint "$RESTORES")," == *,nosymfollow,* ]]
}
mkdir -p "$RESTORES"
if ! protected; then
  systemctl start "$RESTORES_UNIT" || true
  if ! protected; then
    [[ -z "$ID" ]] || fail 1 "$RESTORES is not protected: run the provisioner"
    echo "$RESTORES is not protected: do not follow the links in it" >&2
  fi
fi
cd "$RESTORES"
if [[ "$(pwd -P)" != "$(realpath "$(dirname "$RESTORES")")/restores" || ! -O . ]]; then
  fail 1 "Refusing to use $RESTORES: it is a link or belongs to another user"
fi
chmod 0700 .
if [[ -n "$ID" ]] && [[ -e "$ID" || -L "$ID" ]]; then
  fail 6 "That backup is already in $RESTORES/$ID"
fi
trap finish EXIT

# The list says where the backups in it are, and otherwise the newest data is where the last one
# went. A box that was just reinstalled knows neither, and has nothing of its own.
for file in "$BACKUPS_DIR/snapshots.json" "$STATE_DIR/backup-status.json"; do
  [[ -n "$ID" || "$file" != *snapshots.json ]] || continue
  if [[ -z "$TARGET" && -f "$file" ]]; then
    TARGET="$(head -c 65536 "$file" | sed -n 's/.*"target": "\(usb\|local\)".*/\1/p' | head -n 1)"
  fi
done
if [[ -z "$TARGET" ]]; then
  if usb_ready; then TARGET="usb"; else TARGET="local"; fi
fi

# Held open until the end, so that neither another drive nor the core, which can change what is in
# STATE_DIR, puts something else in its place.
if [[ "$TARGET" == "usb" ]]; then
  # Without a drive mounted there, that folder is one of the box.
  usb_ready || fail 3 "The last backup went to the USB drive, which is not connected"
  exec 8<"$USB_DIR"
  same_drive || fail 3 "The USB drive was disconnected"
  export RESTIC_REPOSITORY="/proc/self/fd/8/bastion-restic"
else
  [[ -d "$BACKUPS_DIR" ]] || fail 3 "There is no backup yet"
  exec 8<"$BACKUPS_DIR"
  if [[ "$(realpath /proc/self/fd/8)" != "$(realpath "$STATE_DIR")/backups" || ! -O /proc/self/fd/8 ]]; then
    fail 3 "Refusing to use $BACKUPS_DIR: it is a link or belongs to another user"
  fi
  export RESTIC_REPOSITORY="/proc/self/fd/8/restic-repo"
fi
[[ ! -L "$RESTIC_REPOSITORY" ]] || fail 3 "Refusing to use $RESTIC_REPOSITORY: it is a link"

repo cat config >/dev/null || fail 3 "The backups do not open, or there is none yet"
[[ "$(repo snapshots --json "$WHICH")" == *'"short_id"'* ]] || fail 5 "There is no such backup"
if [[ -z "$ID" ]]; then
  repo check --read-data-subset=10% --quiet
fi

# A disk that fills up half way stops the whole box.
SIZE="$(repo stats --mode restore-size --json "$WHICH" | sed -n 's/.*"total_size": *\([0-9]\{1,15\}\).*/\1/p')"
[[ -n "$SIZE" ]] || fail 1 "The size of the backup could not be read"
[[ -n "$ID" ]] || rm -rf --one-file-system latest
rm -rf --one-file-system .partial  # left by one that was cut short
FREE_KB="$(df --output=avail -k . | tail -n 1 | tr -d ' ')"
if ((FREE_KB < RESERVE_KB + SIZE / 1024)); then
  fail 4 "There is no room for the restore"
fi

mkdir .partial
repo restore "$WHICH" --target .partial --quiet || fail 1 "The restore could not be completed"
if [[ "$TARGET" == "usb" ]]; then
  same_drive || fail 3 "The USB drive was disconnected"
fi
chmod 0700 .partial
mv -T .partial "$WHICH"  # all of it, or nothing
echo "BastionOS Restic restore OK -> $RESTORES/$WHICH"
