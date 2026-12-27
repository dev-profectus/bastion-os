#!/usr/bin/env bash
# Reads the backups back and checks them, without writing to them: no lock and no cache.
# Exit status, which bastion-agent turns into the result the owner sees:
#   0 no problem found, 3 there is nothing to check or it does not open, 4 problems found,
#   5 it took too long.
set -euo pipefail

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_REPO="/media/bastion-usb/bastion-restic"
STATE_DIR="/var/lib/bastion"
BACKUPS_DIR="$STATE_DIR/backups"
STATUS_FILE="$STATE_DIR/backup-status.json"
TIME_LIMIT="${BASTION_VERIFY_LIMIT:-55m}"

unavailable() {
  echo "$1" >&2
  exit 3
}

# The copy to check is the one the last backup went to: another may be fine and out of date.
TARGET=""
if [[ -f "$STATUS_FILE" ]]; then
  TARGET="$(sed -n 's/.*"target": "\([a-z]*\)".*/\1/p' "$STATUS_FILE")"
fi
if [[ "$TARGET" != "local" && -d "$USB_REPO" ]]; then
  export RESTIC_REPOSITORY="$USB_REPO"
elif [[ "$TARGET" == "usb" ]]; then
  unavailable "The last backup went to the USB drive, which is not connected"
else
  # As in bastion-backup.sh: the core can change what is in STATE_DIR.
  cd "$BACKUPS_DIR" 2>/dev/null || unavailable "There is no backup yet"
  if [[ "$(pwd -P)" != "$(realpath "$STATE_DIR")/backups" || ! -O . ]]; then
    unavailable "Refusing to use $BACKUPS_DIR: it is a link or belongs to another user"
  fi
  export RESTIC_REPOSITORY="./restic-repo"
fi

LATEST="$(timeout --kill-after=30s 2m restic snapshots --no-lock --no-cache --json latest || true)"
[[ "$LATEST" == *'"id"'* ]] || unavailable "The backups do not open, or there is none yet"

CODE=0
timeout --kill-after=30s "$TIME_LIMIT" \
  restic check --read-data-subset=5% --no-lock --no-cache --quiet || CODE=$?
case "$CODE" in
  0) echo "BastionOS Restic check OK" ;;
  124 | 137) exit 5 ;;
  *) exit 4 ;;
esac
