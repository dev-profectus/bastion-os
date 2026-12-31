#!/usr/bin/env bash
set -euo pipefail
umask 077  # restored files include the database and its passwords

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_REPO="/media/bastion-usb/bastion-restic"
LOCAL_REPO="/var/lib/bastion/backups/restic-repo"
STATUS_FILE="/var/lib/bastion/backup-status.json"
RESTORE_DIR="/srv/bastion/restores/latest"

# The newest data is where the last backup went. A box that was just reinstalled does not know that,
# and has nothing of its own.
TARGET=""
if [[ -f "$STATUS_FILE" ]]; then
  TARGET="$(sed -n 's/.*"target": "\([a-z]*\)".*/\1/p' "$STATUS_FILE")"
fi
# Without a drive mounted there, that folder is one of the box.
if [[ "$TARGET" != "local" && -d "$USB_REPO" ]] && mountpoint -q /media/bastion-usb; then
  export RESTIC_REPOSITORY="$USB_REPO"
elif [[ "$TARGET" == "usb" ]]; then
  echo "The last backup went to the USB drive, which is not connected" >&2
  exit 1
else
  export RESTIC_REPOSITORY="$LOCAL_REPO"
fi

restic unlock --quiet || true  # see bastion-backup.sh
restic check --read-data-subset=10% --quiet
rm -rf "$RESTORE_DIR"
mkdir -p "$RESTORE_DIR"
restic restore latest --target "$RESTORE_DIR" --quiet
echo "BastionOS Restic restore OK -> $RESTORE_DIR"
