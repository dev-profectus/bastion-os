#!/usr/bin/env bash
set -euo pipefail
umask 077  # restored files include the database and its passwords

export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/etc/bastion/restic.key}"
USB_REPO="/media/bastion-usb/bastion-restic"
LOCAL_REPO="/var/lib/bastion/backups/restic-repo"
RESTORE_DIR="/srv/bastion/restores/latest"

if [[ -d "$USB_REPO" ]]; then
  export RESTIC_REPOSITORY="$USB_REPO"
else
  export RESTIC_REPOSITORY="$LOCAL_REPO"
fi

restic check --read-data-subset=10% --quiet
rm -rf "$RESTORE_DIR"
mkdir -p "$RESTORE_DIR"
restic restore latest --target "$RESTORE_DIR" --quiet
echo "BastionOS Restic restore OK -> $RESTORE_DIR"
