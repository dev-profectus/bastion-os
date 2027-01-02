"""Which backups there are, for a paired computer to choose the one to restore.

bastion-agent leaves the list in the folder of the lines of the apps. Like those, it is not in the
state, which anyone on the network can read: it tells on which days somebody used the box.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal, get_args

from pydantic import BaseModel

from bastion_core.diagnostics import _utc
from bastion_core.models import BackupState, BackupTarget, ServiceId

# The short id of restic, and the only thing that bastion-agent and bastion-restore.sh take.
BACKUP_ID = re.compile(r"[0-9a-f]{8}")
MAX_BACKUPS = 100
MAX_FILE_BYTES = 256 * 1024
SANDBOX_BACKUPS = 7


class StoredBackup(BaseModel):
    id: str
    taken_at: datetime
    # The tags of restic that mean something here, and no other.
    tags: list[Literal["incomplete"]]
    apps: list[ServiceId] | None  # None: the box did not write them down
    restored: bool  # it is in the folder of the restores


class StoredBackups(BaseModel):
    # "none": no backup was made. "unlisted": there are some, and the next one brings the list.
    # "unavailable": the agent does not say, because it is stopped or is an older one.
    status: Literal["ok", "none", "unlisted", "unavailable"]
    target: Literal["usb", "local"] | None = None
    collected_at: datetime | None = None
    snapshots: list[StoredBackup] = []  # the newest first


def is_backup_id(said: Any) -> bool:
    return isinstance(said, str) and BACKUP_ID.fullmatch(said) is not None


def _stored(said: Any) -> StoredBackup | None:
    """Checked again here: the agent is not the one that answers the network."""
    if not isinstance(said, dict) or not is_backup_id(said.get("id")):
        return None
    taken_at = _utc(said.get("taken_at"))
    if taken_at is None:
        return None
    apps = said.get("apps")
    return StoredBackup(
        id=said["id"],
        taken_at=taken_at,
        tags=["incomplete"] if said.get("incomplete") is True else [],
        apps=[app for app in get_args(ServiceId) if app in apps]
        if isinstance(apps, list)
        else None,
        restored=said.get("restored") is True,
    )


def read_backups(path: Path, backup: BackupState) -> StoredBackups:
    try:
        with path.open("rb") as file:
            said = json.loads(file.read(MAX_FILE_BYTES))
    except (OSError, ValueError, RecursionError):
        said = None
    collected_at = _utc(said.get("collected_at")) if isinstance(said, dict) else None
    if collected_at is None:
        return StoredBackups(status="unavailable")
    found = said.get("backups")
    if not isinstance(found, list):
        status = "unlisted" if backup.snapshots_count else "none"
        return StoredBackups(status=status, collected_at=collected_at)
    snapshots = [one for raw in found[:MAX_BACKUPS] if (one := _stored(raw))]
    snapshots.sort(key=lambda one: one.taken_at, reverse=True)
    target = said.get("target")
    return StoredBackups(
        status="ok" if snapshots else "none",
        target=target if target in ("usb", "local") else None,
        collected_at=collected_at,
        snapshots=snapshots,
    )


def sandbox_backups(
    backup: BackupState, apps: list[ServiceId], restored: set[str], *, now: datetime
) -> StoredBackups:
    """One a day up to the last one, to try the page without a box."""
    last, count = _utc(backup.last_snapshot_at), backup.snapshots_count
    if not count or last is None:
        return StoredBackups(status="none", collected_at=now)
    snapshots = []
    for age in range(min(count, SANDBOX_BACKUPS)):
        name = hashlib.sha256(f"sandbox-backup-{count - age}".encode()).hexdigest()[:8]
        snapshots.append(
            StoredBackup(
                id=name,
                taken_at=last - timedelta(days=age),
                tags=[],
                apps=apps,
                restored=name in restored,
            )
        )
    place = backup.last_target or backup.target
    target = place.value if place in (BackupTarget.USB, BackupTarget.LOCAL) else None
    return StoredBackups(status="ok", target=target, collected_at=now, snapshots=snapshots)
