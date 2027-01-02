"""Which backups there are, for the core to tell a paired computer.

bastion-backup.sh writes them down in a folder that only root opens. What the core gets is checked
again here, and goes to the same folder in memory as the lines of the apps: the snapshot, which
anyone on the box can read, has nothing of it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # nosec B404
import sys
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bastion_agent.state_files import read_state
from bastion_agent.templates import CERTIFIED_TEMPLATES

# What bastion-restore.sh takes: the short id of restic.
BACKUP_ID = re.compile(r"[0-9a-f]{8}")
TAKEN_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_BACKUPS = 100
RESTORES = Path("/srv/bastion/restores")
BACKUP_LOCK = "/run/bastion-backup.lock"


def is_backup_id(said: Any) -> bool:
    return isinstance(said, str) and BACKUP_ID.fullmatch(said) is not None


def _backup(said: Any, restores: Path) -> dict[str, Any] | None:
    """One entry with what is known to be safe, or None when it is not one."""
    if not isinstance(said, dict) or not is_backup_id(said.get("id")):
        return None
    taken_at = said.get("taken_at")
    if not isinstance(taken_at, str) or not TAKEN_AT.fullmatch(taken_at):
        return None
    apps = said.get("apps")
    return {
        "id": said["id"],
        "taken_at": taken_at,
        "incomplete": said.get("incomplete") is True,
        # None: made before the script wrote them down.
        "apps": [app for app in CERTIFIED_TEMPLATES if app in apps]
        if isinstance(apps, list)
        else None,
        "restored": os.path.isdir(restores / said["id"]),
    }


def collect_backups(state_dir: Path, restores: Path = RESTORES) -> dict[str, Any]:
    """`backups` is None until a backup script that writes them down has made one."""
    said = read_state(state_dir / "backups" / "snapshots.json") or {}
    found = said.get("snapshots")
    target = said.get("target")
    return {
        "collected_at": datetime.now(UTC).isoformat(),
        "target": target if target in ("usb", "local") else None,
        "backups": [one for raw in found[:MAX_BACKUPS] if (one := _backup(raw, restores))]
        if isinstance(found, list)
        else None,
    }


def clear_cut_restore(
    restores: Path = RESTORES, lock: str = BACKUP_LOCK
) -> threading.Thread | None:
    """Remove what a restore left half way when the box lost its power: it is not encrypted.

    On the side, because it may be large. With the lock of the scripts, so one that somebody runs by
    hand is left alone, and the next one does not start meanwhile.
    """
    partial = restores / ".partial"
    if not os.path.lexists(partial):
        return None
    command = ["flock", "--nonblock", lock, "rm", "-rf", "--one-file-system", "--", str(partial)]

    def clear() -> None:
        try:
            subprocess.run(command, capture_output=True, check=False)  # nosec B603
        except OSError as exc:
            print(f"bastion-agent restore error: {exc}", file=sys.stderr, flush=True)

    thread = threading.Thread(target=clear, name="cut-restore", daemon=True)
    thread.start()
    return thread


def write_backups(path: Path, state_dir: Path, restores: Path = RESTORES) -> None:
    """The group is the one the agent runs with, which is that of the core."""
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    said = collect_backups(state_dir, restores)
    fd, tmp_name = tempfile.mkstemp(prefix=".backups-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            os.fchmod(tmp.fileno(), 0o640)
            json.dump(said, tmp)
        os.replace(tmp_name, path)
    except BaseException:
        os.unlink(tmp_name)
        raise
