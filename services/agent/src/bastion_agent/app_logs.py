"""The last lines that each app wrote, for the core to show without having Docker.

They go to a folder in memory that only root and the group of the core can open, and not to the
snapshot, which anyone on the box can read. The core takes the secrets out before it shows them.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LINES = 200
# Longer than what the core shows, so that it sees a whole secret before it cuts the line.
LINE_CHARS = 4096
APP_CHARS = 64 * 1024


def _last_lines(text: str) -> tuple[list[str], bool]:
    """The newest lines that fit, and whether anything was cut."""
    lines = text.removesuffix("\n").split("\n") if text else []
    kept: list[str] = []
    room = APP_CHARS
    for line in reversed(lines[-LINES:]):
        line = line[:LINE_CHARS]
        room -= len(line) + 1
        if room < 0:
            break
        kept.append(line)
    kept.reverse()
    whole = len(kept) == len(lines) and all(len(line) <= LINE_CHARS for line in lines)
    return kept, not whole


def collect_logs(apps: dict[str, Any]) -> dict[str, dict[str, Any] | None]:
    """For each app that is there, its lines, or None when Docker does not give them.

    `apps` are those of a snapshot: their names come from the templates and from nowhere else.
    """
    logs: dict[str, dict[str, Any] | None] = {}
    silent = False
    for app_id, app in apps.items():
        if not app["enabled"]:
            continue
        logs[app_id] = None
        if silent:  # five apps that each wait for a Docker that hangs would stop the agent
            continue
        # One line more than it keeps, to know whether there are older ones.
        asked = ["docker", "logs", "--tail", str(LINES + 1), f"bastion-{app_id}"]
        try:
            # What the stacks write is rotated at 30 MB, which bounds this too.
            proc = subprocess.run(
                asked,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            silent = True
            continue
        if proc.returncode == 0:
            lines, cut = _last_lines(proc.stdout.decode("utf-8", errors="replace"))
            logs[app_id] = {"lines": lines, "cut": cut}
    return logs


def write_logs(path: Path, apps: dict[str, Any]) -> None:
    """The group is the one the agent runs with, which is that of the core."""
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    said = {"collected_at": datetime.now(UTC).isoformat(), "apps": collect_logs(apps)}
    fd, tmp_name = tempfile.mkstemp(prefix=".logs-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            os.fchmod(tmp.fileno(), 0o640)
            json.dump(said, tmp)
        os.replace(tmp_name, path)
    except BaseException:
        os.unlink(tmp_name)
        raise
