"""Files that the agent, which is root, reads from a folder where others can write."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

MAX_STATE_BYTES = 4 * 1024 * 1024


def read_state(path: Path) -> dict[str, Any] | None:
    """A JSON object from the folder where the core can write, or None.

    The agent is root, and what it reads goes to a snapshot that anyone on the box can read. So it
    does not follow a link that was put there: it would hand over a file that only root may open.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return None
            data = json.loads(file.read(MAX_STATE_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None
