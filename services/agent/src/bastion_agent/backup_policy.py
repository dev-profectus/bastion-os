"""How many old backups stay, in a file that only root writes and bastion-backup.sh reads.

The owner signs the three numbers. They are checked here, and again by the script, which never runs
what is in the file. Without one, the script keeps what it always did. With one that is not as it
should be, it removes nothing: a backup that is gone does not come back.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

# The same place, numbers and limits are in bastion-backup.sh.
POLICY_ENV = "BASTION_BACKUP_POLICY"
POLICY_PATH = "/etc/bastion/backup-policy.conf"
DEFAULTS = {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6}
LIMITS = {"keep_daily": (3, 30), "keep_weekly": (1, 12), "keep_monthly": (1, 12)}
FORM = re.compile("".join(f"{name}=([1-9][0-9]?)\n" for name in LIMITS).encode())


def policy_path() -> Path:
    return Path(os.environ.get(POLICY_ENV, POLICY_PATH))


def is_policy(said: dict[str, Any]) -> bool:
    """Exactly these three, as whole numbers within the limits."""
    return said.keys() == LIMITS.keys() and all(
        type(said[name]) is int and low <= said[name] <= high
        for name, (low, high) in LIMITS.items()
    )


def script_reads_it(script: Path) -> bool:
    """Whether the script of this box knows the file: an older one would go on as before."""
    try:
        return POLICY_ENV in script.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return False


def read_policy(path: Path) -> dict[str, int] | None:
    """What the script goes by, or None when the file is not one that it takes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as file:
            found = os.fstat(file.fileno())
            mine = not hasattr(os, "geteuid") or found.st_uid == os.geteuid()
            if not stat.S_ISREG(found.st_mode) or not mine:
                return None
            form = FORM.fullmatch(file.read(200))
    except FileNotFoundError:
        return dict(DEFAULTS)
    except OSError:
        return None
    policy = dict(zip(LIMITS, map(int, form.groups()), strict=True)) if form else {}
    return policy if is_policy(policy) else None


def write_policy(path: Path, policy: dict[str, int]) -> None:
    """Whole or not at all, and never through a link that is at its place."""
    if not is_policy(policy):
        raise ValueError("not a policy")
    fd, tmp_name = tempfile.mkstemp(prefix=".backup-policy-", dir=path.parent)  # 0600
    try:
        with os.fdopen(fd, "wb") as tmp:
            tmp.write("".join(f"{name}={policy[name]}\n" for name in LIMITS).encode())
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        os.unlink(tmp_name)
        raise
