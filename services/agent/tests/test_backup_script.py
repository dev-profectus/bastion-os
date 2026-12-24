"""The database dump of bastion-backup.sh must never leave half a file behind."""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "deploy" / "scripts" / "bastion-backup.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"), reason="needs a POSIX shell"
)

# Stands in for docker: lists the database container and dumps, failing half way if told to.
DOCKER = """#!/bin/sh
if [ "$1" = ps ]; then echo bastion-nextcloud-db; exit 0; fi
printf 'CREATE TABLE %s;' "$DUMP_CONTENT"
exit "${DUMP_EXIT:-0}"
"""
RESTIC = """#!/bin/sh
case "$*" in *--json*) echo '[1]';; esac
"""


def _box(root: Path) -> Path:
    """The script with its fixed paths moved under root, and stub tools beside it."""
    text = SCRIPT.read_text(encoding="utf-8")
    text = text.replace("/var/lib/bastion", f"{root}/state").replace("/media/", f"{root}/media/")
    script = root / "backup.sh"
    script.write_text(text, encoding="utf-8")
    secret = root / "apps" / "nextcloud" / "secrets"
    secret.mkdir(parents=True)
    (secret / "nc_db_pass").write_text("test-only", encoding="utf-8")
    (root / "bin").mkdir()
    for name, body in (("docker", DOCKER), ("restic", RESTIC)):
        (root / "bin" / name).write_text(body, encoding="utf-8")
        (root / "bin" / name).chmod(0o755)
    return script


def _run(root: Path, script: Path, content: str, code: int) -> int:
    env = {
        **os.environ,
        "PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "BASTION_APPS_ROOT": str(root / "apps"),
        "RESTIC_PASSWORD_FILE": str(root / "key"),
        "DUMP_CONTENT": content,
        "DUMP_EXIT": str(code),
    }
    return subprocess.run(  # nosec B603
        ["bash", str(script)], env=env, capture_output=True, timeout=60, check=False
    ).returncode


def test_a_failed_dump_keeps_the_last_good_one(tmp_path: Path) -> None:
    script = _box(tmp_path)
    dumps = tmp_path / "state" / "backups" / "dumps"

    assert _run(tmp_path, script, "good", 0) == 0
    assert _run(tmp_path, script, "half", 1) != 0

    assert gzip.decompress((dumps / "nextcloud-db.sql.gz").read_bytes()) == b"CREATE TABLE good;"
    assert [p.name for p in dumps.iterdir()] == ["nextcloud-db.sql.gz"]
