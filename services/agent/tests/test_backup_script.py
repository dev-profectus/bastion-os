"""The backup scripts run as root next to files that the unprivileged core can change."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[3] / "deploy" / "scripts"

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
case "$*" in *--json*) echo '[1]';; "restore latest"*) echo secret > "$4/config.php";; esac
"""


def _box(root: Path, name: str = "bastion-backup.sh") -> Path:
    """The script with its fixed paths moved under root, and stub tools beside it."""
    text = (SCRIPTS / name).read_text(encoding="utf-8")
    for fixed, moved in (("/var/lib/bastion", "state"), ("/media/", "media/"), ("/srv/", "srv/")):
        text = text.replace(fixed, f"{root}/{moved}")
    script = root / name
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


def test_the_status_never_follows_a_link_left_by_the_core(tmp_path: Path) -> None:
    script = _box(tmp_path)
    victim = tmp_path / "victim"
    victim.write_text("untouched", encoding="utf-8")
    victim.chmod(0o600)
    state = tmp_path / "state"
    state.mkdir()
    status = state / "backup-status.json"
    for link in (status, state / "backup-status.json.tmp"):
        link.symlink_to(victim)

    assert _run(tmp_path, script, "good", 0) == 0

    assert victim.read_text(encoding="utf-8") == "untouched"
    assert victim.stat().st_mode & 0o777 == 0o600
    assert not status.is_symlink()
    assert status.stat().st_mode & 0o777 == 0o644
    assert json.loads(status.read_text(encoding="utf-8"))["last_status"] == "healthy"


def test_only_root_can_read_the_database_dump(tmp_path: Path) -> None:
    script = _box(tmp_path)
    backups = tmp_path / "state" / "backups"
    # As version 1.6.0 left it.
    (backups / "dumps").mkdir(parents=True)
    (backups / "dumps" / "nextcloud-db.sql.gz").write_bytes(b"old")

    assert _run(tmp_path, script, "good", 0) == 0

    assert backups.stat().st_mode & 0o777 == 0o700
    dump = backups / "dumps" / "nextcloud-db.sql.gz"
    assert gzip.decompress(dump.read_bytes()) == b"CREATE TABLE good;"
    assert dump.stat().st_mode & 0o777 == 0o600


def test_a_backup_folder_that_leads_elsewhere_is_refused(tmp_path: Path) -> None:
    script = _box(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    elsewhere.chmod(0o755)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "backups").symlink_to(elsewhere)

    assert _run(tmp_path, script, "good", 0) != 0

    assert list(elsewhere.iterdir()) == []
    assert elsewhere.stat().st_mode & 0o777 == 0o755


def test_only_root_can_read_restored_files(tmp_path: Path) -> None:
    script = _box(tmp_path, "bastion-restore.sh")

    assert _run(tmp_path, script, "", 0) == 0

    restored = tmp_path / "srv" / "bastion" / "restores" / "latest"
    assert (restored / "config.php").read_text(encoding="utf-8") == "secret\n"
    assert restored.stat().st_mode & 0o777 == 0o700
