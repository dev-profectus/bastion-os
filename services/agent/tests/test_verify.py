"""Checking the backups never writes to them, always ends and says nothing it should not."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest
from test_agent import _seed_queue_db
from test_backup_script import _box

from bastion_agent.executor import (
    VERIFY_SCRIPT,
    VERIFY_TIMEOUT,
    BastionAgentExecutor,
    CommandResult,
    command_timeout,
)

posix = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("flock"), reason="needs a Linux shell"
)
needs_restic = pytest.mark.skipif(not shutil.which("restic"), reason="needs restic")

SECRET = "verify-test-secret"
RESTIC = """#!/bin/sh
echo "$RESTIC_REPOSITORY $*" >> "$LOG"
case "$1" in
  snapshots) [ -z "$NO_SNAPSHOT" ] && echo '[{"id":"abc"}]'; exit "${SNAPSHOTS_EXIT:-0}";;
  check) [ -z "$PULLED_OUT" ] || rm -r "$RESTIC_REPOSITORY"
    [ -z "$UNMOUNTED" ] || rm "$UNMOUNTED"
    sleep "${CHECK_SLEEP:-0}"; exit "${CHECK_EXIT:-0}";;
esac
"""


def _verify_job(tmp_path: Path, runner) -> tuple[str, str]:
    job = {
        "id": "job-verify",
        "action": "backup.verify",
        "tier": "yellow",
        "status": "approved",
        "params": {},
    }
    _seed_queue_db(tmp_path / "core.db", SECRET, [job])
    agent = BastionAgentExecutor(
        db_path=tmp_path / "core.db",
        apps_root=tmp_path / "apps",
        agent_secret=SECRET,
        runner=runner,
    )
    [(_, status, message)] = agent.process_pending_jobs()
    return status, message


@pytest.mark.parametrize(
    "code, status, reason",
    [
        (0, "executed", "ok"),
        (3, "failed", "unavailable"),
        (4, "failed", "damaged"),
        (5, "failed", "timeout"),
        (1, "failed", "error"),
        (127, "failed", "error"),
    ],
)
def test_the_answer_names_the_reason_and_leaves_out_the_output(
    tmp_path: Path, code: int, status: str, reason: str
) -> None:
    commands: list[list[str]] = []

    def runner(cmd: list[str], _cwd: Path | None) -> CommandResult:
        commands.append(cmd)
        return CommandResult(returncode=code, stdout="path-of-a-file", stderr="path-of-a-file")

    result, message = _verify_job(tmp_path, runner)

    assert commands == [[VERIFY_SCRIPT]]
    assert (result, message.split(":")[0]) == (status, reason)
    assert "path-of-a-file" not in message


@pytest.mark.parametrize(
    "problem, reason",
    [
        (subprocess.TimeoutExpired([VERIFY_SCRIPT], 1), "timeout"),
        (FileNotFoundError(VERIFY_SCRIPT), "error"),
    ],
)
def test_a_check_that_hangs_or_is_not_installed_fails_cleanly(
    tmp_path: Path, problem: Exception, reason: str
) -> None:
    def runner(_cmd: list[str], _cwd: Path | None) -> CommandResult:
        raise problem

    status, message = _verify_job(tmp_path, runner)

    assert (status, message.split(":")[0]) == ("failed", reason)
    assert VERIFY_SCRIPT not in message


def test_the_check_has_its_own_time_limit() -> None:
    assert command_timeout([VERIFY_SCRIPT]) == VERIFY_TIMEOUT == 3600


def _script(tmp_path: Path) -> Path:
    script = _box(tmp_path, "bastion-verify.sh")
    (tmp_path / "bin" / "restic").write_text(RESTIC, encoding="utf-8")
    mountpoint = tmp_path / "bin" / "mountpoint"
    mountpoint.write_text(f'#!/bin/sh\n[ -e "{tmp_path}/drive" ]\n', encoding="utf-8")
    mountpoint.chmod(0o755)
    return script


def _run(root: Path, script: Path, **extra: str) -> int:
    env = {
        **os.environ,
        "PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "RESTIC_PASSWORD_FILE": str(root / "key"),
        "LOG": str(root / "log"),
        **extra,
    }
    return subprocess.run(  # nosec B603
        ["bash", str(script)], env=env, capture_output=True, timeout=60, check=False
    ).returncode


def _local(root: Path, target: str | None = "local") -> None:
    repo = root / "state" / "backups" / "restic-repo"
    repo.mkdir(parents=True)
    (repo / "config").touch()
    if target:
        status = root / "state" / "backup-status.json"
        status.write_text(f'{{\n  "target": "{target}",\n}}\n', encoding="utf-8")


def _usb(root: Path) -> Path:
    repo = root / "media" / "bastion-usb" / "bastion-restic"
    repo.mkdir(parents=True)
    (repo / "config").touch()
    return repo


@posix
def test_the_check_reads_without_a_lock_or_a_cache(tmp_path: Path) -> None:
    script = _script(tmp_path)
    _local(tmp_path)

    assert _run(tmp_path, script) == 0

    calls = (tmp_path / "log").read_text(encoding="utf-8").splitlines()
    assert [c.split()[1] for c in calls] == ["snapshots", "check"]
    assert all("--no-lock" in c and "--no-cache" in c for c in calls)
    assert "--read-data-subset=5%" in calls[1]


@posix
@pytest.mark.parametrize(
    "extra, code",
    [
        ({"CHECK_EXIT": "1"}, 4),
        ({"CHECK_SLEEP": "20", "BASTION_VERIFY_LIMIT": "1s"}, 5),
        ({"NO_SNAPSHOT": "1"}, 3),
        ({"NO_SNAPSHOT": "1", "SNAPSHOTS_EXIT": "1"}, 3),
        ({"CHECK_EXIT": "1", "PULLED_OUT": "1"}, 3),
        # Crashed, stopped or killed for lack of memory: nothing was found in the backups.
        ({"CHECK_EXIT": "2"}, 1),
        ({"CHECK_EXIT": "130"}, 1),
        ({"CHECK_EXIT": "137"}, 1),
    ],
)
def test_the_script_tells_the_failures_apart(
    tmp_path: Path, extra: dict[str, str], code: int
) -> None:
    script = _script(tmp_path)
    _local(tmp_path)
    assert _run(tmp_path, script, **extra) == code


@posix
def test_it_does_not_read_while_a_backup_is_running(tmp_path: Path) -> None:
    import fcntl

    script = _script(tmp_path)
    _local(tmp_path)

    with (tmp_path / "run" / "bastion-backup.lock").open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert _run(tmp_path, script) == 1
        assert not (tmp_path / "log").exists()

    assert _run(tmp_path, script) == 0


@posix
def test_it_checks_the_copy_that_the_last_backup_went_to(tmp_path: Path) -> None:
    script = _script(tmp_path)
    log = tmp_path / "log"

    _local(tmp_path, "usb")
    assert _run(tmp_path, script) == 3  # the drive is out: the old copy inside does not count
    assert not log.exists()

    usb = _usb(tmp_path)
    assert _run(tmp_path, script) == 3  # a folder of the box, not the drive
    assert not log.exists()

    drive = tmp_path / "drive"
    drive.touch()
    assert _run(tmp_path, script, UNMOUNTED=str(drive)) == 3  # what was read may not be the drive
    log.unlink()
    drive.touch()
    assert _run(tmp_path, script) == 0
    assert log.read_text(encoding="utf-8").startswith(f"{usb} ")

    log.unlink()
    (tmp_path / "state" / "backup-status.json").write_text('{"target": "local"}', encoding="utf-8")
    assert _run(tmp_path, script) == 0
    assert log.read_text(encoding="utf-8").startswith("./restic-repo ")


@posix
def test_a_backup_folder_that_leads_elsewhere_is_not_checked(tmp_path: Path) -> None:
    script = _script(tmp_path)
    (tmp_path / "elsewhere" / "restic-repo").mkdir(parents=True)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "backups").symlink_to(tmp_path / "elsewhere")

    assert _run(tmp_path, script) == 3
    assert not (tmp_path / "log").exists()


@posix
@needs_restic
def test_with_the_real_restic(tmp_path: Path) -> None:
    script = _box(tmp_path, "bastion-verify.sh")
    (tmp_path / "bin" / "restic").unlink()
    (tmp_path / "key").write_text("test-only", encoding="utf-8")
    _local(tmp_path)
    repo = tmp_path / "state" / "backups" / "restic-repo"
    (repo / "config").unlink()
    assert _run(tmp_path, script) == 3  # an empty folder is not a backup

    def restic(*args: str) -> None:
        env = {**os.environ, "RESTIC_PASSWORD_FILE": str(tmp_path / "key")}
        command = ["restic", "-r", str(repo), "--no-cache", *args]
        subprocess.run(command, env=env, check=True, capture_output=True)  # nosec B603 B607

    restic("init")
    assert _run(tmp_path, script) == 3  # nor is a repository without snapshots
    data = tmp_path / "data"
    data.mkdir()
    (data / "file").write_bytes(os.urandom(200_000))
    restic("backup", str(data))

    def contents() -> dict[str, bytes]:
        return {str(p.relative_to(repo)): p.read_bytes() for p in repo.rglob("*") if p.is_file()}

    before = contents()
    assert _run(tmp_path, script) == 0
    assert contents() == before

    for pack in (p for p in (repo / "data").rglob("*") if p.is_file()):
        damaged = bytearray(pack.read_bytes())
        damaged[len(damaged) // 2] ^= 0xFF
        pack.chmod(0o600)
        pack.write_bytes(damaged)
    assert _run(tmp_path, script) == 4

    (tmp_path / "key").write_text("another key", encoding="utf-8")
    assert _run(tmp_path, script) == 3
