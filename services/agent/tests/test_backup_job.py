"""Backups go where the owner said, say why they fail, and are only turned on by a signed job."""

from __future__ import annotations

import sqlite3
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

import pytest
from test_agent import _seed_queue_db

from bastion_agent.collector import automatic_backups, collect_host_snapshot
from bastion_agent.executor import (
    BACKUP_SCRIPT,
    BACKUP_TIMEOUT,
    BastionAgentExecutor,
    CommandResult,
    command_timeout,
)

SECRET = "backup-test-secret"
TIMER = "bastion-backup.timer"


def _job(
    tmp_path: Path, runner, action: str, params: dict, tier: str = "yellow", **extra: Any
) -> tuple:
    job = {"id": "job-1", "action": action, "tier": tier, "status": "approved", "params": params}
    _seed_queue_db(tmp_path / "core.db", SECRET, [job])
    agent = BastionAgentExecutor(
        db_path=tmp_path / "core.db",
        apps_root=tmp_path / "apps",
        agent_secret=SECRET,
        runner=runner,
        **extra,
    )
    [(_, status, message)] = agent.process_pending_jobs()
    return status, message


class Runner:
    def __init__(self, code: int = 0, problem: Exception | None = None) -> None:
        self.code, self.problem, self.commands = code, problem, []

    def __call__(self, cmd: list[str], _cwd: Path | None) -> CommandResult:
        self.commands.append(cmd)
        if self.problem:
            raise self.problem
        return CommandResult(self.code, "name-of-a-file", "name-of-a-file")


@pytest.mark.parametrize("target", ["usb", "local"])
def test_the_backup_goes_to_the_place_that_was_signed(tmp_path: Path, target: str) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.run_now", {"target": target})

    assert (status, message.split(":")[0]) == ("executed", "ok")
    assert runner.commands == [[BACKUP_SCRIPT, target]]
    assert command_timeout(runner.commands[0]) == BACKUP_TIMEOUT


@pytest.mark.parametrize("params", [{}, {"target": "cloud"}, {"target": "--help"}, {"target": 1}])
def test_no_backup_is_made_to_a_place_that_is_not_known(tmp_path: Path, params: dict) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.run_now", params)
    assert (status, message.split(":")[0]) == ("failed", "error")
    assert runner.commands == []


@pytest.mark.parametrize(
    "code, reason",
    [
        (3, "unplugged"),
        (4, "full"),
        (5, "unreadable"),
        (6, "app"),
        (7, "incomplete"),
        (8, "timeout"),
        (1, "error"),
        (127, "error"),
        (-9, "error"),
    ],
)
def test_a_failure_names_its_reason_and_leaves_out_the_output(
    tmp_path: Path, code: int, reason: str, caplog: pytest.LogCaptureFixture
) -> None:
    status, message = _job(tmp_path, Runner(code), "backup.run_now", {"target": "usb"})
    assert (status, message.split(":")[0]) == ("failed", reason)
    assert "name-of-a-file" not in message
    assert "name-of-a-file" in caplog.text  # root can still find out


@pytest.mark.parametrize(
    "problem, reason",
    [
        (subprocess.TimeoutExpired([BACKUP_SCRIPT], 1), "timeout"),
        (FileNotFoundError(BACKUP_SCRIPT), "error"),
    ],
)
def test_a_backup_that_hangs_or_is_not_installed_fails_cleanly(
    tmp_path: Path, problem: Exception, reason: str
) -> None:
    runner = Runner(problem=problem)
    status, message = _job(tmp_path, runner, "backup.run_now", {"target": "usb"})
    assert (status, message.split(":")[0]) == ("failed", reason)
    assert BACKUP_SCRIPT not in message


def test_a_result_that_cannot_be_written_is_written_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job was "running" until the agent restarted, and no other backup was scheduled."""
    job = {"id": "job-1", "action": "backup.run_now", "tier": "yellow", "status": "approved"}
    _seed_queue_db(tmp_path / "core.db", SECRET, [{**job, "params": {"target": "usb"}}])
    runner = Runner()
    agent = BastionAgentExecutor(
        db_path=tmp_path / "core.db", apps_root=tmp_path, agent_secret=SECRET, runner=runner
    )
    real = agent._update_row

    def full(*_args: object, **_kwargs: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(agent, "_update_row", full)
    for _ in range(2):
        with pytest.raises(sqlite3.OperationalError):
            agent.process_pending_jobs()
    monkeypatch.setattr(agent, "_update_row", real)

    [(job_id, status, message)] = agent.process_pending_jobs()
    assert (job_id, status, message.split(":")[0]) == ("job-1", "executed", "ok")
    assert len(runner.commands) == 1  # it is the result that is repeated, not the backup
    assert agent.process_pending_jobs() == []


@pytest.mark.parametrize("enabled, verb", [(True, "enable"), (False, "disable")])
def test_the_job_only_turns_that_timer_on_or_off(
    tmp_path: Path, enabled: bool, verb: str
) -> None:
    runner = Runner()
    # What else it says is never part of the command.
    params = {"enabled": enabled, "unit": "ssh.service", "app_id": "x"}
    status, message = _job(tmp_path, runner, "backup.schedule", params)

    assert (status, message.split(":")[0]) == ("executed", "ok")
    assert runner.commands == [["systemctl", verb, "--now", TIMER]]


@pytest.mark.parametrize("params", [{}, {"enabled": 1}, {"enabled": "false"}, {"enabled": None}])
def test_an_unclear_schedule_changes_nothing(tmp_path: Path, params: dict) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.schedule", params)
    assert (status, message.split(":")[0], runner.commands) == ("failed", "error", [])


def test_a_schedule_that_systemd_refuses_is_a_failure(tmp_path: Path) -> None:
    status, message = _job(tmp_path, Runner(1), "backup.schedule", {"enabled": True})
    assert (status, message.split(":")[0]) == ("failed", "error")
    assert "name-of-a-file" not in message


def test_a_factory_reset_takes_back_what_the_owner_allowed(tmp_path: Path) -> None:
    runner = Runner()
    status, _ = _job(tmp_path, runner, "system.factory_reset", {}, tier="red")
    assert status == "executed"
    assert runner.commands == [["systemctl", "disable", "--now", TIMER]]


@pytest.mark.parametrize("code, ended", [(0, "executed"), (1, "failed")])
def test_a_factory_reset_stops_the_folder_sync_and_keeps_the_folders(
    tmp_path: Path, code: int, ended: str
) -> None:
    # The devices of the owner who left would go on reading and changing what is in the box.
    folder = tmp_path / "apps" / "syncthing"
    (folder / "data").mkdir(parents=True)
    (folder / "docker-compose.yml").touch()
    runner = Runner(code)
    status, message = _job(tmp_path, runner, "system.factory_reset", {}, tier="red")

    # Also when the timer could not be turned off: one failure does not hide the other job.
    assert runner.commands == [
        ["systemctl", "disable", "--now", TIMER],
        ["docker", "compose", "down"],
    ]
    assert (status, "name-of-a-file" in message) == (ended, False)
    assert (folder / "data").is_dir()


def test_the_box_says_whether_they_are_on(tmp_path: Path) -> None:
    assert automatic_backups(tmp_path) is None  # provisioned before there was a timer
    (tmp_path / TIMER).touch()
    assert automatic_backups(tmp_path) is False
    wants = tmp_path / "timers.target.wants"
    wants.mkdir()
    try:
        (wants / TIMER).symlink_to(tmp_path / TIMER)
    except OSError:
        pytest.skip("no links on this machine")
    assert automatic_backups(tmp_path) is True


def test_a_folder_with_something_in_it_is_not_a_drive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mounted: list[str] = []
    monkeypatch.setattr("os.path.ismount", lambda path: str(path) in mounted)
    snap = collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    assert snap["hardware"]["usb_backup_connected"] is False
    mounted.append("/media/bastion-usb")
    snap = collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    assert snap["hardware"]["usb_backup_connected"] is True
    assert "automatic_backups" in snap
