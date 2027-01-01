"""How many old backups stay: what was signed, the numbers of always, or nothing is removed."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
from test_backup_destination import Appliance
from test_backup_job import Runner, _job
from test_backup_script import SCRIPTS

from bastion_agent import collector, executor
from bastion_agent.backup_policy import DEFAULTS, LIMITS, POLICY_PATH, read_policy, write_policy

SCRIPT = SCRIPTS / "bastion-backup.sh"
LINUX = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("flock"), reason="needs a Linux shell"
)
GOOD = {"keep_daily": 30, "keep_weekly": 1, "keep_monthly": 12}
GOOD_TEXT = "keep_daily=30\nkeep_weekly=1\nkeep_monthly=12\n"
BAD_PARAMS = [
    {},
    {**GOOD, "keep_daily": 2},
    {**GOOD, "keep_daily": 31},
    {**GOOD, "keep_weekly": 0},
    {**GOOD, "keep_weekly": 13},
    {**GOOD, "keep_monthly": 0},
    {**GOOD, "keep_monthly": 13},
    {**GOOD, "keep_daily": "30"},
    {**GOOD, "keep_daily": "7 --keep-last 1"},
    {**GOOD, "keep_daily": 7.0},
    {**GOOD, "keep_monthly": True},
    {**GOOD, "keep_daily": None},
    {**GOOD, "keep_yearly": 1},
    {"keep_daily": 7, "keep_weekly": 4},
]
BAD_FILES = [
    "",
    "keep_daily=2\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=31\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=7\nkeep_weekly=13\nkeep_monthly=6\n",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=0\n",
    "keep_daily=07\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=7 --keep-last 1\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=$(touch RAN)\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6\nkeep_daily=3\n",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6\ntouch RAN\n",
    "touch RAN\nkeep_daily=7\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_weekly=4\nkeep_daily=7\nkeep_monthly=6\n",
    "keep_daily=3\0\nkeep_weekly=4\nkeep_monthly=6\n",
    "keep_daily=7\r\nkeep_weekly=4\r\nkeep_monthly=6\r\n",
    "keep_daily=7\nkeep_weekly=4\n",
    # Edited by hand: the app says that nothing is removed, so nothing may be.
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6\n\n",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6\n.",
    "keep_daily=7\nkeep_weekly=4\nkeep_monthly=6" + "\n" * 200 + "touch RAN\n",
]


@pytest.fixture
def policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "backup-policy.conf"
    monkeypatch.setenv("BASTION_BACKUP_POLICY", str(path))
    for module in (executor, collector):
        monkeypatch.setattr(module, "BACKUP_SCRIPT", str(SCRIPT))
    return path


def test_what_was_signed_is_written_and_reported(tmp_path: Path, policy: Path) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.policy", GOOD, tier="red")

    assert (status, message.split(":")[0]) == ("executed", "ok")
    assert runner.commands == []
    assert policy.read_bytes() == GOOD_TEXT.encode()
    snap = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    assert snap["backup_policy"] == GOOD
    if sys.platform != "win32":
        assert policy.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("params", BAD_PARAMS)
def test_nothing_else_is_written(tmp_path: Path, policy: Path, params: dict) -> None:
    status, message = _job(tmp_path, Runner(), "backup.policy", params, tier="red")
    assert (status, message.split(":")[0]) == ("failed", "error")
    assert not policy.exists() and not list(tmp_path.glob(".backup-policy-*"))
    with pytest.raises(ValueError):
        write_policy(policy, params)


def test_an_older_script_is_not_said_to_go_by_it(
    tmp_path: Path, policy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The agent is updated with the repository, and the script only by the provisioner."""
    old = tmp_path / "old.sh"
    old.write_text("restic forget --keep-daily 7", encoding="utf-8")
    for script in (old, tmp_path / "missing.sh"):
        for module in (executor, collector):
            monkeypatch.setattr(module, "BACKUP_SCRIPT", str(script))
        status, message = _job(tmp_path, Runner(), "backup.policy", GOOD, tier="red")
        assert (status, message.split(":")[0]) == ("failed", "error")
        assert not policy.exists()
        snap = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)
        assert "backup_policy" not in snap
        (tmp_path / "core.db").unlink()


def test_a_write_that_fails_leaves_the_one_before(
    tmp_path: Path, policy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_policy(policy, GOOD)

    def full(_fd: int) -> None:
        raise OSError("No space left on device")

    monkeypatch.setattr("os.fsync", full)
    status, message = _job(tmp_path, Runner(), "backup.policy", DEFAULTS, tier="red")
    assert (status, message.split(":")[0]) == ("failed", "error")
    assert read_policy(policy) == GOOD and not list(tmp_path.glob(".backup-policy-*"))


def test_without_a_file_it_is_as_always(policy: Path) -> None:
    assert read_policy(policy) == DEFAULTS == {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6}


@pytest.mark.parametrize("text", BAD_FILES)
def test_a_file_that_is_not_as_it_should_be_is_unknown(policy: Path, text: str) -> None:
    policy.write_bytes(text.encode())
    assert read_policy(policy) is None


def test_the_script_and_the_agent_have_the_same_place_and_limits() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert f"${{BASTION_BACKUP_POLICY:-{POLICY_PATH}}}" in text
    assert "KEEP=({keep_daily} {keep_weekly} {keep_monthly})".format(**DEFAULTS) in text
    (low, high), (_, weeks), (_, months) = LIMITS.values()
    limits = f"KEEP[0] >= {low} && KEEP[0] <= {high} && KEEP[1] <= {weeks} && KEEP[2] <= {months}"
    assert limits in text


@LINUX
def test_the_script_keeps_what_was_signed(tmp_path: Path) -> None:
    box, path = Appliance(tmp_path), tmp_path / "policy"
    write_policy(path, GOOD)
    assert box.run("local", BASTION_BACKUP_POLICY=str(path)) == 0
    [forget] = box.calls("forget")
    assert "--keep-daily 30 --keep-weekly 1 --keep-monthly 12 --prune" in forget


@LINUX
def test_the_fewest_backups_still_leave_those_of_two_weeks(tmp_path: Path) -> None:
    box, path = Appliance(tmp_path), tmp_path / "policy"
    write_policy(path, {name: low for name, (low, _) in LIMITS.items()})
    assert box.run("local", BASTION_BACKUP_POLICY=str(path)) == 0
    [forget] = box.calls("forget")
    assert "--keep-within 14d --keep-daily 3 --keep-weekly 1 --keep-monthly 1 --prune" in forget


@LINUX
@pytest.mark.parametrize("text", BAD_FILES)
def test_the_script_removes_nothing_when_it_is_damaged(tmp_path: Path, text: str) -> None:
    box, path = Appliance(tmp_path), tmp_path / "policy"
    path.write_bytes(text.encode())
    assert box.run("local", BASTION_BACKUP_POLICY=str(path)) == 1
    assert box.calls("forget") == []
    assert box.calls("backup") and box.last()["last_status"] == "healthy"  # it was made
    assert not list(tmp_path.rglob("RAN")) and not Path("RAN").exists()


@LINUX
def test_neither_of_them_follows_a_link_or_waits_for_a_pipe(tmp_path: Path) -> None:
    import os

    box, path = Appliance(tmp_path), tmp_path / "policy"
    elsewhere = tmp_path / "elsewhere"
    write_policy(elsewhere, GOOD)
    for target in (elsewhere, tmp_path / "missing"):
        path.symlink_to(target)
        assert read_policy(path) is None
        assert box.run("local", BASTION_BACKUP_POLICY=str(path)) == 1
        path.unlink()
    os.mkfifo(path)
    assert read_policy(path) is None
    assert box.run("local", BASTION_BACKUP_POLICY=str(path)) == 1
    assert box.calls("forget") == []
    path.unlink()

    # A new one takes the place of a link, and what it led to stays as it was.
    path.symlink_to(elsewhere)
    write_policy(path, DEFAULTS)
    assert not path.is_symlink() and read_policy(elsewhere) == GOOD
