"""One backup goes back to a folder of its own, and the app is told which ones there are."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess  # nosec B404
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from test_backup_destination import MADE, SNAPSHOTS, USB_REPO, Appliance
from test_backup_job import Runner, _job

from bastion_agent import backup_list, daemon, executor
from bastion_agent.executor import BACKUP_TIMEOUT, RESTORE_SCRIPT, command_timeout

OLD = "0a1b2c3d"
LOCAL_REPO = "/proc/self/fd/8/restic-repo"
on_linux = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("flock"), reason="needs a Linux shell"
)
NOT_IDS = [
    "latest",
    "",
    " ",
    OLD[:7],
    OLD + "0",
    OLD.upper(),
    OLD + "\n",
    "../../..",
    "..",
    "--target",
    "-h",
    "0a1b2c3/",
    "0a1b2c3*",
    "$(id)000",
    "0a1b2c3\u0663",
    "0a1b2c3\u00e9",
]

# --- the script ----------------------------------------------------------------------------------


class Restorer(Appliance):
    def __init__(self, root: Path, place: str = "local") -> None:
        super().__init__(root, "bastion-restore.sh")
        self.folder = root / "srv" / "bastion" / "restores"
        self.backups = root / "state" / "backups"
        self.backups.mkdir(parents=True)
        self.status.write_text(f'{{\n  "target": "{place}"\n}}', encoding="utf-8")

    def there(self) -> set[str]:
        return {entry.name for entry in self.folder.iterdir()} if self.folder.exists() else set()


@on_linux
def test_a_chosen_backup_goes_to_its_own_folder_and_the_apps_are_left_alone(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    app = tmp_path / "apps" / "nextcloud" / "secrets" / "nc_db_pass"
    before = app.stat()

    assert box.run(OLD) == 0
    assert box.run(MADE) == 0

    assert box.there() == {OLD, MADE}
    assert (box.folder / OLD / "file").read_text(encoding="utf-8") == "restored\n"
    for folder in (box.folder, box.folder / OLD):
        assert folder.stat().st_mode & 0o777 == 0o700
    assert app.stat().st_mtime_ns == before.st_mtime_ns
    [restored] = box.calls("restore ")
    assert restored.startswith(f"{LOCAL_REPO} restore {MADE} --target .partial ")
    # The restore only reads: neither a lock nor anything else is written beside the backups.
    for call in box.log.read_text(encoding="utf-8").splitlines():
        assert call.endswith(" --no-lock --no-cache")
        assert call.split()[1] in {"cat", "snapshots", "stats", "restore"}


@on_linux
@pytest.mark.parametrize("said", NOT_IDS)
def test_what_is_not_an_id_reaches_no_command(tmp_path: Path, said: str) -> None:
    box = Restorer(tmp_path)
    for language in ("C", "C.UTF-8", "en_US.UTF-8"):
        assert box.run(said, LC_ALL=language) == 2
    assert box.run(OLD, OLD) == 2
    assert box.log.read_text(encoding="utf-8") == ""
    assert not box.folder.exists()


@on_linux
@pytest.mark.parametrize(
    "extra, code",
    [
        ({"CAT_EXIT": "1"}, 3),
        ({"SNAPSHOTS": "[]"}, 5),
        ({"SNAPSHOTS_EXIT": "1", "SNAPSHOTS": ""}, 5),
        ({"SIZE": str(2**59)}, 4),
        ({"SIZE": "?"}, 1),
        ({"RESTORE_EXIT": "1"}, 1),
        ({"RESTORE_EXIT": "5"}, 1),  # what restic exits with is not one of the reasons
        ({"RESTORE_SLEEP": "20", "BASTION_RESTORE_LIMIT": "2"}, 8),
    ],
)
def test_a_restore_that_fails_says_why_and_leaves_nothing(
    tmp_path: Path, extra: dict[str, str], code: int
) -> None:
    box = Restorer(tmp_path)
    assert box.run(OLD, **extra) == code
    assert box.there() == set()
    assert box.run(OLD) == 0


@on_linux
def test_what_is_already_there_is_not_replaced(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    assert box.run(OLD) == 0
    (box.folder / OLD / "file").write_text("changed by the owner", encoding="utf-8")
    (box.folder / MADE).symlink_to(tmp_path / "apps")
    for name in (OLD, MADE):
        assert box.run(name) == 6
        assert box.calls("") == []
    assert (box.folder / OLD / "file").read_text(encoding="utf-8") == "changed by the owner"
    assert not (tmp_path / "apps" / "file").exists()


@on_linux
def test_the_folder_cannot_be_led_elsewhere(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    box.folder.parent.mkdir(parents=True)
    box.folder.symlink_to(elsewhere)
    assert box.run(OLD) == 1
    assert list(elsewhere.iterdir()) == []

    box.folder.unlink()
    shutil.move(str(box.backups), str(elsewhere / "backups"))
    box.backups.symlink_to(elsewhere / "backups")  # the core can do this
    assert box.run(OLD) == 3
    assert box.calls("") == []


@on_linux
def test_what_a_cut_restore_left_is_cleaned_and_not_followed(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    (tmp_path / "apps" / "kept").touch()
    box.folder.mkdir(parents=True)
    for left in (
        lambda p: p.symlink_to(tmp_path / "apps"),
        lambda p: (p / "a").mkdir(parents=True),
    ):
        left(box.folder / ".partial")
        assert box.run(OLD) == 0
        assert (tmp_path / "apps" / "kept").exists()
        assert not (tmp_path / "apps" / "file").exists()
        shutil.rmtree(box.folder / OLD)


@on_linux
def test_without_the_protection_only_the_old_form_goes_on(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    box._tool("findmnt", "#!/bin/sh\nexit 1\n")
    box._tool("systemctl", '#!/bin/sh\necho "systemctl $*" >> "$LOG"\nexit 1\n')
    assert box.run(OLD) == 1
    assert box.log.read_text(encoding="utf-8") == "systemctl start srv-bastion-restores.mount\n"
    assert box.there() == set()
    assert box.run() == 0
    assert box.there() == {"latest"}

    # One that is there, and is not the one of the box.
    box._tool("findmnt", "#!/bin/sh\necho rw,nosuid,nodev\n")
    assert box.run(OLD) == 1


@on_linux
def test_without_an_id_it_goes_on_as_it_was(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    for _ in range(2):
        assert box.run() == 0
        assert box.there() == {"latest"}
        assert box.calls("check")[0].startswith(f"{LOCAL_REPO} check --read-data-subset=10% ")
    assert box.run(CHECK_EXIT="1") == 1
    assert box.there() == {"latest"}  # the last good one
    assert box.run(RESTORE_EXIT="1") == 1
    assert box.there() == set()


@on_linux
def test_a_restore_reads_the_place_of_the_last_backup(tmp_path: Path) -> None:
    box = Restorer(tmp_path, "usb")
    assert box.run() == 3
    (box.usb / "bastion-restic").mkdir(parents=True)
    assert box.run() == 3  # a folder of the box, not the drive
    assert box.calls("") == []

    box.plug_in()
    assert box.run() == 0
    assert box.calls("restore")[0].startswith(f"{USB_REPO} ")

    box.status.write_text('{"target": "local"}', encoding="utf-8")
    assert box.run() == 0  # what is on the drive is older
    assert box.calls("restore")[0].startswith(f"{LOCAL_REPO} ")

    # A chosen one is where the list that it was chosen from says, whole or not.
    listed = box.backups / "snapshots.json"
    listed.write_text('{"target": "usb", "snapshots": []}', encoding="utf-8")
    assert box.run(OLD) == 0
    assert box.calls("restore")[0].startswith(f"{USB_REPO} ")
    assert box.run() == 0
    assert box.calls("restore")[0].startswith(f"{LOCAL_REPO} ")

    listed.unlink()
    box.status.unlink()  # a new box, with the drive of the old one
    assert box.run() == 0
    assert box.calls("restore")[0].startswith(f"{USB_REPO} ")


@on_linux
@pytest.mark.parametrize("code", ["0", "1"])
def test_a_drive_pulled_out_half_way_restores_nothing(tmp_path: Path, code: str) -> None:
    box = Restorer(tmp_path, "usb")
    (box.usb / "bastion-restic").mkdir(parents=True)
    box.plug_in()
    assert box.run(OLD, PULLED_OUT="restore", RESTORE_EXIT=code) == 3
    assert box.there() == set()


@on_linux
def test_it_does_not_run_beside_a_backup(tmp_path: Path) -> None:
    box = Restorer(tmp_path)
    with (tmp_path / "run" / "bastion-backup.lock").open("w") as lock:
        subprocess.run(["flock", "0"], stdin=lock, check=True)  # nosec B603 B607
        assert box.run(OLD) == 7
    assert box.run(OLD) == 0


# --- the list that the backup leaves -------------------------------------------------------------


def _listed(box: Appliance) -> dict[str, Any]:
    path = box.root / "state" / "backups" / "snapshots.json"
    assert path.stat().st_mode & 0o077 == 0
    return json.loads(path.read_text(encoding="utf-8"))


@on_linux
def test_a_backup_writes_down_which_ones_there_are(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    (tmp_path / "apps" / "vaultwarden").mkdir()
    assert box.run("local") == 0
    newest = {"id": MADE, "taken_at": "2026-01-03T03:04:05Z", "incomplete": False}
    oldest = {"id": OLD, "taken_at": "2026-01-02T02:04:05Z", "incomplete": False, "apps": None}
    assert _listed(box) == {
        "target": "local",
        "snapshots": [{**newest, "apps": ["nextcloud", "vaultwarden"]}, oldest],
    }
    assert box.last()["snapshots_count"] == 2

    # The next one remembers what the others had, and what is gone from restic is gone from it.
    third = {"short_id": "abcdef01", "time": "2026-01-04T00:00:00Z", "tags": ["incomplete", "x"]}
    shutil.rmtree(tmp_path / "apps" / "vaultwarden")
    after = json.dumps([SNAPSHOTS[1], third])
    assert box.run("local", SNAPSHOTS=after, MADE="abcdef01" + "0" * 56) == 0
    assert [(one["id"], one["apps"], one["incomplete"]) for one in _listed(box)["snapshots"]] == [
        ("abcdef01", ["nextcloud"], True),
        (MADE, ["nextcloud", "vaultwarden"], False),
    ]


@on_linux
@pytest.mark.parametrize("extra", [{"BACKUP_EXIT": "3"}, {"PS_EXIT": "1"}])
def test_one_that_is_not_whole_is_listed_as_such(tmp_path: Path, extra: dict[str, str]) -> None:
    box = Appliance(tmp_path)
    assert box.run("local", **extra) in (6, 7)
    assert [one["incomplete"] for one in _listed(box)["snapshots"]] == [True, False]
    assert box.run("local", MADE="") == 0  # restic did not say which one it made
    assert [one["incomplete"] for one in _listed(box)["snapshots"]] == [True, False]


@on_linux
def test_a_backup_to_the_other_place_loses_nothing_of_this_one(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    box.plug_in()
    assert box.run("usb", BACKUP_EXIT="3") == 7
    on_the_drive = _listed(box)
    assert on_the_drive["snapshots"][0]["incomplete"] is True
    there = [{"short_id": "abcdef01", "time": "2026-01-04T00:00:00Z"}]
    assert box.run("local", SNAPSHOTS=json.dumps(there), MADE="abcdef01" + "0" * 56) == 0
    assert [one["id"] for one in _listed(box)["snapshots"]] == ["abcdef01"]
    # The list is the one of the place of the last backup, with what was known of each of them.
    assert box.run("usb", MADE="") == 0
    assert _listed(box) == on_the_drive
    for notes in (tmp_path / "state" / "backups").glob("snapshots*"):
        assert notes.stat().st_mode & 0o077 == 0


@on_linux
def test_what_a_box_up_to_1_16_knew_is_not_lost(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    assert box.run("local", BACKUP_EXIT="3") == 7
    (tmp_path / "state" / "backups" / "snapshots-local.json").unlink()
    assert box.run("local", MADE="") == 0
    newest = _listed(box)["snapshots"][0]
    assert (newest["apps"], newest["incomplete"]) == (["nextcloud"], True)


@on_linux
def test_one_with_files_missing_is_marked_in_restic_too(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    assert box.run("local", BACKUP_EXIT="3") == 7
    assert [call.split(" ", 1)[1] for call in box.calls("tag")] == [
        f"tag --quiet --add incomplete {MADE}"
    ]
    assert box.run("local", BACKUP_EXIT="3", TAG_EXIT="1") == 7  # the same answer without it
    assert box.run("local", BACKUP_EXIT="3", MADE="") == 7
    assert box.calls("tag") == []
    assert box.run("local", BACKUP_EXIT="3", PS_EXIT="1") == 7  # it was made with the tag
    assert box.calls("tag") == []


@on_linux
@pytest.mark.skipif(not shutil.which("restic"), reason="needs restic")
@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="root reads everything")
def test_the_real_restic_keeps_the_mark_and_the_apps(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    (tmp_path / "key").write_text("test-only", encoding="utf-8")
    (tmp_path / "bin" / "restic").unlink()
    closed = tmp_path / "apps" / "closed"
    closed.write_text("x", encoding="utf-8")
    closed.chmod(0)
    assert box.run("local") == 7
    closed.chmod(0o600)
    [partial] = _listed(box)["snapshots"]
    assert (partial["apps"], partial["incomplete"]) == (["nextcloud"], True)
    assert box.run("local") == 0
    good, again = _listed(box)["snapshots"]
    assert again == partial and good["incomplete"] is False
    said = subprocess.run(  # nosec B603 B607
        ["restic", "-r", "state/backups/restic-repo", "-p", "key", "snapshots", "--json"],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    ).stdout
    assert [one.get("tags") for one in json.loads(said)] == [["incomplete"], None]


@on_linux
def test_what_restic_should_not_say_does_not_stop_a_backup(tmp_path: Path) -> None:
    odd = [1, None, {}, {"short_id": "../../..", "time": "2026-01-02T03:04:05Z"}]
    odd += [
        {"short_id": OLD, "time": when} for when in ("never", None, "0001-01-01T00:00:00+14:00")
    ]
    box = Appliance(tmp_path)
    assert box.run("local", SNAPSHOTS=json.dumps([*odd, *SNAPSHOTS])) == 0
    assert [one["id"] for one in _listed(box)["snapshots"]] == [MADE, OLD]
    assert box.last()["snapshots_count"] == len(odd) + 2


@on_linux
@pytest.mark.skipif(not shutil.which("restic"), reason="needs restic")
def test_from_a_backup_to_its_copy_with_the_real_restic(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    data = tmp_path / "apps" / "vaultwarden" / "data"
    data.mkdir(parents=True)
    (data / "link").symlink_to("/etc/passwd")
    (tmp_path / "key").write_text("test-only", encoding="utf-8")
    (tmp_path / "bin" / "restic").unlink()
    for text in ("first", "second"):
        (data / "file").write_text(text, encoding="utf-8")
        assert box.run("local") == 0
    second, first = _listed(box)["snapshots"]
    assert first["apps"] == second["apps"] == ["nextcloud", "vaultwarden"]
    repository = box.root / "state" / "backups" / "restic-repo"
    before = {path: path.stat().st_mtime_ns for path in repository.rglob("*")}

    restore = tmp_path / "restore"
    restore.mkdir()
    other = Appliance(restore, "bastion-restore.sh")
    (restore / "bin" / "restic").unlink()
    (restore / "key").write_text("test-only", encoding="utf-8")
    (restore / "state").mkdir()
    shutil.move(str(box.root / "state" / "backups"), str(restore / "state" / "backups"))

    assert other.run("00000000") == 5
    assert other.run(first["id"]) == 0
    copied = restore / "srv/bastion/restores" / first["id"] / str(data)[1:]
    assert (copied / "file").read_text(encoding="utf-8") == "first"
    assert os.readlink(copied / "link") == "/etc/passwd"
    assert (data / "file").read_text(encoding="utf-8") == "second"
    moved = restore / "state" / "backups" / "restic-repo"
    after = {path: path.stat().st_mtime_ns for path in moved.rglob("*")}
    assert {moved / path.relative_to(repository): at for path, at in before.items()} == after
    (restore / "key").write_text("another key", encoding="utf-8")
    assert other.run(second["id"]) == 3


@on_linux
def test_what_a_cut_restore_left_goes_away_when_the_agent_starts(tmp_path: Path) -> None:
    """After a power cut nobody may ask for another restore for months."""
    import fcntl

    restores, lock = tmp_path / "restores", tmp_path / "lock"
    (restores / OLD).mkdir(parents=True)
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps" / "kept").touch()
    partial = restores / ".partial"
    assert backup_list.clear_cut_restore(restores, str(lock)) is None

    partial.mkdir()
    (partial / "secret").touch()
    (partial / "link").symlink_to(tmp_path / "apps")
    with lock.open("w", encoding="utf-8") as held:  # somebody is restoring by hand
        fcntl.flock(held, fcntl.LOCK_EX)
        backup_list.clear_cut_restore(restores, str(lock)).join(30)
        assert (partial / "secret").exists()
    backup_list.clear_cut_restore(restores, str(lock)).join(30)
    assert {entry.name for entry in restores.iterdir()} == {OLD}
    partial.symlink_to(tmp_path / "apps")
    backup_list.clear_cut_restore(restores, str(lock)).join(30)
    assert {entry.name for entry in restores.iterdir()} == {OLD}
    assert (tmp_path / "apps" / "kept").exists()


def test_without_flock_the_agent_starts_all_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".partial").mkdir()

    def gone(*_args: Any, **_kwargs: Any) -> None:
        raise FileNotFoundError("flock")

    monkeypatch.setattr(backup_list.subprocess, "run", gone)
    backup_list.clear_cut_restore(tmp_path).join(30)
    assert "flock" in capsys.readouterr().err


# --- the agent -----------------------------------------------------------------------------------


@pytest.fixture
def new_script(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "script_takes_an_id", lambda _path: True)


@pytest.mark.parametrize("params", [{}, {"snapshot": OLD}])
def test_the_agent_restores_the_one_that_was_signed(
    tmp_path: Path, new_script: None, params: dict[str, str]
) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.restore", params, "red")
    assert (status, message.split(":")[0]) == ("executed", "ok")
    assert runner.commands == [[RESTORE_SCRIPT, *params.values()]]
    assert command_timeout(runner.commands[0]) == BACKUP_TIMEOUT


@pytest.mark.parametrize(
    "params",
    [
        *({"snapshot": text} for text in NOT_IDS),
        {"snapshot": None},
        {"snapshot": 12345678},
        {"snapshot": [OLD]},
        {"snapshot": OLD, "target": "/"},
        {"target": "/srv/bastion/apps"},
    ],
)
def test_the_agent_runs_nothing_for_what_is_not_an_id(
    tmp_path: Path, new_script: None, params: dict[str, Any]
) -> None:
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.restore", params, "red")
    assert (status, message) == ("failed", "error: that does not name a backup")
    assert runner.commands == []


def test_an_older_script_is_not_asked_for_a_chosen_backup(tmp_path: Path) -> None:
    """It ignores what it is given, and would put the newest one over the last restore."""
    runner = Runner()
    status, message = _job(tmp_path, runner, "backup.restore", {"snapshot": OLD}, "red")
    assert (status, message.split(":")[0]) == ("failed", "error")
    assert "provisioner" in message and runner.commands == []


def test_the_script_of_this_version_takes_an_id(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[3] / "deploy" / "scripts" / "bastion-restore.sh"
    assert executor.script_takes_an_id(script)
    (tmp_path / "old").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    assert not executor.script_takes_an_id(tmp_path / "old")
    assert not executor.script_takes_an_id(tmp_path / "none")


@pytest.mark.parametrize(
    "code, reason",
    [
        (2, "error"),
        (3, "unavailable"),
        (4, "full"),
        (5, "missing"),
        (6, "already"),
        (7, "busy"),
        (8, "timeout"),
        (1, "error"),
        (-9, "error"),
    ],
)
def test_a_failed_restore_names_its_reason_and_leaves_out_the_output(
    tmp_path: Path, new_script: None, caplog: pytest.LogCaptureFixture, code: int, reason: str
) -> None:
    status, message = _job(tmp_path, Runner(code), "backup.restore", {"snapshot": OLD}, "red")
    assert (status, message.split(":")[0]) == ("failed", reason)
    assert "name-of-a-file" not in message
    assert "name-of-a-file" in caplog.text


@pytest.mark.parametrize(
    "problem, reason",
    [
        (subprocess.TimeoutExpired([RESTORE_SCRIPT], 1), "timeout"),
        (FileNotFoundError(RESTORE_SCRIPT), "error"),
    ],
)
def test_a_restore_that_hangs_or_is_not_installed_fails_cleanly(
    tmp_path: Path, problem: Exception, reason: str
) -> None:
    status, message = _job(tmp_path, Runner(problem=problem), "backup.restore", {}, "red")
    assert (status, message.split(":")[0]) == ("failed", reason)
    assert RESTORE_SCRIPT not in message


@pytest.mark.parametrize("code", [0, 4])
def test_the_list_is_new_before_the_owner_knows_how_it_ended(
    tmp_path: Path, new_script: None, code: int
) -> None:
    seen: list[str] = []

    def look() -> None:
        with closing(sqlite3.connect(tmp_path / "core.db")) as conn:
            seen.extend(row[0] for row in conn.execute("SELECT status FROM action_queue"))

    status, _ = _job(
        tmp_path, Runner(code), "backup.restore", {"snapshot": OLD}, after_backup_job=look
    )
    assert seen == ["running"] and status == ("failed" if code else "executed")


def _write_list(state: Path, said: object) -> None:
    (state / "backups").mkdir(parents=True, exist_ok=True)
    (state / "backups" / "snapshots.json").write_text(json.dumps(said), encoding="utf-8")


def test_the_core_gets_the_list_without_anything_else(tmp_path: Path) -> None:
    good = {"id": OLD, "taken_at": "2026-01-02T02:04:05Z", "incomplete": False, "apps": None}
    private = {"hostname": "private", "paths": ["/srv/private"], "username": "private"}
    _write_list(
        tmp_path,
        {
            "target": "usb",
            "private": "private",
            "snapshots": [
                {**good, **private},
                {**good, "id": MADE, "apps": ["vaultwarden", "private", "nextcloud"]},
                {**good, "id": "abcdef01", "incomplete": "private", "apps": "private"},
                {**good, "id": "../../.."},
                {**good, "id": [OLD]},
                {**good, "taken_at": "private"},
                "private",
                None,
            ],
        },
    )
    restores = tmp_path / "restores"
    (restores / OLD).mkdir(parents=True)
    path = tmp_path / "run" / "backups.json"
    backup_list.write_backups(path, tmp_path, restores)

    text = path.read_text(encoding="utf-8")
    assert "private" not in text
    said = json.loads(text)
    assert set(said) == {"collected_at", "target", "backups"}
    assert (said["target"], said["backups"]) == (
        "usb",
        [
            {**good, "restored": True},
            {**good, "id": MADE, "apps": ["nextcloud", "vaultwarden"], "restored": False},
            {**good, "id": "abcdef01", "restored": False},
        ],
    )
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o640


@pytest.mark.parametrize("said", [[], {}, {"snapshots": "x", "target": "/"}, 1, None])
def test_a_list_that_is_not_one_is_not_known(tmp_path: Path, said: object) -> None:
    _write_list(tmp_path, said)
    found = backup_list.collect_backups(tmp_path)
    assert (found["backups"], found["target"]) == (None, None)
    assert backup_list.collect_backups(tmp_path / "nothing")["backups"] is None


def test_the_list_has_an_end(tmp_path: Path) -> None:
    one = {"id": OLD, "taken_at": "2026-01-02T02:04:05Z"}
    _write_list(tmp_path, {"snapshots": [one] * 500})
    assert len(backup_list.collect_backups(tmp_path)["backups"]) == 100


def test_the_daemon_goes_on_when_the_list_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Stop(BaseException):
        pass

    def stop(_seconds: float) -> None:
        raise Stop

    asked: list[tuple[Path, Path]] = []

    def full(path: Path, state_dir: Path) -> None:
        asked.append((path, state_dir))
        raise OSError("no room")

    monkeypatch.setenv("BASTION_AGENT_SECRET", "test-only")
    for name in ("DB_PATH", "SNAPSHOT_PATH", "APPS_ROOT", "LOGS_PATH", "BACKUPS_PATH"):
        monkeypatch.setenv(f"BASTION_{name}", str(tmp_path / name))
    monkeypatch.setattr(daemon.time, "sleep", stop)
    monkeypatch.setattr(daemon, "write_snapshot_atomic", lambda *_a, **_k: {"apps": {}})
    monkeypatch.setattr(daemon, "write_logs", lambda *_a: None)
    monkeypatch.setattr(daemon, "write_backups", full)
    monkeypatch.setattr(daemon.AppSizes, "start", lambda _self: None)
    with pytest.raises(Stop):
        daemon.main()
    assert asked == [(tmp_path / "BACKUPS_PATH", tmp_path)]
    assert "no room" in capsys.readouterr().err
