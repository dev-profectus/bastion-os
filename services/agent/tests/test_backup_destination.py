"""Where the backup script writes, when it refuses to, and what it leaves behind when it fails."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess  # nosec B404
import time
from pathlib import Path

import pytest
from test_backup_script import _box, _env, _run, pytestmark  # noqa: F401

needs_restic = pytest.mark.skipif(not shutil.which("restic"), reason="needs restic")

# Where the backups on the drive are, however its folder ends up.
USB_REPO = "/proc/self/fd/8/bastion-restic"
# Like systemd when the drive goes away: its files only stay for who has them open, and at its place
# is the empty folder of the box.
PULL_OUT = 'if [ -e "$DRIVE" ]; then mv "$USB" "$USB.gone"; mkdir "$USB"; rm "$DRIVE"; fi'
# Each command of restic can be told how to end. Like the real one, it makes the folders it misses.
RESTIC = f"""#!/bin/sh
echo "$RESTIC_REPOSITORY $*" >> "$LOG"
case "$*" in *--json*) echo '[1, 2]';; esac
case "$1" in
  init) [ -n "$INIT_EXIT" ] || echo > "$RESTIC_REPOSITORY/config"; exit "${{INIT_EXIT:-0}}";;
  snapshots) exit "${{SNAPSHOTS_EXIT:-0}}";;
  backup) [ "$PULLED_OUT" != backup ] || {{ {PULL_OUT}; }}
    mkdir -p "$RESTIC_REPOSITORY/data" && echo > "$RESTIC_REPOSITORY/data/pack"
    [ -z "$BACKUP_SLEEP" ] || exec sleep "$BACKUP_SLEEP"
    exit "${{BACKUP_EXIT:-0}}";;
  forget) exit "${{FORGET_EXIT:-0}}";;
esac
"""
DOCKER = """#!/bin/sh
echo "docker $*" >> "$LOG"
if [ "$1" = ps ]; then printf '%s\\n' $CONTAINERS; exit "${PS_EXIT:-0}"; fi
case "$*" in *"${HANGS:-nothing hangs}"*) exec sleep 20;; esac
case "$*" in *"${ONLY:-}"*) exit "${EXEC_EXIT:-0}";; esac
"""


class Appliance:
    def __init__(self, root: Path, script: str = "bastion-backup.sh") -> None:
        self.root = root
        self.script = _box(root, script)
        self.log = root / "log"
        self.status = root / "state" / "backup-status.json"
        self.usb = root / "media" / "bastion-usb"
        self.drive = root / "drive"  # there while the drive is connected
        self._tool("restic", RESTIC)
        self._tool("docker", DOCKER)
        self._tool("mountpoint", '#!/bin/sh\n[ -e "$DRIVE" ]\n')

    def _tool(self, name: str, body: str) -> None:
        path = self.root / "bin" / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def plug_in(self) -> None:
        self.usb.mkdir(parents=True, exist_ok=True)
        self.drive.touch()

    def run(self, *place: str, **extra: str) -> int:
        self.log.write_text("", encoding="utf-8")
        env = {"LOG": str(self.log), "DRIVE": str(self.drive), "USB": str(self.usb)}
        env |= {"CONTAINERS": "", **extra}
        if place:
            return _run(self.root, self.script, "", 0, *place, **env)
        return subprocess.run(  # nosec B603
            ["bash", str(self.script)],
            env={**_env(self.root, "", 0), **env},
            capture_output=True,
            timeout=60,
            check=False,
        ).returncode

    def calls(self, command: str) -> list[str]:
        lines = self.log.read_text(encoding="utf-8").splitlines()
        return [line for line in lines if f" {command}" in line]

    def last(self) -> dict:
        return json.loads(self.status.read_text(encoding="utf-8"))


@pytest.fixture
def box(tmp_path: Path) -> Appliance:
    return Appliance(tmp_path)


def test_without_the_drive_nothing_goes_to_the_disk_of_the_box(box: Appliance) -> None:
    box.usb.mkdir(parents=True)
    (box.usb / "a-file").touch()  # so the folder is there, and is not empty

    assert box.run("usb") == 3

    assert box.log.read_text(encoding="utf-8") == ""
    assert not (box.root / "state" / "backups" / "restic-repo").exists()
    assert not box.status.exists()

    box.plug_in()
    assert box.run("usb") == 0
    assert box.calls("backup")[0].startswith(f"{USB_REPO} ")
    assert (box.usb / "bastion-restic" / "data" / "pack").exists()
    assert (box.last()["target"], box.last()["snapshots_count"]) == ("usb", 2)


def test_a_connected_drive_is_left_alone_when_the_box_was_chosen(box: Appliance) -> None:
    box.plug_in()
    assert box.run("local") == 0
    assert box.calls("backup")[0].startswith("./restic-repo ")
    assert list(box.usb.iterdir()) == []
    assert box.last()["target"] == "local"


def test_by_hand_it_goes_where_the_last_one_went(box: Appliance) -> None:
    assert box.run() == 1  # there is no last one
    assert box.run("cloud") == 1
    assert box.log.read_text(encoding="utf-8") == ""

    box.plug_in()
    for place, repository in (("usb", f"{USB_REPO} "), ("local", "./restic-repo ")):
        assert box.run(place) == 0
        assert box.run() == 0
        assert box.calls("backup")[0].startswith(repository)


@pytest.mark.parametrize(
    "extra, code",
    [
        ({"INIT_EXIT": "1"}, 5),
        ({"SNAPSHOTS_EXIT": "1"}, 5),
        ({"BACKUP_EXIT": "1"}, 1),
        ({"BACKUP_EXIT": "3"}, 7),
        ({"BACKUP_SLEEP": "20", "BASTION_BACKUP_LIMIT": "2"}, 8),
        ({"PS_EXIT": "1"}, 6),
        ({"CONTAINERS": "bastion-nextcloud"}, 6),  # its database is not
        # What the command in the container exited with is not one of the reasons of the script.
        ({"CONTAINERS": "bastion-vaultwarden", "EXEC_EXIT": "4"}, 6),
        ({"CONTAINERS": "bastion-uptime-kuma", "EXEC_EXIT": "3"}, 6),
        ({"CONTAINERS": "bastion-nextcloud bastion-nextcloud-db", "EXEC_EXIT": "4"}, 6),
        ({"BASTION_BACKUP_RESERVE_KB": str(2**50)}, 4),
    ],
)
def test_the_script_tells_the_failures_apart(
    box: Appliance, extra: dict[str, str], code: int
) -> None:
    assert box.run("local", **extra) == code
    assert not box.status.exists()  # the date stays that of the last good one
    assert box.calls("forget") == []  # nor is any older one removed


@pytest.mark.parametrize("code", ["0", "1"])
@pytest.mark.parametrize("when", ["measuring", "backup"])
def test_a_drive_pulled_out_half_way_leaves_nothing_in_the_box(
    box: Appliance, when: str, code: str
) -> None:
    """At its place there is a folder of the box again, where restic went on and ended well."""
    box._tool("du", f'#!/bin/sh\n[ "$PULLED_OUT" != measuring ] || {{ {PULL_OUT}; }}\necho 8\n')
    box.plug_in()
    assert box.run("usb", PULLED_OUT=when, BACKUP_EXIT=code) == 3
    assert not box.status.exists()
    assert list(box.usb.iterdir()) == []


def test_a_broken_app_does_not_leave_the_others_without_a_backup(box: Appliance) -> None:
    apps = {"CONTAINERS": "bastion-nextcloud-db bastion-vaultwarden bastion-uptime-kuma"}
    left_out = {
        "bastion-nextcloud-db": "nextcloud/db",
        "bastion-vaultwarden": "vaultwarden/data/db.sqlite3*",
        "bastion-uptime-kuma": "uptime-kuma/data/kuma.db*",
    }
    assert box.run("local", **apps) == 0
    good = box.status.read_bytes()
    for broken in left_out:
        refuses = {"ONLY": broken, "EXEC_EXIT": "1"}
        for how in (refuses, {"HANGS": broken, "BASTION_APP_LIMIT": "1"}):
            assert box.run("local", **apps, **how) == 6
            [saved] = box.calls(f"backup {box.root}/apps ")
            assert "--tag incomplete" in saved
            for app, files in left_out.items():
                # Without a whole copy of its database, what there is goes in.
                assert (f"--exclude {box.root}/apps/{files}" in saved) is (app != broken)
            assert box.calls("forget") == []
            assert box.status.read_bytes() == good
    dumps = box.root / "state" / "backups" / "dumps"
    assert [dump.name for dump in dumps.iterdir()] == ["nextcloud-db.sql.gz"]


def test_a_backup_is_good_even_if_the_old_ones_stay(box: Appliance) -> None:
    assert box.run("local", FORGET_EXIT="1") == 1
    assert box.last()["last_status"] == "healthy"


def test_there_has_to_be_room_for_what_the_data_grew(box: Appliance) -> None:
    """Not for all of it: compressed, the backups take less than the data that is in them."""
    box._tool("du", '#!/bin/sh\ncase "$2" in *restic-repo) echo 10;; *) echo "$DATA";; esac\n')
    box._tool("df", '#!/bin/sh\necho Avail\necho "$FREE"\n')

    def run(data: int, free: int) -> int:
        return box.run("local", DATA=str(data), FREE=str(free), BASTION_BACKUP_RESERVE_KB="50")

    assert run(1000, 1049) == 4
    assert box.calls("") == []
    assert run(1000, 1050) == 0
    assert run(1000, 50) == 0
    assert run(1200, 249) == 4
    assert run(1200, 250) == 0
    assert run(300, 49) == 4  # what is kept free is always kept

    backups = box.root / "state" / "backups"
    (backups / "copied-local").unlink()  # a version that did not write it down
    assert run(5000, 50) == 0
    (backups / "copied-local").unlink()
    box.status.unlink()  # and one that was cut short: it has 10 of the data
    assert run(1000, 1039) == 4
    assert run(1000, 1040) == 0
    box._tool("df", "#!/bin/sh\nexit 1\n")
    assert run(1000, 0) == 1


def test_the_locks_go_first_and_the_retention_last(box: Appliance) -> None:
    assert box.run("local") == 0
    order = [line.split()[1] for line in box.log.read_text(encoding="utf-8").splitlines()]
    order = [command for command in order if command != "ps"]
    assert order == ["init", "unlock", "snapshots", "backup", "forget", "snapshots"]
    [forget] = box.calls("forget")
    assert "--keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune" in forget
    assert "--group-by host,paths,tags" in forget  # incomplete ones do not push good ones out


def test_a_stopped_nextcloud_is_copied_with_its_own_database(box: Appliance) -> None:
    files = f"--exclude {box.root}/apps/nextcloud/db"
    assert box.run("local", CONTAINERS="bastion-nextcloud bastion-nextcloud-db") == 0
    assert files in box.calls("backup")[0]
    [dump] = box.calls("exec")
    assert "test-only" not in dump  # any user of the box can read the arguments of a command
    assert box.run("local") == 0
    assert files not in box.calls("backup")[0]


def test_a_restore_reads_the_place_of_the_last_backup(tmp_path: Path) -> None:
    box = Appliance(tmp_path, "bastion-restore.sh")
    repository = box.usb / "bastion-restic"
    box.status.parent.mkdir()

    box.status.write_text('{"target": "usb"}', encoding="utf-8")
    assert box.run() == 1
    assert box.log.read_text(encoding="utf-8") == ""

    repository.mkdir(parents=True)
    assert box.run() == 1  # a folder of the box, not the drive
    assert box.log.read_text(encoding="utf-8") == ""

    box.plug_in()
    assert box.run() == 0
    assert box.calls("restore")[0].startswith(f"{repository} ")

    box.status.write_text('{"target": "local"}', encoding="utf-8")
    assert box.run() == 0  # what is on the drive is older
    assert box.calls("restore")[0].startswith(f"{tmp_path}/state/backups/restic-repo ")

    box.status.unlink()  # a new box, with the drive of the old one
    assert box.run() == 0
    assert box.calls("restore")[0].startswith(f"{repository} ")


@needs_restic
def test_the_synced_folders_are_kept_and_their_index_is_not(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    (tmp_path / "bin" / "restic").unlink()
    (tmp_path / "key").write_text("test-only", encoding="utf-8")
    kept = [
        "syncthing/data/config/config.xml",
        "syncthing/data/config/key.pem",
        "syncthing/data/Photos/2026/beach.jpg",
        "syncthing/data/Photos/.stversions/beach~20260102-030405.jpg",
        "syncthing/data/Photos/index-v2/notes.txt",
        "nextcloud/data/.syncthing.report.tmp",
    ]
    left_out = [
        "syncthing/data/config/index-v2/main.db",
        "syncthing/data/config/index-v0.14.0.db/000001.log",
        "syncthing/data/.syncthing.top.jpg.tmp",
        "syncthing/data/Photos/2026/.syncthing.beach.jpg.tmp",
    ]
    for name in (*kept, *left_out):
        path = tmp_path / "apps" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")

    assert box.run("local") == 0

    env = {**os.environ, "RESTIC_PASSWORD_FILE": str(tmp_path / "key")}
    repository = str(tmp_path / "state" / "backups" / "restic-repo")
    listed = subprocess.run(  # nosec B603
        ["restic", "-r", repository, "--no-cache", "ls", "latest"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert {name for name in (*kept, *left_out) if f"{tmp_path}/apps/{name}" in listed} == set(kept)


@needs_restic
def test_with_the_real_restic(tmp_path: Path) -> None:
    box = Appliance(tmp_path)
    (tmp_path / "bin" / "restic").unlink()
    (tmp_path / "key").write_text("test-only", encoding="utf-8")
    data = tmp_path / "apps" / "vaultwarden"
    data.mkdir(parents=True)
    (data / "file").write_bytes(os.urandom(200_000))
    box.plug_in()
    repository = box.usb / "bastion-restic"
    env = {**os.environ, "RESTIC_PASSWORD_FILE": str(tmp_path / "key")}
    restic = ["restic", "-r", str(repository), "--no-cache"]

    assert box.run("usb") == 0
    assert box.last()["snapshots_count"] == 1

    # A backup that is killed leaves its lock, and then restic removes no old backups. Until the
    # lock has its final name, "<id>-tmp-<n>" is only a file that restic ignores.
    def locked() -> bool:
        return any("-tmp-" not in lock.name for lock in (repository / "locks").iterdir())

    killed = subprocess.Popen(  # nosec B603
        [*restic, "backup", "--stdin"], env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL
    )
    for _ in range(200):
        if locked():
            break
        time.sleep(0.05)
    killed.send_signal(signal.SIGKILL)
    killed.wait(10)
    assert locked()
    prune = [*restic, "forget", "--keep-last", "9", "--prune"]
    assert subprocess.run(prune, env=env, capture_output=True, check=False).returncode  # nosec B603

    # Those of the last 14 days all stay.
    for count in (2, 3):
        assert box.run("usb") == 0
        assert box.last()["snapshots_count"] == count
    # Of an older day only the last one does, and the first of all until there are enough.
    paths = [str(tmp_path / "apps"), str(tmp_path / "state" / "backups" / "dumps")]
    for hour in (10, 11, 12):
        old = [*restic, "backup", "--quiet", "--time", f"2020-01-01 {hour}:00:00", *paths]
        subprocess.run(old, env=env, check=True)  # nosec B603
    assert box.run("usb") == 0
    assert box.last()["snapshots_count"] == 6
    assert not any((repository / "locks").iterdir())

    # Another key, or another box: neither replaced nor called good.
    before = box.status.read_bytes()
    (tmp_path / "key").write_text("another key", encoding="utf-8")
    assert box.run("usb") == 5
    assert box.status.read_bytes() == before
