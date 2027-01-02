"""What each app takes on the disk, and the room on the drive of the backups.

The apps decide what is in their folders, and the figures go to a file that anyone can read.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bastion_agent import collector, daemon
from bastion_agent.collector import MIB, AppSizes, app_bytes, collect_nextcloud_metrics, usb_room
from bastion_agent.templates import CERTIFIED_TEMPLATES

on_linux = pytest.mark.skipif(sys.platform == "win32", reason="needs du and real links")


def _file(path: Path, mib: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(os.urandom(mib * MIB))


@on_linux
def test_what_an_app_takes_is_counted_in_whole_steps(tmp_path: Path) -> None:
    app = tmp_path / "vaultwarden"
    _file(app / "data" / "db.sqlite3", 3)
    size = app_bytes(app)
    assert size in (3 * MIB, 4 * MIB)
    # One more password in the vault cannot be seen from the network.
    (app / "data" / "one-more").write_bytes(b"x" * 300)
    assert app_bytes(app) == app_bytes(app) == 4 * MIB


@on_linux
def test_no_link_of_an_app_leads_out_of_its_folder(tmp_path: Path) -> None:
    _file(tmp_path / "outside" / "big", 20)
    app = tmp_path / "nextcloud"
    (app / "data").mkdir(parents=True)
    (app / "data" / "folder").symlink_to(tmp_path / "outside")
    (app / "data" / "file.jpg").symlink_to(tmp_path / "outside" / "big")
    (app / "data" / "loop").symlink_to(app)
    (app / "data" / "up").symlink_to("../../..")
    size = app_bytes(app)
    assert size is not None and size <= MIB
    assert collect_nextcloud_metrics(tmp_path)["files_gb"] == 0
    # The folder itself is made by root. If it is a link, its size is not that of an app.
    (tmp_path / "adguard").symlink_to(tmp_path / "outside")
    assert app_bytes(tmp_path / "adguard") is None


@on_linux
def test_a_folder_that_turns_into_a_link_meanwhile_is_not_followed(tmp_path: Path) -> None:
    for name in range(30):
        _file(tmp_path / "outside" / f"{name}.jpg", 1)
    data = tmp_path / "nextcloud" / "data"
    for name in range(40):
        (data / f"{name:02}" / "x").mkdir(parents=True)
    (data / "link").symlink_to(tmp_path / "outside")
    done = threading.Event()

    def swap() -> None:
        while not done.is_set():
            for name in range(40):
                folder = data / f"{name:02}"
                os.rename(folder, data / "aside")
                os.rename(data / "link", folder)
                os.rename(folder, data / "link")
                os.rename(data / "aside", folder)

    swapping = threading.Thread(target=swap)
    swapping.start()
    try:
        until = time.monotonic() + 5
        while time.monotonic() < until:
            size = app_bytes(tmp_path / "nextcloud")
            assert size is None or size <= MIB  # du may give up on folders that change
            seen = collect_nextcloud_metrics(tmp_path)
            assert (seen.get("files_gb", 0), seen.get("photos_synced", 0)) == (0, 0)
    finally:
        done.set()
        swapping.join()
    size = app_bytes(tmp_path / "nextcloud")
    assert size is not None and size <= MIB


@on_linux
def test_folders_in_folders_do_not_use_up_the_descriptors_of_the_agent(tmp_path: Path) -> None:
    deep = tmp_path / "nextcloud" / "data"
    deep.mkdir(parents=True)
    (deep / "a.jpg").touch()
    for _ in range(collector.MAX_DEPTH):
        deep /= "d"
        deep.mkdir()
    before = len(os.listdir("/proc/self/fd"))
    assert collect_nextcloud_metrics(tmp_path)["photos_synced"] == 1
    (deep / "d").mkdir()
    assert set(collect_nextcloud_metrics(tmp_path)) == {"explorer_path"}
    assert len(os.listdir("/proc/self/fd")) == before


@on_linux
def test_neither_holes_nor_second_names_make_an_app_look_bigger(tmp_path: Path) -> None:
    app = tmp_path / "syncthing"
    _file(app / "data" / "one", 2)
    os.link(app / "data" / "one", app / "data" / "two")
    with (app / "data" / "hole").open("wb") as file:
        file.truncate(2**42)
    os.mkfifo(app / "data" / "pipe")  # who opens it waits for ever
    size = app_bytes(app)
    assert size is not None and 2 * MIB <= size <= 3 * MIB


@on_linux
def test_odd_names_and_very_deep_folders_are_only_files(tmp_path: Path) -> None:
    app = tmp_path / "syncthing"
    _file(app / "-x" / "9999999999\t/\n9\t".replace("/", "_"), 1)
    here = os.open(app, os.O_RDONLY)
    for _ in range(3000):  # a path far longer than Linux takes
        os.mkdir("dd", dir_fd=here)
        deeper = os.open("dd", os.O_RDONLY, dir_fd=here)
        os.close(here)
        here = deeper
    os.close(here)
    size = app_bytes(app)
    # Each folder may take a block.
    assert size is not None and MIB <= size <= 20 * MIB
    subprocess.run(["rm", "-rf", "--", str(app)], check=True)  # nosec B603 B607


@on_linux
def test_what_takes_too_long_is_not_known_and_leaves_no_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "du").write_text(
        f"#!/bin/sh\necho $$ > {tmp_path}/pid\nexec sleep 60\n", encoding="utf-8"
    )
    (tmp_path / "bin" / "du").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    started = time.monotonic()
    assert app_bytes(tmp_path, limit=1) is None
    assert time.monotonic() - started < 10
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / "pid").read_text(encoding="utf-8")), 0)


@pytest.mark.parametrize(
    "said, size",
    [
        (b"1\t/x\n", MIB),
        (b"0\t/x\n", 0),
        (b"1048576\t/x\n", MIB),
        (b"1048577\t/x\n", 2 * MIB),
        (b"", None),
        (b"-5\t/x\n", None),
        (b"5 /x\n", None),
        (b"9" * 16 + b"\t/x\n", None),
        ("\u0663\t/x\n".encode(), None),
    ],
)
def test_only_a_plain_figure_is_a_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, said: bytes, size: int | None
) -> None:
    monkeypatch.setattr(collector.subprocess, "run", lambda *_a, **_k: SimpleNamespace(stdout=said))
    assert app_bytes(tmp_path) == size


def test_without_a_folder_or_without_du_nothing_is_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert app_bytes(tmp_path / "missing") is None
    (tmp_path / "file").write_text("x", encoding="utf-8")
    assert app_bytes(tmp_path / "file") is None

    def gone(*_args: Any, **_kwargs: Any) -> None:
        raise FileNotFoundError("nice")

    monkeypatch.setattr(collector.subprocess, "run", gone)
    assert app_bytes(tmp_path) is None


def test_without_nextcloud_there_are_no_files_and_an_error_is_not_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    none = collect_nextcloud_metrics(tmp_path)
    assert (none["files_gb"], none["photos_synced"]) == (0, 0)
    (tmp_path / "nextcloud" / "data").mkdir(parents=True)

    def broken(_top: Path) -> None:
        raise OSError("the disk cannot be read")

    monkeypatch.setattr(collector, "_walk", broken)
    assert set(collect_nextcloud_metrics(tmp_path)) == {"explorer_path"}


def test_half_of_the_photos_is_not_a_count(tmp_path: Path) -> None:
    data = tmp_path / "nextcloud" / "data"
    data.mkdir(parents=True)
    (data / "a.jpg").write_bytes(b"x")
    assert collect_nextcloud_metrics(tmp_path)["photos_synced"] == 1
    # An app can go on making folders for as long as somebody counts them.
    late = collect_nextcloud_metrics(tmp_path, limit=-1)
    assert set(late) == {"explorer_path"}
    (data / "a.jpg").unlink()
    assert set(collect_nextcloud_metrics(tmp_path, limit=-1)) == {"explorer_path"}


def test_the_snapshot_has_the_sizes_and_no_name_or_path_of_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = tmp_path / "apps" / "syncthing" / "data" / "tax-return.pdf"
    private.parent.mkdir(parents=True)
    private.write_text("x", encoding="utf-8")
    monkeypatch.setattr(
        collector, "app_bytes", lambda folder: 7 * MIB if folder.name == "syncthing" else None
    )
    snap = collector.collect_host_snapshot(
        tmp_path, apps_root=tmp_path / "apps", state_dir=tmp_path
    )
    assert {app_id: app["disk_bytes"] for app_id, app in snap["apps"].items()} == {
        app_id: 7 * MIB if app_id == "syncthing" else None for app_id in CERTIFIED_TEMPLATES
    }
    assert "tax-return" not in json.dumps(snap) and tmp_path.name not in json.dumps(snap)


def test_the_daemon_does_not_wait_for_the_files_to_be_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting, go_on = threading.Event(), threading.Event()

    def slow(_folder: Path) -> int:
        counting.set()
        go_on.wait(30)
        return MIB

    monkeypatch.setattr(collector, "app_bytes", slow)
    sizes = AppSizes(tmp_path)
    sizes.start()
    try:
        assert counting.wait(10)
        snap = collector.collect_host_snapshot(
            tmp_path, apps_root=tmp_path, state_dir=tmp_path, sizes=sizes
        )
        assert {app["disk_bytes"] for app in snap["apps"].values()} == {None}
        assert set(snap["apps"]["nextcloud"]["extra"]) == {"explorer_path"}
    finally:
        go_on.set()
    until = time.monotonic() + 10
    while "files_gb" not in sizes.nextcloud and time.monotonic() < until:
        time.sleep(0.01)
    assert sizes.disk_bytes == dict.fromkeys(CERTIFIED_TEMPLATES, MIB)


def test_they_are_counted_again_after_a_job_and_after_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    turns: list[int] = []

    def measure(_self: AppSizes) -> None:
        turns.append(1)
        raise RuntimeError("odd")

    def turn(count: int) -> None:
        until = time.monotonic() + 10
        while len(turns) < count and time.monotonic() < until:
            time.sleep(0.01)
        assert len(turns) == count

    monkeypatch.setattr(AppSizes, "measure", measure)
    sizes = AppSizes(tmp_path)
    sizes.start()
    turn(1)
    time.sleep(0.1)
    assert len(turns) == 1  # the next one is in ten minutes
    sizes.look_again()
    turn(2)
    assert "odd" in capsys.readouterr().err


def test_the_daemon_asks_for_it_when_a_job_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Stop(BaseException):
        pass

    def stop(_seconds: float) -> None:
        raise Stop

    asked: list[str] = []
    monkeypatch.setenv("BASTION_AGENT_SECRET", "test-only")
    for name in ("DB_PATH", "SNAPSHOT_PATH", "APPS_ROOT", "LOGS_PATH", "BACKUPS_PATH"):
        monkeypatch.setenv(f"BASTION_{name}", str(tmp_path / name))
    monkeypatch.setattr(daemon.time, "sleep", stop)
    monkeypatch.setattr(
        daemon.BastionAgentExecutor, "process_pending_jobs", lambda _self: [("a", "executed", "ok")]
    )
    monkeypatch.setattr(daemon, "write_snapshot_atomic", lambda *_a, **_k: {"apps": {}})
    monkeypatch.setattr(daemon, "write_logs", lambda *_a: None)
    monkeypatch.setattr(daemon, "write_backups", lambda *_a: None)
    monkeypatch.setattr(daemon.AppSizes, "start", lambda _self: asked.append("start"))
    monkeypatch.setattr(daemon.AppSizes, "look_again", lambda _self: asked.append("again"))
    with pytest.raises(Stop):
        daemon.main()
    assert asked == ["start", "again"]


# --- the drive of the backups --------------------------------------------------------------------


@on_linux
def test_a_folder_of_the_box_or_a_link_is_not_a_drive(tmp_path: Path) -> None:
    drive = tmp_path / "bastion-usb"
    assert usb_room(drive) is None
    drive.symlink_to("/proc")  # another file system, reached through a link
    assert usb_room(drive) is None
    drive.unlink()
    drive.mkdir()
    assert usb_room(drive) is None
    drive.rmdir()
    drive.write_text("x", encoding="utf-8")
    assert usb_room(drive) is None


@on_linux
@pytest.mark.skipif(not os.path.ismount("/dev/shm"), reason="needs another file system")  # nosec B108
def test_the_room_of_a_drive_is_the_one_that_df_tells() -> None:
    drive = Path("/dev/shm")  # nosec B108
    room = usb_room(drive)
    assert room is not None
    usage = shutil.disk_usage(drive)
    assert abs(room[0] - usage.used) < 64 * MIB and abs(room[1] - usage.free) < 64 * MIB


@pytest.mark.parametrize("mounted", [True, False])
def test_a_drive_that_goes_away_meanwhile_leaves_no_figure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mounted: bool
) -> None:
    monkeypatch.setattr("os.path.ismount", lambda path: mounted)
    monkeypatch.setattr(collector, "usb_room", lambda: (5, 6) if mounted else pytest.fail("asked"))
    hardware = collector.collect_host_snapshot(
        tmp_path, apps_root=tmp_path, state_dir=tmp_path, sizes=AppSizes(tmp_path)
    )["hardware"]
    said = (hardware["usb_backup_used_bytes"], hardware["usb_backup_free_bytes"])
    assert said == ((5, 6) if mounted else (None, None))
    monkeypatch.setattr(collector, "usb_room", lambda: None)
    hardware = collector.collect_host_snapshot(
        tmp_path, apps_root=tmp_path, state_dir=tmp_path, sizes=AppSizes(tmp_path)
    )["hardware"]
    assert hardware["usb_backup_used_bytes"] is None
