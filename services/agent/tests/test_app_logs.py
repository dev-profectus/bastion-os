"""The lines of the apps: only of those that are there, never many, and not for all to read."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bastion_agent import app_logs, daemon

ON, OFF = {"enabled": True}, {"enabled": False}


class Docker:
    """Answers `docker logs` for the containers that it is told about."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **says: Any) -> None:
        self.says, self.calls = says, []
        monkeypatch.setattr(app_logs.subprocess, "run", self.run)

    def run(self, cmd: list[str], **options: Any) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(cmd)
        assert cmd[:3] == ["docker", "logs", "--tail"] and int(cmd[3]) == app_logs.LINES + 1
        assert options["timeout"] <= 10 and "shell" not in options
        said = self.says.get(cmd[4].removeprefix("bastion-"))
        if isinstance(said, Exception):
            raise said
        if said is None:
            return subprocess.CompletedProcess(cmd, 1, stdout=b"Error: No such container")
        return subprocess.CompletedProcess(cmd, 0, stdout=said)


def test_only_the_apps_that_are_there_are_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = Docker(monkeypatch, vaultwarden=b"one\ntwo \xff\n", adguard=b"unasked", syncthing=b"")
    logs = app_logs.collect_logs(
        {"adguard": OFF, "vaultwarden": ON, "nextcloud": ON, "syncthing": ON}
    )
    assert logs == {
        "vaultwarden": {"lines": ["one", "two \ufffd"], "cut": False},
        "nextcloud": None,  # what Docker says of its own errors is not a line of the app
        "syncthing": {"lines": [], "cut": False},
    }
    assert [cmd[4] for cmd in docker.calls] == [
        "bastion-vaultwarden",
        "bastion-nextcloud",
        "bastion-syncthing",
    ]


def test_much_text_is_cut_from_the_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    many = "".join(f"line {n}\n" for n in range(1000)).encode()
    long = b"old\n" + b"x" * 30_000_000 + b"\nnew\n"
    wide = b"".join(bytes([65 + n]) * 4000 + b"\n" for n in range(26))
    Docker(monkeypatch, vaultwarden=many, adguard=long, syncthing=wide)
    logs = app_logs.collect_logs({"vaultwarden": ON, "adguard": ON, "syncthing": ON})

    assert logs["vaultwarden"] == {"lines": [f"line {n}" for n in range(800, 1000)], "cut": True}
    Docker(monkeypatch, vaultwarden=b"x\n" * app_logs.LINES, adguard=b"x\n" * (app_logs.LINES + 1))
    full = app_logs.collect_logs({"vaultwarden": ON, "adguard": ON})
    assert [(len(app["lines"]), app["cut"]) for app in full.values()] == [(200, False), (200, True)]
    assert [len(line) for line in logs["adguard"]["lines"]] == [3, app_logs.LINE_CHARS, 3]
    assert logs["adguard"]["cut"]
    assert logs["syncthing"]["lines"][-1] == "Z" * 4000
    assert sum(len(line) + 1 for line in logs["syncthing"]["lines"]) <= app_logs.APP_CHARS


@pytest.mark.parametrize(
    "error", [subprocess.TimeoutExpired("docker", 10), FileNotFoundError("docker")]
)
def test_a_docker_that_hangs_is_asked_once(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    docker = Docker(monkeypatch, nextcloud=error, adguard=b"x")
    logs = app_logs.collect_logs({"nextcloud": ON, "adguard": ON, "syncthing": OFF})
    assert logs == {"nextcloud": None, "adguard": None}
    assert len(docker.calls) == 1


def test_the_file_is_whole_and_closed_to_others(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    Docker(monkeypatch, vaultwarden=b"a line\n")
    path = tmp_path / "run" / "logs.json"
    for _ in range(2):
        app_logs.write_logs(path, {"vaultwarden": ON})
    said = json.loads(path.read_text(encoding="utf-8"))
    assert set(said) == {"collected_at", "apps"}
    assert said["apps"] == {"vaultwarden": {"lines": ["a line"], "cut": False}}
    assert [file.name for file in path.parent.iterdir()] == ["logs.json"]
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        assert stat.S_IMODE(path.parent.stat().st_mode) & 0o027 == 0


def test_the_daemon_writes_them_apart_from_the_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Once a minute, and a failure of theirs leaves the snapshot alone."""

    class Stop(Exception):
        pass

    clock, written = iter(range(1000, 3000, 2)), []

    def sleep(_seconds: float) -> None:
        if len(slept) == 65:
            raise Stop
        slept.append(1)

    slept: list[int] = []
    snapshots: list[int] = []

    def snapshot(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        snapshots.append(1)
        return {"apps": {"vaultwarden": ON}}

    def logs(path: Path, apps: dict[str, Any]) -> None:
        written.append((path, apps))
        raise OSError("no room")

    monkeypatch.setenv("BASTION_AGENT_SECRET", "test-only")
    monkeypatch.setenv("BASTION_LOGS_PATH", str(tmp_path / "x" / "logs.json"))
    for name in ("DB_PATH", "SNAPSHOT_PATH", "APPS_ROOT"):
        monkeypatch.setenv(f"BASTION_{name}", str(tmp_path / name))
    monkeypatch.setattr(daemon.time, "sleep", sleep)
    monkeypatch.setattr(daemon.time, "monotonic", lambda: float(next(clock)))
    monkeypatch.setattr(daemon, "write_snapshot_atomic", snapshot)
    monkeypatch.setattr(daemon, "write_logs", logs)
    with pytest.raises(Stop):
        daemon.main()
    # 66 rounds of 4 seconds each on this clock.
    assert written == [(tmp_path / "x" / "logs.json", {"vaultwarden": ON})] * 5
    assert len(snapshots) > 10
