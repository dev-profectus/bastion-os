"""The snapshot keeps flowing when Docker or AdGuard Home misbehave."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bastion_agent import collector, daemon


@pytest.mark.parametrize(
    "error",
    [
        subprocess.TimeoutExpired(cmd="docker ps", timeout=10),
        FileNotFoundError("docker"),
        PermissionError("docker.sock"),
    ],
    ids=["timeout", "missing-binary", "permission"],
)
def test_docker_failures_are_not_taken_for_no_containers(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    monkeypatch.setattr(collector.shutil, "which", lambda _name: "/usr/bin/docker")

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise error

    monkeypatch.setattr(collector.subprocess, "run", boom)
    assert collector._collect_docker_states() is None


def _docker_says(monkeypatch: pytest.MonkeyPatch, *lines: str, code: int = 0) -> None:
    monkeypatch.setattr(collector.shutil, "which", lambda _name: "/usr/bin/docker")
    done = subprocess.CompletedProcess([], code, stdout="\n".join(lines), stderr="")
    monkeypatch.setattr(collector.subprocess, "run", lambda *_args, **_kwargs: done)


@pytest.mark.parametrize(
    "lines, expected",
    [
        ([], (False, "stopped")),  # turning it off removed its container
        (["bastion-vaultwarden|running|Up 3 hours (healthy)"], (True, "running")),
        (["bastion-vaultwarden|running|Up 9 seconds (health: starting)"], (True, "running")),
        (["bastion-vaultwarden|running|Up 3 hours (unhealthy)"], (True, "unhealthy")),
        (["bastion-vaultwarden|exited|Exited (137) 2 minutes ago"], (True, "unhealthy")),
        (["bastion-vaultwarden|restarting|Restarting (1) 4 seconds ago"], (True, "unhealthy")),
        (["bastion-vaultwarden|created|Created"], (True, "unhealthy")),
        (["bastion-vaultwarden|paused|Up 3 hours (Paused)"], (True, "unhealthy")),
        (["bastion-vaultwarden-old|running|Up 3 hours"], (False, "stopped")),
    ],
)
def test_an_app_that_went_down_is_not_shown_as_turned_off(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lines: list[str], expected: tuple[bool, str]
) -> None:
    _docker_says(monkeypatch, "somebody-elses|exited|Exited (1) 2 days ago", *lines)
    apps = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)["apps"]
    vault = apps.pop("vaultwarden")
    assert (vault["enabled"], vault["status"]) == expected
    assert {(app["enabled"], app["status"]) for app in apps.values()} == {(False, "stopped")}


@pytest.mark.parametrize(
    "database, status",
    [("running|Up 1 hour (healthy)", "running"), ("exited|Exited (1) 1 hour ago", "unhealthy")],
)
def test_the_cloud_does_not_run_without_its_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, database: str, status: str
) -> None:
    _docker_says(
        monkeypatch, "bastion-nextcloud|running|Up 1 hour", f"bastion-nextcloud-db|{database}"
    )
    apps = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)["apps"]
    assert (apps["nextcloud"]["enabled"], apps["nextcloud"]["status"]) == (True, status)

    _docker_says(monkeypatch, "bastion-nextcloud-db|running|Up 1 hour (healthy)")
    apps = collector.collect_host_snapshot(tmp_path, apps_root=tmp_path, state_dir=tmp_path)["apps"]
    assert (apps["nextcloud"]["enabled"], apps["nextcloud"]["status"]) == (True, "unhealthy")


def test_when_docker_stops_answering_what_was_on_is_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "snapshot.json"

    def look(before: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, tuple[bool, str]]]:
        snap = collector.write_snapshot_atomic(target, tmp_path, apps_root=tmp_path, before=before)
        return snap, {k: (v["enabled"], v["status"]) for k, v in snap["apps"].items()}

    _docker_says(monkeypatch, "bastion-adguard|running|Up 3 hours (healthy)")
    snap, apps = look(None)
    assert (apps["adguard"], apps["nextcloud"]) == ((True, "running"), (False, "stopped"))

    _docker_says(monkeypatch, code=1)
    for _ in range(2):  # and it stays so for as long as Docker is away
        snap, apps = look(snap)
        assert (apps["adguard"], apps["nextcloud"]) == ((True, "unhealthy"), (False, "stopped"))

    _docker_says(monkeypatch, "bastion-adguard|running|Up 2 seconds (health: starting)")
    snap, apps = look(snap)
    assert apps["adguard"] == (True, "running")


@pytest.mark.parametrize(
    ("stats", "filtering", "expected"),
    [
        ({"num_dns_queries": None, "num_blocked_filtering": "n/a"}, {}, (0, 0, [])),
        ({"num_dns_queries": "120", "num_blocked_filtering": 7.9}, {}, (120, 7, [])),
        ({"num_dns_queries": -5, "num_blocked_filtering": True}, {}, (0, 0, [])),
        ({}, {"user_rules": "@@||example.org^"}, (0, 0, [])),
        ({}, {"user_rules": ["@@||example.org^", 42, "||ads.example^"]}, (0, 0, ["example.org"])),
    ],
)
def test_odd_adguard_values_never_raise(
    monkeypatch: pytest.MonkeyPatch,
    stats: dict[str, Any],
    filtering: dict[str, Any],
    expected: tuple[int, int, list[str]],
) -> None:
    replies = {
        "/control/stats": stats,
        "/control/status": {},
        "/control/filtering/status": filtering,
    }
    monkeypatch.setattr(collector, "_adguard_get_json", lambda path: replies[path])
    metrics = collector.collect_adguard_metrics()
    assert (
        metrics["queries_today"],
        metrics["blocked_today"],
        metrics["allowed_domains"],
    ) == expected


def test_snapshot_is_written_while_docker_hangs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(collector.shutil, "which", lambda _name: "/usr/bin/docker")

    def hang(*_args: Any, **_kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="docker ps", timeout=10)

    monkeypatch.setattr(collector.subprocess, "run", hang)
    target = tmp_path / "state" / "snapshot.json"
    collector.write_snapshot_atomic(target, tmp_path, apps_root=tmp_path / "apps")
    snap = json.loads(target.read_text(encoding="utf-8"))
    assert "hardware" in snap
    assert not (tmp_path / "state" / "snapshot.json.tmp").exists()


def test_the_snapshot_does_not_write_through_a_path_the_core_controls(tmp_path: Path) -> None:
    # The state folder belongs to the core's group, and the agent writes there as root.
    target = tmp_path / "snapshot.json"
    planted = tmp_path / "snapshot.json.tmp"
    planted.write_text("planted", encoding="utf-8")

    collector.write_snapshot_atomic(target, tmp_path, apps_root=tmp_path / "apps")

    assert planted.read_text(encoding="utf-8") == "planted"
    assert "hardware" in json.loads(target.read_text(encoding="utf-8"))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["snapshot.json", "snapshot.json.tmp"]
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o644


def test_a_snapshot_that_cannot_be_moved_leaves_nothing_behind(tmp_path: Path) -> None:
    (tmp_path / "snapshot.json").mkdir()

    with pytest.raises(OSError):
        collector.write_snapshot_atomic(
            tmp_path / "snapshot.json", tmp_path, apps_root=tmp_path / "apps"
        )

    assert [p.name for p in tmp_path.iterdir()] == ["snapshot.json"]


def _published(folder: Path) -> dict[str, Any]:
    return collector.collect_host_snapshot(folder, apps_root=folder, state_dir=folder)


def test_a_link_in_the_state_folder_does_not_publish_a_file_of_root(tmp_path: Path) -> None:
    # The core can write in that folder, and the snapshot can be read by anyone on the box.
    (tmp_path / "secret.json").write_text('{"Env": ["DB_PASSWORD=canary"]}', encoding="utf-8")
    try:
        (tmp_path / "backup-status.json").symlink_to(tmp_path / "secret.json")
    except OSError:
        pytest.skip("this system does not let the tests make a link")
    assert "canary" not in json.dumps(_published(tmp_path))


@pytest.mark.skipif(os.name != "posix", reason="needs O_NOFOLLOW")
def test_not_even_one_that_looks_like_the_report_of_a_backup(tmp_path: Path) -> None:
    (tmp_path / "other.json").write_text('{"target": "canary"}', encoding="utf-8")
    (tmp_path / "backup-status.json").symlink_to(tmp_path / "other.json")
    assert "backup" not in _published(tmp_path)

    (tmp_path / "backup-status.json").unlink()
    os.mkfifo(tmp_path / "backup-status.json")  # opening one would wait for ever
    assert "backup" not in _published(tmp_path)


@pytest.mark.parametrize("text", ["", "[]", "{", "[" * 10_000, "\x00", '{"other": 1}'])
def test_a_report_of_a_backup_that_cannot_be_read_is_left_out(tmp_path: Path, text: str) -> None:
    (tmp_path / "backup-status.json").write_text(text, encoding="utf-8")
    assert "backup" not in _published(tmp_path)


def test_only_what_the_backup_script_writes_is_published(tmp_path: Path) -> None:
    report = {
        "target": "usb",
        "last_snapshot_at": "2026-12-31T02:00:00Z",
        "last_status": "healthy",
        "encrypted_aes256": True,
        "snapshots_count": 3,
    }
    text = json.dumps({**report, "restic_password": "canary"})
    (tmp_path / "backup-status.json").write_text(text, encoding="utf-8")
    assert _published(tmp_path)["backup"] == report


def _agent_starts(monkeypatch: pytest.MonkeyPatch, folder: Path) -> dict[str, tuple[bool, str]]:
    """One turn of the loop of a new process, and what it then says of the apps."""

    class Stop(BaseException):
        pass

    def stop(_seconds: float) -> None:
        raise Stop

    monkeypatch.setenv("BASTION_DB_PATH", str(folder / "core.db"))
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(folder / "snapshot.json"))
    monkeypatch.setenv("BASTION_APPS_ROOT", str(folder / "apps"))
    monkeypatch.setenv("BASTION_LOGS_PATH", str(folder / "logs" / "logs.json"))
    monkeypatch.setenv("BASTION_BACKUPS_PATH", str(folder / "logs" / "backups.json"))
    monkeypatch.setenv("BASTION_AGENT_SECRET", "test-only")
    monkeypatch.setattr(daemon.time, "sleep", stop)
    with pytest.raises(Stop):
        daemon.main()
    snap = json.loads((folder / "snapshot.json").read_text(encoding="utf-8"))
    return {name: (app["enabled"], app["status"]) for name, app in snap["apps"].items()}


@pytest.mark.parametrize("docker", ["down", "missing"])
def test_an_agent_that_starts_without_docker_remembers_what_was_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, docker: str
) -> None:
    # A box that starts again with Docker broken, by a full disk for instance: nothing works.
    _docker_says(monkeypatch, "bastion-vaultwarden|running|Up 3 hours (healthy)")
    assert _agent_starts(monkeypatch, tmp_path)["vaultwarden"] == (True, "running")

    _docker_says(monkeypatch, code=1)
    if docker == "missing":
        monkeypatch.setattr(collector.shutil, "which", lambda _name: None)
    for _ in range(2):
        apps = _agent_starts(monkeypatch, tmp_path)
        assert (apps["vaultwarden"], apps["adguard"]) == ((True, "unhealthy"), (False, "stopped"))

    _docker_says(monkeypatch)  # it is back, and the owner had turned the vault off
    assert _agent_starts(monkeypatch, tmp_path)["vaultwarden"] == (False, "stopped")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        '{"apps": []}',
        '{"apps": {"vaultwarden": []}}',
        '{"apps": {"vaultwarden": {"enabled": "yes"}}, "cpu_times": "x"}',
        '{"apps": {"../../etc": {"enabled": true}}}',
        "[" * 10_000,
    ],
)
def test_the_last_snapshot_is_not_trusted_for_anything_else(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    (tmp_path / "snapshot.json").write_text(text, encoding="utf-8")
    _docker_says(monkeypatch, code=1)
    apps = _agent_starts(monkeypatch, tmp_path)
    assert set(apps) == set(collector.CERTIFIED_TEMPLATES)
    assert set(apps.values()) == {(False, "stopped")}


@pytest.mark.parametrize("own_disk, expected", [(False, [10.0]), (True, [10.0, 95.0])])
def test_the_disk_of_the_apps_is_measured_when_they_have_their_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, own_disk: bool, expected: list[float]
) -> None:
    # It is the one that fills up. Measuring only the other one, no alert would come.
    apps = tmp_path / "apps"
    apps.mkdir()
    gib, real = 1024**3, os.stat

    class Usage:
        def __init__(self, place: str) -> None:
            self.used = (95 if Path(place) == apps else 10) * gib
            self.total, self.free = 100 * gib, 100 * gib - self.used

    def device(place: Any, **options: Any) -> Any:
        found = real(place, **options)
        if Path(place) != apps:
            return found
        other = found.st_dev + own_disk
        return os.stat_result((*found[:2], other, *found[3:10]))

    monkeypatch.setattr(collector.shutil, "disk_usage", Usage)
    monkeypatch.setattr(collector.os, "stat", device)
    disks = collector._disks(tmp_path, apps)
    assert [disk["used_gb"] for disk in disks] == expected
    assert len({disk["slot"] for disk in disks}) == len(disks)


def test_a_box_without_a_folder_of_apps_still_has_a_disk(tmp_path: Path) -> None:
    assert len(collector._disks(tmp_path, tmp_path / "missing")) == 1
