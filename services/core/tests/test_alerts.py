"""What raises an alert, from which figure on, and what must not raise any."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_queue_integrity import Box

from bastion_core.alerts import evaluate
from bastion_core.app import create_app
from bastion_core.models import (
    ApplianceState,
    AppRuntimeState,
    AppStatus,
    BackupState,
    BackupTarget,
    DiskHealth,
    HardwareSnapshot,
)

NOW = datetime(2027, 1, 15, 12, 0, tzinfo=UTC)


def state(
    *,
    disks: list[DiskHealth] | None = None,
    ram: tuple[Any, Any] = (4000, 16000),
    apps: dict[str, AppRuntimeState] | None = None,
    backup: dict[str, Any] | None = None,
    **fields: Any,
) -> ApplianceState:
    """A live box with nothing wrong, except for what is asked for."""
    good = {
        "target": BackupTarget.USB,
        "last_snapshot_at": NOW - timedelta(hours=10),
        "snapshots_count": 3,
        "last_verify_status": "ok",
    }
    hardware = HardwareSnapshot(disks=disks or [disk(50, 50)])
    hardware.ram_used_mb, hardware.ram_total_mb = ram
    return ApplianceState(
        **{
            "mode": "live",
            "telemetry": "live",
            "box_fingerprint": "test",
            "wizard_completed": True,
            "hardware": hardware,
            "apps": apps or {},
            "backup": BackupState(**{**good, **(backup or {})}),
            **fields,
        }
    )


def disk(used: float, free: float | None, size: int = 100) -> DiskHealth:
    return DiskHealth(slot="a", model="a", size_gb=size, used_gb=used, free_gb=free)


def app(enabled: bool, status: str, app_id: str = "nextcloud") -> dict[str, AppRuntimeState]:
    known = AppRuntimeState(id=app_id, enabled=enabled, status=AppStatus(status), version="1.0.0")
    return {app_id: known}


def seen(box: ApplianceState) -> list[tuple[str, str]]:
    return [(alert.code, alert.severity) for alert in evaluate(box, now=NOW)]


def test_a_box_with_nothing_wrong_raises_nothing() -> None:
    assert seen(state(apps=app(True, "running"))) == []


@pytest.mark.parametrize(
    "used, free, expected",
    [
        (85.0, 15.0, []),
        (85.1, 14.9, [("disk_full", "warning")]),
        (95.0, 5.0, [("disk_full", "warning")]),
        (95.1, 4.9, [("disk_full", "critical")]),
        (100.0, 0.0, [("disk_full", "critical")]),
        # From an agent that does not say what is free.
        (85.0, None, []),
        (86.0, None, [("disk_full", "warning")]),
        # Linux keeps 5% for root: at 95 of 100 GB, the apps have nothing left.
        (95.0, 0.0, [("disk_full", "critical")]),
        (82.0, 13.0, [("disk_full", "warning")]),
        # Not readings.
        (101.0, None, []),
        (-1.0, None, []),
        (float("nan"), 1.0, []),
        (float("inf"), float("inf"), []),
    ],
)
def test_the_disk(used: float, free: float | None, expected: list[tuple[str, str]]) -> None:
    assert seen(state(disks=[disk(used, free)])) == expected


@pytest.mark.parametrize(
    "used, free, connected, expected",
    [
        (850, 150, True, []),
        (851, 149, True, [("usb_disk_full", "warning")]),
        (950, 50, True, [("usb_disk_full", "warning")]),
        (951, 49, True, [("usb_disk_full", "critical")]),
        (1000, 0, True, [("usb_disk_full", "critical")]),
        (19 * 10**12, 10**12 // 2, True, [("usb_disk_full", "critical")]),  # 20 TB
        # Without a drive, what the last one had says nothing.
        (1000, 0, False, []),
        (None, 0, True, []),
        (1000, None, True, []),
        (0, 0, True, []),
    ],
)
def test_the_drive_of_the_backups(
    used: int | None, free: int | None, connected: bool, expected: list[tuple[str, str]]
) -> None:
    box = state(disks=[disk(10, 90)])
    box.hardware.usb_backup_connected = connected
    box.hardware.usb_backup_used_bytes = used
    box.hardware.usb_backup_free_bytes = free
    assert seen(box) == expected


def test_of_several_disks_only_the_fullest_one_counts() -> None:
    [alert] = evaluate(state(disks=[disk(10, 90), disk(97, 3), disk(90, 10)]), now=NOW)
    assert (alert.severity, alert.value) == ("critical", 97.0)
    assert (alert.pt, alert.en) == (
        "O disco esta a 97% da capacidade.",
        "The disk is 97% full.",
    )


@pytest.mark.parametrize(
    "used, total, expected",
    [
        (900, 1000, []),
        (901, 1000, [("ram_high", "warning")]),
        (1000, 1000, [("ram_high", "warning")]),
        (None, 1000, []),
        (900, None, []),
        (0, 0, []),
        (10**400, 1000, []),  # valid JSON, and too long for a division
        (1, 10**400, []),
    ],
)
def test_the_memory(used: Any, total: Any, expected: list[tuple[str, str]]) -> None:
    assert seen(state(ram=(used, total))) == expected


@pytest.mark.parametrize(
    "degrees, expected",
    [
        (None, []),
        (80, []),
        (81, [("temp_high", "warning")]),
        (90, [("temp_high", "warning")]),
        (91, [("temp_high", "critical")]),
        (125, [("temp_high", "critical")]),
        # Not readings.
        (126, []),
        (0, []),
        (-40, []),
        (True, []),
        (float("nan"), []),
        (float("inf"), []),
        (10**400, []),
    ],
)
def test_the_heat_of_the_processor(degrees: Any, expected: list[tuple[str, str]]) -> None:
    box = state()
    box.hardware.cpu_temp_c = degrees
    assert seen(box) == expected


def test_an_old_reading_of_the_heat_raises_nothing() -> None:
    box = state(telemetry="waiting")
    box.hardware.cpu_temp_c = 99
    assert "temp_high" not in dict(seen(box))


@pytest.mark.parametrize(
    "enabled, status, expected",
    [
        (True, "running", []),
        (True, "unhealthy", [("service_down", "critical")]),
        (True, "stopped", [("service_down", "critical")]),
        (False, "stopped", []),
    ],
)
def test_the_services(enabled: bool, status: str, expected: list[tuple[str, str]]) -> None:
    assert seen(state(apps=app(enabled, status))) == expected


def test_each_service_that_is_down_is_named_and_an_unknown_one_is_not() -> None:
    down = {
        **app(True, "unhealthy", "vaultwarden"),
        **app(True, "stopped", "adguard"),
        **app(True, "stopped", "made-up-by-somebody"),
    }
    assert [alert.service for alert in evaluate(state(apps=down), now=NOW)] == [
        "adguard",
        "vaultwarden",
    ]


@pytest.mark.parametrize(
    "backup, expected",
    [
        ({"last_snapshot_at": None, "snapshots_count": 0}, [("backup_missing", "warning")]),
        ({"last_snapshot_at": None, "snapshots_count": 0, "running": True}, []),
        ({"overdue": True}, [("backup_overdue", "warning")]),
        ({"retention_damaged": True}, [("retention_damaged", "warning")]),
        ({"last_verify_status": "damaged"}, [("verify_damaged", "critical")]),
        # Until it ends well, what is known is that they are damaged.
        (
            {"last_verify_status": "damaged", "verify_running": True},
            [("verify_damaged", "critical")],
        ),
        ({"last_verify_status": "error"}, [("verify_unfinished", "warning")]),
        ({"last_verify_status": "error", "verify_running": True}, []),
        ({"last_verify_status": "never"}, [("verify_never", "info")]),
        ({"last_verify_status": "never", "verify_running": True}, []),
    ],
)
def test_the_backups(backup: dict[str, Any], expected: list[tuple[str, str]]) -> None:
    assert seen(state(backup={"last_verify_status": "ok", **backup})) == expected


@pytest.mark.parametrize(
    "age, value, text",
    [
        (timedelta(days=9, hours=23), 9, "A ultima copia de seguranca tem 9 dias."),
        (
            timedelta(days=-3),
            None,
            "A ultima copia de seguranca tem uma data errada: nao se sabe de quando e.",
        ),
    ],
)
def test_how_old_the_last_backup_is(age: timedelta, value: int | None, text: str) -> None:
    late = {"last_snapshot_at": (NOW - age).replace(tzinfo=None), "overdue": True}
    [alert] = evaluate(state(backup=late), now=NOW)
    assert (alert.value, alert.pt) == (value, text)


def test_before_the_setup_ends_no_backup_is_missing() -> None:
    fresh = {"last_snapshot_at": None, "snapshots_count": 0, "last_verify_status": "never"}
    assert seen(state(backup=fresh, wizard_completed=False)) == []


@pytest.mark.parametrize(
    "age, working, value",
    [
        (timedelta(seconds=15), False, None),
        (timedelta(minutes=10), False, None),
        (timedelta(minutes=11), False, 11),
        # A long backup, during which the agent writes no snapshot.
        (timedelta(hours=6), True, None),
        (timedelta(hours=7, minutes=1), True, 421),
        # The clock was ahead, and the agent has not written since it was set right.
        (timedelta(minutes=-9), False, None),
        (timedelta(minutes=-30), False, 30),
    ],
)
def test_readings_that_stopped(age: timedelta, working: bool, value: int | None) -> None:
    found = evaluate(state(), now=NOW, collected_at=NOW - age, working=working)
    assert [(a.code, a.severity, a.value) for a in found] == (
        [] if value is None else [("readings_stale", "warning", value)]
    )


def test_readings_without_a_date_are_not_called_old() -> None:
    assert evaluate(state(), now=NOW, collected_at=None) == []
    sandbox = state(mode="sandbox", telemetry="sandbox")
    assert evaluate(sandbox, now=NOW, collected_at=NOW - timedelta(days=1)) == []


def test_a_box_that_waits_for_its_agent_says_so_once_it_is_set_up() -> None:
    [alert] = evaluate(state(telemetry="waiting"), now=NOW)
    assert (alert.code, alert.value) == ("readings_stale", None)
    assert evaluate(state(telemetry="waiting", wizard_completed=False), now=NOW) == []


def test_without_a_snapshot_only_what_the_core_knows_by_itself_counts() -> None:
    old = state(
        telemetry="waiting",
        disks=[disk(99, 1)],
        ram=(99, 100),
        apps=app(True, "stopped"),
        backup={"overdue": True, "last_verify_status": "damaged"},
    )
    assert seen(old) == [("verify_damaged", "critical"), ("readings_stale", "warning")]


def test_the_worst_comes_first() -> None:
    everything = state(
        disks=[disk(90, 10)],
        ram=(99, 100),
        apps=app(True, "stopped"),
        backup={"overdue": True, "last_verify_status": "never"},
    )
    assert seen(everything) == [
        ("service_down", "critical"),
        ("disk_full", "warning"),
        ("ram_high", "warning"),
        ("backup_overdue", "warning"),
        ("verify_never", "info"),
    ]


def test_the_sandbox_shows_them_and_clears_them() -> None:
    client = TestClient(create_app())
    assert client.get("/api/alerts").json()["alerts"] == []

    for fault in ("crash_app", "fill_disk"):
        reply = client.post("/api/sandbox/fault", json={"fault": fault, "target_app": "adguard"})
        assert reply.status_code == 200
    report = client.get("/api/alerts").json()
    assert set(report) == {"generated_at", "counts", "alerts"}
    assert report["counts"] == {"critical": 1, "warning": 1, "info": 0}
    assert report["alerts"] == [
        {
            "code": "service_down",
            "severity": "critical",
            "service": "adguard",
            "value": None,
            "pt": "O servico adguard esta ligado mas nao esta a funcionar.",
            "en": "The adguard service is turned on but is not working.",
        },
        {
            "code": "disk_full",
            "severity": "warning",
            "service": None,
            "value": 89.6,
            "pt": "O disco esta a 90% da capacidade.",
            "en": "The disk is 90% full.",
        },
    ]
    assert client.get("/api/state").json()["alerts"] == report["alerts"]

    client.post("/api/sandbox/fault", json={"fault": "clear_alerts"})
    assert client.get("/api/alerts").json()["alerts"] == []


def test_a_live_box_reads_them_from_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    box = Box(tmp_path / "live.db")

    def codes(age: timedelta, status: str = "running") -> set[str]:
        collected = (datetime.now(UTC) - age).isoformat()
        hardware = {"ram_total_mb": 8000, "ram_used_mb": 7500, "disks": []}
        vault = {"id": "vaultwarden", "enabled": True, "status": status, "version": "1.38.0"}
        said = {"collected_at": collected, "hardware": hardware, "apps": {"vaultwarden": vault}}
        snapshot.write_text(json.dumps(said), encoding="utf-8")
        return {alert["code"] for alert in box.client.get("/api/alerts").json()["alerts"]}

    assert codes(timedelta(seconds=15)) == {"ram_high"}
    assert codes(timedelta(seconds=15), "unhealthy") == {"ram_high", "service_down"}
    assert codes(timedelta(hours=1)) == {"ram_high", "readings_stale"}

    # The agent writes nothing until its job ends. One that nobody has taken yet is no excuse.
    job = box.propose("backup.verify", {})
    assert box.approve(job, "backup.verify").status_code == 200
    assert codes(timedelta(hours=1)) == {"ram_high", "readings_stale"}
    box.sql("UPDATE action_queue SET status = 'running' WHERE id = ?", job)
    assert codes(timedelta(hours=1)) == {"ram_high"}
    assert codes(timedelta(hours=8)) == {"ram_high", "readings_stale"}
