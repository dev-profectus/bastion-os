from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.metrics import METRICS

CATALOG_DIR = Path(__file__).resolve().parents[3] / "catalog"


def test_metrics_prometheus_format_and_headers(tmp_path: Path) -> None:
    db_file = tmp_path / "metrics.db"
    client = TestClient(create_app(catalog_dir=CATALOG_DIR, db_path=db_file))

    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"

    body = resp.text
    assert "bastion_audit_chain_valid 1\n" in body
    assert "bastion_audit_entries_total " in body
    assert "bastion_apps_total " in body
    assert "bastion_apps_running " in body
    assert "bastion_pending_approvals 0\n" in body
    assert "bastion_paired_devices 0\n" in body
    assert "bastion_backup_snapshots_total " in body
    assert "bastion_cpu_percent " in body
    assert "bastion_ram_used_mb " in body
    assert "bastion_ram_total_mb " in body
    # Zero PII / zero box fingerprint or device names leaked
    assert "box_fingerprint" not in body
    assert "Bastion Casa" not in body


def test_metrics_reflects_sqlite_audit_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "tamper.db"
    client = TestClient(create_app(catalog_dir=CATALOG_DIR, db_path=db_file))

    # Ensure at least one persisted audit entry exists
    prop = client.post(
        "/api/actions/propose",
        json={"action": "shield.pause", "params": {"minutes": 15}},
    )
    assert prop.status_code == 200
    assert "bastion_audit_chain_valid 1\n" in client.get("/api/metrics").text

    # Tamper directly with the persisted SQLite audit log
    conn = sqlite3.connect(db_file)
    try:
        cur = conn.execute("UPDATE audit_log SET action = 'tampered'")
        assert cur.rowcount >= 1
        conn.commit()
    finally:
        conn.close()

    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    assert "bastion_audit_chain_valid 0\n" in resp.text


def _figures(client: TestClient) -> dict[str, float]:
    """The answer as a monitor reads it."""
    lines = [line for line in client.get("/api/metrics").text.splitlines() if line[0] != "#"]
    return {name: float(value) for name, value in (line.rsplit(" ", 1) for line in lines)}


@pytest.fixture
def live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, Path]:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    return Box(tmp_path / "live.db").client, snapshot


def _ago(**age: float) -> str:
    return (datetime.now(UTC) - timedelta(**age)).isoformat()


def _snapshot(**changes: object) -> dict[str, object]:
    def app(app_id: str, status: str) -> dict[str, object]:
        return {"id": app_id, "enabled": status != "stopped", "status": status, "version": "1.0.0"}

    disk = {"slot": "a", "model": "a", "size_gb": 100, "used_gb": 88.0, "free_gb": 7.0}
    return {
        "collected_at": _ago(seconds=12),
        "uptime_seconds": 86_400,
        "hardware": {
            "cpu_percent": 12.5,
            "cpu_temp_c": 47,
            "ram_total_mb": 8000,
            "ram_used_mb": 6000,
            "disks": [disk, {**disk, "used_gb": 10.0, "free_gb": None}],
        },
        "apps": {
            "nextcloud": app("nextcloud", "running"),
            "adguard": app("adguard", "unhealthy"),
            "syncthing": app("syncthing", "stopped"),
        },
        "backup": {"last_snapshot_at": _ago(hours=5), "snapshots_count": 3},
        **changes,
    }


def test_what_a_monitor_reads_from_a_live_box(live: tuple[TestClient, Path]) -> None:
    client, snapshot = live
    snapshot.write_text(json.dumps(_snapshot()), encoding="utf-8")
    seen = _figures(client)

    assert seen.pop("bastion_backup_age_seconds") == pytest.approx(5 * 3600, abs=60)
    assert seen.pop("bastion_snapshot_age_seconds") == pytest.approx(12, abs=60)
    assert seen.pop("bastion_audit_entries_total") >= 1
    assert seen == {
        "bastion_audit_chain_valid": 1,
        "bastion_apps_total": 6,
        "bastion_apps_running": 1,
        'bastion_service_enabled{service="actual-budget"}': 0,
        'bastion_service_enabled{service="adguard"}': 1,
        'bastion_service_enabled{service="nextcloud"}': 1,
        'bastion_service_enabled{service="syncthing"}': 0,
        'bastion_service_enabled{service="uptime-kuma"}': 0,
        'bastion_service_enabled{service="vaultwarden"}': 0,
        'bastion_service_up{service="actual-budget"}': 0,
        'bastion_service_up{service="adguard"}': 0,
        'bastion_service_up{service="nextcloud"}': 1,
        'bastion_service_up{service="syncthing"}': 0,
        'bastion_service_up{service="uptime-kuma"}': 0,
        'bastion_service_up{service="vaultwarden"}': 0,
        "bastion_pending_approvals": 0,
        "bastion_paired_devices": 1,
        "bastion_backup_snapshots_total": 3,
        "bastion_backup_verify_status": 0,
        # The shield, the first disk, and backups that nobody checked.
        'bastion_alerts{severity="critical"}': 1,
        'bastion_alerts{severity="warning"}': 1,
        'bastion_alerts{severity="info"}': 1,
        "bastion_telemetry_waiting": 0,
        "bastion_uptime_seconds": 86_400,
        "bastion_ram_used_mb": 6000,
        "bastion_ram_total_mb": 8000,
        "bastion_ram_percent": 75,
        "bastion_cpu_percent": 12.5,
        "bastion_cpu_temp_celsius": 47,
        'bastion_disk_used_percent{disk="0"}': 92.6,
        'bastion_disk_used_percent{disk="1"}': 10,
    }


def test_what_is_not_known_is_left_out(live: tuple[TestClient, Path]) -> None:
    client, snapshot = live
    waiting = _figures(client)
    assert waiting["bastion_telemetry_waiting"] == 1
    assert not [name for name in waiting if re.search("_(service|age|uptime|ram|cpu|disk)_", name)]

    nothing = {"hardware": {"ram_total_mb": None, "ram_used_mb": None, "disks": []}}
    snapshot.write_text(json.dumps(nothing), encoding="utf-8")
    unknown = _figures(client)
    assert not [name for name in unknown if re.search("_(age|uptime|ram|cpu|disk)_", name)]


@pytest.mark.parametrize(
    "age, expected", [({"minutes": -30}, 0), ({"days": -2}, None), ({"days": 9}, 9 * 86_400)]
)
def test_a_date_still_to_come_has_no_age(
    live: tuple[TestClient, Path], age: dict[str, float], expected: int | None
) -> None:
    client, snapshot = live
    said = _snapshot(collected_at=_ago(**age), backup={"last_snapshot_at": _ago(**age)})
    snapshot.write_text(json.dumps(said), encoding="utf-8")
    seen = _figures(client)
    for name in ("bastion_backup_age_seconds", "bastion_snapshot_age_seconds"):
        assert seen.get(name) == (None if expected is None else pytest.approx(expected, abs=60))


@pytest.mark.parametrize("said", ["null", "0", "-5", "126", "1" + "0" * 400])
def test_a_temperature_that_no_processor_has_is_left_out(
    live: tuple[TestClient, Path], said: str
) -> None:
    client, snapshot = live
    text = json.dumps(_snapshot()).replace('"cpu_temp_c": 47', f'"cpu_temp_c": {said}')
    snapshot.write_text(text, encoding="utf-8")
    seen = _figures(client)
    assert "bastion_cpu_temp_celsius" not in seen and seen["bastion_cpu_percent"] == 12.5
    assert "temp_high" not in client.get("/api/alerts").text


@pytest.mark.parametrize("status, expected", [("ok", 1), ("error", 2), ("damaged", 3)])
def test_how_the_last_check_ended(tmp_path: Path, status: str, expected: int) -> None:
    app = create_app(db_path=tmp_path / "m.db")
    app.state.engine.backup.last_verify_status = status
    assert _figures(TestClient(app))["bastion_backup_verify_status"] == expected


def test_every_name_is_in_the_closed_list_and_was_not_renamed() -> None:
    # A new one has to be added here too, after a look at what it says about the owner.
    assert set(METRICS) == {
        "bastion_audit_chain_valid",
        "bastion_audit_entries_total",
        "bastion_apps_total",
        "bastion_apps_running",
        "bastion_pending_approvals",
        "bastion_paired_devices",
        "bastion_backup_snapshots_total",
        "bastion_telemetry_waiting",
        "bastion_ram_used_mb",
        "bastion_ram_total_mb",
        "bastion_cpu_percent",
        # Since 1.12.0
        "bastion_service_enabled",
        "bastion_service_up",
        "bastion_backup_age_seconds",
        "bastion_backup_verify_status",
        "bastion_alerts",
        "bastion_snapshot_age_seconds",
        "bastion_uptime_seconds",
        "bastion_ram_percent",
        "bastion_disk_used_percent",
        # Since 1.15.0
        "bastion_cpu_temp_celsius",
        # Since the one after 1.16.0
        "bastion_service_disk_bytes",
        "bastion_backup_usb_used_percent",
    }
