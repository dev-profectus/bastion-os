"""What this core still has to understand, and what the desktop has to understand of it.

The snapshots are those that the agents of 1.10.1 and 1.11.0 write, with other figures.
"""

from __future__ import annotations

import json
import os
import random
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi.testclient import TestClient
from test_nothing_private import only_figures, only_known_alerts
from test_queue_integrity import Box

from bastion_core.alerts import WORST_FIRST, evaluate
from bastion_core.app import create_app
from bastion_core.models import AlertCode, AlertSeverity, ServiceId

DESKTOP = Path(__file__).resolve().parents[3] / "apps" / "desktop" / "src"
READS = (
    "/api/state",
    "/api/alerts",
    "/api/metrics",
    "/api/diagnostics",
    "/api/diagnostics?format=json",
)


def _app(app_id: str, status: str = "running", **extra: Any) -> dict[str, Any]:
    return {
        "id": app_id,
        "enabled": status == "running",
        "status": status,
        "version": "1.0.0",
        "ram_mb": 0,
        "auto_heal_attempts": 0,
        "needs_attention": False,
        "extra": extra,
    }


def _snapshot_of(version: str, used_gb: float = 40.0) -> dict[str, Any]:
    """What a box says with the agent of that version."""
    disk = {
        "slot": "System / Data",
        "model": "Local Storage",
        "size_gb": 100,
        "used_gb": used_gb,
        "temp_c": None,
        "smart_status": "UNKNOWN",
    }
    files = {"files_gb": 1.5, "photos_synced": 3, "explorer_path": r"\\bastion.local\Ficheiros"}
    snap: dict[str, Any] = {
        "collected_at": datetime.now(UTC).isoformat(),
        "compose_guard_available": True,
        "uptime_seconds": 3600,
        "hardware": {
            "profile": "BastionOS Live (x86_64 · Linux)",
            "cpu_percent": None,
            "cpu_temp_c": None,
            "ram_total_mb": 8000,
            "ram_used_mb": 2000,
            "ollama_loaded": False,
            "ollama_model": "llama3.2:3b",
            "raid_status": "UNKNOWN",
            "disks": [disk],
            "usb_backup_connected": True,
            "usb_backup_label": "bastion-usb",
        },
        "apps": {
            "nextcloud": _app("nextcloud", **files),
            "adguard": _app("adguard", "stopped"),
            "vaultwarden": _app("vaultwarden"),
        },
        "backup": {
            "target": "usb",
            "last_snapshot_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_status": "healthy",
            "encrypted_aes256": True,
            "snapshots_count": 4,
        },
    }
    if version != "1.10.1":
        snap |= {"agent_version": version, "automatic_backups": True}
        snap["apps"]["uptime-kuma"] = _app("uptime-kuma")
    return snap


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Box, Path]:
    snapshot = tmp_path / "snapshot.json"
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(snapshot))
    made = Box(tmp_path / "live.db")
    made.app.state.engine.wizard_completed = True
    return made, snapshot


@pytest.mark.parametrize("version", ["1.10.1", "1.11.0"])
@pytest.mark.parametrize(
    "used_gb, codes", [(40.0, ["verify_never"]), (90.0, ["disk_full", "verify_never"])]
)
def test_the_readings_of_an_older_agent(
    box: tuple[Box, Path], version: str, used_gb: float, codes: list[str]
) -> None:
    made, snapshot = box
    snapshot.write_text(json.dumps(_snapshot_of(version, used_gb)), encoding="utf-8")

    state = made.client.get("/api/state").json()
    assert state["telemetry"] == "live"
    # It never heard of the folder sync, which is then off, and not down.
    assert (state["apps"]["syncthing"]["enabled"], state["apps"]["syncthing"]["status"]) == (
        False,
        "stopped",
    )
    assert state["apps"]["actual-budget"]["enabled"] is False
    assert state["hardware"]["disks"][0]["free_gb"] is None
    assert state["backup"]["automatic"] is (None if version == "1.10.1" else True)
    assert only_known_alerts(made.client.get("/api/alerts").json()) == codes
    seen = only_figures(made.client.get("/api/metrics").text)
    assert "bastion_cpu_percent" not in seen  # it did not measure it
    assert seen['bastion_disk_used_percent{disk="0"}'] == used_gb
    assert seen['bastion_service_up{service="vaultwarden"}'] == 1
    assert made.client.get("/api/diagnostics?format=json").json()["versions"]["agent"] == (
        None if version == "1.10.1" else version
    )


@pytest.mark.parametrize("gone", [["syncthing"], ["syncthing", "uptime-kuma"], ["actual-budget"]])
def test_the_state_that_an_older_core_saved(tmp_path: Path, gone: list[str]) -> None:
    """And what it does not know is not a reason to lose the owner."""
    made = Box(tmp_path / "live.db")
    store = made.app.state.engine.store
    saved = store.load_kv("appliance_state")
    for app_id in gone:
        del saved["apps"][app_id]
    saved["apps"]["from-the-future"] = saved["apps"]["nextcloud"]
    saved["apps"]["vaultwarden"] |= {"enabled": True, "status": "unhealthy"}
    saved |= {"wizard_completed": True, "alerts": [{"severity": "x"}], "something_new": {"a": 1}}
    store.save_kv("appliance_state", saved)

    client = TestClient(
        create_app(db_path=tmp_path / "live.db", mode="live", agent_secret="queue-test-secret"),
        base_url="https://testserver",
    )
    state = client.get("/api/state").json()
    assert [device["device_id"] for device in state["paired_devices"]] == [made.device_id]
    assert set(state["apps"]) == set(get_args(ServiceId))
    assert state["apps"]["vaultwarden"]["status"] == "unhealthy"
    assert [client.get(route).status_code for route in READS] == [200] * len(READS)
    # Without a snapshot nobody knows how the apps are now, so none of them is called down.
    assert only_known_alerts(client.get("/api/alerts").json()) == ["readings_stale"]


EDGES = [
    "0001-01-01T00:00:00+00:00",
    "0001-01-01T00:00:00+14:00",
    "9999-12-31T23:59:59-14:00",
    "1970-01-01T00:00:00",
    "2026-02-30T00:00:00Z",
    "",
    0,
    -1,
    253402300800,
]


@pytest.mark.parametrize("moment", EDGES)
@pytest.mark.parametrize("place", ["collected_at", "last_snapshot_at"])
def test_a_date_at_the_end_of_time_breaks_no_answer(
    box: tuple[Box, Path], moment: Any, place: str
) -> None:
    made, snapshot = box
    said = _snapshot_of("1.11.0")
    (said if place == "collected_at" else said["backup"])[place] = moment
    snapshot.write_text(json.dumps(said), encoding="utf-8")
    replies = [made.client.get(route) for route in READS]
    assert [reply.status_code for reply in replies] == [200] * len(READS)
    only_known_alerts(replies[1].json())
    only_figures(replies[2].text)


def test_any_state_gives_ordered_alerts_and_always_the_same(box: tuple[Box, Path]) -> None:
    made, snapshot = box
    snapshot.write_text(json.dumps(_snapshot_of("1.11.0")), encoding="utf-8")
    base = made.app.state.engine.get_state()
    pick = random.Random(1120)  # nosec B311
    odd = [None, 0, -1, 0.04, 50, 85, 85.1, 95.1, 100, 1e300, float("nan"), float("inf"), 10**400]
    now = datetime.now(UTC)
    for _ in range(2_000):
        state = base.model_copy(deep=True)
        [disk] = state.hardware.disks
        disk.used_gb, disk.free_gb, disk.size_gb = (pick.choice(odd) for _ in range(3))
        state.hardware.ram_used_mb, state.hardware.ram_total_mb = pick.choice(odd), pick.choice(odd)
        state.telemetry = pick.choice(["live", "waiting"])
        state.backup.last_verify_status = pick.choice(["never", "ok", "damaged", "error"])
        for app in state.apps.values():
            app.enabled, app.status = pick.random() < 0.5, pick.choice(["running", "unhealthy"])
        when = now + timedelta(minutes=pick.randint(-10_000, 10_000))
        found = evaluate(state, now=now, collected_at=when)

        assert found == evaluate(state, now=now, collected_at=when)
        order = [WORST_FIRST.index(alert.severity) for alert in found]
        assert order == sorted(order)
        assert len({(alert.code, alert.service) for alert in found}) == len(found)
        for alert in found:
            if alert.code in ("disk_full", "ram_high"):
                assert alert.value is not None and 85 < alert.value <= 100


def test_many_readers_never_see_half_of_an_answer(box: tuple[Box, Path]) -> None:
    """While the agent goes on replacing the snapshot, as it does: whole, and by its name."""
    made, snapshot = box
    calm, bad = _snapshot_of("1.11.0", 40.0), _snapshot_of("1.11.0", 99.0)
    bad["apps"]["vaultwarden"] |= {"status": "unhealthy"}
    snapshot.write_text(json.dumps(calm), encoding="utf-8")
    expected = {(): 40.0, ("disk_full", "service_down"): 99.0}

    def read(turn: int) -> None:
        # Windows does not let a file be replaced while it is read, and the box is not Windows.
        if turn % 4 == 0 and os.name == "posix":
            fresh = snapshot.with_name(f"next-{turn}")
            fresh.write_text(json.dumps(bad if turn % 8 else calm), encoding="utf-8")
            os.replace(fresh, snapshot)
        state = made.client.get("/api/state").json()
        codes = tuple(a["code"] for a in state["alerts"] if a["severity"] == "critical")
        assert expected[codes] == state["hardware"]["disks"][0]["used_gb"]
        assert state["backup"]["automatic"] is True
        only_figures(made.client.get("/api/metrics").text)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(read, range(80)))


def test_the_desktop_has_words_for_every_alert_of_this_core() -> None:
    source = (DESKTOP / "AlertsPanel.tsx").read_text(encoding="utf-8")

    def keys(start: str) -> set[str]:
        block = source.split(start, 1)[1].split("}", 1)[0]
        return set(re.findall(r'^\s*"?([a-z-_]+)"?:', block, re.MULTILINE))

    assert keys("const known: Record<string, string> = {") == set(get_args(AlertCode))
    assert keys("const appNames = (t: Copy): Record<string, string> => ({") == set(
        get_args(ServiceId)
    )
    assert keys("const looks: Record<string, string> = {") == set(get_args(AlertSeverity))
    assert keys("const words: Record<string, string> = {") == set(get_args(AlertSeverity))
