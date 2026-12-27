"""Live mode before, at and after the first agent snapshot; sandbox stays simulated."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import create_app

# Figures that only exist in the sandbox simulation.
SANDBOX_MARKERS = ("Kingston", "N100", "14820", "2914", "1420", "18.4", "16384")
ASK = {"message": "como esta a caixa?", "language": "pt", "prefer_ollama": False}

SNAPSHOT = {
    "hardware": {
        "profile": "BastionOS Live (x86_64 · Linux)",
        "cpu_percent": 7.5,
        "cpu_temp_c": None,
        "ram_total_mb": 8192,
        "ram_used_mb": 2048,
        "raid_status": "UNKNOWN",
        "disks": [],
    },
    "apps": {
        "nextcloud": {
            "id": "nextcloud",
            "enabled": True,
            "status": "running",
            "version": "30",
            "ram_mb": 512,
            "extra": {"files_gb": 3.25, "explorer_path": r"\\box\Files"},
        },
        "adguard": {
            "id": "adguard",
            "enabled": True,
            "status": "running",
            "version": "0.107",
            "extra": {"queries_today": 120, "blocked_today": 7, "allowed_domains": []},
        },
    },
}


def _live(tmp_path: Path) -> tuple[TestClient, Path]:
    snapshot = tmp_path / "snapshot.json"
    client = TestClient(
        create_app(
            db_path=tmp_path / "live.db",
            mode="live",
            snapshot_path=snapshot,
            agent_secret="placeholder",
        ),
        base_url="https://testserver",
    )
    return client, snapshot


def _assert_waiting(client: TestClient) -> dict:
    state = client.get("/api/state").json()
    assert state["telemetry"] == "waiting"
    hardware = state["hardware"]
    assert hardware["profile"] == "Waiting for the first agent snapshot"
    assert (hardware["ram_total_mb"], hardware["ram_used_mb"]) == (0, 0)
    assert hardware["cpu_percent"] is None and hardware["disks"] == []
    assert hardware["ollama_model"] == ""
    for app in state["apps"].values():
        assert app["ram_mb"] == 0
        assert set(app["extra"]) <= {"explorer_path", "paused_until", "allowed_domains"}
    # The box fingerprint and the timestamps differ on every run and can spell any short number.
    figures = {key: value for key, value in state.items() if key != "box_fingerprint"}
    body = re.sub(r"\d{4}-\d\d-\d\dT[\d:.+Z-]+", "", json.dumps(figures))
    for marker in SANDBOX_MARKERS:
        assert marker not in body
    return state


# --- (a) live mode before the first snapshot ---------------------------------------------------


def test_live_start_without_snapshot_is_neutral(tmp_path: Path) -> None:
    client, _ = _live(tmp_path)
    state = _assert_waiting(client)
    assert state["apps"]["nextcloud"]["extra"] == {"explorer_path": r"\\bastion.local\Ficheiros"}
    assert state["apps"]["adguard"]["extra"] == {"paused_until": None, "allowed_domains": []}

    metrics = client.get("/api/metrics").text
    assert "bastion_telemetry_waiting 1" in metrics
    assert "bastion_ram_total_mb" not in metrics and "bastion_cpu_percent" not in metrics

    reply = client.post("/api/ai/chat", json=ASK).json()["reply"]
    assert "memoria por medir" in reply
    assert "0.0/0.0" not in reply


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{not json",
        "[1, 2]",
        '"text"',
        json.dumps({"apps": SNAPSHOT["apps"]}),
        json.dumps({"hardware": {"ram_total_mb": "lots"}}),
    ],
    ids=["empty", "invalid-json", "list", "string", "no-hardware", "invalid-hardware"],
)
def test_unusable_snapshot_keeps_waiting(tmp_path: Path, content: str) -> None:
    client, snapshot = _live(tmp_path)
    snapshot.write_text(content, encoding="utf-8")
    _assert_waiting(client)


def test_readings_persisted_by_older_versions_are_hidden(tmp_path: Path) -> None:
    client, _ = _live(tmp_path)
    engine = client.app.state.engine
    engine.apps["nextcloud"].extra.update({"files_gb": 18.4, "photos_synced": 1420})
    engine.apps["adguard"].extra.update({"queries_today": 14820, "blocked_today": 2914})
    engine._persist_state()

    restarted, _ = _live(tmp_path)
    _assert_waiting(restarted)


# --- (b) transition after the first snapshot ---------------------------------------------------


def test_first_snapshot_switches_to_live_readings(tmp_path: Path) -> None:
    client, snapshot = _live(tmp_path)
    _assert_waiting(client)

    snapshot.write_text(json.dumps(SNAPSHOT), encoding="utf-8")
    state = client.get("/api/state").json()
    assert state["telemetry"] == "live"
    assert state["hardware"]["ram_total_mb"] == 8192
    assert state["hardware"]["cpu_percent"] == 7.5
    assert state["apps"]["nextcloud"]["extra"]["files_gb"] == 3.25
    assert state["apps"]["adguard"]["extra"]["blocked_today"] == 7

    metrics = client.get("/api/metrics").text
    assert "bastion_telemetry_waiting 0" in metrics
    assert "bastion_ram_total_mb 8192" in metrics
    assert "memoria em 2.0/8.0 GB" in client.post("/api/ai/chat", json=ASK).json()["reply"]


def test_snapshot_that_disappears_goes_back_to_waiting(tmp_path: Path) -> None:
    client, snapshot = _live(tmp_path)
    snapshot.write_text(json.dumps(SNAPSHOT), encoding="utf-8")
    assert client.get("/api/state").json()["telemetry"] == "live"
    snapshot.unlink()
    _assert_waiting(client)


# --- (c) sandbox mode is unchanged -------------------------------------------------------------


def test_sandbox_keeps_its_simulated_figures() -> None:
    client = TestClient(create_app())
    state = client.get("/api/state").json()
    assert state["telemetry"] == "sandbox"
    assert state["hardware"]["ram_total_mb"] == 16384
    assert state["hardware"]["disks"][0]["model"] == "Kingston NV3 500GB"
    assert state["apps"]["nextcloud"]["extra"]["files_gb"] == 18.4
    assert state["apps"]["adguard"]["extra"]["queries_today"] == 14820
    metrics = client.get("/api/metrics").text
    assert "bastion_telemetry_waiting 0" in metrics
    assert "bastion_ram_total_mb 16384" in metrics


@pytest.mark.parametrize(
    "raw",
    [b'{"hardware": "\xff\xfe"}', b"\xef\xbb\xbf{}", b"[" * 100_000],
    ids=["not-utf8", "utf8-bom", "deeply-nested"],
)
def test_undecodable_snapshot_bytes_keep_waiting(tmp_path: Path, raw: bytes) -> None:
    client, snapshot = _live(tmp_path)
    snapshot.write_bytes(raw)
    _assert_waiting(client)
