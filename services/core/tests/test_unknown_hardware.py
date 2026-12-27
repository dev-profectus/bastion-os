"""Live mode must never present unmeasured hardware as healthy."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from bastion_core.app import create_app

ASK = {"message": "como esta a caixa?", "language": "pt", "prefer_ollama": False}


def live(tmp_path: Path, hardware: dict | None = None) -> TestClient:
    snapshot = tmp_path / "snapshot.json"
    if hardware is not None:
        snapshot.write_text(json.dumps({"hardware": hardware}), encoding="utf-8")
    return TestClient(
        create_app(
            db_path=tmp_path / "live.db",
            mode="live",
            snapshot_path=snapshot,
            agent_secret="placeholder",
        ),
        base_url="https://testserver",
    )


def test_without_a_snapshot_there_are_no_sandbox_disks(tmp_path: Path) -> None:
    hardware = live(tmp_path).get("/api/state").json()["hardware"]
    assert hardware["disks"] == []
    assert hardware["raid_status"] == "UNKNOWN"
    assert hardware["cpu_percent"] is None
    assert hardware["cpu_temp_c"] is None


def test_unknown_values_from_the_agent_are_kept(tmp_path: Path) -> None:
    client = live(
        tmp_path,
        {
            "profile": "Live test box",
            "cpu_percent": None,
            "cpu_temp_c": None,
            "ram_total_mb": 8192,
            "ram_used_mb": 1024,
            "raid_status": "UNKNOWN",
            "disks": [
                {
                    "slot": "System",
                    "model": "Local Storage",
                    "size_gb": 100,
                    "used_gb": 10,
                    "temp_c": None,
                    "smart_status": "UNKNOWN",
                }
            ],
        },
    )
    hardware = client.get("/api/state").json()["hardware"]
    assert hardware["profile"] == "Live test box"
    assert hardware["disks"][0]["smart_status"] == "UNKNOWN"
    assert hardware["disks"][0]["temp_c"] is None

    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    assert "bastion_cpu_percent" not in metrics.text

    reply = client.post("/api/ai/chat", json=ASK).json()["reply"]
    assert "saudavel" not in reply
    assert "saude dos discos por medir" in reply


def test_sandbox_still_reports_its_simulated_health() -> None:
    client = TestClient(create_app())
    hardware = client.get("/api/state").json()["hardware"]
    assert hardware["raid_status"] == "HEALTHY (RAID-1)"
    assert [d["smart_status"] for d in hardware["disks"]] == ["PASSED", "PASSED"]
    assert "bastion_cpu_percent " in client.get("/api/metrics").text
