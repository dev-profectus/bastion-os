"""An agent that cannot read the host's memory sends null RAM: shown as unknown, never guessed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_live_waiting_state import ASK, SNAPSHOT, _live


def _snapshot(**ram: int | None) -> str:
    return json.dumps({**SNAPSHOT, "hardware": {**SNAPSHOT["hardware"], **ram}})


@pytest.mark.parametrize(
    "ram",
    [
        {"ram_total_mb": None, "ram_used_mb": None},
        {"ram_total_mb": 8192, "ram_used_mb": None},
        {"ram_total_mb": None, "ram_used_mb": 2048},
    ],
)
def test_unknown_ram_keeps_live_telemetry_without_guessing(tmp_path: Path, ram: dict) -> None:
    client, snapshot = _live(tmp_path)
    snapshot.write_text(_snapshot(**ram), encoding="utf-8")

    state = client.get("/api/state").json()
    assert state["telemetry"] == "live"
    assert state["hardware"]["cpu_percent"] == 7.5
    for name, value in ram.items():
        assert state["hardware"][name] == value

    metrics = client.get("/api/metrics").text
    assert "bastion_telemetry_waiting 0" in metrics
    for name, value in ram.items():
        assert (f"bastion_{name} " in metrics) is (value is not None)
    assert "None" not in metrics

    reply = client.post("/api/ai/chat", json=ASK).json()["reply"]
    assert "memoria por medir" in reply
    assert "memoria em" not in reply


def test_known_ram_is_still_reported(tmp_path: Path) -> None:
    client, snapshot = _live(tmp_path)
    snapshot.write_text(_snapshot(ram_total_mb=8192, ram_used_mb=2048), encoding="utf-8")
    metrics = client.get("/api/metrics").text
    assert "bastion_ram_used_mb 2048" in metrics and "bastion_ram_total_mb 8192" in metrics
