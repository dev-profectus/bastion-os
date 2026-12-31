"""The service monitor: chosen in the setup, installed by the agent, known to an updated box."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import complete_body, pair
from test_queue_integrity import Box

from bastion_core.app import create_app

MONITOR = {"app_id": "uptime-kuma"}


def test_the_monitor_is_off_unless_it_is_chosen() -> None:
    client = TestClient(create_app())
    pair(client, "ed25519-pub-sandbox-123456")
    apps = client.post("/api/wizard/complete", json={"backup_target": "usb"}).json()["apps"]
    assert (apps["uptime-kuma"]["enabled"], apps["uptime-kuma"]["status"]) == (False, "stopped")

    for action, status in (("app.enable", "running"), ("app.disable", "stopped")):
        asked = {"action": action, "params": MONITOR}
        proposal = client.post("/api/actions/propose", json=asked).json()
        client.post(f"/api/actions/{proposal['id']}/approve", json={})
        assert client.get("/api/state").json()["apps"]["uptime-kuma"]["status"] == status


@pytest.mark.parametrize("message", ["Reiniciar o monitor", "Restart Uptime Kuma"])
def test_the_assistant_knows_the_monitor_by_name(message: str) -> None:
    body = {"message": message, "language": "pt", "prefer_ollama": False}
    reply = TestClient(create_app()).post("/api/ai/chat", json=body).json()
    assert (reply["proposal"]["action"], reply["proposal"]["params"]) == ("app.restart", MONITOR)
    assert "Monitor de Servicos" in reply["reply"]


def test_a_live_box_installs_and_removes_it_only_with_a_signature(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    body = complete_body(
        box.client, box.key, box.public, box.device_id, enable_apps=["uptime-kuma"]
    )
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    [job] = box.client.get("/api/queue?status=approved").json()["items"]
    assert (job["action"], job["signature_valid"]) == ("app.enable", True)
    assert json.loads(job["params_json"]) == MONITOR

    proposal = box.propose("app.disable", MONITOR)
    assert box.client.post(f"/api/actions/{proposal}/approve", json={}).status_code == 403
    assert box.approve(proposal, "app.disable", {"app_id": "vaultwarden"}).status_code == 403
    assert box.stored_status(proposal) == "pending"
    assert box.approve(proposal, "app.disable", MONITOR).json()["status"] == "approved"


def test_a_box_from_before_the_monitor_keeps_its_state(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db", mode="sandbox")
    engine = box.app.state.engine
    saved = engine.store.load_kv("appliance_state")
    del saved["apps"]["uptime-kuma"]
    saved["apps"]["vaultwarden"]["enabled"] = True
    saved["backup"] = {"target": "usb", "snapshots_count": 4}
    engine.store.save_kv("appliance_state", saved)

    again = TestClient(create_app(db_path=box.db, mode="sandbox"))
    state = again.get("/api/state").json()

    assert state["apps"]["vaultwarden"]["enabled"] is True
    assert state["apps"]["uptime-kuma"]["enabled"] is False
    assert state["backup"]["snapshots_count"] == 4
