"""The password vault: chosen in the setup, installed by the agent, named by the assistant."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from owner import complete_body, pair
from test_queue_integrity import Box

from bastion_core.app import create_app


def test_the_vault_can_be_chosen_in_the_setup_and_restarted_by_name() -> None:
    client = TestClient(create_app())
    pair(client, "ed25519-pub-sandbox-123456")
    state = client.post(
        "/api/wizard/complete", json={"enable_apps": ["vaultwarden"], "backup_target": "usb"}
    ).json()
    assert state["apps"]["vaultwarden"]["status"] == "running"
    assert state["apps"]["nextcloud"]["status"] == "stopped"

    body = {"message": "Reiniciar o cofre", "language": "pt", "prefer_ollama": False}
    reply = client.post("/api/ai/chat", json=body).json()
    assert reply["proposal"]["params"] == {"app_id": "vaultwarden"}
    assert "Cofre de Palavras-passe" in reply["reply"]


def test_a_live_setup_queues_the_vault_for_the_agent(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    body = complete_body(
        box.client, box.key, box.public, box.device_id, enable_apps=["vaultwarden"]
    )
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    [job] = box.client.get("/api/queue?status=approved").json()["items"]
    assert (job["action"], job["signature_valid"]) == ("app.enable", True)
    assert job["params_json"] == '{"app_id":"vaultwarden"}'
