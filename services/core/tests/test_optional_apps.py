"""The optional apps: chosen in the setup, installed by the agent, known to an updated box."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import complete_body, pair
from test_queue_integrity import Box

from bastion_core.app import create_app

optional_apps = pytest.mark.parametrize("app_id", ["uptime-kuma", "syncthing", "actual-budget"])


@optional_apps
def test_the_app_is_off_unless_it_is_chosen(app_id: str) -> None:
    client = TestClient(create_app())
    pair(client, "ed25519-pub-sandbox-123456")
    apps = client.post("/api/wizard/complete", json={"backup_target": "usb"}).json()["apps"]
    assert (apps[app_id]["enabled"], apps[app_id]["status"]) == (False, "stopped")

    for action, status in (("app.enable", "running"), ("app.disable", "stopped")):
        asked = {"action": action, "params": {"app_id": app_id}}
        proposal = client.post("/api/actions/propose", json=asked).json()
        client.post(f"/api/actions/{proposal['id']}/approve", json={})
        assert client.get("/api/state").json()["apps"][app_id]["status"] == status


@pytest.mark.parametrize(
    "message, app_id, name",
    [
        ("Reiniciar o monitor", "uptime-kuma", "Monitor de Servicos"),
        ("Restart Uptime Kuma", "uptime-kuma", "Monitor de Servicos"),
        ("Reiniciar o Syncthing", "syncthing", "Sincronizacao de Pastas"),
        ("Podes reiniciar a sincroniza\u00e7\u00e3o", "syncthing", "Sincronizacao de Pastas"),
        ("Restart the folder sync", "syncthing", "Sincronizacao de Pastas"),
        ("Reiniciar o or\u00e7amento", "actual-budget", "Orcamento Familiar"),
        ("Restart Actual Budget", "actual-budget", "Orcamento Familiar"),
        ("Reiniciar a cloud, que nao sincroniza", "nextcloud", "Os Meus Ficheiros"),
    ],
)
def test_the_assistant_knows_the_apps_by_name(message: str, app_id: str, name: str) -> None:
    app = create_app()
    app.state.engine.apps["syncthing"].enabled = True
    body = {"message": message, "language": "pt", "prefer_ollama": False}
    reply = TestClient(app).post("/api/ai/chat", json=body).json()
    proposal = reply["proposal"]
    assert (proposal["action"], proposal["params"]) == ("app.restart", {"app_id": app_id})
    assert name in reply["reply"]


@pytest.mark.parametrize(
    "message, app_id",
    [
        ("As fotos nao sincronizam, podes reiniciar?", "nextcloud"),
        ("Restart the photo sync", "nextcloud"),
        ("Reiniciar o Syncthing", "syncthing"),  # by its name there is no doubt
    ],
)
def test_the_assistant_does_not_restart_an_app_that_is_not_there(message: str, app_id: str) -> None:
    body = {"message": message, "prefer_ollama": False}
    proposal = TestClient(create_app()).post("/api/ai/chat", json=body).json()["proposal"]
    assert (proposal["action"], proposal["params"]) == ("app.restart", {"app_id": app_id})


@pytest.mark.parametrize(
    "message, action",
    [
        ("Reposi\u00e7\u00e3o de f\u00e1brica", "system.factory_reset"),
        ("Reposicao de fabrica", "system.factory_reset"),
        ("Podes desligar an\u00fancios?", "shield.pause"),
        ("Cria uma exce\u00e7\u00e3o para loja.example.com", "shield.allow_domain"),
        ("Faz uma c\u00f3pia", "backup.run_now"),
        ("Faz uma co\u0301pia", "backup.run_now"),  # as a Mac writes it
    ],
)
def test_the_assistant_reads_words_with_their_accents(message: str, action: str) -> None:
    _, _, proposed = create_app().state.copilot._deterministic_intent(message)
    assert proposed is not None and proposed["action"] == action


def test_a_site_with_an_accent_is_not_taken_for_the_one_without_it() -> None:
    body = {"message": "Permitir caf\u00e9.example.com", "prefer_ollama": False}
    proposal = TestClient(create_app()).post("/api/ai/chat", json=body).json()["proposal"]
    assert proposal["params"].get("domain") != "cafe.example.com"


@pytest.mark.parametrize("message", ["Reinicia a Nextcloud", "reinicia os ficheiros, por favor"])
def test_the_assistant_understands_an_order_too(message: str) -> None:
    body = {"message": message, "prefer_ollama": False}
    proposal = TestClient(create_app()).post("/api/ai/chat", json=body).json()["proposal"]
    assert (proposal["action"], proposal["params"]) == ("app.restart", {"app_id": "nextcloud"})


@optional_apps
def test_a_live_box_installs_and_removes_it_only_with_a_signature(
    tmp_path: Path, app_id: str
) -> None:
    app = {"app_id": app_id}
    box = Box(tmp_path / "live.db")
    body = complete_body(box.client, box.key, box.public, box.device_id, enable_apps=[app_id])
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    [job] = box.client.get("/api/queue?status=approved").json()["items"]
    assert (job["action"], job["signature_valid"]) == ("app.enable", True)
    assert json.loads(job["params_json"]) == app

    proposal = box.propose("app.disable", app)
    assert box.client.post(f"/api/actions/{proposal}/approve", json={}).status_code == 403
    assert box.approve(proposal, "app.disable", {"app_id": "vaultwarden"}).status_code == 403
    assert box.stored_status(proposal) == "pending"
    assert box.approve(proposal, "app.disable", app).json()["status"] == "approved"


@optional_apps
def test_a_box_from_before_the_app_keeps_its_state(tmp_path: Path, app_id: str) -> None:
    box = Box(tmp_path / "live.db", mode="sandbox")
    engine = box.app.state.engine
    saved = engine.store.load_kv("appliance_state")
    del saved["apps"][app_id]
    saved["apps"]["vaultwarden"]["enabled"] = True
    saved["backup"] = {"target": "usb", "snapshots_count": 4}
    engine.store.save_kv("appliance_state", saved)

    again = TestClient(create_app(db_path=box.db, mode="sandbox"))
    state = again.get("/api/state").json()

    assert state["apps"]["vaultwarden"]["enabled"] is True
    assert state["apps"][app_id]["enabled"] is False
    assert state["backup"]["snapshots_count"] == 4
