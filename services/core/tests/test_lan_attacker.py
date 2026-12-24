"""What a device on the same network can do to a live box without any credentials."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from bastion_core.ai_copilot import LLMPlanOutput
from bastion_core.app import create_app

JSON = {"content-type": "application/json"}


def live_app(db: str | Path = ":memory:"):
    return create_app(db_path=db, mode="live", agent_secret="lan-test-secret")


def client_of(app) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def test_nobody_outside_the_core_can_queue_an_auto_heal() -> None:
    app = live_app()
    client = client_of(app)

    reply = client.post(
        "/api/actions/propose", json={"action": "app.auto_heal", "params": {"app_id": "adguard"}}
    )

    # It runs without approval and is the same command as app.restart, which needs a signature.
    assert reply.status_code == 400
    assert app.state.engine.store.list_queue() == []


def test_the_model_cannot_queue_an_auto_heal(monkeypatch) -> None:
    app = live_app()
    plan = LLMPlanOutput(
        reply_pt="Vou recuperar o servico.",
        proposed_action={"action": "app.auto_heal", "params": {"app_id": "adguard"}},
    )
    monkeypatch.setattr(app.state.copilot, "_call_ollama", lambda _message: plan)

    body = client_of(app).post("/api/ai/chat", json={"message": "ajuda"}).json()

    assert body["guardrail_blocked"] is True
    assert body["proposal"] is None
    assert app.state.engine.store.list_queue() == []
    assert "app.auto_heal" not in app.state.copilot._build_system_prompt()
