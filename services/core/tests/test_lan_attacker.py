"""What a device on the same network can do to a live box without any credentials."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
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


def nested(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


UNSAFE_PARAMS = {
    "lone surrogate": '{"app_id":"\\ud800"}',
    "nested": nested(200),
    "not a number": '{"minutes":NaN}',
    "list": '{"app_id":["nextcloud"]}',
    "too long": json.dumps({"app_id": "a" * 2000}),
}
READS = ("/api/state", "/api/queue", "/api/audit", "/api/audit/export", "/api/metrics")


@pytest.mark.parametrize("params", UNSAFE_PARAMS.values(), ids=UNSAFE_PARAMS.keys())
def test_params_no_reply_could_carry_are_refused_and_not_stored(params: str) -> None:
    app = live_app()
    client = client_of(app)

    reply = client.post(
        "/api/actions/propose",
        content=f'{{"action":"app.restart","params":{params}}}',
        headers=JSON,
    )

    assert reply.status_code == 400
    assert app.state.engine.store.list_queue() == []
    assert [client.get(path).status_code for path in READS] == [200] * len(READS)


@pytest.mark.parametrize("params", ['{"app_id":"\\ud800"}', nested(200)], ids=["text", "nested"])
def test_a_box_already_poisoned_answers_again(params: str, tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    engine = live_app(db).state.engine
    good = engine.propose_action(action="app.restart", params={"app_id": "nextcloud"})
    bad = engine.propose_action(action="app.update", params={"app_id": "nextcloud"})
    details = f'{{"proposal_id":"{bad.id}","params":{params}}}'
    # As version 1.6.0 stored it: proposal and audit entry, the latter with a valid hash.
    engine.store._conn.execute(
        "UPDATE action_queue SET params_json = ? WHERE id = ?", (params, bad.id)
    )
    engine.audit.record(
        actor="user",
        action="app.update",
        tier=bad.tier,
        status="pending_approval",
        summary_pt="x",
        summary_en="x",
        details=json.loads(details),
    )
    engine.store._conn.close()

    client = client_of(live_app(db))

    assert [client.get(path).status_code for path in READS] == [200] * len(READS)
    assert [p["id"] for p in client.get("/api/state").json()["pending_actions"]] == [good.id]
    assert client.get("/api/audit").json()["chain_valid"] is True
    assert client.get("/api/audit/export").json()["entries_checked"] == 3
