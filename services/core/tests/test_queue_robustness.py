"""The action queue is shared with bastion-agent: its rows must never break the core API."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from owner import new_key, pair, reject_body

from bastion_core.app import create_app
from bastion_core.models import ActionProposal, ActionStatus

SECRET = "placeholder-secret"


def _client(tmp_path: Path) -> tuple[TestClient, Path]:
    db = tmp_path / "core.db"
    app = create_app(
        db_path=db, mode="live", snapshot_path=tmp_path / "snap.json", agent_secret=SECRET
    )
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False), db


def _queue_job(client: TestClient, status: str = "approved") -> str:
    proposal = client.post(
        "/api/actions/propose", json={"action": "app.restart", "params": {"app_id": "nextcloud"}}
    ).json()
    store = client.app.state.engine.store
    store.upsert_action(ActionProposal.model_validate({**proposal, "status": ActionStatus(status)}))
    return proposal["id"]


def _set(db: Path, job_id: str, **columns: str) -> None:
    conn = sqlite3.connect(db)
    try:
        for column, value in columns.items():
            conn.execute(f"UPDATE action_queue SET {column} = ? WHERE id = ?", (value, job_id))
        conn.commit()
    finally:
        conn.close()


def test_state_survives_a_job_the_agent_is_running(tmp_path: Path) -> None:
    client, db = _client(tmp_path)
    job = _queue_job(client)
    _set(db, job, status="running")

    state = client.get("/api/state")
    assert state.status_code == 200
    assert all(p["id"] != job for p in state.json()["pending_actions"])
    queue = client.get("/api/queue", params={"status": "running"}).json()
    assert [item["id"] for item in queue["items"]] == [job]
    assert client.get("/api/metrics").status_code == 200


def test_running_job_cannot_be_approved_or_rejected_again(tmp_path: Path) -> None:
    client, db = _client(tmp_path)
    job = _queue_job(client)
    _set(db, job, status="running")
    client.get("/api/state")
    assert client.post(f"/api/actions/{job}/reject").status_code == 400
    approve = client.post(f"/api/actions/{job}/approve", json={"biometric_verified": True})
    assert approve.status_code == 403


def test_running_status_is_part_of_the_model() -> None:
    assert ActionStatus("running") is ActionStatus.RUNNING


def test_corrupt_queue_rows_do_not_take_the_api_down(tmp_path: Path) -> None:
    client, db = _client(tmp_path)
    key, public = new_key()
    assert pair(client, public).status_code == 200
    bad_json, bad_status = _queue_job(client), _queue_job(client)
    ok = _queue_job(client, status="pending")
    _set(db, bad_json, params_json="{bad")
    _set(db, bad_status, status="exploded")

    assert client.get("/api/state").status_code == 200
    queue = client.get("/api/queue")
    assert queue.status_code == 200
    flags = {item["id"]: item["signature_valid"] for item in queue.json()["items"]}
    assert flags == {bad_json: False, bad_status: False, ok: True}
    assert client.post(f"/api/actions/{bad_json}/reject").status_code == 404
    signed = reject_body(client, key, public, ok)
    assert client.post(f"/api/actions/{ok}/reject", json=signed).status_code == 200


def test_non_object_params_fail_signature_verification(tmp_path: Path) -> None:
    client, db = _client(tmp_path)
    job = _queue_job(client)
    _set(db, job, params_json="[1, 2]")
    items = client.get("/api/queue").json()["items"]
    assert items[0]["signature_valid"] is False
    assert client.get("/api/state").status_code == 200
