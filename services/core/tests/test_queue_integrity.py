"""Only a proposal the core itself wrote may be approved, and only once."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from owner import complete_body, pair

from bastion_core.app import create_app
from bastion_core.crypto import approval_signing_message
from bastion_core.simulator import GuardrailError


class Box:
    """A live box with one paired device that signs approvals."""

    def __init__(self, db: Path, mode: str = "live") -> None:
        self.db = db
        self.app = create_app(db_path=db, mode=mode, agent_secret="queue-test-secret")
        self.client = TestClient(self.app, base_url="https://testserver")
        self.key = Ed25519PrivateKey.generate()
        raw = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.public = f"ed25519:{raw}"
        paired = pair(self.client, self.public)
        assert paired.status_code == 200
        self.device_id = paired.json()["device"]["device_id"]

    def propose(self, action: str, params: dict | None = None) -> str:
        reply = self.client.post("/api/actions/propose", json={"action": action, "params": params})
        return reply.json()["id"]

    def approve(self, proposal_id: str, action: str, params: dict | None = None, **extra):
        box = self.app.state.engine.identity.public_key
        message = approval_signing_message(proposal_id, action, params or {}, box_public_key=box)
        return self.client.post(
            f"/api/actions/{proposal_id}/approve",
            json={
                "device_public_key": self.public,
                "signature": self.key.sign(message).hex(),
                **extra,
            },
        )

    def sql(self, statement: str, *values: object) -> None:
        conn = sqlite3.connect(self.db)
        with conn:
            conn.execute(statement, values)
        conn.close()

    def stored_status(self, proposal_id: str) -> str:
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT status FROM action_queue WHERE id = ?", (proposal_id,))
        value = row.fetchone()[0]
        conn.close()
        return value


def test_a_red_action_relabelled_as_yellow_is_not_approved(tmp_path: Path) -> None:
    box = Box(tmp_path / "q.db")
    proposal = box.propose("system.factory_reset", {})
    box.sql("UPDATE action_queue SET tier = 'yellow' WHERE id = ?", proposal)

    # No biometric and no double confirmation: what a yellow action would need.
    assert box.approve(proposal, "system.factory_reset", {}).status_code == 403
    assert box.stored_status(proposal) == "pending"
    assert box.client.get("/api/state").json()["paired"] is True


@pytest.mark.parametrize(
    "statement",
    [
        'UPDATE action_queue SET params_json = \'{"app_id":"adguard"}\' WHERE id = ?',
        "UPDATE action_queue SET action = 'app.restart' WHERE id = ?",
        "UPDATE action_queue SET signature = 'f00d' WHERE id = ?",
    ],
)
def test_an_edited_pending_row_is_not_signed_over_by_an_approval(
    tmp_path: Path, statement: str
) -> None:
    box = Box(tmp_path / "q.db")
    proposal = box.propose("app.disable", {"app_id": "nextcloud"})
    box.sql(statement, proposal)
    row = box.client.get("/api/queue").json()["items"][0]
    assert row["signature_valid"] is False

    # The device signs what it is now shown: the signature alone would pass.
    shown = box.app.state.engine.store.load_proposals()[proposal]
    reply = box.approve(proposal, shown.action, shown.params)

    assert reply.status_code == 403
    assert box.stored_status(proposal) == "pending"
    assert box.client.get("/api/audit/verify").json()["valid"] is True


def test_a_finished_job_put_back_to_pending_cannot_be_run_again(tmp_path: Path) -> None:
    box = Box(tmp_path / "q.db")
    proposal = box.propose("backup.run_now", {})
    assert box.approve(proposal, "backup.run_now").status_code == 200
    box.sql("UPDATE action_queue SET status = 'pending' WHERE id = ?", proposal)

    assert box.approve(proposal, "backup.run_now").status_code == 403
    assert box.stored_status(proposal) == "pending"


def test_sandbox_approvals_survive_a_restart_without_a_fixed_secret(tmp_path: Path) -> None:
    db = tmp_path / "q.db"
    first = TestClient(create_app(db_path=db, mode="sandbox"))
    proposal = first.post(
        "/api/actions/propose", json={"action": "app.disable", "params": {"app_id": "nextcloud"}}
    ).json()["id"]

    second = TestClient(create_app(db_path=db, mode="sandbox"))

    assert second.post(f"/api/actions/{proposal}/approve", json={}).status_code == 200


@pytest.mark.parametrize("mode", ["live", "sandbox"])
def test_two_approvals_at_once_run_the_action_once(tmp_path: Path, mode: str) -> None:
    box = Box(tmp_path / "q.db", mode=mode)
    engine = box.app.state.engine
    proposal = box.propose("backup.change_target", {"target": "local"})
    message = approval_signing_message(proposal, "backup.change_target", {"target": "local"})
    signature = box.key.sign(message).hex()
    read = engine.store.load_signed_proposal

    def slow_read(proposal_id: str):
        result = read(proposal_id)
        time.sleep(0.2)  # long enough for the other request to read the same pending row
        return result

    engine.store.load_signed_proposal = slow_read
    outcomes: list[str] = []

    def approve() -> None:
        try:
            engine.approve_action(
                proposal,
                biometric_verified=True,
                double_confirmed=True,
                device_public_key=box.public,
                signature=signature,
            )
            outcomes.append("run")
        except GuardrailError:
            outcomes.append("refused")

    threads = [threading.Thread(target=approve) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(outcomes) == ["refused", "run"]


def test_a_stored_origin_does_not_replace_the_signature(tmp_path: Path) -> None:
    box = Box(tmp_path / "q.db")
    reset = box.propose("system.factory_reset", {})
    # The origin is not part of what the queue signs, so it is no evidence of anything.
    box.sql("UPDATE action_queue SET source = 'internal:wizard' WHERE id = ?", reset)

    reply = box.client.post(
        f"/api/actions/{reset}/approve", json={"biometric_verified": True, "double_confirmed": True}
    )

    assert reply.status_code == 403
    assert box.stored_status(reset) == "pending"
    assert box.client.get("/api/state").json()["paired"] is True


def test_the_wizard_still_enables_the_chosen_services(tmp_path: Path) -> None:
    box = Box(tmp_path / "q.db")

    reply = box.client.post(
        "/api/wizard/complete",
        json=complete_body(
            box.client,
            box.key,
            box.public,
            box.device_id,
            enable_apps=["nextcloud", "adguard"],
        ),
    )

    assert reply.status_code == 200
    queue = box.app.state.engine.store.list_queue()
    assert [(row["action"], row["status"]) for row in queue] == [("app.enable", "approved")] * 2


@pytest.mark.parametrize("code", [None, "", "  "])
def test_a_live_box_without_its_own_code_does_not_start(
    code: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if code is None:
        monkeypatch.delenv("BASTION_PAIRING_CODE")
    else:
        monkeypatch.setenv("BASTION_PAIRING_CODE", code)

    with pytest.raises(ValueError, match="BASTION_PAIRING_CODE"):
        create_app(mode="live", agent_secret="queue-test-secret")
    assert create_app(mode="sandbox").state.engine.mode == "sandbox"
