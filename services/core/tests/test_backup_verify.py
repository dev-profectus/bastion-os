"""Checking the backups: who may start it, what is audited and what the owner is told."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import pair
from test_queue_integrity import Box

from bastion_core.app import create_app


def _agent_answers(
    box: Box,
    proposal_id: str,
    status: str,
    message: str,
    *,
    at: str | None = None,
    signature: str | None = None,
) -> None:
    """What bastion-agent leaves in the queue when a job ends."""
    signature = signature or box.app.state.engine.store.sign_action(
        proposal_id=proposal_id, action="backup.verify", tier="yellow", params={}, status=status
    )
    box.sql(
        "UPDATE action_queue SET status=?, signature=?, resolved_at=?, result_message=? WHERE id=?",
        status,
        signature,
        at or datetime.now(UTC).isoformat(),
        message,
        proposal_id,
    )


def _queued(box: Box) -> str:
    proposal_id = box.propose("backup.verify", {})
    assert box.approve(proposal_id, "backup.verify").json()["status"] == "approved"
    return proposal_id


def _results(client: TestClient) -> list[dict]:
    events = client.get("/api/audit").json()["events"]
    return [e for e in events if e["action"] == "backup.verify" and "outcome" in e["details"]]


def _backup(client: TestClient) -> dict:
    return client.get("/api/state").json()["backup"]


def test_a_live_box_only_checks_with_a_device_signature(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    proposal_id = box.propose("backup.verify", {})

    assert box.client.post(f"/api/actions/{proposal_id}/approve", json={}).status_code == 403
    assert box.approve(proposal_id, "backup.run_now").status_code == 403  # signed another action
    assert box.stored_status(proposal_id) == "pending"
    assert _backup(box.client)["verify_running"] is False

    assert box.approve(proposal_id, "backup.verify").json()["status"] == "approved"
    backup = _backup(box.client)
    assert (backup["verify_running"], backup["last_verify_status"]) == (True, "never")


@pytest.mark.parametrize(
    "status, message, shown, outcome",
    [
        ("executed", "ok: no problem found", "ok", "ok"),
        ("failed", "damaged: problems were found", "damaged", "damaged"),
        ("failed", "timeout: stopped", "error", "timeout"),
        ("failed", "unavailable: no backup", "error", "unavailable"),
        ("failed", "Interrupted: bastion-agent restarted", "error", "error"),
        # Only the status is signed, so the text alone never makes a failure look good.
        ("failed", "ok: no problem found", "error", "error"),
        ("failed", None, "error", "error"),
    ],
)
def test_the_result_of_the_agent_is_audited_once_and_shown(
    tmp_path: Path, status: str, message: str, shown: str, outcome: str
) -> None:
    box = Box(tmp_path / "live.db")
    proposal_id = _queued(box)
    at = "2026-12-27T10:00:00+00:00"
    _agent_answers(box, proposal_id, status, message, at=at)

    # The desktop may ask for the log before it asks for the state.
    [event] = _results(box.client)
    assert (event["actor"], event["status"]) == ("bastion-agent", status)
    assert event["details"] == {"proposal_id": proposal_id, "outcome": outcome, "finished_at": at}
    backup = _backup(box.client)
    assert backup["last_verify_status"] == shown
    assert datetime.fromisoformat(backup["last_verified_at"]) == datetime.fromisoformat(at)
    assert backup["verify_running"] is False

    # Neither more questions nor a restart of the core write it again.
    _backup(box.client)
    again = TestClient(
        create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret"),
        base_url="https://testserver",
    )
    assert _backup(again)["last_verify_status"] == shown
    assert len(_results(again)) == 1
    assert again.get("/api/audit").json()["chain_valid"] is True


def test_a_result_that_the_agent_did_not_sign_is_ignored(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    _agent_answers(box, _queued(box), "executed", "ok: forged", signature="0" * 64)

    assert _backup(box.client)["last_verify_status"] == "never"
    assert _results(box.client) == []


@pytest.mark.parametrize("finished_at", ['"never"', "null", "[]", '"2026-12-27T10:00:00"'])
def test_an_edited_audit_entry_does_not_stop_the_core(tmp_path: Path, finished_at: str) -> None:
    box = Box(tmp_path / "live.db")
    for _ in range(2):
        _agent_answers(box, _queued(box), "executed", "ok: x")
        _backup(box.client)
    edited = f'{{"finished_at":{finished_at},"outcome":"ok","proposal_id":"x"}}'
    box.sql(
        "UPDATE audit_log SET details_json = ? WHERE seq = "
        "(SELECT min(seq) FROM audit_log WHERE details_json LIKE '%outcome%')",
        edited,
    )

    again = TestClient(
        create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret"),
        base_url="https://testserver",
    )

    assert _backup(again)["last_verify_status"] == "ok"
    assert again.get("/api/audit").json()["chain_valid"] is False


def test_the_newest_check_is_the_one_shown(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    first, second = _queued(box), _queued(box)
    # A date without a time zone, which nothing signs, must not break the state either.
    _agent_answers(box, second, "failed", "damaged: x", at="2026-12-27T12:00:00")
    _agent_answers(box, first, "executed", "ok: x", at="2026-12-27T11:00:00+00:00")

    assert _backup(box.client)["last_verify_status"] == "damaged"
    assert len(_results(box.client)) == 2


def test_a_check_made_with_a_wrong_clock_does_not_hide_the_ones_after_it(tmp_path: Path) -> None:
    box = Box(tmp_path / "live.db")
    _agent_answers(box, _queued(box), "executed", "ok: x", at="2099-01-01T00:00:00+00:00")
    assert _backup(box.client)["last_verify_status"] == "ok"

    _agent_answers(box, _queued(box), "failed", "damaged: x")

    assert _backup(box.client)["last_verify_status"] == "damaged"
    again = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    assert _backup(TestClient(again, base_url="https://testserver"))["last_verify_status"] == (
        "damaged"
    )


def test_two_requests_at_once_do_not_forget_a_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Box(tmp_path / "live.db")
    engine = box.app.state.engine
    engine.snapshot_path = tmp_path / "snapshot.json"
    engine.snapshot_path.write_text('{"backup": {"snapshots_count": 3}}', encoding="utf-8")
    _agent_answers(box, _queued(box), "failed", "damaged: x")
    read, answered = threading.Event(), threading.Event()
    overlay, sync = engine._overlay_live_snapshot, engine.sync_results
    other = threading.Thread(target=engine.get_state)

    def reading() -> bool:
        received = overlay()
        if threading.current_thread() is other:
            read.set()
            answered.wait(10)
        return received

    def syncing() -> None:
        sync()
        if threading.current_thread() is not other:
            other.start()
            read.wait(0.5)  # it only gets that far without the lock

    monkeypatch.setattr(engine, "_overlay_live_snapshot", reading)
    monkeypatch.setattr(engine, "sync_results", syncing)
    shown = engine.get_state().backup.last_verify_status
    answered.set()
    other.join(10)

    assert shown == "damaged"


def _sandbox() -> TestClient:
    client = TestClient(create_app())
    pair(client, "ed25519-pub-sandbox-123456")
    client.post("/api/wizard/complete", json={"backup_target": "usb"})
    return client


def _do(client: TestClient, action: str):
    proposal = client.post("/api/actions/propose", json={"action": action}).json()
    assert proposal["status"] == "pending"
    return client.post(f"/api/actions/{proposal['id']}/approve", json={})


def test_the_sandbox_simulates_a_good_and_a_damaged_backup() -> None:
    client = _sandbox()
    assert _do(client, "backup.verify").status_code == 403  # nothing to check yet
    assert _backup(client)["last_verify_status"] == "never"
    _do(client, "backup.run_now")

    assert _do(client, "backup.verify").json()["status"] == "executed"
    backup = _backup(client)
    assert backup["last_verify_status"] == "ok"
    assert datetime.now(UTC) - datetime.fromisoformat(backup["last_verified_at"]) < timedelta(
        minutes=1
    )

    client.post("/api/sandbox/fault", json={"fault": "damage_backup"})
    assert _do(client, "backup.verify").json()["status"] == "failed"
    assert _backup(client)["last_verify_status"] == "damaged"
    assert [e["details"]["outcome"] for e in _results(client)] == ["damaged", "ok"]

    client.post("/api/sandbox/fault", json={"fault": "toggle_usb"})
    assert _do(client, "backup.verify").status_code == 403  # the drive is out
    assert len(_results(client)) == 2


def test_resetting_the_sandbox_forgets_the_checks() -> None:
    client = _sandbox()
    _do(client, "backup.run_now")
    _do(client, "backup.verify")
    proposal = client.post("/api/actions/propose", json={"action": "system.factory_reset"}).json()
    client.post(
        f"/api/actions/{proposal['id']}/approve",
        json={"biometric_verified": True, "double_confirmed": True},
    )
    assert _backup(client)["last_verify_status"] == "never"

    client.post("/api/sandbox/reset")
    assert _backup(client)["last_verify_status"] == "never"
    assert _results(client) == []


@pytest.mark.parametrize(
    "message, action",
    [
        ("Verifica se as copias estao boas", "backup.verify"),
        ("Check that my backups are good", "backup.verify"),
        ("Faz uma copia de seguranca agora", "backup.run_now"),
        ("Liga as cópias automáticas", "backup.schedule"),
        ("Restaurar ultima copia", "backup.restore"),
    ],
)
def test_the_assistant_tells_checking_from_copying(message: str, action: str) -> None:
    body = {"message": message, "language": "pt", "prefer_ollama": False}
    reply = _sandbox().post("/api/ai/chat", json=body).json()
    assert (reply["proposal"]["action"], reply["proposal"]["status"]) == (action, "pending")


@pytest.mark.parametrize(
    "message, enabled",
    [
        ("Liga as cópias automáticas no disco USB", True),
        ("Quero cópias automáticas todas as noites", True),
        ("Não te esqueças de ligar as cópias automáticas", True),
        ("Muda o disco para as copias automaticas e ativa-as", True),
        ("Turn my automatic backups on", True),
        ("make a backup every night please", True),
        ("don't forget to enable the automatic backups", True),
        ("Desliga as cópias automáticas", False),
        ("Quero desligar as copias automaticas", False),
        ("Para com as cópias automáticas", False),
        ("Para as copias automaticas", False),
        ("Não quero cópias automáticas", False),
        ("Cancela as cópias automáticas", False),
        ("Deixa de fazer copias todas as noites", False),
        ("Pausa as copias automaticas", False),
        ("Turn my automatic backups off", False),
        ("Disable the automatic backups", False),
        ("Cancel automatic backups", False),
        ("I don’t want automatic backups", False),
        ("Do not make automatic backups", False),
        ("No more automatic backups", False),
        # Neither, or both: it asks, and proposes nothing.
        ("As cópias automáticas estão ligadas?", None),
        ("My automatic backups are not working", None),
        ("Não desligues as cópias automáticas", None),
        ("Don't stop the automatic backups", None),
        ("Liga ou desliga as copias automaticas", None),
    ],
)
def test_the_assistant_never_proposes_the_opposite(message: str, enabled: bool | None) -> None:
    body = {"message": message, "language": "en", "prefer_ollama": False}
    reply = _sandbox().post("/api/ai/chat", json=body).json()
    if enabled is None:
        assert reply["proposal"] is None
        assert "on or off" in reply["reply"]
        return
    assert reply["proposal"]["action"] == "backup.schedule"
    assert reply["proposal"]["params"] == {"enabled": enabled}
    assert ("backups on." if enabled else "backups off.") in reply["reply"]
