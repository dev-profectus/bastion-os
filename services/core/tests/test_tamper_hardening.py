"""A tampered or damaged database must be reported, never trusted and never fatal."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import create_app
from bastion_core.audit import AuditLog
from bastion_core.models import ActionTier
from bastion_core.store import BastionStore


def _log(db: Path) -> AuditLog:
    return AuditLog(BastionStore(db, agent_secret="test-only"))


def _record(log: AuditLog, n: int = 1) -> None:
    for i in range(n):
        log.record(
            actor="test",
            action=f"action.{i}",
            tier=ActionTier.GREEN,
            status="done",
            summary_pt="evento",
            summary_en="event",
        )


def _sql(db: Path, statement: str, *values: object) -> None:
    conn = sqlite3.connect(db)
    with conn:
        conn.execute(statement, values)
    conn.close()


def test_recording_continues_after_an_earlier_row_was_deleted(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _record(_log(db), 3)
    _sql(db, "DELETE FROM audit_log WHERE seq = 2")

    log = _log(db)
    _record(log, 2)

    report = log.verify_persisted()
    assert (report.valid, report.broken_at) == (False, 3)
    assert [e.seq for e in log.list_events()] == [5, 4, 3, 1]


@pytest.mark.parametrize(
    "column, value",
    [
        ("tier", "purple"),
        ("timestamp", "yesterday"),
        ("details_json", "{not json"),
        ("details_json", "[1, 2]"),
        ("actor", b"\xff\xfe"),
    ],
)
def test_a_damaged_row_is_reported_and_does_not_stop_the_core(
    tmp_path: Path, column: str, value: object
) -> None:
    db = tmp_path / "audit.db"
    _record(_log(db), 3)
    text = "CAST(? AS TEXT)" if isinstance(value, bytes) else "?"
    _sql(db, f"UPDATE audit_log SET {column} = {text} WHERE seq = 3", value)

    app = create_app(db_path=db, agent_secret="test-only")

    client = TestClient(app)
    assert client.get("/api/audit/verify").json() == {
        "valid": False,
        "entries_checked": 3,
        "broken_at": 3,
        "head_hash": None,
        "total_entries": 3,
    }
    assert client.get("/api/audit").json()["chain_valid"] is False
    app.state.engine.propose_action(action="system.diagnose")
    assert client.get("/api/audit/verify").json()["broken_at"] == 3
