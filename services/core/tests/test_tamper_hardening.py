"""A tampered or damaged database must be reported, never trusted and never fatal."""

from __future__ import annotations

import sqlite3
from pathlib import Path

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
