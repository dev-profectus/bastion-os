"""GET /api/audit/verify: persisted-chain verification and tamper detection."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bastion_core.app import create_app
from bastion_core.audit import AuditLog
from bastion_core.models import ActionTier
from bastion_core.store import BastionStore


def _record(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.record(
            actor="test",
            action=f"action.{i}",
            tier=ActionTier.GREEN,
            status="done",
            summary_pt=f"ação {i}",
            summary_en=f"event {i}",
            details={"i": i, "nested": {"b": 2, "a": [1.5, None, True]}},
        )


def _app_with_events(db: Path, n: int = 5) -> tuple[FastAPI, TestClient]:
    api = create_app(db_path=db, agent_secret="test-only")
    _record(api.state.engine.audit, n)
    return api, TestClient(api)


def _sql(db: Path, statement: str, params: tuple[object, ...] = ()) -> None:
    conn = sqlite3.connect(db)
    try:
        with conn:
            conn.execute(statement, params)
    finally:
        conn.close()


def _verify(client: TestClient) -> dict[str, object]:
    response = client.get("/api/audit/verify")
    assert response.status_code == 200
    return response.json()


def test_empty_chain_is_valid_without_head(tmp_path: Path) -> None:
    _, client = _app_with_events(tmp_path / "audit.db", 0)
    assert _verify(client) == {
        "valid": True,
        "entries_checked": 0,
        "broken_at": None,
        "head_hash": None,
        "total_entries": 0,
    }


def test_intact_chain_reports_head_hash(tmp_path: Path) -> None:
    api, client = _app_with_events(tmp_path / "audit.db")
    assert _verify(client) == {
        "valid": True,
        "entries_checked": 5,
        "broken_at": None,
        "head_hash": api.state.engine.audit.list_events(limit=1)[0].entry_hash,
        "total_entries": 5,
    }


def test_in_memory_database_is_verified_too() -> None:
    api = create_app(agent_secret="test-only")
    _record(api.state.engine.audit, 3)
    body = _verify(TestClient(api))
    assert body["valid"] is True
    assert body["entries_checked"] == 3


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("actor", "intruder"),
        ("summary_en", "nothing happened"),
        ("timestamp", "2000-01-01T00:00:00+00:00"),
        ("details_json", '{"i":999}'),
        ("details_json", "not json"),
        ("details_json", b"\x00\xff"),
        ("tier", "PURPLE"),
        ("actor", b"blob"),
        ("prev_hash", "f" * 64),
        ("entry_hash", "f" * 64),
    ],
)
def test_single_row_tampering_is_located(tmp_path: Path, column: str, value: object) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    assert _verify(client)["valid"] is True

    # The running process still caches the original events: only a disk read can catch this.
    _sql(db, f"UPDATE audit_log SET {column} = ? WHERE seq = 3", (value,))  # noqa: S608

    assert _verify(client) == {
        "valid": False,
        "entries_checked": 3,
        "broken_at": 3,
        "head_hash": None,
        "total_entries": 5,
    }


def test_invalid_utf8_is_reported_instead_of_crashing(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    _sql(db, "UPDATE audit_log SET actor = CAST(X'FFFE' AS TEXT) WHERE seq = 2")
    assert _verify(client)["broken_at"] == 2


@pytest.mark.parametrize(("deleted", "broken_at"), [(1, 2), (3, 4)])
def test_deleted_row_breaks_the_link_of_the_next(
    tmp_path: Path, deleted: int, broken_at: int
) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    _sql(db, "DELETE FROM audit_log WHERE seq = ?", (deleted,))
    body = _verify(client)
    assert body["valid"] is False
    assert body["broken_at"] == broken_at


@pytest.mark.parametrize(("first_removed", "broken_at"), [(5, 5), (3, 3), (1, 1)])
def test_a_running_core_sees_its_newest_entries_removed(
    tmp_path: Path, first_removed: int, broken_at: int
) -> None:
    db = tmp_path / "audit.db"
    api, client = _app_with_events(db)
    _sql(db, "DELETE FROM audit_log WHERE seq >= ?", (first_removed,))
    after = _verify(client)
    assert (after["valid"], after["broken_at"]) == (False, broken_at)
    assert client.get("/api/audit").json()["chain_valid"] is False
    # Recording more does not paper over the hole.
    _record(api.state.engine.audit, 1)
    assert _verify(client)["valid"] is False


def test_a_tail_rewritten_into_a_consistent_chain_is_seen(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    _sql(db, "DELETE FROM audit_log WHERE seq = 5")
    other = AuditLog(store=BastionStore(db_path=db))  # continues the chain from entry 4
    _record(other, 1)
    after = _verify(client)
    assert (after["valid"], after["broken_at"]) == (False, 5)


def test_what_was_removed_before_the_start_only_shows_in_head_and_count(tmp_path: Path) -> None:
    """A hash chain cannot prove that newer entries never existed: pin that limit down."""
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    before = _verify(client)
    _sql(db, "DELETE FROM audit_log WHERE seq = 5")
    client = TestClient(create_app(db_path=db, agent_secret="test-only"))
    after = _verify(client)
    assert after["valid"] is True
    assert after["entries_checked"] == 4
    assert after["head_hash"] != before["head_hash"]


def test_verification_never_writes_to_the_database(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    api, client = _app_with_events(db)
    writer = api.state.engine.store._conn
    changes = writer.total_changes
    data_version = "PRAGMA data_version"
    observer = sqlite3.connect(db)
    try:
        before = observer.execute(data_version).fetchone()[0]
        assert _verify(client)["valid"] is True
        assert observer.execute(data_version).fetchone()[0] == before
    finally:
        observer.close()
    assert writer.total_changes == changes


def test_verification_does_not_block_on_an_open_write_transaction(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    writer = sqlite3.connect(db, isolation_level=None)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE audit_log SET actor = 'uncommitted' WHERE seq = 1")
        body = _verify(client)
        writer.execute("ROLLBACK")
    finally:
        writer.close()
    assert body["valid"] is True
    assert body["entries_checked"] == 5


def test_read_only_connection_handles_paths_with_spaces(tmp_path: Path) -> None:
    db = tmp_path / "bastion data # 1" / "audit.db"
    _record(AuditLog(BastionStore(db, agent_secret="test-only")), 2)
    report = AuditLog(BastionStore(db, agent_secret="test-only")).verify_persisted()
    assert report.valid is True
    assert report.entries_checked == 2


def test_audit_list_and_verify_endpoints_agree_after_sqlite_tampering(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)

    audit_before = client.get("/api/audit")
    assert audit_before.status_code == 200
    assert audit_before.json()["chain_valid"] is True
    assert _verify(client)["valid"] is True

    # Tamper directly in SQLite while the app holds intact events in memory.
    _sql(db, "UPDATE audit_log SET summary_en = 'rewritten' WHERE seq = 2")

    audit_after = client.get("/api/audit")
    assert audit_after.status_code == 200
    verify_after = _verify(client)
    assert verify_after["valid"] is False
    assert verify_after["broken_at"] == 2
    assert audit_after.json()["chain_valid"] is False
    assert audit_after.json()["chain_valid"] == verify_after["valid"]


def test_total_counts_entries_past_the_first_broken_one(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _, client = _app_with_events(db)
    _sql(db, "UPDATE audit_log SET actor = 'x' WHERE seq = 2")
    after = _verify(client)
    assert (after["broken_at"], after["entries_checked"], after["total_entries"]) == (2, 2, 5)
