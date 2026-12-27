"""The audit check under a damaged database, parallel writers and a caller that floods it."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import create_app
from bastion_core.limits import MAX_REQUESTS
from bastion_core.models import ActionTier


def _record(client: TestClient, n: int = 1) -> None:
    for i in range(n):
        client.app.state.engine.audit.record(
            actor="test",
            action=f"action.{i}",
            tier=ActionTier.GREEN,
            status="done",
            summary_pt="p",
            summary_en="e",
        )


def _box(tmp_path: Path) -> tuple[Path, TestClient]:
    db = tmp_path / "audit.db"
    client = TestClient(create_app(db_path=db, agent_secret="test-only"))
    _record(client, 3)
    return db, client


def _sql(db: Path, statement: str) -> None:
    conn = sqlite3.connect(db)
    try:
        with conn:
            conn.execute(statement)
    finally:
        conn.close()


@pytest.mark.parametrize(
    "damage",
    [
        "DROP TABLE audit_log",
        "ALTER TABLE audit_log RENAME COLUMN actor TO who",
        "ALTER TABLE audit_log RENAME COLUMN prev_hash TO was",
    ],
    ids=["no-table", "no-column", "no-link-column"],
)
def test_a_damaged_audit_table_is_reported_not_crashed_on(tmp_path: Path, damage: str) -> None:
    db, client = _box(tmp_path)
    _sql(db, damage)
    report = client.get("/api/audit/verify")
    assert report.status_code == 200
    assert (report.json()["valid"], report.json()["broken_at"]) == (False, 1)
    assert "bastion_audit_chain_valid 0" in client.get("/api/metrics").text
    assert client.get("/api/audit").json()["chain_valid"] is False
    for fmt in ("json", "csv"):
        assert client.get(f"/api/audit/export?format={fmt}").status_code == 200


def test_a_locked_database_is_not_called_tampering(tmp_path: Path) -> None:
    _, client = _box(tmp_path)
    log = client.app.state.engine.audit

    def locked() -> list[dict[str, object]]:
        raise sqlite3.OperationalError("database is locked")

    log._read_rows = locked
    with pytest.raises(sqlite3.OperationalError):
        log.verify_persisted()


def test_checks_during_writes_never_report_a_broken_chain(tmp_path: Path) -> None:
    _, client = _box(tmp_path)
    log = client.app.state.engine.audit
    with ThreadPoolExecutor(max_workers=6) as pool:
        writers = [pool.submit(_record, client, 25) for _ in range(2)]
        reports = list(pool.map(lambda _: log.verify_persisted(), range(100)))
        for writer in writers:
            writer.result()
    assert all(r.valid for r in reports)
    assert log.verify_persisted().total_entries == 53


@pytest.mark.parametrize("path", ["/api/audit/verify", "/api/audit/export"])
def test_walking_the_whole_chain_is_limited_per_client(tmp_path: Path, path: str) -> None:
    _, client = _box(tmp_path)
    statuses = [client.get(path).status_code for _ in range(MAX_REQUESTS + 1)]
    assert statuses == [200] * MAX_REQUESTS + [429]
    assert int(client.get(path).headers["retry-after"]) >= 1
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/metrics").status_code == 200  # the monitoring keeps its view
