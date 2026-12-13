"""GET /api/audit/export: JSON and CSV downloads, formula defusing and headers."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bastion_core.app import create_app
from bastion_core.audit_export import COLUMNS
from bastion_core.models import ActionTier


def _client(db: Path | str, *actors: str) -> TestClient:
    api = create_app(db_path=db, agent_secret="test-only")
    for i, actor in enumerate(actors):
        api.state.engine.audit.record(
            actor=actor,
            action=f"action.{i}",
            tier=ActionTier.GREEN,
            status="done",
            summary_pt=f'ação "{i}", com vírgula\ne linha',
            summary_en=f"event {i}",
            details={"i": i},
        )
    return TestClient(api)


def _sql(db: Path, statement: str) -> None:
    conn = sqlite3.connect(db)
    try:
        with conn:
            conn.execute(statement)
    finally:
        conn.close()


def _csv_rows(client: TestClient) -> list[dict[str, str]]:
    response = client.get("/api/audit/export", params={"format": "csv"})
    assert response.status_code == 200
    return list(csv.DictReader(io.StringIO(response.text, newline="")))


def test_json_is_the_default_and_matches_verify(tmp_path: Path) -> None:
    client = _client(tmp_path / "audit.db", "a", "b", "c")
    response = client.get("/api/audit/export")
    body = response.json()
    verify = client.get("/api/audit/verify").json()

    assert response.headers["content-type"] == "application/json"
    assert set(body) == {"valid", "entries_checked", "head_hash", "entries"}
    assert body["valid"] is True
    assert body["entries_checked"] == 3
    assert body["head_hash"] == verify["head_hash"] == body["entries"][-1]["entry_hash"]
    assert [e["seq"] for e in body["entries"]] == [1, 2, 3]
    assert body["entries"][1]["details"] == {"i": 1}


def test_empty_chain() -> None:
    client = _client(":memory:")
    assert client.get("/api/audit/export").json() == {
        "valid": True,
        "entries_checked": 0,
        "head_hash": None,
        "entries": [],
    }
    assert _csv_rows(client) == []


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_download_headers(tmp_path: Path, fmt: str) -> None:
    response = _client(tmp_path / "audit.db", "a").get(f"/api/audit/export?format={fmt}")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-disposition"] == f'attachment; filename="bastion-audit.{fmt}"'
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("fmt", ["xml", "CSV", ""])
def test_unknown_format_is_rejected(fmt: str) -> None:
    assert _client(":memory:").get(f"/api/audit/export?format={fmt}").status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        "=CMD|'/C calc'!A0",
        '+HYPERLINK("http://example.test","x")',
        "-2+3",
        "@SUM(A1)",
        "\t=1+1",
        "\r=1+1",
    ],
)
def test_csv_defuses_formulas(tmp_path: Path, payload: str) -> None:
    (row,) = _csv_rows(_client(tmp_path / "audit.db", payload))
    assert row["actor"] == f"'{payload}"


def test_csv_quoting_survives_a_round_trip(tmp_path: Path) -> None:
    client = _client(tmp_path / "audit.db", 'x";=1+1')
    text = client.get("/api/audit/export?format=csv").text
    assert text.startswith(",".join(COLUMNS) + "\r\n")
    assert '"x"";=1+1"' in text
    (row,) = _csv_rows(client)
    assert row["actor"] == 'x";=1+1'
    assert row["summary_pt"] == 'ação "0", com vírgula\ne linha'
    assert json.loads(row["details_json"]) == {"i": 0}


def test_export_reads_the_database_and_reports_tampering(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    client = _client(db, "a", "b")
    # The process still caches the original events: the export must show what is on disk.
    _sql(db, "UPDATE audit_log SET actor = 'intruder' WHERE seq = 2")
    body = client.get("/api/audit/export").json()
    assert body["valid"] is False
    assert body["head_hash"] is None
    assert body["entries"][1]["actor"] == "intruder"


@pytest.mark.parametrize(
    "value",
    ["'not json'", "'NaN'", "'{\"a\": 1e999}'", "X'00FF'"],
)
def test_unreadable_values_are_exported_instead_of_crashing(tmp_path: Path, value: str) -> None:
    db = tmp_path / "audit.db"
    client = _client(db, "a")
    _sql(db, f"UPDATE audit_log SET details_json = {value}")  # noqa: S608
    response = client.get("/api/audit/export")
    assert response.status_code == 200
    body = json.loads(response.text)
    assert body["valid"] is False
    assert body["entries"][0]["details"] is None
    assert isinstance(body["entries"][0]["details_json"], str)
    assert client.get("/api/audit/export?format=csv").status_code == 200


def test_export_never_writes_to_the_database(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    client = _client(db, "a")
    observer = sqlite3.connect(db)
    try:
        before = observer.execute("PRAGMA data_version").fetchone()[0]
        client.get("/api/audit/export")
        client.get("/api/audit/export?format=csv")
        assert observer.execute("PRAGMA data_version").fetchone()[0] == before
    finally:
        observer.close()
