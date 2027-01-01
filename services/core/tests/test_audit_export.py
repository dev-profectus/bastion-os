"""GET /api/audit/export: JSON and CSV downloads, formula defusing and headers."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import export_params, new_key
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.audit_export import COLUMNS, FORMULA_PREFIXES
from bastion_core.crypto import audit_export_signing_message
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
    *rows, check = csv.DictReader(io.StringIO(response.text, newline=""))
    assert (check["seq"], check["action"]) == ("", "integrity.sha256")
    return rows


def test_json_is_the_default_and_matches_verify(tmp_path: Path) -> None:
    client = _client(tmp_path / "audit.db", "a", "b", "c")
    response = client.get("/api/audit/export")
    body = response.json()
    verify = client.get("/api/audit/verify").json()

    assert response.headers["content-type"] == "application/json"
    assert set(body) == {"valid", "entries_checked", "head_hash", "integrity", "entries"}
    assert body["valid"] is True
    assert body["entries_checked"] == 3
    assert body["head_hash"] == verify["head_hash"] == body["entries"][-1]["entry_hash"]
    assert [e["seq"] for e in body["entries"]] == [1, 2, 3]
    assert body["entries"][1]["details"] == {"i": 1}


def test_empty_chain() -> None:
    client = _client(":memory:")
    body = client.get("/api/audit/export").json()
    assert body.pop("integrity")["valid"] is True
    assert body == {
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
        "＝1+1",
        "  =1+1",
    ],
)
def test_csv_defuses_formulas(tmp_path: Path, payload: str) -> None:
    (row,) = _csv_rows(_client(tmp_path / "audit.db", payload))
    # Also where the file is cut at tabs, and then nothing protects what comes after one.
    assert row["actor"] == "'" + payload.replace("\t=", "\t'=")


def test_csv_quoting_survives_a_round_trip(tmp_path: Path) -> None:
    client = _client(tmp_path / "audit.db", 'x"; y')
    text = client.get("/api/audit/export?format=csv").text
    assert text.startswith(",".join(COLUMNS) + "\r\n")
    assert '"x""; y"' in text
    (row,) = _csv_rows(client)
    assert row["actor"] == 'x"; y'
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


NASTY = ["=1+1", "+1", "-1", "@A1", "\t=1", "\r=1", "\n=1", "＝1"]
SEPARATORS = (";", "\t", "\r", "\n", "\r\n")
NASTY += [f"x{sep}{gap}=1+1;" for sep in SEPARATORS for gap in ("", " ", '"', "\t")]


def test_no_cell_is_a_formula_wherever_the_file_is_opened(tmp_path: Path) -> None:
    """Anyone on the network can have text of theirs in the log: the parameters of a request."""
    client = _client(tmp_path / "audit.db", *NASTY)
    for text in NASTY:
        client.app.state.engine.propose_action(action="app.restart", params={"app_id": text})
        # A name that is not in the catalogue is written as it came.
        assert client.post("/api/actions/propose", json={"action": text}).status_code == 400
    text = client.get("/api/audit/export?format=csv").text
    for separator in (",", ";", "\t"):  # the second one where a comma is for decimals
        cells = [
            cell
            for row in csv.reader(io.StringIO(text, newline=""), delimiter=separator)
            for cell in row
        ]
        assert len(cells) > 2 * len(NASTY)
        signs = tuple(sign for sign in FORMULA_PREFIXES if sign.strip())
        assert [c for c in cells if c.lstrip(" \t\r\n\"").startswith(signs)] == []


def test_the_check_of_the_chain_goes_with_the_file(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    client = _client(db, "a", "b", "c")

    def checks() -> tuple[dict, dict]:
        text = client.get("/api/audit/export?format=csv").text
        *_, last = csv.DictReader(io.StringIO(text, newline=""))
        return client.get("/api/audit/export").json()["integrity"], last

    said, last = checks()
    verify = client.get("/api/audit/verify").json()
    assert said == {"algorithm": "SHA-256", **verify}
    assert (said["valid"], said["entries_checked"], said["total_entries"]) == (True, 3, 3)
    assert json.loads(last["details_json"]) == said
    assert (last["status"], last["entry_hash"]) == ("valid", verify["head_hash"])

    _sql(db, "UPDATE audit_log SET actor = 'intruder' WHERE seq = 2")
    said, last = checks()
    assert (said["valid"], said["broken_at"], said["total_entries"]) == (False, 2, 3)
    assert (last["status"], last["entry_hash"]) == ("broken", "")
    assert json.loads(last["details_json"]) == said


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_a_real_box_gives_it_to_a_paired_computer_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    box = Box(tmp_path / "live.db")
    client, nonce = box.client, "0123456789abcdef" * 2
    good = export_params(client, box.key, box.public, fmt, nonce)
    other = "csv" if fmt == "json" else "json"

    def ask(params: dict, header: str = nonce):
        return client.get("/api/audit/export", params=params, headers={"X-Bastion-Nonce": header})

    reply = ask(good)
    assert (reply.status_code, "wizard.pair" in reply.text) == (200, True)
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-content-type-options"] == "nosniff"

    def walked() -> None:
        raise AssertionError("the chain was read before asking who wants it")

    monkeypatch.setattr(client.app.state.engine.audit, "export_persisted", walked)
    refused = [
        ask({"format": fmt}),
        ask({**good, "signature": "00" * 64}),
        ask({**good, "format": other}),
        ask(good, ""),
        ask(good, "f" * 32),
        ask(export_params(client, *new_key(), fmt, nonce)),
    ]
    assert [r.status_code for r in refused] == [403] * len(refused)
    assert not any("wizard.pair" in r.text for r in refused)


def test_the_desktop_signs_the_same_words() -> None:
    vectors = Path(__file__).resolve().parents[3] / "apps/desktop/src/protocol-vectors.json"
    said = json.loads(vectors.read_text(encoding="utf-8"))["audit_export"]
    message = said.pop("message")
    assert audit_export_signing_message(**said).decode() == message
