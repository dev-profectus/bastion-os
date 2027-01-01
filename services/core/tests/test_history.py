"""GET /api/metrics/history: a ring that does not grow, with figures and dates and nothing else."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_contracts import _snapshot_of, box  # noqa: F401
from test_diagnostics import MARK, full  # noqa: F401
from test_queue_integrity import Box

from bastion_core import history
from bastion_core.app import create_app

ROUTE = "/api/metrics/history"
FIGURES = {"cpu_percent", "ram_percent", "disk_percent"}
DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


def only_shares(said: dict[str, Any]) -> list[dict[str, Any]]:
    """The samples of an answer that holds nothing but percentages and UTC dates."""
    assert set(said) == {"generated_at", "hours", "interval_seconds", "samples"}
    assert DATE.fullmatch(said["generated_at"])
    for sample in said["samples"]:
        assert "at" in sample and 1 < len(sample) and set(sample) <= FIGURES | {"at"}
        assert DATE.fullmatch(sample["at"])
        for name in FIGURES & set(sample):
            assert type(sample[name]) is float or type(sample[name]) is int
            assert math.isfinite(sample[name]) and 0 <= sample[name] <= 100
    dates = [sample["at"] for sample in said["samples"]]
    assert dates == sorted(set(dates))
    assert len(dates) <= 288
    return said["samples"]


def _read(client: TestClient, hours: int = 24) -> list[dict[str, Any]]:
    reply = client.get(f"{ROUTE}?hours={hours}")
    assert reply.status_code == 200
    return only_shares(reply.json())


def _agent_says(snapshot: Path, at: datetime, **hardware: Any) -> None:
    said = _snapshot_of("1.11.0")
    said["collected_at"] = at.isoformat()
    said["hardware"] |= hardware
    snapshot.write_text(json.dumps(said), encoding="utf-8")


def _rows(db: Path) -> int:
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT count(*) FROM metric_samples").fetchone()[0]
    finally:
        conn.close()


def test_what_the_agent_measured_comes_back(box: tuple[Box, Path]) -> None:  # noqa: F811
    made, snapshot = box
    now = datetime.now(UTC).replace(microsecond=0)
    _agent_says(snapshot, now, cpu_percent=12.34)
    made.app.state.engine.record_sample(now)

    reply = made.client.get(ROUTE)
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-content-type-options"] == "nosniff"
    assert only_shares(reply.json()) == [
        {
            "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cpu_percent": 12.3,
            "ram_percent": 25.0,
            "disk_percent": 40.0,
        }
    ]
    assert (reply.json()["hours"], reply.json()["interval_seconds"]) == (24, 300)


def test_three_days_take_the_room_of_one(box: tuple[Box, Path]) -> None:  # noqa: F811
    made, snapshot = box
    engine = made.app.state.engine
    end = datetime.now(UTC).replace(microsecond=0)
    for minutes in range(3 * 24 * 60, -1, -5):
        at = end - timedelta(minutes=minutes)
        # What it says does not matter here, only when: reading 864 files would take a while.
        engine.store.save_sample(
            history.period(at) % history.PLACES, int(at.timestamp()), "live", (1.0, 2.0, 3.0)
        )
    assert _rows(made.db) == history.PLACES == 288
    day = _read(made.client)
    assert 287 <= len(day) <= 288
    assert 12 <= len(_read(made.client, 1)) <= 13
    with pytest.raises(sqlite3.IntegrityError):
        engine.store.save_sample(288, 1, "live", (1.0, 2.0, 3.0))
    assert _rows(made.db) == 288


def test_one_sample_for_each_five_minutes(box: tuple[Box, Path]) -> None:  # noqa: F811
    made, snapshot = box
    engine = made.app.state.engine
    now = datetime.now(UTC)
    start = datetime.fromtimestamp(history.period(now) * 300 - 300, UTC)
    for second in range(0, 300, 30):
        at = start + timedelta(seconds=second)
        _agent_says(snapshot, at, cpu_percent=float(second))
        engine.record_sample(at)
    assert [sample["cpu_percent"] for sample in _read(made.client)] == [0.0]


@pytest.mark.parametrize("minutes", [-60, -2, 11, 60 * 24 * 365])
def test_a_reading_of_another_time_draws_nothing(
    box: tuple[Box, Path],  # noqa: F811
    minutes: int,
) -> None:
    """One that is old, as when the agent died, or made with a wrong clock."""
    made, snapshot = box
    now = datetime.now(UTC)
    _agent_says(snapshot, now - timedelta(minutes=minutes))
    made.app.state.engine.record_sample(now)
    assert _rows(made.db) == 0
    snapshot.unlink()
    made.app.state.engine.record_sample(now)
    assert _read(made.client) == []


@pytest.mark.parametrize("odd", ["NaN", "Infinity", "-Infinity", "-1", "100.1", "1e300", "null"])
def test_what_cannot_be_a_share_is_not_kept(
    box: tuple[Box, Path],  # noqa: F811
    odd: str,
) -> None:
    made, snapshot = box
    now = datetime.now(UTC)
    _agent_says(snapshot, now, cpu_percent="ODD")
    text = snapshot.read_text(encoding="utf-8").replace('"ODD"', odd)
    snapshot.write_text(text.replace('"used_gb": 40.0', f'"used_gb": {odd}'), encoding="utf-8")
    made.app.state.engine.record_sample(now)
    for sample in _read(made.client):
        assert "cpu_percent" not in sample and "disk_percent" not in sample


@pytest.mark.parametrize("odd", [float("inf"), float("-inf"), -1, 101, "text", b"\x00", None])
def test_an_edited_database_says_nothing_odd(
    box: tuple[Box, Path],  # noqa: F811
    odd: Any,
) -> None:
    made, _ = box
    now = int(time.time())
    row = "INSERT INTO metric_samples VALUES (?, ?, 'live', ?, ?, ?)"
    made.sql(row, 0, now - 20, odd, 5.0, odd)
    made.sql(row, 1, now - 10, odd, odd, odd)
    made.sql(row, 2, "tomorrow", 1.0, 1.0, 1.0)
    made.sql(row, 3, now + 3600, 1.0, 1.0, 1.0)
    [sample] = _read(made.client)
    assert set(sample) == {"at", "ram_percent"}


def test_nothing_of_the_box_comes_out(full: tuple[Box, set[str]]) -> None:  # noqa: F811
    made, private = full
    made.app.state.engine.record_sample()
    reply = made.client.get(ROUTE)
    only_shares(reply.json())
    text = (reply.text + str(dict(reply.headers))).lower()
    assert MARK not in text
    assert [secret for secret in private if secret.lower() in text] == []


@pytest.mark.parametrize("hours", ["0", "25", "-1", "nan", "1e9", "", "1;drop"])
def test_other_periods_are_refused(hours: str) -> None:
    client = TestClient(create_app(mode="sandbox"))
    reply = client.get(ROUTE, params={"hours": hours})
    assert reply.status_code == 422
    assert reply.headers["cache-control"] == "no-store"


def test_simulated_figures_never_pass_for_those_of_a_box(tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    sandbox = create_app(db_path=db, mode="sandbox")
    sandbox.state.engine.record_sample()
    assert len(_read(TestClient(sandbox))) == 1
    live = create_app(db_path=db, mode="live", agent_secret="x")
    assert _read(TestClient(live, base_url="https://testserver")) == []


@pytest.mark.parametrize("mode", ["live", "sandbox"])
def test_a_factory_reset_forgets_the_day(
    tmp_path: Path, mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BASTION_SNAPSHOT_PATH", str(tmp_path / "snapshot.json"))
    made = Box(tmp_path / "core.db", mode)
    made.app.state.engine.wizard_completed = True
    _agent_says(tmp_path / "snapshot.json", datetime.now(UTC))
    made.app.state.engine.record_sample()
    assert len(_read(made.client)) == 1
    action = "system.factory_reset"
    both = {"biometric_verified": True, "double_confirmed": True}
    done = made.approve(made.propose(action, {}), action, **both)
    assert done.status_code == 200
    assert _read(made.client) == []


def test_it_keeps_samples_while_nobody_asks(tmp_path: Path) -> None:
    """And a look that fails does not end the ones that follow."""
    app = create_app(db_path=tmp_path / "core.db", mode="sandbox")
    engine = app.state.engine
    real, calls = engine.store.save_sample, []

    def failing_once(*args: Any) -> None:
        calls.append(args)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database or disk is full")
        real(*args)

    engine.store.save_sample = failing_once
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(history, "LOOK_EVERY_SECONDS", 0.01)
        with TestClient(app) as client:
            deadline = time.monotonic() + 10
            while not (kept := _read(client)) and time.monotonic() < deadline:
                time.sleep(0.02)
    assert len(kept) == 1
    assert len(calls) == 2
