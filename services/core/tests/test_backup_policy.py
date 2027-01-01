"""How many old backups stay: only as a paired computer signed, and shown as the box goes by it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_backups import RED, LiveBox

from bastion_core.app import create_app

GOOD = {"keep_daily": 30, "keep_weekly": 1, "keep_monthly": 12}
USUAL = {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6}
BAD = [
    {},
    {**GOOD, "keep_daily": 2},
    {**GOOD, "keep_daily": 31},
    {**GOOD, "keep_weekly": 0},
    {**GOOD, "keep_weekly": 13},
    {**GOOD, "keep_monthly": 0},
    {**GOOD, "keep_monthly": 13},
    {**GOOD, "keep_daily": -7},
    {**GOOD, "keep_daily": "7"},
    {**GOOD, "keep_daily": "7 --keep-last 1"},
    {**GOOD, "keep_daily": 7.0},
    {**GOOD, "keep_daily": True},
    {**GOOD, "keep_daily": None},
    {**GOOD, "keep_yearly": 1},
    {"keep_daily": 7, "keep_weekly": 4},
]


@pytest.fixture
def box(tmp_path: Path) -> LiveBox:
    return LiveBox(tmp_path)


def _ask(client: TestClient, params: dict[str, Any]):
    return client.post("/api/actions/propose", json={"action": "backup.policy", "params": params})


@pytest.mark.parametrize("params", BAD)
def test_other_numbers_are_not_even_proposed(box: LiveBox, params: dict) -> None:
    assert _ask(box.client, params).status_code == 400
    assert box.jobs() == []


def test_only_a_paired_computer_changes_it_and_signs_the_numbers(box: LiveBox) -> None:
    card = _ask(box.client, GOOD).json()
    assert (card["tier"], card["params"]) == ("red", GOOD)
    assert card["title_en"] == "Keep 30 daily, 1 weekly and 12 monthly backups"
    unsigned = box.client.post(f"/api/actions/{card['id']}/approve", json=RED)
    assert unsigned.status_code == 403
    # A signature for other numbers, and one without the two confirmations.
    assert box.approve(card["id"], "backup.policy", USUAL, **RED).status_code == 403
    assert box.approve(card["id"], "backup.policy", GOOD).status_code == 403
    assert box.jobs()[0]["status"] == "pending"

    assert box.approve(card["id"], "backup.policy", GOOD, **RED).status_code == 200
    [job] = box.jobs()
    assert (job["status"], json.loads(job["params_json"])) == ("approved", GOOD)
    box.agent_answers(job, "executed", "ok: x")
    box.backup()
    [done] = box.results("backup.policy")
    assert done["details"]["params"] == GOOD and done["details"]["outcome"] == "ok"


def test_numbers_changed_in_the_database_are_not_approved(box: LiveBox) -> None:
    card = _ask(box.client, GOOD).json()
    edited = {**GOOD, "keep_daily": 3}
    box.sql("UPDATE action_queue SET params_json=? WHERE id=?", json.dumps(edited), card["id"])
    assert box.approve(card["id"], "backup.policy", edited, **RED).status_code == 403


def test_what_is_shown_is_what_the_box_goes_by(box: LiveBox) -> None:
    box.ask("backup.policy", GOOD, **RED)
    assert box.backup()["retention"] is None  # no snapshot yet
    box.report(backup_policy=USUAL)
    assert box.backup()["retention"] == USUAL
    box.report(backup_policy=GOOD)
    assert (box.backup()["retention"], box.backup()["retention_damaged"]) == (GOOD, False)
    assert box.restarted()["retention"] == GOOD
    box.report()  # an agent or a script from before 1.15.0
    assert (box.backup()["retention"], box.backup()["retention_damaged"]) == (None, False)


@pytest.mark.parametrize("said", [None, "x", [], 7, *BAD])
def test_one_that_is_damaged_is_said_to_be(box: LiveBox, said: Any) -> None:
    box.report(backup_policy=GOOD)
    box.backup()
    box.report(backup_policy=said)
    assert (box.backup()["retention"], box.backup()["retention_damaged"]) == (None, True)


def test_a_monitor_is_told_of_one_that_is_damaged(box: LiveBox) -> None:
    def told() -> tuple[bool, bool]:
        alerts = box.client.get("/api/alerts").json()["alerts"]
        report = box.client.get("/api/diagnostics", params={"format": "json"}).json()
        codes = [alert["code"] for alert in alerts]
        return "retention_damaged" in codes, report["backup"]["retention_damaged"]

    box.report(backup_policy=None)
    assert told() == (True, True)
    assert "old backups to keep: damaged" in box.client.get("/api/diagnostics").text
    for after in ({"backup_policy": GOOD}, {}):
        box.report(**after)
        assert told() == (False, False)


@pytest.mark.parametrize("degrees, shown", [(9000, None), (-5, None), (0, None), (47, 47.0)])
def test_the_diagnostics_only_tell_a_heat_that_can_be(box: LiveBox, degrees, shown) -> None:
    box.report(hardware={"disks": [], "cpu_temp_c": degrees})
    report = box.client.get("/api/diagnostics", params={"format": "json"}).json()
    assert report["system"]["cpu_temp_c"] == shown


def test_the_sandbox_goes_by_it_at_once(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "s.db"))
    assert client.get("/api/state").json()["backup"]["retention"] == USUAL
    card = _ask(client, GOOD).json()
    done = client.post(f"/api/actions/{card['id']}/approve", json=RED).json()
    assert done["status"] == "executed"
    assert client.get("/api/state").json()["backup"]["retention"] == GOOD


def test_the_state_of_an_older_box_still_loads(box: LiveBox) -> None:
    store = box.app.state.engine.store
    saved = store.load_kv("appliance_state")
    del saved["backup"]["retention"], saved["backup"]["retention_damaged"]
    store.save_kv("appliance_state", saved)
    box.report(backup_policy=USUAL)
    assert box.restarted()["retention"] == USUAL
