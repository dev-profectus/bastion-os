"""The same reading in the four answers that carry it: whoever asks any of them is told the same."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_backups import LiveBox
from test_contracts import READS, _snapshot_of
from test_nothing_private import only_figures, only_known_alerts

from bastion_core.app import create_app
from bastion_core.catalog import load_catalog

CATALOG = Path(__file__).resolve().parents[3] / "catalog"
JSON = {"Content-Type": "application/json"}
GOOD = {"keep_daily": 30, "keep_weekly": 1, "keep_monthly": 12}


@pytest.fixture
def box(tmp_path: Path) -> LiveBox:
    return LiveBox(tmp_path)


def sandbox(folder: Path) -> TestClient:
    return TestClient(create_app(db_path=folder / "s.db"))


def _pause(client: TestClient, params: dict[str, Any]):
    body = {"action": "shield.pause", "params": params}
    return client.post("/api/actions/propose", json=body)


def _say(box: LiveBox, text: str) -> tuple[dict, dict, dict, dict]:
    """The state, the alerts, the metrics and the diagnostics of a box with this snapshot."""
    box.snapshot.write_text(text, encoding="utf-8")
    replies = [box.client.get(route) for route in READS]
    assert [reply.status_code for reply in replies] == [200] * len(READS)
    state, alerts, metrics, _, diagnostics = replies
    only_known_alerts(alerts.json())
    return state.json(), alerts.json(), only_figures(metrics.text), diagnostics.json()


@pytest.mark.parametrize(
    "said, shown, severity",
    [
        ("1", 1, None),
        ("47", 47, None),
        ("47.0", 47, None),
        ('"47"', 47, None),
        ("80", 80, None),
        ("81", 81, "warning"),
        ("90", 90, "warning"),
        ("91", 91, "critical"),
        ("125", 125, "critical"),
        # No processor is so hot, or so cold, and runs.
        ("126", None, None),
        ("65261850", None, None),
        ("0", None, None),
        ("-40", None, None),
        ("null", None, None),
        ("1e300", None, None),
    ],
)
def test_the_heat_of_the_processor(
    box: LiveBox, said: str, shown: int | None, severity: str | None
) -> None:
    snapshot = json.dumps(_snapshot_of("1.15.0")).replace(
        '"cpu_temp_c": null', f'"cpu_temp_c": {said}'
    )
    state, alerts, metrics, diagnostics = _say(box, snapshot)
    assert metrics.get("bastion_cpu_temp_celsius") == shown
    assert diagnostics["system"]["cpu_temp_c"] == shown
    if shown is not None:
        assert state["hardware"]["cpu_temp_c"] == shown
    raised = [(a["severity"], a["value"]) for a in alerts["alerts"] if a["code"] == "temp_high"]
    assert raised == ([(severity, shown)] if severity else [])
    # The list of the state is the same one.
    assert [a["code"] for a in state["alerts"]] == [a["code"] for a in alerts["alerts"]]


@pytest.mark.parametrize("said", ["46.6", '"hot"', "[47]", '{"a": 1}', "NaN", "Infinity", "absent"])
def test_a_heat_that_is_not_a_whole_number_is_never_told(box: LiveBox, said: str) -> None:
    """The agent only writes whole degrees. Another thing is not rounded, and breaks no answer."""
    plain = _snapshot_of("1.15.0")
    if said == "absent":
        del plain["hardware"]["cpu_temp_c"]
    text = json.dumps(plain).replace('"cpu_temp_c": null', f'"cpu_temp_c": {said}')
    state, alerts, metrics, diagnostics = _say(box, text)
    assert state["hardware"]["cpu_temp_c"] is None
    assert "bastion_cpu_temp_celsius" not in metrics
    assert diagnostics["system"]["cpu_temp_c"] is None
    assert "temp_high" not in [a["code"] for a in alerts["alerts"]]


MIB = 2**20


@pytest.mark.parametrize(
    "said, kept",
    [
        ("0", 0),
        (f"{5 * MIB}", 5 * MIB),
        (f"{20 * 10**12}", 20 * 10**12),  # more than any other figure may have
        (f"{2**53 - 1}", 2**53 - 1),
        (f"{2**53}", None),  # JavaScript reads another number
        ("-1", None),
        ("1" + "0" * 400, None),
        ("1.5", None),
        ("1e6", None),
        ("NaN", None),
        ("Infinity", None),
        ("true", None),
        ("null", None),
        ('"5242880"', None),
        ('"/srv/bastion/apps/vaultwarden"', None),
        ("[1]", None),
        ('{"a": 1}', None),
        ("absent", None),
    ],
)
def test_what_an_app_and_the_drive_take(box: LiveBox, said: str, kept: int | None) -> None:
    """One that is not a size is not known, and the other readings beside it stay."""
    plain = _snapshot_of("1.15.0")
    if said != "absent":
        plain["apps"]["vaultwarden"]["disk_bytes"] = "HERE"
        plain["hardware"] |= {"usb_backup_used_bytes": "HERE", "usb_backup_free_bytes": 0}
    state, alerts, metrics, _ = _say(box, json.dumps(plain).replace('"HERE"', said))
    app, hardware = state["apps"]["vaultwarden"], state["hardware"]
    assert app["disk_bytes"] == hardware["usb_backup_used_bytes"] == kept
    assert (app["status"], hardware["ram_total_mb"]) == ("running", 8000)
    assert metrics.get('bastion_service_disk_bytes{service="vaultwarden"}') == kept
    assert not [name for name in metrics if "disk_bytes" in name and "vaultwarden" not in name]
    full = 100 if kept else None
    assert metrics.get("bastion_backup_usb_used_percent") == full
    raised = [a["value"] for a in alerts["alerts"] if a["code"] == "usb_disk_full"]
    assert raised == ([100] if full else [])


def test_sizes_go_away_with_the_snapshot_and_with_the_drive(box: LiveBox) -> None:
    plain = _snapshot_of("1.15.0")
    plain["apps"]["vaultwarden"]["disk_bytes"] = 9 * MIB
    plain["hardware"] |= {"usb_backup_used_bytes": 99, "usb_backup_free_bytes": 1}
    _, _, metrics, _ = _say(box, json.dumps(plain))
    assert metrics["bastion_backup_usb_used_percent"] == 99
    plain["hardware"]["usb_backup_connected"] = False
    _, alerts, metrics, _ = _say(box, json.dumps(plain))
    assert "usb_disk_full" not in str(alerts) and not [n for n in metrics if "_usb_" in n]
    state, alerts, metrics, _ = _say(box, "")
    assert state["telemetry"] == "waiting"
    assert {app["disk_bytes"] for app in state["apps"].values()} == {None}
    assert not [name for name in metrics if "disk" in name or "usb" in name]


@pytest.mark.parametrize(
    "said, kept, damaged",
    [
        (GOOD, GOOD, False),
        ({**GOOD, "keep_daily": 3, "keep_weekly": 12, "keep_monthly": 1}, "same", False),
        ({**GOOD, "keep_daily": 2}, None, True),
        ({**GOOD, "keep_daily": 31}, None, True),
        ({**GOOD, "keep_weekly": 10**400}, None, True),
        ({**GOOD, "keep_monthly": [12]}, None, True),
        ({**GOOD, "note": "x"}, None, True),
        ([30, 1, 12], None, True),
        (None, None, True),
        ("absent", None, False),
    ],
)
def test_how_many_backups_stay(box: LiveBox, said: Any, kept: Any, damaged: bool) -> None:
    snapshot = _snapshot_of("1.15.0")
    snapshot["backup"]["last_verify_status"] = "ok"
    _, _, before, _ = _say(box, json.dumps({**snapshot, "backup_policy": GOOD}))
    text = json.dumps(snapshot if said == "absent" else {**snapshot, "backup_policy": said})
    state, alerts, metrics, diagnostics = _say(box, text)
    backup = state["backup"]
    assert backup["retention"] == (said if kept == "same" else kept)
    assert backup["retention_damaged"] is damaged
    assert diagnostics["backup"]["retention_damaged"] is damaged
    assert ("retention_damaged" in [a["code"] for a in alerts["alerts"]]) is damaged
    warnings = 'bastion_alerts{severity="warning"}'
    assert metrics[warnings] - before[warnings] == int(damaged)
    # The rest of the report is not lost with it.
    assert (backup["snapshots_count"], backup["automatic"]) == (4, True)


@pytest.mark.parametrize(
    "params, status",
    [
        ('{"keep_daily": 30, "keep_weekly": 1, "keep_monthly": 12}', 200),
        ('{"keep_daily": 1e1, "keep_weekly": 1, "keep_monthly": 1}', 400),
        ('{"keep_daily": NaN, "keep_weekly": 1, "keep_monthly": 1}', 400),
        ('{"keep_daily": -Infinity, "keep_weekly": 1, "keep_monthly": 1}', 400),
        ('{"keep_daily": ' + "9" * 5_000 + ', "keep_weekly": 1, "keep_monthly": 1}', 400),
        ('{"keep_daily": 7, "keep_weekly": 1, "keep_monthly": 1, "": 1}', 400),
        ("[30, 1, 12]", 422),
        ("null", 422),
    ],
)
def test_numbers_that_only_json_can_write(box: LiveBox, params: str, status: int) -> None:
    body = f'{{"action": "backup.policy", "params": {params}}}'
    reply = box.client.post("/api/actions/propose", content=body, headers=JSON)
    assert reply.status_code == status, reply.text
    assert len(box.jobs()) == int(status == 200)


def test_of_a_number_said_twice_the_card_shows_the_one_that_is_signed(box: LiveBox) -> None:
    body = (
        '{"action": "backup.policy", "params": '
        '{"keep_daily": 30, "keep_daily": 3, "keep_weekly": 1, "keep_monthly": 12}}'
    )
    card = box.client.post("/api/actions/propose", content=body, headers=JSON).json()
    assert card["params"] == {**GOOD, "keep_daily": 3}
    assert card["title_en"] == "Keep 3 daily, 1 weekly and 12 monthly backups"
    [job] = box.jobs()
    assert json.loads(job["params_json"]) == card["params"]


@pytest.mark.parametrize("mode", ["live", "sandbox"])
@pytest.mark.parametrize("minutes", ["abc", "", "1.5", None, "15 min"])
def test_a_pause_without_a_number_of_minutes_is_not_proposed(
    tmp_path: Path, mode: str, minutes: Any
) -> None:
    """The sandbox took it, and answered 500 when it was approved."""
    client = LiveBox(tmp_path).client if mode == "live" else sandbox(tmp_path)
    reply = _pause(client, {"minutes": minutes})
    assert (reply.status_code, "from 1 to 120" in reply.text) == (400, True)
    assert client.get("/api/queue").json()["items"] == []


@pytest.mark.parametrize(
    "params, paused",
    [({}, 10), ({"minutes": 15}, 15), ({"minutes": "15"}, 15), ({"minutes": 1.0}, 1)]
    + [({"minutes": n}, kept) for n, kept in ((-5, 1), (0, 1), (121, 120), (1e300, 120))],
)
def test_a_pause_lasts_what_was_asked_for_within_two_hours(
    tmp_path: Path, params: dict[str, Any], paused: int
) -> None:
    client = sandbox(tmp_path)
    card = _pause(client, params).json()
    done = client.post(f"/api/actions/{card['id']}/approve", json={}).json()
    assert (done["status"], done["result_message"]) == (
        "executed",
        f"Home Shield paused for {paused} min",
    )


def test_a_proposal_kept_from_before_is_refused_and_not_an_error(tmp_path: Path) -> None:
    client = sandbox(tmp_path)
    card = client.app.state.engine._queue("shield.pause", {"minutes": "abc"}, source="user")
    assert client.post(f"/api/actions/{card.id}/approve", json={}).status_code == 403
    assert client.get("/api/state").status_code == 200


# --- the closed catalogue ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change, problem",
    [
        ({"certified": False}, "uncertified"),
        ({"compose_guard_score": 89}, "below security score"),
    ],
)
def test_an_app_that_was_not_certified_stops_the_core(
    tmp_path: Path, change: dict[str, Any], problem: str
) -> None:
    for manifest in CATALOG.glob("*.json"):
        (tmp_path / manifest.name).write_bytes(manifest.read_bytes())
    assert set(load_catalog(tmp_path)) == set(load_catalog(CATALOG))
    one = tmp_path / "nextcloud.json"
    one.write_text(json.dumps({**json.loads(one.read_text("utf-8")), **change}), encoding="utf-8")
    with pytest.raises(ValueError, match=problem):
        create_app(catalog_dir=tmp_path, db_path=tmp_path / "c.db")


def test_a_core_without_its_catalogue_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="No certified manifests"):
        load_catalog(tmp_path)
    monkeypatch.setenv("BASTION_CATALOG_DIR", str(tmp_path / "gone"))
    with pytest.raises(FileNotFoundError):
        TestClient(create_app(db_path=tmp_path / "c.db"))
