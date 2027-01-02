"""What the cores of 1.10 to 1.15 left in the database, read by this one.

`saved_states.json` has what each of those versions wrote after the same setup and with the same
snapshot, run from their tags. Only the keys, the fingerprints and the dates of the pairing were
replaced.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi.testclient import TestClient
from owner import box_key, claim_body, invite, new_key
from test_backups import RED, LiveBox
from test_contracts import READS
from test_nothing_private import only_figures, only_known_alerts

from bastion_core.app import create_app
from bastion_core.models import BackupState, PairedDevice, ServiceId
from bastion_core.recovery import Kit

SAVED = json.loads((Path(__file__).parent / "saved_states.json").read_text(encoding="utf-8"))
OLDER = [version for version in SAVED if version != "1.15.0"]
PAPER = "BSTN-" + "-".join(["AAAA"] * 5)
GOOD = {"keep_daily": 30, "keep_weekly": 1, "keep_monthly": 12}


class UpdatedBox(LiveBox):
    """A box whose database was written by another version, and the computer it was paired with."""

    def __init__(self, folder: Path, version: str) -> None:
        super().__init__(folder, target=None)
        box = box_key(self.client)
        kit = Kit.of(PAPER, box)
        text = json.dumps(SAVED[version])
        for mark, real in {
            '"BOX"': box,
            '"DEVICE"': self.public,
            '"SIGNER"': kit.signer,
            '"PROOF"': kit.proof_key,
        }.items():
            assert mark in text
            text = text.replace(mark, json.dumps(real))
        self.device_id = "dev-00000001"
        self.app.state.engine.store.save_kv("appliance_state", json.loads(text))
        self.start()

    def start(self) -> None:
        self.app = create_app(db_path=self.db, mode="live", agent_secret="queue-test-secret")
        self.app.state.engine.snapshot_path = self.snapshot
        self.client = TestClient(self.app, base_url="https://testserver")

    def saved(self) -> dict[str, Any]:
        return self.app.state.engine.store.load_kv("appliance_state")


@pytest.fixture(params=list(SAVED))
def updated(request: pytest.FixtureRequest, tmp_path: Path) -> tuple[UpdatedBox, str]:
    return UpdatedBox(tmp_path, request.param), request.param


@pytest.mark.parametrize("version", SAVED)
def test_no_field_that_a_box_has_was_renamed(version: str) -> None:
    """Pydantic drops the ones it does not know, so what the owner had in it would be lost."""
    saved = SAVED[version]
    assert set(saved["backup"]) <= set(BackupState.model_fields)
    assert set(saved["paired_devices"][0]) <= set(PairedDevice.model_fields)
    assert set(saved["recovery_kits"]["kits"][0]) <= set(Kit.model_fields)
    assert set(saved["apps"]) <= set(get_args(ServiceId))


def test_an_update_loses_nothing_of_the_owner(updated: tuple[UpdatedBox, str]) -> None:
    box, version = updated
    replies = [box.client.get(route) for route in READS]
    assert [reply.status_code for reply in replies] == [200] * len(READS)
    only_known_alerts(replies[1].json())
    only_figures(replies[2].text)

    state = replies[0].json()
    assert (state["paired"], state["wizard_completed"], state["box_name"]) == (
        True,
        True,
        "Bastion Casa",
    )
    assert [device["public_key"] for device in state["paired_devices"]] == [box.public]
    assert set(state["apps"]) == set(get_args(ServiceId))
    assert state["apps"]["nextcloud"]["enabled"] is True
    assert state["backup"]["target"] == "usb"
    assert state["backup"]["snapshots_count"] == 4
    # Nobody knows them until the agent of this version says what it goes by.
    assert (state["backup"]["retention"], state["backup"]["retention_damaged"]) == (None, False)
    assert "retention_damaged" not in replies[1].text
    box.report(backup_policy=GOOD)
    assert box.backup()["retention"] == GOOD
    assert box.backup()["last_snapshot_at"] == SAVED[version]["backup"]["last_snapshot_at"]


def test_the_paired_computer_still_decides(updated: tuple[UpdatedBox, str]) -> None:
    box, _ = updated
    box.ask("backup.policy", GOOD, **RED)
    assert [job["status"] for job in box.jobs()] == ["approved"]
    assert invite(box.client, box.key, box.public).status_code == 200


def test_the_kit_on_paper_still_opens_the_box(updated: tuple[UpdatedBox, str]) -> None:
    box, _ = updated
    _, public = new_key()
    claim = box.client.post("/api/recovery/claim", json=claim_body(box.client, public, PAPER))
    assert claim.status_code == 200
    devices = box.client.get("/api/state").json()["paired_devices"]
    assert [device["public_key"] for device in devices] == [public]


def test_what_is_written_back_is_read_again(updated: tuple[UpdatedBox, str]) -> None:
    box, _ = updated
    before = box.client.get("/api/state").json()
    box.app.state.engine._persist_state()
    first = box.saved()
    assert set(first["backup"]) == set(BackupState.model_fields)
    # The only computer made the Kit, so it goes with that computer when it is revoked.
    assert [kit["made_by"] for kit in first["recovery_kits"]["kits"]] == [box.device_id]
    box.start()
    after = box.client.get("/api/state").json()
    for moving in ("alerts", "hardware"):  # minutes, and figures that are measured
        del before[moving], after[moving]
    assert after == before
    box.app.state.engine._persist_state()
    assert box.saved() == first


@pytest.mark.parametrize("version", OLDER)
def test_the_box_can_go_on_from_a_state_with_fields_it_does_not_know(
    tmp_path: Path, version: str
) -> None:
    """Back from a newer version: what this one does not know is not a reason to stop."""
    box = UpdatedBox(tmp_path, version)
    saved = box.saved()
    for place in (saved, saved["backup"], saved["paired_devices"][0], saved["apps"]["nextcloud"]):
        place["from_the_future"] = {"a": [1]}
    saved["apps"]["from-the-future"] = saved["apps"]["nextcloud"]
    box.app.state.engine.store.save_kv("appliance_state", saved)
    box.start()
    reply = box.client.get("/api/state")
    assert reply.status_code == 200 and "future" not in reply.text
    assert [d["device_id"] for d in reply.json()["paired_devices"]] == [box.device_id]
