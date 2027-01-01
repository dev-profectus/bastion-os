"""What a computer that lost the access may have left behind."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import (
    approve,
    claim_body,
    complete_body,
    devices_params,
    invite,
    join,
    kit_body,
    new_key,
)
from test_devices import Other, _ids
from test_queue_integrity import Box

from bastion_core.app import create_app


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return ready(Box(tmp_path / "live.db"))


def ready(box: Box) -> Box:
    body = complete_body(box.client, box.key, box.public, box.device_id)
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    return box


def new_kit(box: Box, who, *, confirm: bool) -> str:
    client = box.client
    kit = client.get("/api/state").json()["recovery_kit"]
    made = client.post(
        "/api/recovery/renew", json=kit_body(client, who.key, who.public, "renew", kit)
    ).json()
    if confirm:
        said = kit_body(client, who.key, who.public, "confirm", made["recovery_kit"])
        assert client.post("/api/recovery/confirm", json=said).status_code == 200
    return made["recovery_key"]


def revoke(box: Box, by, device_id: str) -> None:
    body = {"action": "device.revoke", "params": {"device_id": device_id}}
    card = box.client.post("/api/actions/propose", json=body).json()
    assert approve(box.client, by.key, by.public, card).status_code == 200


def claim(box: Box, paper: str) -> int:
    body = claim_body(box.client, new_key()[1], paper)
    return box.client.post("/api/recovery/claim", json=body).status_code


@pytest.mark.parametrize("confirmed", [False, True])
def test_its_kit_goes_with_it(box: Box, confirmed: bool) -> None:
    mine = new_kit(box, box, confirm=True)
    thief = Other(box)
    theirs = new_kit(box, thief, confirm=confirmed)
    revoke(box, box, thief.device_id)
    state = box.client.get("/api/state").json()
    assert claim(box, theirs) == 403
    assert _ids(box.client) == [box.device_id]
    # Without one on paper, the app asks for a new one.
    assert state["recovery_kit_saved"] is not confirmed
    assert claim(box, mine) == (403 if confirmed else 200)


def test_a_kit_of_the_others_stays(box: Box) -> None:
    mine, other = new_kit(box, box, confirm=True), Other(box)
    revoke(box, box, other.device_id)
    assert box.client.get("/api/state").json()["recovery_kit_saved"] is True
    assert claim(box, mine) == 200


def test_a_kit_from_before_kits_said_who_made_them(box: Box) -> None:
    paper = new_kit(box, box, confirm=True)
    saved = box.app.state.engine.store.load_kv("appliance_state")
    for kit in saved["recovery_kits"]["kits"]:
        del kit["made_by"]
    box.app.state.engine.store.save_kv("appliance_state", saved)
    box.app = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    box.client = TestClient(box.app, base_url="https://testserver")
    other = Other(box)
    revoke(box, other, box.device_id)
    assert claim(box, paper) == 403


def test_who_it_let_in_is_still_told(box: Box) -> None:
    client, thief = box.client, Other(box)
    key, public = new_key()
    code = invite(client, thief.key, thief.public).json()["code"]
    assert join(client, public, code).status_code == 200
    (card,) = client.get("/api/state").json()["pending_actions"]
    assert approve(client, thief.key, thief.public, card).status_code == 200
    revoke(box, box, thief.device_id)
    nonce = "0123456789abcdef" * 2
    signed = devices_params(client, box.key, box.public, nonce)
    listed = client.get("/api/devices", params=signed, headers={"X-Bastion-Nonce": nonce}).json()
    assert [d["added_by"] for d in listed["devices"]] == [None, thief.device_id]
