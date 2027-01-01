"""The paired computers: who may list them, and how one is taken out without locking the box."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import complete_body, devices_params, kit_body, logs_params, new_key, pair, reject_body
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.crypto import devices_signing_message

NONCE = "0123456789abcdef" * 2
VECTORS = Path(__file__).resolve().parents[3] / "apps/desktop/src/protocol-vectors.json"
YES = {"biometric_verified": True, "double_confirmed": True}


class Other:
    """A second computer. Only a box that already has it knows one: pairing takes the first."""

    def __init__(self, box: Box, name: str = "Portátil") -> None:
        self.app, self.client = box.app, box.client
        self.key, self.public = new_key()
        engine = box.app.state.engine
        device = engine._new_device(name, self.public)
        engine.paired_devices.append(device)
        engine._persist_state()
        self.device_id, self.fingerprint = device.device_id, device.public_key_fingerprint[:12]

    approve = Box.approve


@pytest.fixture
def box(tmp_path: Path) -> Box:
    return Box(tmp_path / "live.db")


def _set_up(box: Box) -> None:
    body = complete_body(box.client, box.key, box.public, box.device_id)
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200


def _list(client: TestClient, who, nonce: str = NONCE, **over):
    params = devices_params(client, who.key, who.public, nonce) | over
    return client.get("/api/devices", params=params, headers={"X-Bastion-Nonce": NONCE})


def _revoke(box: Box, by, target: str, **more):
    params = {"device_id": target, **more}
    return by.approve(box.propose("device.revoke", params), "device.revoke", params, **YES)


def _ids(client: TestClient) -> list[str]:
    return [d["device_id"] for d in client.get("/api/state").json()["paired_devices"]]


def test_the_list_tells_them_apart_without_their_keys(box: Box) -> None:
    other = Other(box)
    reply = _list(box.client, other)
    assert reply.status_code == 200
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-content-type-options"] == "nosniff"
    first, second = reply.json()["devices"]
    assert set(first) == {"id", "label", "fingerprint", "paired_at", "current", "added_by"}
    assert (first["label"], first["current"]) == ("PC", False)
    assert (second["label"], second["current"]) == ("Portátil", True)
    assert second["id"] == other.device_id
    assert second["fingerprint"] == other.fingerprint and len(other.fingerprint) == 12
    for who in (box, other):
        assert who.public[8:] not in reply.text and who.public[8:24] not in reply.text


def test_only_a_paired_computer_lists_them(box: Box) -> None:
    key, public = new_key()
    stranger = type("Stranger", (), {"key": key, "public": public})
    audited = box.client.get("/api/audit").json()["count"]
    for_logs = logs_params(box.client, box.key, box.public, "adguard", NONCE)
    replies = [
        box.client.get("/api/devices"),
        _list(box.client, stranger),
        _list(box.client, box, nonce="f" * 32),
        _list(box.client, box, signature="00" * 64),
        _list(box.client, box, signature="not hex"),
        _list(box.client, box, **for_logs),
        # The address alone, as the log of the server keeps it.
        box.client.get("/api/devices", params=devices_params(box.client, box.key, box.public, "")),
    ]
    assert [reply.status_code for reply in replies] == [403] * len(replies)
    assert not any(box.device_id in reply.text for reply in replies)
    assert {reply.headers["cache-control"] for reply in replies} == {"no-store"}
    assert box.client.get("/api/audit").json()["count"] == audited


def test_listing_too_often_waits(box: Box) -> None:
    assert [_list(box.client, box).status_code for _ in range(31)] == [200] * 30 + [429]


def test_a_revoked_computer_is_out_at_once(box: Box) -> None:
    client, other = box.client, Other(box)
    params = {"device_id": box.device_id, "fingerprint": _fingerprint(box)}
    waiting = box.propose("app.restart", {"app_id": "adguard"})
    assert _list(client, box).status_code == 200
    reply = other.approve(box.propose("device.revoke", params), "device.revoke", params, **YES)
    assert (reply.status_code, reply.json()["status"]) == (200, "executed")
    assert _ids(client) == [other.device_id]

    kit = client.get("/api/state").json()["recovery_kit"]
    logs = logs_params(client, box.key, box.public, "adguard", NONCE)
    renew = kit_body(client, box.key, box.public, "renew", kit)
    nonce = {"X-Bastion-Nonce": NONCE}
    refused = [
        _list(client, box),
        box.approve(waiting, "app.restart", {"app_id": "adguard"}),
        client.post(
            f"/api/actions/{waiting}/reject",
            json=reject_body(client, box.key, box.public, waiting),
        ),
        client.get("/api/apps/adguard/logs", params=logs, headers=nonce),
        client.post("/api/recovery/renew", json=renew),
        pair(client, box.public),  # the code on the box does not bring it back
    ]
    assert [reply.status_code for reply in refused] == [403] * len(refused)
    assert other.approve(waiting, "app.restart", {"app_id": "adguard"}).status_code == 200

    done = [e for e in client.get("/api/audit").json()["events"] if e["action"] == "device.revoke"]
    assert [e["status"] for e in done] == ["executed", "pending_approval"]
    assert done[0]["details"]["params"] == params
    # After a restart too.
    again = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    assert _ids(TestClient(again, base_url="https://testserver")) == [other.device_id]


def _fingerprint(box: Box) -> str:
    return box.app.state.engine.paired_devices[0].public_key_fingerprint[:12]


def test_the_only_computer_stays(box: Box) -> None:
    body = {"action": "device.revoke", "params": {"device_id": box.device_id}}
    refused = box.client.post("/api/actions/propose", json=body)
    assert (refused.status_code, "only paired computer" in refused.text) == (400, True)

    # Two requests made while there were two computers.
    other = Other(box)
    first, second = (box.propose("device.revoke", {"device_id": i}) for i in _ids(box.client))
    params = {"device_id": other.device_id}
    assert box.approve(second, "device.revoke", params, **YES).status_code == 200
    late = box.approve(first, "device.revoke", {"device_id": box.device_id}, **YES)
    assert (late.status_code, "only paired computer" in late.text) == (403, True)
    assert _ids(box.client) == [box.device_id]
    assert _list(box.client, box).status_code == 200


def test_a_computer_does_not_take_itself_out(box: Box) -> None:
    """The others may be lost or broken: whoever signs is known to work."""
    Other(box)
    reply = _revoke(box, box, box.device_id)
    assert (reply.status_code, "its own access" in reply.text) == (403, True)
    assert len(_ids(box.client)) == 2


def test_two_that_revoke_each_other_leave_one(box: Box) -> None:
    for _ in range(5):
        other = Other(box)
        mine = box.propose("device.revoke", {"device_id": other.device_id})
        theirs = box.propose("device.revoke", {"device_id": box.device_id})
        with ThreadPoolExecutor(2) as pool:
            replies = [
                pool.submit(
                    box.approve, mine, "device.revoke", {"device_id": other.device_id}, **YES
                ),
                pool.submit(
                    other.approve, theirs, "device.revoke", {"device_id": box.device_id}, **YES
                ),
            ]
            assert sorted(r.result().status_code for r in replies) == [200, 403]
        assert len(_ids(box.client)) == 1
        if _ids(box.client) == [other.device_id]:
            box.key, box.public, box.device_id = other.key, other.public, other.device_id


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"device_id": ""},
        {"device_id": None},
        {"device_id": "dev-00000000"},
        {"device_id": True},
        {"name": "Portátil"},
    ],
)
def test_odd_revocations_are_not_proposed(box: Box, params: dict) -> None:
    Other(box)
    reply = box.client.post(
        "/api/actions/propose", json={"action": "device.revoke", "params": params}
    )
    assert reply.status_code == 400
    assert box.client.get("/api/state").json()["pending_actions"] == []


@pytest.mark.parametrize("more", [{"fingerprint": "0" * 12}, {"fingerprint": None}, {"why": "x"}])
def test_what_is_signed_names_the_computer_that_goes(box: Box, more: dict) -> None:
    other = Other(box)
    params = {"device_id": other.device_id, **more}
    reply = box.client.post(
        "/api/actions/propose", json={"action": "device.revoke", "params": params}
    )
    assert reply.status_code == 400
    # A box cannot have one thing signed and do another.
    good = {"device_id": other.device_id, "fingerprint": other.fingerprint}
    waiting = box.propose("device.revoke", good)
    bare = {"device_id": other.device_id}
    assert box.approve(waiting, "device.revoke", bare, **YES).status_code == 403
    assert box.approve(waiting, "device.revoke", good).status_code == 403  # not confirmed twice
    assert box.approve(waiting, "device.revoke", good, **YES).status_code == 200


def test_the_sandbox_lists_without_a_signature() -> None:
    client = TestClient(create_app(mode="sandbox"))
    assert client.get("/api/devices").json() == {"devices": []}
    _, public = new_key()
    assert pair(client, public).status_code == 200
    (device,) = client.get("/api/devices").json()["devices"]
    assert device["current"] is False
    body = {"action": "device.revoke", "params": {"device_id": device["id"]}}
    assert client.post("/api/actions/propose", json=body).status_code == 400


def test_the_desktop_signs_the_same_words() -> None:
    said = json.loads(VECTORS.read_text(encoding="utf-8"))["devices"]
    message = said.pop("message")
    assert devices_signing_message(**said).decode() == message


def test_the_audit_log_says_which_computer_signed(box: Box) -> None:
    _set_up(box)
    other = Other(box)
    client = box.client
    for who in (box, other):
        params = {"app_id": "adguard"}
        waiting = box.propose("app.restart", params)
        assert who.approve(waiting, "app.restart", params).status_code == 200
        refused = box.propose("app.restart", params)
        body = reject_body(client, who.key, who.public, refused)
        assert client.post(f"/api/actions/{refused}/reject", json=body).status_code == 200
        for step in ("renew", "confirm"):
            kit = client.get("/api/state").json()["recovery_kit"]
            body = kit_body(client, who.key, who.public, step, kit)
            assert client.post(f"/api/recovery/{step}", json=body).status_code == 200
        said = [e["details"].get("signed_by") for e in client.get("/api/audit").json()["events"]]
        assert [name for name in said[:6] if name] == [who.device_id] * 4
    assert _revoke(box, box, other.device_id).status_code == 200
    assert client.get("/api/audit").json()["events"][0]["details"]["signed_by"] == box.device_id
    # Nobody signed this one, and that is not hidden.
    waiting = box.propose("app.restart", {"app_id": "adguard"})
    assert other.approve(waiting, "app.restart", {"app_id": "adguard"}).status_code == 403
    assert "signed_by" not in client.get("/api/audit").json()["events"][0]["details"]
