"""One more computer: a code that works once, and a key that a paired computer approves."""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import (
    box_key,
    claim_body,
    complete_body,
    devices_params,
    invite,
    join,
    join_body,
    kit_body,
    new_key,
    pair_body,
    reject_body,
    signed,
    stretched,
)
from test_devices import VECTORS, YES, Other, _ids
from test_queue_integrity import Box

from bastion_core import invitation, simulator
from bastion_core.app import create_app
from bastion_core.crypto import invite_signing_message, join_proof
from bastion_core.models import JoinRequest
from bastion_core.simulator import GuardrailError

NONCE = "0123456789abcdef" * 2


@pytest.fixture
def box(tmp_path: Path) -> Box:
    box = Box(tmp_path / "live.db")
    body = complete_body(box.client, box.key, box.public, box.device_id)
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    return box


def test_a_paired_computer_gets_a_code(box: Box) -> None:
    reply = invite(box.client, box.key, box.public)
    assert (reply.status_code, reply.json()["seconds"]) == (200, 600)
    assert reply.headers["cache-control"] == "no-store"
    code = reply.json()["code"]
    assert re.fullmatch(r"ADD-[A-Z2-9]{4}-[A-Z2-9]{4}", code)
    assert invite(box.client, box.key, box.public).json()["code"] != code
    event = box.client.get("/api/audit").json()["events"][0]
    assert (event["action"], event["details"]) == ("device.invite", {"signed_by": box.device_id})
    for path in ("/api/state", "/api/audit", "/api/diagnostics", "/api/audit/verify"):
        assert code not in box.client.get(path).text


def test_nobody_else_gets_one(box: Box) -> None:
    client, url = box.client, "/api/devices/invite"
    message = invite_signing_message(box.app.state.engine.identity.public_key, NONCE)
    good = signed(box.key, box.public, message)
    head = {"X-Bastion-Nonce": NONCE}
    count = client.get("/api/audit").json()["count"]
    refused = [
        client.post(url, json={}, headers=head),
        client.post(url, json=good),
        client.post(url, json=good, headers={"X-Bastion-Nonce": "f" * 32}),
        client.post(url, json=devices_params(client, box.key, box.public, NONCE), headers=head),
        invite(client, *new_key()),
    ]
    assert [r.status_code for r in refused] == [403] * len(refused)
    assert client.get("/api/audit").json()["count"] == count
    assert client.post(url, json=good, headers=head).status_code == 200


def test_not_before_the_setup_ends_nor_past_five(box: Box, tmp_path: Path) -> None:
    early = Box(tmp_path / "early.db")
    assert invite(early.client, early.key, early.public).status_code == 400
    for _ in range(4):
        Other(box)
    reply = invite(box.client, box.key, box.public)
    assert (reply.status_code, "5 computers" in reply.text) == (400, True)


def test_the_desktop_signs_the_same_words() -> None:
    said = json.loads(VECTORS.read_text(encoding="utf-8"))["invite"]
    message = said.pop("message")
    assert invite_signing_message(**said).decode() == message


class New:
    """A computer that is not paired yet."""

    def __init__(self, box: Box, name: str = "Portátil") -> None:
        self.app, self.client, self.name = box.app, box.client, name
        self.key, self.public = new_key()

    approve = Box.approve

    def join(self, code: str, **over):
        return join(self.client, self.public, code, **{"device_name": self.name, **over})


def _code(box: Box) -> str:
    return invite(box.client, box.key, box.public).json()["code"]


def _waiting(box: Box) -> list[dict]:
    return box.client.get("/api/state").json()["pending_actions"]


def _add(who, proposal: dict, **more):
    return who.approve(proposal["id"], "device.add", proposal["params"], **{**YES, **more})


def _open(app) -> TestClient:
    return TestClient(app, base_url="https://testserver")


def test_from_the_code_to_a_computer_that_approves_and_is_revoked(box: Box) -> None:
    client, new = box.client, New(box)
    code = _code(box)
    body = join_body(client, new.public, code)
    reply = client.post("/api/devices/join", json=body)
    assert reply.status_code == 200
    answer = reply.json()
    said = {k: v for k, v in body.items() if k != "proof"} | {"box_public_key": box_key(client)}
    assert answer["box_proof"] == join_proof(stretched(code, box_key(client)), "box", **said)

    (card,) = _waiting(box)
    assert card["id"] == answer["proposal_id"]
    assert (card["action"], card["tier"]) == ("device.add", "red")
    assert card["params"] == {
        "device_name": "Portátil",
        "fingerprint": answer["fingerprint"],
        "public_key": new.public,
    }
    # Until then it can do nothing, not even let itself in.
    assert _add(new, card).status_code == 403
    assert _add(box, card, double_confirmed=False).status_code == 403
    assert _ids(client) == [box.device_id]
    done = _add(box, card)
    assert (done.status_code, done.json()["status"]) == (200, "executed")
    event = client.get("/api/audit").json()["events"][0]
    assert (event["action"], event["details"]["signed_by"]) == ("device.add", box.device_id)

    listed = client.get(
        "/api/devices",
        params=devices_params(client, new.key, new.public, NONCE),
        headers={"X-Bastion-Nonce": NONCE},
    ).json()["devices"]
    assert [(d["label"], d["current"]) for d in listed] == [("PC", False), ("Portátil", True)]
    assert listed[1]["fingerprint"] == answer["fingerprint"]
    restart = {"app_id": "adguard"}
    assert new.approve(box.propose("app.restart", restart), "app.restart", restart).is_success
    # After a restart too, and then it goes.
    again = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    assert _ids(_open(again)) == [box.device_id, listed[1]["id"]]
    gone = {"device_id": listed[1]["id"], "fingerprint": answer["fingerprint"]}
    assert box.approve(box.propose("device.revoke", gone), "device.revoke", gone, **YES).is_success
    late = new.approve(box.propose("app.restart", restart), "app.restart", restart)
    assert late.status_code == 403


def test_a_code_works_once(box: Box) -> None:
    code = _code(box)
    assert New(box).join(code).status_code == 200
    assert New(box).join(code).status_code == 403
    assert len(_waiting(box)) == 1
    # A new code cancels the request made with the one before.
    other = _code(box)
    assert _waiting(box) == []
    assert New(box).join(code).status_code == 403
    assert New(box).join(other).status_code == 200


def test_two_with_the_same_code_make_one_request(box: Box) -> None:
    code = _code(box)
    bodies = [join_body(box.client, New(box).public, code) for _ in range(4)]
    with ThreadPoolExecutor(4) as pool:
        sent = pool.map(lambda b: box.client.post("/api/devices/join", json=b).status_code, bodies)
        assert sorted(sent) == [200, 403, 403, 403]
    assert len(_waiting(box)) == 1


def test_what_does_not_prove_the_code_is_refused(box: Box) -> None:
    client, engine = box.client, box.app.state.engine
    # No invitation, and the code of the factory is not one.
    assert New(box).join("ADD-AAAA-AAAA").status_code == 403
    code = _code(box)
    good = join_body(client, New(box).public, code)
    fake_box = new_key()[1]
    factory = pair_body(client, good["device_public_key"])
    bad = [
        join_body(client, good["device_public_key"], "BSTN-4829-K7Q2"),
        join_body(client, good["device_public_key"], code, box=fake_box),
        {**good, "device_public_key": new_key()[1]},
        {**good, "device_name": "Outro"},
        {**good, "nonce": "f" * 32},
        {k: factory[k] for k in good},
    ]
    for body in bad:
        request = JoinRequest.model_validate(body)
        with pytest.raises(GuardrailError, match="does not work"):
            engine.join(request)
    assert _waiting(box) == []
    assert client.post("/api/devices/join", json=good).status_code == 200


def test_one_address_cannot_end_an_invitation_before_its_time() -> None:
    assert invitation.MAX_FAILURES >= 20 * 5 * invitation.LIFETIME / 60  # nor can twenty


def test_guessing_ends_the_invitation(box: Box, monkeypatch) -> None:
    monkeypatch.setattr(simulator, "MAX_FAILURES", 20)
    code, engine = _code(box), box.app.state.engine
    wrong = JoinRequest.model_validate(join_body(box.client, New(box).public, "ADD-AAAA-AAAA"))
    for _ in range(20):
        with pytest.raises(GuardrailError):
            engine.join(wrong)
    count = box.client.get("/api/audit").json()["count"]
    with pytest.raises(GuardrailError):
        engine.join(wrong)
    assert New(box).join(code).status_code == 403
    assert box.client.get("/api/audit").json()["count"] == count  # no invitation, nothing to log


def test_one_address_has_five_attempts_a_minute(box: Box) -> None:
    sent = [New(box).join("ADD-AAAA-AAAA").status_code for _ in range(6)]
    assert sent == [403] * 5 + [429]


def test_only_a_plain_key_that_is_new(box: Box) -> None:
    code = _code(box)
    for public in (box.public, box.public[:8] + box.public[8:].upper(), "ed25519:" + "g" * 64):
        assert join(box.client, public, code).status_code == 403
    assert _waiting(box) == []
    # Those had the code, so it is not spent.
    assert New(box).join(code).status_code == 200


@pytest.mark.parametrize("when", ["code", "approval"])
def test_both_steps_have_ten_minutes(box: Box, monkeypatch, when: str) -> None:
    code, now = _code(box), time.monotonic()
    later = lambda seconds: monkeypatch.setattr(  # noqa: E731
        invitation.time, "monotonic", lambda: now + seconds
    )
    if when == "code":
        later(601)
        assert New(box).join(code).status_code == 403
        return
    later(590)
    assert New(box).join(code).status_code == 200
    (card,) = _waiting(box)
    later(1180)
    assert _waiting(box) == [card]
    later(1191)
    late = _add(box, card)
    assert (late.status_code, "no longer valid" in late.text) == (403, True)
    assert _waiting(box) == []
    event = box.client.get("/api/audit").json()["events"][0]
    assert (event["action"], event["actor"], event["status"]) == ("device.add", "core", "rejected")


def _revoke_host(box: Box, other: Other) -> None:
    gone = {"device_id": box.device_id}
    waiting = box.propose("device.revoke", gone)
    assert other.approve(waiting, "device.revoke", gone, **YES).is_success


def _use_the_kit(box: Box, other: Other) -> None:
    client = box.client
    kit = client.get("/api/state").json()["recovery_kit"]
    paper = client.post(
        "/api/recovery/renew", json=kit_body(client, other.key, other.public, "renew", kit)
    ).json()["recovery_key"]
    claim = claim_body(client, new_key()[1], paper)
    assert client.post("/api/recovery/claim", json=claim).is_success


def _factory_reset(box: Box, other: Other) -> None:
    waiting = box.propose("system.factory_reset", {})
    assert other.approve(waiting, "system.factory_reset", {}, **YES).is_success


@pytest.mark.parametrize("how", [_revoke_host, _use_the_kit, _factory_reset])
@pytest.mark.parametrize("asked", [False, True])
def test_an_invitation_goes_with_whoever_made_it(box: Box, how, asked: bool) -> None:
    other = Other(box)
    code, new = _code(box), New(box)
    if asked:
        assert new.join(code).is_success
        (card,) = _waiting(box)
    how(box, other)
    left = _ids(box.client)
    assert [p for p in _waiting(box) if p["action"] == "device.add"] == []
    if asked:
        assert _add(other, card).status_code in {400, 403}
    else:
        assert new.join(code).status_code == 403
    assert _ids(box.client) == left


def test_a_restart_cancels_the_request(box: Box) -> None:
    assert New(box).join(_code(box)).is_success
    (card,) = _waiting(box)
    box.app = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    box.client = _open(box.app)
    assert _add(box, card).status_code == 403
    assert _waiting(box) == [] and _ids(box.client) == [box.device_id]


def test_the_network_cannot_ask_for_it_by_name(box: Box) -> None:
    public = new_key()[1]
    params = {"device_name": "x", "fingerprint": "0" * 12, "public_key": public}
    body = {"action": "device.add", "params": params}
    for source in ("user", "ui", "new_device", "local_ai:x"):
        reply = box.client.post("/api/actions/propose", json={**body, "source": source})
        assert reply.status_code == 400
    assert _waiting(box) == []
    assert "device.add" not in box.app.state.copilot._build_system_prompt()


def test_what_is_signed_is_the_key_that_gets_in(box: Box) -> None:
    assert New(box).join(_code(box)).is_success
    (card,) = _waiting(box)
    evil = new_key()[1]
    swapped = {**card, "params": {**card["params"], "public_key": evil}}
    assert _add(box, swapped).status_code == 403
    box.sql("UPDATE action_queue SET params_json = replace(params_json, ?, ?)",
            card["params"]["public_key"], evil)
    assert _add(box, swapped).status_code == 403
    assert _ids(box.client) == [box.device_id]


def test_a_sixth_computer_does_not_fit(box: Box) -> None:
    for _ in range(3):
        Other(box)
    assert New(box).join(_code(box)).is_success
    (card,) = _waiting(box)
    Other(box)
    reply = _add(box, card)
    assert (reply.status_code, "5 computers" in reply.text) == (403, True)
    assert len(_ids(box.client)) == 5


def test_the_owner_may_say_no(box: Box) -> None:
    new = New(box, name="<b>PC</b> da sala")
    code = _code(box)
    for name in ("PC\u202e", "PC\n", "\u200b"):
        assert new.join(code, device_name=name).status_code == 403
    assert new.join(code).is_success
    (card,) = _waiting(box)
    assert card["params"]["device_name"] == new.name
    body = reject_body(box.client, box.key, box.public, card["id"])
    assert box.client.post(f"/api/actions/{card['id']}/reject", json=body).is_success
    assert _add(box, card).status_code == 403
    assert _ids(box.client) == [box.device_id]


def test_both_sides_prove_the_same_way() -> None:
    said = json.loads(VECTORS.read_text(encoding="utf-8"))["join"]
    key = bytes.fromhex(said["stretched"])
    for role in ("client", "box"):
        assert join_proof(key, role, **said["request"]) == said[f"{role}_proof"]
