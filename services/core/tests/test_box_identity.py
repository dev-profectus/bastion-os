"""The box proves who it is, and only its owner finishes the setup or refuses a proposal."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import (
    box_key,
    complete_body,
    new_key,
    pair,
    pair_body,
    reject_body,
    signed,
    stretched,
)

from bastion_core.app import create_app
from bastion_core.crypto import (
    approval_signing_message,
    pairing_key,
    pairing_proof,
    rejection_signing_message,
    response_signing_message,
    verify_ed25519,
    wizard_signing_message,
)

ROOT = Path(__file__).resolve().parents[3]
VECTORS = json.loads(
    (ROOT / "apps/desktop/src/protocol-vectors.json").read_text(encoding="utf-8")
)


def box(db: str | Path = ":memory:", mode: str = "live") -> TestClient:
    app = create_app(db_path=db, mode=mode, agent_secret="identity-test-secret")
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


class Owner:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.key, self.public = new_key()
        self.reply = pair(client, self.public)
        assert self.reply.status_code == 200
        self.device_id = self.reply.json()["device"]["device_id"]

    def complete(self, **choices):
        body = complete_body(self.client, self.key, self.public, self.device_id, **choices)
        return self.client.post("/api/wizard/complete", json=body)


def propose(client: TestClient, action: str = "backup.run_now", params: dict | None = None) -> str:
    body = {"action": action, "params": params or {}}
    return client.post("/api/actions/propose", json=body).json()["id"]


def last_audit(client: TestClient) -> tuple[str, str]:
    event = client.get("/api/audit").json()["events"][0]
    return event["action"], event["status"]


# --- finishing the setup -------------------------------------------------------------------------


def test_only_the_paired_computer_finishes_the_setup() -> None:
    client = box()
    owner = Owner(client)
    stranger, stranger_public = new_key()
    good = complete_body(
        client, owner.key, owner.public, owner.device_id, enable_apps=["adguard"]
    )
    refused = [
        {k: v for k, v in good.items() if k not in ("signature", "device_public_key")},
        {**good, "signature": None},
        complete_body(client, stranger, stranger_public, owner.device_id),
        {**good, "device_public_key": stranger_public},
        # The owner's signature, with other choices.
        {**good, "enable_apps": []},
        {**good, "backup_target": "cloud"},
        {**good, "emergency_kit_printed": False},
    ]

    codes = [client.post("/api/wizard/complete", json=body).status_code for body in refused]

    assert codes == [403] * len(refused)
    assert client.get("/api/state").json()["wizard_completed"] is False
    assert client.app.state.engine.store.list_queue() == []
    assert last_audit(client) == ("wizard.complete", "blocked")
    assert client.post("/api/wizard/complete", json=good).status_code == 200


def test_a_recorded_end_of_setup_is_worthless_after_a_factory_reset() -> None:
    client = box()
    owner = Owner(client)
    recorded = complete_body(client, owner.key, owner.public, owner.device_id)
    assert client.post("/api/wizard/complete", json=recorded).status_code == 200
    reset = propose(client, "system.factory_reset")
    approval = signed(
        owner.key, owner.public, approval_signing_message(reset, "system.factory_reset", {})
    )
    confirmed = {"biometric_verified": True, "double_confirmed": True, **approval}
    assert client.post(f"/api/actions/{reset}/approve", json=confirmed).status_code == 200
    assert pair(client, owner.public).status_code == 200

    assert client.post("/api/wizard/complete", json=recorded).status_code == 403
    assert client.get("/api/state").json()["wizard_completed"] is False


def test_the_setup_only_takes_certified_apps() -> None:
    client = box()
    owner = Owner(client)

    assert owner.complete(enable_apps=["adguard", "other"]).status_code == 400
    assert client.get("/api/state").json()["wizard_completed"] is False
    assert client.app.state.engine.store.list_queue() == []


def test_unsigned_ends_of_setup_are_limited_because_each_one_is_audited() -> None:
    client = box()
    Owner(client)

    codes = [client.post("/api/wizard/complete", json={}).status_code for _ in range(31)]

    assert codes == [403] * 30 + [429]


# --- approving a proposal ------------------------------------------------------------------------


def test_an_approval_given_to_another_box_is_worthless_here() -> None:
    """A second box of the same owner can show a proposal with the id of one that waits here."""
    client, other = box(), box()
    owner = Owner(client)
    target = propose(client)
    what = (target, "backup.run_now", {})
    url = f"/api/actions/{target}/approve"

    def approve(box_public_key: str | None):
        message = approval_signing_message(*what, box_public_key=box_public_key)
        return client.post(url, json=signed(owner.key, owner.public, message)).status_code

    assert approve(box_key(other)) == 403
    assert last_audit(client) == ("backup.run_now", "blocked")
    assert approve(box_key(client)) == 200


def test_a_desktop_from_before_approvals_named_the_box_still_works() -> None:
    client = box()
    owner = Owner(client)
    target = propose(client)
    message = approval_signing_message(target, "backup.run_now", {})

    reply = client.post(
        f"/api/actions/{target}/approve", json=signed(owner.key, owner.public, message)
    )

    assert reply.status_code == 200


# --- refusing a proposal -------------------------------------------------------------------------


def test_only_a_paired_computer_rejects_a_proposal() -> None:
    client = box()
    owner = Owner(client)
    stranger, stranger_public = new_key()
    target, other = propose(client), propose(client)
    url = f"/api/actions/{target}/reject"
    approval = approval_signing_message(target, "backup.run_now", {})
    refused = [
        None,
        {},
        reject_body(client, stranger, stranger_public, target),
        reject_body(client, owner.key, owner.public, other),
        signed(owner.key, owner.public, approval),
        signed(owner.key, owner.public, rejection_signing_message("ed25519:" + "0" * 64, target)),
    ]

    codes = [client.post(url, json=body).status_code for body in refused]

    assert codes == [403] * len(refused)
    assert len(client.get("/api/state").json()["pending_actions"]) == 2
    assert last_audit(client) == ("backup.run_now", "blocked")
    good = reject_body(client, owner.key, owner.public, target)
    assert client.post(url, json=good).json()["status"] == "rejected"


def test_a_signed_rejection_does_not_approve() -> None:
    client = box()
    owner = Owner(client)
    target = propose(client)
    body = reject_body(client, owner.key, owner.public, target)

    assert client.post(f"/api/actions/{target}/approve", json=body).status_code == 403


@pytest.mark.parametrize("params", [{"minutes": 1.0}, {"app_id": "maçã"}])
def test_a_proposal_with_odd_parameters_can_still_be_rejected(params: dict) -> None:
    # JavaScript writes both of these differently, so a signature over them would never match.
    client = box()
    owner = Owner(client)
    target = propose(client, "shield.pause", params)

    body = reject_body(client, owner.key, owner.public, target)
    assert client.post(f"/api/actions/{target}/reject", json=body).status_code == 200


def test_the_sandbox_demo_still_works_without_a_key() -> None:
    client = box(mode="sandbox")
    assert pair(client, "ed25519-web-demo-1234567890").status_code == 200
    target = propose(client)
    assert client.post(f"/api/actions/{target}/reject").status_code == 200
    assert client.post("/api/wizard/complete", json={"enable_apps": []}).status_code == 200


# --- pairing without sending the code ------------------------------------------------------------


def test_the_box_proves_that_it_knows_the_code() -> None:
    client = box()
    _, public = new_key()
    body = pair_body(client, public)

    reply = client.post("/api/wizard/pair", json=body).json()

    asked = {k: v for k, v in body.items() if k != "proof"}
    key = stretched("BSTN-4829-K7Q2", box_key(client))
    assert reply["box_proof"] == pairing_proof(
        key, "box", box_public_key=box_key(client), **asked
    )
    assert reply["box_proof"] != body["proof"]


def test_what_a_fake_box_receives_does_not_open_the_real_one() -> None:
    client = box()
    _, public = new_key()
    _, fake = new_key()

    assert pair(client, public, box=fake).status_code == 403
    assert client.get("/api/state").json()["paired"] is False


@pytest.mark.parametrize("field", ["device_public_key", "device_name", "box_name", "nonce"])
def test_a_relayed_pairing_cannot_be_changed(field: str) -> None:
    client = box()
    _, public = new_key()
    body = pair_body(client, public)
    body[field] = {"device_public_key": new_key()[1], "nonce": "0" * 32}.get(field, "Outro")

    assert client.post("/api/wizard/pair", json=body).status_code == 403


def test_the_code_itself_is_no_longer_accepted() -> None:
    client = box()
    body = {
        "pairing_code": "BSTN-4829-K7Q2",
        "device_name": "PC",
        "device_public_key": new_key()[1],
    }

    assert client.post("/api/wizard/pair", json=body).status_code == 422


def test_wrong_codes_are_still_limited() -> None:
    client = box()
    _, public = new_key()

    replies = [pair(client, public, code="BSTN-AAAA-AAAA") for _ in range(5)]
    late = pair(client, public)

    assert {r.status_code for r in replies} == {403}
    assert late.status_code == 403
    assert "wait" in late.json()["detail"]


def test_two_pairings_at_once_leave_one_device(monkeypatch: pytest.MonkeyPatch) -> None:
    client = box()
    engine = client.app.state.engine
    prove = engine._proof

    def slow_proof(role: str, req) -> str:
        time.sleep(0.1)  # long enough for the others to get past the first check
        return prove(role, req)

    monkeypatch.setattr(engine, "_proof", slow_proof)
    bodies = [pair_body(client, new_key()[1]) for _ in range(6)]

    with ThreadPoolExecutor(6) as pool:
        codes = list(
            pool.map(lambda b: client.post("/api/wizard/pair", json=b).status_code, bodies)
        )

    assert sorted(codes) == [200] + [403] * 5
    assert len(client.get("/api/state").json()["paired_devices"]) == 1


def test_a_paired_computer_repeats_the_code_without_changing_the_box() -> None:
    client = box()
    owner = Owner(client)
    assert owner.complete().status_code == 200
    before = client.get("/api/state").json()

    again = pair(client, owner.public, box_name="Outro nome")

    assert again.status_code == 200
    assert again.json()["recovery_key"] is None
    assert again.json()["device"]["device_id"] == owner.device_id
    assert client.get("/api/state").json() == before
    assert pair(client, owner.public, code="BSTN-AAAA-AAAA").status_code == 403
    assert pair(client, new_key()[1]).status_code == 403


def test_an_interrupted_setup_can_go_on() -> None:
    client = box()
    owner = Owner(client)

    again = pair(client, owner.public).json()

    assert again["recovery_key"] and again["recovery_key"] != owner.reply.json()["recovery_key"]
    assert again["device"]["device_id"] == owner.device_id
    assert len(client.get("/api/state").json()["paired_devices"]) == 1
    assert owner.complete().status_code == 200


# --- the key and the signed answers --------------------------------------------------------------


def test_the_key_survives_a_restart_and_is_private(tmp_path: Path) -> None:
    first = box(tmp_path / "core.db")
    file = tmp_path / "box_ed25519.key"

    assert box_key(box(tmp_path / "core.db")) == box_key(first)
    assert [p.name for p in tmp_path.glob("*.key*")] == [file.name]
    assert file.read_text("ascii") not in first.get("/api/state").text
    if os.name == "posix":
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    fingerprint = hashlib.sha256(bytes.fromhex(box_key(first).split(":")[1])).hexdigest()
    assert first.get("/api/state").json()["box_fingerprint"] == (
        f"SHA256:{fingerprint[:24].upper()}"
    )


@pytest.mark.parametrize("content", ["", "zz", "ab" * 31, "é"])
def test_a_damaged_key_stops_the_core(tmp_path: Path, content: str) -> None:
    file = tmp_path / "box_ed25519.key"
    file.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match="box_ed25519.key is damaged"):
        box(tmp_path / "core.db")
    assert file.read_text(encoding="utf-8") == content


@pytest.mark.parametrize(
    ("method", "target", "body", "status"),
    [
        ("GET", "/api/state", None, 200),
        ("GET", "/api/queue?status=pending&limit=5", None, 200),
        ("POST", "/api/actions/propose", {"action": "backup.run_now"}, 200),
        ("POST", "/api/actions/propose", {"action": "nope"}, 400),
        ("POST", "/api/actions/act-0/reject", {}, 404),
        ("GET", "/api/none", None, 404),
        ("GET", "/api/queue?limit=0", None, 422),
    ],
)
def test_every_answer_is_signed_for_its_request(
    method: str, target: str, body: dict | None, status: int
) -> None:
    client = box()
    nonce = secrets.token_hex(16)
    raw = json.dumps(body).encode() if body is not None else b""

    reply = client.request(
        method,
        target,
        content=raw,
        headers={"x-bastion-nonce": nonce, "content-type": "application/json"},
    )

    assert reply.status_code == status
    said = {
        "method": method,
        "target": target,
        "nonce": nonce,
        "request_sha256": hashlib.sha256(raw).hexdigest(),
        "status": status,
        "body": reply.content,
    }
    signature = reply.headers["x-bastion-signature"]
    assert verify_ed25519(box_key(client), response_signing_message(**said), signature)
    other = {
        "method": "PUT",
        "target": "/api/audit",
        "nonce": "0" * 32,
        "request_sha256": "0" * 64,
        "status": 201,
        "body": b"{}",
    }
    for field, value in other.items():
        changed = response_signing_message(**{**said, field: value})
        assert not verify_ed25519(box_key(client), changed, signature)


def test_refusals_before_the_api_are_signed_and_large_bodies_still_stop() -> None:
    client = box()
    headers = {"x-bastion-nonce": "ab" * 16}

    foreign = client.get("/api/state", headers={**headers, "host": "evil.example"})
    large = client.post("/api/actions/propose", content=b"x" * 70_000, headers=headers)

    assert foreign.status_code == 400
    assert "x-bastion-signature" in foreign.headers
    assert large.status_code == 413


def test_an_error_inside_the_box_is_signed_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unsigned, the desktop says that whoever answered did not prove to be the box."""
    client = box()

    def disk_full(**_: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(client.app.state.engine.store, "list_queue", disk_full)
    nonce = secrets.token_hex(16)
    reply = client.get("/api/queue", headers={"x-bastion-nonce": nonce})

    assert (reply.status_code, reply.json()) == (500, {"detail": "Internal Server Error"})
    assert reply.headers["cache-control"] == "no-store"
    said = response_signing_message(
        method="GET",
        target="/api/queue",
        nonce=nonce,
        request_sha256=hashlib.sha256(b"").hexdigest(),
        status=500,
        body=reply.content,
    )
    assert verify_ed25519(box_key(client), said, reply.headers["x-bastion-signature"])


@pytest.mark.parametrize("nonce", [None, "", "zz" * 16, "ab" * 15, "ab" * 17])
def test_without_a_proper_nonce_nothing_is_signed(nonce: str | None) -> None:
    headers = {} if nonce is None else {"x-bastion-nonce": nonce}

    assert "x-bastion-signature" not in box().get("/api/state", headers=headers).headers


def test_the_desktop_may_read_the_signature() -> None:
    origin = {"origin": "http://tauri.localhost"}
    client = box()

    preflight = client.options(
        "/api/state",
        headers={
            **origin,
            "access-control-request-method": "GET",
            "access-control-request-headers": "x-bastion-nonce",
        },
    )
    reply = client.get("/api/state", headers=origin)

    assert "x-bastion-nonce" in preflight.headers["access-control-allow-headers"]
    assert "x-bastion-signature" in reply.headers["access-control-expose-headers"].lower()


# --- the same bytes as the desktop ---------------------------------------------------------------


def test_the_messages_are_the_ones_the_desktop_builds() -> None:
    pairing, response = VECTORS["pairing"], VECTORS["response"]
    key = pairing_key(pairing["code"], pairing["request"]["box_public_key"])
    assert key.hex() == pairing["stretched"]
    assert pairing_proof(key, "client", **pairing["request"]) == pairing["client_proof"]
    assert pairing_proof(key, "box", **pairing["request"]) == pairing["box_proof"]

    said = {k: v for k, v in response.items() if k not in ("public_key", "signature", "body")}
    message = response_signing_message(**said, body=response["body"].encode())
    assert verify_ed25519(response["public_key"], message, response["signature"])

    assert wizard_signing_message(**VECTORS["wizard"]["request"]).decode() == (
        VECTORS["wizard"]["message"]
    )
    approve = VECTORS["approve"]
    what = (approve["proposal_id"], approve["action"], approve["params"])
    assert approval_signing_message(*what, box_public_key=approve["box_public_key"]).decode() == (
        approve["message"]
    )
    reject = VECTORS["reject"]
    assert rejection_signing_message(reject["box_public_key"], reject["proposal_id"]).decode() == (
        reject["message"]
    )
