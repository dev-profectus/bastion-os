"""One more computer: a code that works once, and a key that a paired computer approves."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from owner import complete_body, devices_params, invite, new_key, signed
from test_devices import VECTORS, Other
from test_queue_integrity import Box

from bastion_core.crypto import invite_signing_message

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
