"""Whoever holds the Emergency Kit can take the box over, and nobody else can."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import unicodedata
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import (
    box_key,
    claim_body,
    complete_body,
    kit_body,
    new_key,
    pair,
    signed,
)

from bastion_core.app import create_app
from bastion_core.crypto import (
    approval_signing_message,
    recovery_box_proof,
    recovery_claim_message,
    recovery_secrets,
    recovery_step_message,
)
from bastion_core.recovery import Kit, new_recovery_key

ROOT = Path(__file__).resolve().parents[3]
VECTORS = json.loads(
    (ROOT / "apps/desktop/src/protocol-vectors.json").read_text(encoding="utf-8")
)
REFUSED = "This Emergency Kit does not open the box"


def box(db: str | Path = ":memory:", mode: str = "live") -> TestClient:
    app = create_app(db_path=db, mode=mode, agent_secret="recovery-test-secret")
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


class Computer:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.key, self.public = new_key()

    def set_up(self, *, kit_saved: bool = True) -> str:
        """Pair, finish the setup and return the key of the Emergency Kit."""
        reply = pair(self.client, self.public).json()
        body = complete_body(
            self.client,
            self.key,
            self.public,
            reply["device"]["device_id"],
            emergency_kit_printed=kit_saved,
        )
        assert self.client.post("/api/wizard/complete", json=body).status_code == 200
        return reply["recovery_key"]

    def claim(self, recovery_key: str, **over):
        body = claim_body(self.client, self.public, recovery_key, **over)
        return self.client.post("/api/recovery/claim", json=body)

    def step(self, step: str, kit: str | None):
        body = kit_body(self.client, self.key, self.public, step, kit)
        return self.client.post(f"/api/recovery/{step}", json=body)

    def approves(self) -> int:
        body = {"action": "backup.change_target", "params": {"target": "local"}}
        proposal = self.client.post("/api/actions/propose", json=body).json()["id"]
        message = approval_signing_message(
            proposal, body["action"], body["params"], box_public_key=box_key(self.client)
        )
        yes = {"biometric_verified": True, "double_confirmed": True}
        return self.client.post(
            f"/api/actions/{proposal}/approve",
            json={**yes, **signed(self.key, self.public, message)},
        ).status_code


def state(client: TestClient) -> dict:
    return client.get("/api/state").json()


def owners(client: TestClient) -> list[str]:
    return [device["public_key"] for device in state(client)["paired_devices"]]


def last_audit(client: TestClient) -> tuple[str, str]:
    event = client.get("/api/audit").json()["events"][0]
    return event["action"], event["status"]


# --- taking the box over -------------------------------------------------------------------------


def test_the_kit_hands_the_box_to_a_new_computer_and_drops_the_old_one() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    paper = old.set_up()
    before = state(client)

    reply = new.claim(paper)

    assert reply.status_code == 200
    assert owners(client) == [new.public]
    assert new.approves() == 200
    assert old.approves() == 403
    assert last_audit(client) == ("backup.change_target", "blocked")
    after = state(client)
    assert after["recovery_kit"] == reply.json()["recovery_kit"] != before["recovery_kit"]
    assert (before["recovery_kit_saved"], after["recovery_kit_saved"]) == (True, False)
    kept = ("box_name", "language", "wizard_completed", "box_fingerprint")
    assert [after[k] for k in kept] == [before[k] for k in kept]


def test_the_box_proves_that_it_knows_the_kit() -> None:
    client = box()
    paper, new = Computer(client).set_up(), Computer(client)
    body = claim_body(client, new.public, paper)

    reply = client.post("/api/recovery/claim", json=body).json()

    said = {k: body[k] for k in ("nonce", "device_public_key", "device_name")}
    claim = recovery_claim_message(box_public_key=box_key(client), **said)
    _, proof_key = recovery_secrets(paper, box_key(client))
    assert reply["box_proof"] == recovery_box_proof(proof_key, claim)
    # What the computer sent is not enough to make that proof.
    assert reply["box_proof"] not in json.dumps(body)


def test_only_the_right_kit_opens_the_box() -> None:
    client, other = box(), box()
    old, new = Computer(client), Computer(client)
    paper = old.set_up()
    elsewhere = Computer(other).set_up()
    before = state(client)

    replies = [
        new.claim(new_recovery_key()),
        new.claim(elsewhere),
        # The right Kit, for a fake box that passes on what it got.
        new.claim(paper, box=box_key(other)),
        new.claim("BSTN-4829-K7Q2"),
    ]

    assert [(r.status_code, r.json()["detail"]) for r in replies] == [(403, REFUSED)] * 4
    assert last_audit(client) == ("recovery.claim", "blocked")
    assert state(client) == before
    assert new.claim(paper).status_code == 200


@pytest.mark.parametrize("field", ["nonce", "device_public_key", "device_name", "signature"])
def test_a_claim_cannot_be_changed(field: str) -> None:
    client = box()
    old, new, thief = Computer(client), Computer(client), Computer(client)
    body = claim_body(client, new.public, old.set_up())
    other = {
        "nonce": "0" * 32,
        "device_public_key": thief.public,
        "device_name": "PC de outra pessoa",
        "signature": "0" * 128,
    }

    reply = client.post("/api/recovery/claim", json={**body, field: other[field]})

    assert reply.status_code == 403
    assert owners(client) == [old.public]


def test_a_claim_works_once() -> None:
    client = box()
    paper, first, second = Computer(client).set_up(), Computer(client), Computer(client)
    body = claim_body(client, first.public, paper)
    assert client.post("/api/recovery/claim", json=body).status_code == 200

    again = client.post("/api/recovery/claim", json=body)
    assert (again.status_code, "recovery_key" in again.json()) == (403, False)

    # Not even once another computer has used the same Kit in between.
    assert second.claim(paper).status_code == 200
    assert client.post("/api/recovery/claim", json=body).status_code == 403
    assert owners(client) == [second.public]


@pytest.mark.parametrize("shown", ["not-a-real-public-key", "{}\n", " {}", "{}00"])
def test_a_live_box_only_takes_computers_that_can_sign(shown: str) -> None:
    client = box()
    old = Computer(client)
    _, public = new_key()
    body = claim_body(client, shown.format(public), old.set_up())

    assert client.post("/api/recovery/claim", json=body).status_code == 403
    assert owners(client) == [old.public]


def test_a_box_without_a_finished_setup_has_nothing_to_recover() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    assert new.claim(new_recovery_key()).status_code == 403

    paper = pair(client, old.public).json()["recovery_key"]

    assert new.claim(paper).status_code == 403
    assert owners(client) == [old.public]
    assert old.step("renew", state(client)["recovery_kit"]).status_code == 403


def test_two_recoveries_at_once_leave_one_computer(monkeypatch: pytest.MonkeyPatch) -> None:
    client = box()
    engine = client.app.state.engine
    paper = Computer(client).set_up()
    persist = engine._persist_state

    def slowly() -> None:
        time.sleep(0.1)  # long enough for the others to arrive
        persist()

    monkeypatch.setattr(engine, "_persist_state", slowly)
    computers = [Computer(client) for _ in range(5)]
    bodies = [claim_body(client, computer.public, paper) for computer in computers]

    with ThreadPoolExecutor(5) as pool:
        replies = list(pool.map(lambda b: client.post("/api/recovery/claim", json=b), bodies))

    # The Kit works until its successor is saved, so each of them had its turn.
    assert [r.status_code for r in replies] == [200] * 5
    [owner] = owners(client)
    winner = next(c for c in computers if c.public == owner)
    kits = [reply.json()["recovery_kit"] for reply in replies]
    keys = [reply.json()["recovery_key"] for reply in replies]
    assert kits == [Kit.of(key, box_key(client)).id for key in keys]  # each got its own
    assert state(client)["recovery_kit"] == kits[computers.index(winner)]
    losers = [c.step("confirm", kit) for c, kit in zip(computers, kits, strict=True)]
    assert sorted(r.status_code for r in losers) == [200] + [403] * 4


def test_attempts_are_limited_apart_from_the_pairing() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    paper = old.set_up()

    codes = [new.claim(new_recovery_key()).status_code for _ in range(5)]
    late = new.claim(paper)

    assert codes == [403] * 5
    assert late.status_code == 429
    assert int(late.headers["retry-after"]) > 0
    assert pair(client, old.public).status_code == 200  # the code still works

    # From another address the owner is not held up.
    elsewhere = TestClient(client.app, base_url="https://testserver", client=("10.0.0.9", 5))
    body = claim_body(client, new.public, paper)
    assert elsewhere.post("/api/recovery/claim", json=body).status_code == 200


def test_failed_pairings_do_not_block_the_recovery() -> None:
    client = box()
    paper, new = Computer(client).set_up(), Computer(client)
    for _ in range(6):
        assert pair(client, new.public, code="BSTN-AAAA-AAAA").status_code == 403

    assert new.claim(paper).status_code == 200


# --- from one Kit to the next --------------------------------------------------------------------


def test_the_old_kit_dies_only_when_the_new_one_is_saved() -> None:
    client = box()
    paper, first, second = Computer(client).set_up(), Computer(client), Computer(client)
    first.claim(paper)  # the answer is lost

    reply = second.claim(paper).json()
    done = second.step("confirm", reply["recovery_kit"])

    assert (done.status_code, done.json()["recovery_kit_saved"]) == (200, True)
    assert first.claim(paper).status_code == 403
    assert owners(client) == [second.public]
    assert first.claim(reply["recovery_key"]).status_code == 200


def test_a_kit_never_saved_dies_with_the_next_one() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    paper = old.set_up()
    forgotten = old.step("renew", state(client)["recovery_kit"]).json()
    last = old.step("renew", forgotten["recovery_kit"]).json()

    assert new.claim(forgotten["recovery_key"]).status_code == 403
    assert new.claim(paper).status_code == 200
    # Using the paper settles which one it is: the one waiting to be saved is gone.
    assert new.claim(last["recovery_key"]).status_code == 403


def test_using_the_new_kit_before_it_is_confirmed_ends_the_old_one() -> None:
    client = box()
    old, new, thief = Computer(client), Computer(client), Computer(client)
    paper = old.set_up()
    pending = old.step("renew", state(client)["recovery_kit"]).json()

    assert new.claim(pending["recovery_key"]).status_code == 200
    assert thief.claim(paper).status_code == 403
    assert owners(client) == [new.public]


def test_a_kit_that_was_not_saved_still_opens_the_box() -> None:
    client = box()
    paper, new = Computer(client).set_up(kit_saved=False), Computer(client)
    assert state(client)["recovery_kit_saved"] is False

    assert new.claim(paper).status_code == 200


def test_only_the_paired_computer_makes_and_saves_kits() -> None:
    client = box()
    old, stranger = Computer(client), Computer(client)
    old.set_up()
    kit = state(client)["recovery_kit"]
    renew = kit_body(client, old.key, old.public, "renew", kit)

    for step in ("renew", "confirm"):
        url = f"/api/recovery/{step}"
        assert stranger.step(step, kit).status_code == 403
        assert last_audit(client) == (f"recovery.{step}", "blocked")
        assert client.post(url, json={}).status_code == 403
        assert client.post(url, json={**renew, "signature": None}).status_code == 403
        assert old.step(step, None).status_code == 403
        assert old.step(step, "0" * 16).status_code == 403
    assert client.post("/api/recovery/confirm", json=renew).status_code == 403
    assert state(client)["recovery_kit"] == kit

    assert client.post("/api/recovery/renew", json=renew).status_code == 200
    assert client.post("/api/recovery/renew", json=renew).status_code == 403  # repeated
    assert state(client)["recovery_kit"] != kit


def test_a_replaced_computer_makes_no_kits() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    reply = new.claim(old.set_up()).json()

    assert old.step("renew", reply["recovery_kit"]).status_code == 403
    assert old.step("confirm", reply["recovery_kit"]).status_code == 403
    assert new.step("confirm", reply["recovery_kit"]).status_code == 200


def test_a_factory_reset_ends_every_kit() -> None:
    client = box()
    old, new = Computer(client), Computer(client)
    paper = old.set_up()
    proposal = client.post("/api/actions/propose", json={"action": "system.factory_reset"})
    proposal_id = proposal.json()["id"]
    message = approval_signing_message(proposal_id, "system.factory_reset", {})
    yes = {"biometric_verified": True, "double_confirmed": True}
    body = {**yes, **signed(old.key, old.public, message)}
    assert client.post(f"/api/actions/{proposal_id}/approve", json=body).status_code == 200

    assert state(client)["recovery_kit"] is None
    assert new.claim(paper).status_code == 403
    # The next owner sets the box up, and the paper of the one before stays worthless.
    Computer(client).set_up()
    assert new.claim(paper).status_code == 403


# --- when it is interrupted ----------------------------------------------------------------------


@pytest.mark.parametrize("broken", ["save_kv", "upsert_action", "save_audit_event"])
@pytest.mark.parametrize(
    "step", ["pair", "setup", "claim", "renew", "confirm", "device.revoke", "system.factory_reset"]
)
def test_what_cannot_be_kept_whole_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str, broken: str
) -> None:
    """The disk fills up half way: neither the memory, nor the database, nor the audit log moves."""
    db = tmp_path / "core.db"
    client = box(db)
    engine = client.app.state.engine
    old, new = Computer(client), Computer(client)
    if step == "setup":
        device = pair(client, old.public).json()["device"]["device_id"]
    elif step != "pair":
        paper = old.set_up()
    action = "." in step
    if action:
        other = engine._new_device("Outro", new.public)
        engine.paired_devices.append(other)
        engine._persist_state()
        device = other.device_id
        params = {"device_id": device} if step == "device.revoke" else {}
        body = {"action": step, "params": params}
        proposal = client.post("/api/actions/propose", json=body).json()["id"]
        message = approval_signing_message(
            proposal, step, params, box_public_key=box_key(client)
        )

    def attempt():
        if step == "pair":
            return pair(client, old.public)
        if step == "setup":
            body = complete_body(client, old.key, old.public, device, enable_apps=["adguard"])
            return client.post("/api/wizard/complete", json=body)
        if step == "claim":
            return new.claim(paper)
        if action:
            yes = {"biometric_verified": True, "double_confirmed": True}
            body = {**yes, **signed(old.key, old.public, message)}
            return client.post(f"/api/actions/{proposal}/approve", json=body)
        return old.step(step, state(client)["recovery_kit"])

    def kept() -> list:
        return [
            state(client),
            engine.store.load_kv("appliance_state"),
            engine.store.list_queue(),
            client.get("/api/audit").json(),
            state(box(db)),  # after a restart
        ]

    before = kept()
    writes = getattr(engine.store, broken)

    def disk_full(*args) -> None:
        writes(*args)
        raise sqlite3.OperationalError("database or disk is full")

    with monkeypatch.context() as patch:
        patch.setattr(engine.store, broken, disk_full)
        code = attempt().status_code
    if code == 200:  # this step does not write there
        assert broken == "upsert_action" and not action and step != "setup"
        return

    assert code == 500
    assert kept() == before
    assert attempt().status_code == 200
    assert client.get("/api/audit").json()["chain_valid"] is True


def test_what_was_answered_survives_a_power_cut(tmp_path: Path) -> None:
    """The old Kit is destroyed once the box says that the new one is kept."""
    engine = box(tmp_path / "core.db").app.state.engine

    assert engine.store._conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL


# --- what the box keeps --------------------------------------------------------------------------


def test_kits_survive_a_restart_and_the_key_is_kept_nowhere(tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    first = box(db)
    old = Computer(first)
    paper = old.set_up()
    pending = old.step("renew", state(first)["recovery_kit"]).json()
    kit = state(first)["recovery_kit"]

    client = box(db)

    assert (state(client)["recovery_kit"], state(client)["recovery_kit_saved"]) == (kit, False)
    kept = b"".join(f.read_bytes() for f in tmp_path.iterdir())
    for key in (paper, pending["recovery_key"]):
        seed, _ = recovery_secrets(key, box_key(client))
        plain = key.replace("-", "")
        hashed = [hashlib.sha256(k.encode()).hexdigest() for k in (key, plain)]
        for secret in (key, plain, seed.hex(), *hashed):
            assert secret.encode() not in kept
            assert secret not in client.get("/api/audit").text
            assert secret not in client.get("/api/state").text

    body = claim_body(client, Computer(client).public, paper)
    assert client.post("/api/recovery/claim", json=body).status_code == 200
    assert box(db).post("/api/recovery/claim", json=body).status_code == 403  # still spent


def test_the_kit_of_an_older_version_opens_nothing_and_is_forgotten(tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    first = box(db)
    old = Computer(first)
    old.set_up()
    leaked = "BSTN-ABCD-EFGH-JKLM-NPQR-STUV"
    store = first.app.state.engine.store
    saved = store.load_kv("appliance_state")
    del saved["recovery_kits"]
    saved["recovery_key_hash"] = hashlib.sha256(leaked.encode()).hexdigest()
    store.save_kv("appliance_state", saved)

    client = old.client = box(db)

    kept = client.app.state.engine.store.load_kv("appliance_state")
    assert ("recovery_key_hash" in kept, "recovery_kits" in kept) == (False, True)
    assert (state(client)["recovery_kit"], state(client)["recovery_kit_saved"]) == (None, False)
    assert owners(client) == [old.public]
    new = Computer(client)
    assert new.claim(leaked).status_code == 403
    assert old.step("confirm", None).status_code == 403  # there is nothing to save yet

    renewed = old.step("renew", None).json()
    assert old.step("confirm", renewed["recovery_kit"]).status_code == 200
    assert new.claim(renewed["recovery_key"]).status_code == 200


def test_a_box_with_another_identity_forgets_its_kits(tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    paper = Computer(box(db)).set_up()
    (tmp_path / "box_ed25519.key").unlink()

    client = box(db)

    assert state(client)["recovery_kit"] is None
    assert Computer(client).claim(paper).status_code == 403


def test_the_sandbox_shows_the_whole_flow_without_a_device_key() -> None:
    client = box(mode="sandbox")
    paper = pair(client, "browser-demo-public-key").json()["recovery_key"]
    assert client.post("/api/wizard/complete", json={}).status_code == 200
    body = claim_body(client, "another-browser-demo-key", paper)

    assert client.post("/api/recovery/claim", json=body).status_code == 200
    assert client.post("/api/recovery/confirm", json={}).status_code == 200
    assert client.post("/api/recovery/renew", json={}).status_code == 200


# --- the sheet of paper --------------------------------------------------------------------------


def printed(client: TestClient, language: str) -> str:
    kit = {"recovery_key": "BSTN-ABCD-EFGH-JKLM-NPQR-STUV", "language": language}
    pdf = client.post("/api/emergency-kit/pdf", json=kit).content
    # Only the newline is the separator: a "\r" before it is the last byte of the data.
    streams = re.findall(rb"stream\r?\n(.*?)\nendstream", pdf, re.DOTALL)
    page = b"".join(zlib.decompress(s) for s in streams if s[:1] == b"x").decode("latin-1")
    return " ".join(re.findall(r"\((.*?)\) Tj", page))


@pytest.mark.parametrize("language", ["pt", "en"])
def test_the_paper_names_what_the_app_really_shows(language: str) -> None:
    texts = (ROOT / "apps/desktop/src/i18n.ts").read_text(encoding="utf-8")
    shown = dict(zip(("pt", "en"), re.findall(r'recoverWithKit: "(.+?)"', texts), strict=True))
    security = dict(zip(("pt", "en"), re.findall(r'navAudit: "(.+?)"', texts), strict=True))
    plain = unicodedata.normalize("NFKD", shown[language]).encode("ascii", "ignore").decode()
    where = unicodedata.normalize("NFKD", security[language]).encode("ascii", "ignore").decode()

    paper = printed(box(), language)

    assert "BSTN-ABCD-EFGH-JKLM-NPQR-STUV" in paper
    assert f"'{plain}'" in paper
    assert where in paper
    assert not re.search("biometri|hello|touch id", paper, re.IGNORECASE)


# --- the same bytes as the desktop ---------------------------------------------------------------


def test_new_keys_have_a_hundred_random_bits() -> None:
    keys = {new_recovery_key() for _ in range(200)}

    assert len(keys) == 200
    assert all(re.fullmatch(r"BSTN(-[A-HJ-NP-Z2-9]{4}){5}", key) for key in keys)


@pytest.mark.parametrize("copied", [" bstn abcd efgh jklm npqr stuv ", "BSTNABCDEFGHJKLMNPQRSTUV"])
def test_a_key_may_be_copied_loosely_from_the_paper(copied: str) -> None:
    printed = "BSTN-ABCD-EFGH-JKLM-NPQR-STUV"

    assert recovery_secrets(copied, "ed25519:aa") == recovery_secrets(printed, "ed25519:aa")
    assert recovery_secrets(printed, "ed25519:ab") != recovery_secrets(printed, "ed25519:aa")


def test_the_messages_are_the_ones_the_desktop_builds() -> None:
    vector = VECTORS["recovery"]
    said = vector["request"]
    _, proof_key = recovery_secrets(vector["recovery_key"], said["box_public_key"])
    kit = Kit.of(vector["recovery_key"], said["box_public_key"])
    claim = recovery_claim_message(**said)

    assert claim.decode() == vector["claim"]
    assert (kit.signer, kit.id) == (vector["signer"], vector["kit"])
    assert recovery_box_proof(proof_key, claim) == vector["box_proof"]
    assert recovery_step_message(said["box_public_key"], "renew", None).decode() == vector["renew"]
    assert recovery_step_message(said["box_public_key"], "confirm", kit.id).decode() == (
        vector["confirm"]
    )
