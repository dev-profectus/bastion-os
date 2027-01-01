"""What a device on the same network can do to a live box without any credentials."""

from __future__ import annotations

import inspect
import json
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import approve, complete_body, invite, join, new_key, pair, reject_body
from test_queue_integrity import Box

from bastion_core import simulator
from bastion_core.ai_copilot import LLMPlanOutput
from bastion_core.app import create_app
from bastion_core.audit_export import json_entry, to_csv
from bastion_core.limits import RequestLimiter
from bastion_core.models import MAX_PARAMS_BYTES
from bastion_core.simulator import MAX_WAITING

JSON = {"content-type": "application/json"}
CHAT = {"message": "ajuda"}


def live_app(db: str | Path = ":memory:"):
    # Nobody answers there: a model on the computer of whoever runs the tests may say anything.
    nobody = "http://127.0.0.1:9"
    return create_app(db_path=db, mode="live", agent_secret="lan-test-secret", ollama_url=nobody)


def client_of(app) -> TestClient:
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


def test_nobody_outside_the_core_can_queue_an_auto_heal() -> None:
    app = live_app()
    client = client_of(app)

    reply = client.post(
        "/api/actions/propose", json={"action": "app.auto_heal", "params": {"app_id": "adguard"}}
    )

    # It runs without approval and is the same command as app.restart, which needs a signature.
    assert reply.status_code == 400
    assert app.state.engine.store.list_queue() == []


def test_the_model_cannot_queue_an_auto_heal(monkeypatch) -> None:
    app = live_app()
    plan = LLMPlanOutput(
        reply_pt="Vou recuperar o servico.",
        proposed_action={"action": "app.auto_heal", "params": {"app_id": "adguard"}},
    )
    monkeypatch.setattr(app.state.copilot, "_call_ollama", lambda _message: plan)

    body = client_of(app).post("/api/ai/chat", json={"message": "ajuda"}).json()

    assert body["guardrail_blocked"] is True
    assert body["proposal"] is None
    assert app.state.engine.store.list_queue() == []
    assert "app.auto_heal" not in app.state.copilot._build_system_prompt()


def nested(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


UNSAFE_PARAMS = {
    "lone surrogate": '{"app_id":"\\ud800"}',
    "nested": nested(200),
    "not a number": '{"minutes":NaN}',
    "list": '{"app_id":["nextcloud"]}',
    "too long": json.dumps({"app_id": "a" * 2000}),
}
READS = (
    "/api/state",
    "/api/alerts",
    "/api/queue",
    "/api/audit",
    "/api/metrics",
)


@pytest.mark.parametrize("params", UNSAFE_PARAMS.values(), ids=UNSAFE_PARAMS.keys())
def test_params_no_reply_could_carry_are_refused_and_not_stored(params: str) -> None:
    app = live_app()
    client = client_of(app)

    reply = client.post(
        "/api/actions/propose",
        content=f'{{"action":"app.restart","params":{params}}}',
        headers=JSON,
    )

    assert reply.status_code == 400
    assert app.state.engine.store.list_queue() == []
    assert [client.get(path).status_code for path in READS] == [200] * len(READS)


@pytest.mark.parametrize("params", ['{"app_id":"\\ud800"}', nested(200)], ids=["text", "nested"])
def test_a_box_already_poisoned_answers_again(params: str, tmp_path: Path) -> None:
    db = tmp_path / "core.db"
    engine = live_app(db).state.engine
    good = engine.propose_action(action="app.restart", params={"app_id": "nextcloud"})
    bad = engine.propose_action(action="app.update", params={"app_id": "nextcloud"})
    details = f'{{"proposal_id":"{bad.id}","params":{params}}}'
    # As version 1.6.0 stored it: proposal and audit entry, the latter with a valid hash.
    engine.store._conn.execute(
        "UPDATE action_queue SET params_json = ? WHERE id = ?", (params, bad.id)
    )
    engine.audit.record(
        actor="user",
        action="app.update",
        tier=bad.tier,
        status="pending_approval",
        summary_pt="x",
        summary_en="x",
        details=json.loads(details),
    )
    engine.store._conn.close()

    client = client_of(live_app(db))

    assert [client.get(path).status_code for path in READS] == [200] * len(READS)
    assert [p["id"] for p in client.get("/api/state").json()["pending_actions"]] == [good.id]
    assert client.get("/api/audit").json()["chain_valid"] is True
    assert client.get("/api/audit/verify").json()["entries_checked"] == 3
    report, rows = client.app.state.engine.audit.export_persisted()
    json.dumps([json_entry(row) for row in rows], allow_nan=False).encode()
    assert to_csv(rows, report).encode()


def restart(client: TestClient):
    return client.post(
        "/api/actions/propose", json={"action": "app.restart", "params": {"app_id": "adguard"}}
    )


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/emergency-kit/pdf", '{"recovery_key": "BSTN-SECRET-%s"}' % ("X" * 64)),
        ("/api/emergency-kit/pdf", '{"recovery_key": NaN}'),
        ("/api/emergency-kit/pdf", '{"recovery_key": "BSTN-SECRET-\\ud800"}'),
        ("/api/recovery/claim", '{"device_name": "BSTN-SECRET-\\ud800"}'),
        ("/api/wizard/pair", '{"proof": "BSTN-SECRET-\\ud800"}'),
        ("/api/actions/propose", '{"action": "BSTN-SECRET-\\ud800"}'),
        ("/api/ai/chat", '{"message": "BSTN-SECRET-\\ud800"}'),
        ("/api/actions/x/approve", '{"biometric_verified": Infinity}'),
    ],
)
def test_a_refusal_never_repeats_what_was_sent(path: str, body: str) -> None:
    reply = client_of(live_app()).post(
        path, content=body, headers={**JSON, "x-bastion-nonce": "ab" * 16}
    )

    assert reply.status_code == 422
    assert "x-bastion-signature" in reply.headers
    assert "SECRET" not in reply.text
    assert {key for problem in reply.json()["detail"] for key in problem} == {"type", "loc", "msg"}


def test_making_the_sheet_is_limited_and_does_not_hold_up_the_rest() -> None:
    client = client_of(live_app())
    body = {"recovery_key": "BSTN-TEST-ONLY"}

    codes = [client.post("/api/emergency-kit/pdf", json=body).status_code for _ in range(31)]

    assert codes == [200] * 30 + [429]
    assert restart(client).status_code == 200


def test_a_large_body_is_refused_with_or_without_its_length() -> None:
    client = client_of(live_app())
    body = json.dumps({"action": "app.restart", "params": {"app_id": "a" * 70_000}}).encode()

    declared = client.post("/api/actions/propose", content=body, headers=JSON)
    chunked = client.post(
        "/api/actions/propose", content=iter([body[:40_000], body[40_000:]]), headers=JSON
    )

    assert (declared.status_code, chunked.status_code) == (413, 413)
    assert declared.headers["cache-control"] == chunked.headers["cache-control"] == "no-store"


def test_proposals_and_chats_share_a_limit_per_minute() -> None:
    app = live_app()
    client = client_of(app)

    codes = [restart(client).status_code for _ in range(29)]
    codes.append(client.post("/api/ai/chat", json={"message": "restart"}).status_code)
    late = [restart(client), client.post("/api/ai/chat", json={"message": "restart"})]

    assert set(codes) == {200}
    assert [r.status_code for r in late] == [429, 429]
    assert int(late[0].headers["retry-after"]) >= 1
    assert len(app.state.engine.store.list_queue(limit=500)) == 30
    # Reading and deciding are not held up by whoever used the proposals up.
    key, public = new_key()
    assert pair(client, public).status_code == 200
    pending = client.get("/api/state").json()["pending_actions"]
    target = pending[0]["id"]
    signed = reject_body(client, key, public, target)
    assert client.post(f"/api/actions/{target}/reject", json=signed).status_code == 200


def test_unsigned_approvals_are_limited_because_each_one_is_audited() -> None:
    client = client_of(live_app())
    proposal = restart(client).json()["id"]

    url = f"/api/actions/{proposal}/approve"

    codes = [client.post(url, json={}).status_code for _ in range(31)]

    assert codes == [403] * 30 + [429]


def test_the_limit_is_per_device_and_forgets_old_requests() -> None:
    clock = [0.0]
    limiter = RequestLimiter(limit=2, window=60.0, max_clients=2, clock=lambda: clock[0])

    assert [limiter.wait("a"), limiter.wait("a")] == [0, 0]
    assert limiter.wait("a") == 60
    assert limiter.wait("b") == 0
    clock[0] = 61.0
    assert limiter.wait("a") == 0
    for client in "cdefg":
        limiter.wait(client)
    assert len(limiter._seen) <= 2


def test_a_busy_model_does_not_hold_up_the_box(monkeypatch) -> None:
    app = live_app()
    client = client_of(app)
    started, release = threading.Event(), threading.Event()
    asked: list[str] = []

    def slow_model(message: str) -> None:
        asked.append(message)
        started.set()
        release.wait(2)

    monkeypatch.setattr(app.state.copilot, "_call_ollama", slow_model)
    first = threading.Thread(target=client.post, args=("/api/ai/chat",), kwargs={"json": CHAT})
    first.start()
    try:
        assert started.wait(5)
        second = client.post("/api/ai/chat", json=CHAT)
        assert second.json()["engine_used"] == "deterministic_fallback"
        assert len(asked) == 1
    finally:
        release.set()
        first.join()
    # The model is free again for the next question.
    client.post("/api/ai/chat", json=CHAT)
    assert len(asked) == 2


def test_health_does_not_wait_for_a_worker_thread() -> None:
    route = next(r for r in live_app().routes if getattr(r, "path", "") == "/api/health")
    assert inspect.iscoroutinefunction(route.endpoint)


@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:8420", "192.168.1.10.evil.example", "x.local@evil.example", "["],
)
def test_a_name_from_the_internet_does_not_reach_the_box(host: str) -> None:
    # A web page whose domain resolves to the box's address (DNS rebinding) is same-origin.
    app = live_app()
    client = client_of(app)

    read = client.get("/api/state", headers={"host": host})
    asked = client.post("/api/actions/propose", json={"action": "x"}, headers={"host": host})

    assert (read.status_code, asked.status_code) == (400, 400)
    assert read.headers["cache-control"] == "no-store"
    assert app.state.engine.audit.list_events() == []


@pytest.mark.parametrize(
    "host",
    ["192.168.1.10:8420", "127.0.0.1", "[::1]:8420", "localhost:8420", "bastion", "BASTION.local."],
)
def test_the_names_a_home_network_uses_still_work(host: str) -> None:
    assert client_of(live_app()).get("/api/state", headers={"host": host}).status_code == 200


def test_the_owner_can_allow_a_name_of_their_own(monkeypatch) -> None:
    monkeypatch.setenv("BASTION_ALLOWED_HOSTS", " Box.Example , other.example")
    client = client_of(live_app())

    codes = [
        client.get("/api/health", headers={"host": host}).status_code
        for host in ("box.example:8420", "other.example", "evil.example", "sub.box.example")
    ]

    assert codes == [200, 200, 400, 400]


def test_a_flood_of_requests_does_not_lock_the_owner_out(tmp_path: Path) -> None:
    """The desktop takes 8 MiB in an answer, and only the desktop can refuse what waits."""
    box = Box(tmp_path / "live.db")
    body = complete_body(box.client, box.key, box.public, box.device_id)
    assert box.client.post("/api/wizard/complete", json=body).status_code == 200
    engine, client = box.app.state.engine, box.client
    code = invite(client, box.key, box.public).json()["code"]
    assert join(client, new_key()[1], code).status_code == 200
    (new_computer,) = client.get("/api/state").json()["pending_actions"]
    longest = {"app_id": "x" * (MAX_PARAMS_BYTES - 14)}
    for _ in range(MAX_WAITING + 20):
        engine.propose_action(action="app.restart", params=longest)
    mine = box.propose("app.restart", {"app_id": "adguard"})

    reply = client.get("/api/state")
    waiting = [p["id"] for p in reply.json()["pending_actions"]]
    assert len(waiting) == MAX_WAITING + 1 and len(reply.content) < 512 * 1024
    assert waiting[0] == new_computer["id"] and waiting[-1] == mine
    assert len(engine.store.list_queue(limit=500)) == MAX_WAITING + 1  # nor does the disk fill
    newest = client.get("/api/audit").json()["events"][0]
    assert newest["details"]["dropped"] == 1
    assert box.approve(mine, "app.restart", {"app_id": "adguard"}).status_code == 200
    assert approve(client, box.key, box.public, new_computer).status_code == 200


def test_a_box_that_was_already_flooded_gets_out_of_it(tmp_path: Path, monkeypatch) -> None:
    box = Box(tmp_path / "live.db")
    monkeypatch.setattr(simulator, "MAX_WAITING", 1000)
    for _ in range(150):
        box.app.state.engine.propose_action(action="app.restart", params={"app_id": "adguard"})
    monkeypatch.setattr(simulator, "MAX_WAITING", MAX_WAITING)
    again = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    client = TestClient(again, base_url="https://testserver")
    assert len(client.get("/api/state").json()["pending_actions"]) == MAX_WAITING
    client.get("/api/state")
    events = client.get("/api/audit").json()["events"]
    assert [e["details"] for e in events if e["action"] == "proposals.dropped"] == [{"dropped": 50}]
