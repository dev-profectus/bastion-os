"""The list of the backups, and the restore of one of them, from the signature to its result."""

from __future__ import annotations

import configparser
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from owner import devices_params, new_key, signed
from test_backups import RED, LiveBox
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.backup_list import MAX_BACKUPS
from bastion_core.crypto import backups_signing_message
from bastion_core.simulator import ACTION_CATALOG, catalogued

NONCE = "0123456789abcdef" * 2
ROOT = Path(__file__).resolve().parents[3]
ID = "0a1b2c3d"
BACKUP = {
    "id": ID,
    "taken_at": "2026-01-02T02:04:05Z",
    "incomplete": False,
    "apps": ["nextcloud"],
    "restored": False,
}
SHOWN = {
    "id": ID,
    "taken_at": "2026-01-02T02:04:05Z",
    "tags": [],
    "apps": ["nextcloud"],
    "restored": False,
}
NOT_IDS = ["latest", "", ID[:7], ID + "0", ID.upper(), ID + "\n", "../../..", "--target", 1, None]


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    monkeypatch.setenv("BASTION_BACKUPS_PATH", str(tmp_path / "backups.json"))
    return Box(tmp_path / "live.db")


def _agent_says(tmp_path: Path, backups: object, **more: object) -> None:
    said = {"collected_at": datetime.now(UTC).isoformat(), "target": "usb", "backups": backups}
    (tmp_path / "backups.json").write_text(json.dumps({**said, **more}), encoding="utf-8")


def _params(client: TestClient, key: Any, public: str, nonce: str = NONCE) -> dict[str, str]:
    box_key = client.get("/api/identity").json()["public_key"]
    return signed(key, public, backups_signing_message(box_key, nonce))


def _list(box: Box, **over: str) -> Any:
    params = _params(box.client, box.key, box.public) | over
    return box.client.get(
        "/api/backups/snapshots", params=params, headers={"X-Bastion-Nonce": NONCE}
    )


def test_a_paired_computer_sees_what_there_is_and_nothing_else(box: Box, tmp_path: Path) -> None:
    private = {"hostname": "private", "paths": ["/srv/private"], "username": "private"}
    newer = {**BACKUP, "id": "abcdef01", "taken_at": "2026-01-03T02:04:05Z"}
    _agent_says(
        tmp_path,
        [
            {**BACKUP, **private},
            {**newer, "incomplete": True, "apps": ["private", "vaultwarden"], "restored": True},
            {**BACKUP, "id": "abcdef02", "apps": None, "incomplete": "private"},
            {**BACKUP, "id": "../../.."},
            {**BACKUP, "taken_at": "private"},
            {**BACKUP, "id": [ID]},
            "private",
            None,
        ],
        private="private",
    )
    reply = _list(box)
    assert reply.status_code == 200
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-content-type-options"] == "nosniff"
    assert "private" not in reply.text and "/srv" not in reply.text
    said = reply.json()
    assert set(said) == {"status", "target", "collected_at", "snapshots"}
    assert (said["status"], said["target"]) == ("ok", "usb")
    assert said["snapshots"] == [
        {
            "id": "abcdef01",
            "taken_at": "2026-01-03T02:04:05Z",
            "tags": ["incomplete"],
            "apps": ["vaultwarden"],
            "restored": True,
        },
        SHOWN,
        {**SHOWN, "id": "abcdef02", "apps": None},
    ]


def test_nobody_else_sees_it(box: Box, tmp_path: Path) -> None:
    _agent_says(tmp_path, [BACKUP])
    key, public = new_key()
    audited = box.client.get("/api/audit").json()["count"]
    replies = [
        box.client.get("/api/backups/snapshots"),
        _list(box, **_params(box.client, key, public)),
        _list(box, **_params(box.client, box.key, box.public, "f" * 32)),
        _list(box, **devices_params(box.client, box.key, box.public, NONCE)),
        _list(box, signature="00" * 64),
        _list(box, signature="not hex"),
        # The address alone, as the log of the server keeps it.
        box.client.get(
            "/api/backups/snapshots", params=_params(box.client, box.key, box.public, "")
        ),
    ]
    assert [reply.status_code for reply in replies] == [403] * len(replies)
    assert not any(ID in reply.text for reply in replies)
    assert box.client.get("/api/audit").json()["count"] == audited
    # Nor is it in what anyone may read.
    for path in ("state", "diagnostics?format=json", "metrics", "alerts"):
        assert ID not in box.client.get(f"/api/{path}").text


def test_asking_too_often_waits(box: Box) -> None:
    assert [_list(box).status_code for _ in range(31)] == [200] * 30 + [429]


def test_it_says_when_it_does_not_know(box: Box, tmp_path: Path) -> None:
    def said() -> tuple[str, list]:
        reply = _list(box).json()
        return reply["status"], reply["snapshots"]

    path = tmp_path / "backups.json"
    assert said() == ("unavailable", [])
    for text in ("", "[]", "{", "[" * 10_000, "\x00", '{"backups": []}', '{"collected_at": "x"}'):
        path.write_text(text, encoding="utf-8")
        assert said() == ("unavailable", [])
    _agent_says(tmp_path, [])
    assert said() == ("none", [])
    _agent_says(tmp_path, None)
    assert said() == ("none", [])
    box.app.state.engine.backup.snapshots_count = 4  # from before the list
    assert said() == ("unlisted", [])
    _agent_says(tmp_path, [BACKUP] * 500, target="/srv/private")
    reply = _list(box).json()
    assert (len(reply["snapshots"]), reply["target"]) == (MAX_BACKUPS, None)


def test_the_message_is_the_one_that_the_desktop_signs() -> None:
    vectors = ROOT / "apps/desktop/src/protocol-vectors.json"
    said = json.loads(vectors.read_text(encoding="utf-8"))["snapshots"]
    message = said.pop("message")
    assert backups_signing_message(**said).decode() == message


# --- the restore ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["live", "sandbox"])
def test_only_an_id_can_be_asked_for(tmp_path: Path, mode: str) -> None:
    box = Box(tmp_path / "core.db", mode=mode)

    def ask(params: dict) -> Any:
        body = {"action": "backup.restore", "params": params}
        return box.client.post("/api/actions/propose", json=body)

    for bad in NOT_IDS:
        assert ask({"snapshot": bad}).status_code == 400, bad
    for more in ({"target": "/"}, {"snapshot": ID, "target": "/"}, {"Snapshot": ID}):
        assert ask(more).status_code == 400, more
    assert box.client.get("/api/state").json()["pending_actions"] == []

    chosen = ask({"snapshot": ID}).json()
    assert (chosen["tier"], chosen["params"]) == ("red", {"snapshot": ID})
    assert ID in chosen["title_pt"] and ID in chosen["title_en"]
    newest = ask({}).json()  # an app up to 1.15.0
    assert (newest["tier"], newest["params"]) == ("red", {})
    assert newest["title_pt"] == ACTION_CATALOG["backup.restore"][1]


def test_the_titles_are_those_of_the_desktop() -> None:
    source = (ROOT / "apps/desktop/src/actions.ts").read_text(encoding="utf-8")
    plain = source.translate(str.maketrans("\u00f3\u00e0", "oa"))
    for title in catalogued("backup.restore", {})[1:]:
        assert f'"{title}"' in plain
    for title in catalogued("backup.restore", {"snapshot": ID})[1:]:
        assert f"`{title.replace(ID, '${params.snapshot}')}`" in plain


def test_what_was_signed_is_what_the_agent_gets(box: Box) -> None:
    params = {"snapshot": ID}
    proposal = box.propose("backup.restore", params)
    assert box.approve(proposal, "backup.restore", params).status_code == 403  # a red action
    yes = {"biometric_verified": True, "double_confirmed": True}
    for other in ({}, {"snapshot": "abcdef01"}):
        assert box.approve(proposal, "backup.restore", other, **yes).status_code == 403
    assert box.approve(proposal, "backup.restore", params, **yes).json()["status"] == "approved"
    [job] = box.client.get("/api/queue?status=approved").json()["items"]
    assert (json.loads(job["params_json"]), job["signature_valid"]) == (params, True)
    assert box.client.get("/api/state").json()["backup"]["restoring"] is True


@pytest.fixture
def live(tmp_path: Path) -> LiveBox:
    return LiveBox(tmp_path)


@pytest.mark.parametrize(
    "status, message, outcome",
    [
        ("executed", "ok: the backup is in the folder of the restores", "ok"),
        ("failed", "missing: there is no such backup any more", "missing"),
        ("failed", "already: that backup is there", "already"),
        ("failed", "busy: a backup or a check is running", "busy"),
        ("failed", "full: there is no room", "full"),
        ("failed", "timeout: it took too long", "timeout"),
        ("failed", "Fatal: unable to open /srv/private", "error"),
        ("failed", "ok: a failure that says ok", "error"),
    ],
)
def test_how_it_ended_is_audited_and_shown(
    live: LiveBox, status: str, message: str, outcome: str
) -> None:
    live.ask("backup.restore", {"snapshot": ID}, **RED)
    live.agent_answers(live.jobs()[0], status, message)
    backup = live.client.get("/api/state").json()["backup"]
    assert (backup["restoring"], backup["last_restore"]["outcome"]) == (False, outcome)
    assert ID not in json.dumps(backup)
    events = live.client.get("/api/audit").json()["events"]
    [ended] = [e for e in events if e["action"] == "backup.restore" and "outcome" in e["details"]]
    assert ended["details"]["outcome"] == outcome
    assert ended["details"]["params"] == {"snapshot": ID}
    assert "private" not in json.dumps(ended)
    assert live.client.get("/api/audit/verify").json()["valid"] is True


def test_an_older_agent_restored_the_newest_and_not_the_chosen_one(live: LiveBox) -> None:
    def ended(params: dict) -> str:
        live.ask("backup.restore", params, **RED)
        [job] = [j for j in live.jobs() if j["status"] == "approved"]
        live.agent_answers(job, "executed", "Encrypted Restic snapshot restored and verified")
        return live.backup()["last_restore"]["outcome"]

    assert ended({}) == "ok"
    assert ended({"snapshot": ID}) == "error"


def test_the_sandbox_restores_each_one_once() -> None:
    client = TestClient(create_app())

    def run(action: str, params: dict) -> dict:
        body = {"action": action, "params": params}
        proposal = client.post("/api/actions/propose", json=body).json()
        reply = client.post(f"/api/actions/{proposal['id']}/approve", json=RED).json()
        return {"detail": reply.get("detail"), "status": reply.get("status")}

    def listed() -> dict:
        return client.get("/api/backups/snapshots").json()

    assert listed()["status"] == "none"
    run("backup.change_target", {"target": "local"})
    for _ in range(2):
        run("backup.run_now", {})
    newest, older = listed()["snapshots"]
    assert newest["taken_at"] > older["taken_at"] and not newest["restored"]
    outcomes = []
    for name in (older["id"], older["id"], "00000000"):
        run("backup.restore", {"snapshot": name})
        outcomes.append(client.get("/api/state").json()["backup"]["last_restore"]["outcome"])
    assert outcomes == ["ok", "already", "missing"]
    assert [one["restored"] for one in listed()["snapshots"]] == [False, True]
    assert run("backup.restore", {})["status"] == "executed"


def test_the_folder_of_the_restores_takes_no_links_programs_or_devices() -> None:
    deploy = ROOT / "deploy"
    unit = configparser.ConfigParser(interpolation=None)
    unit.optionxform = str  # type: ignore[assignment, method-assign]
    name = "srv-bastion-restores.mount"
    unit.read_string((deploy / "systemd" / name).read_text(encoding="utf-8"))
    options = set(unit["Mount"]["Options"].split(","))
    assert options == {"bind", "nosuid", "nodev", "noexec", "nosymfollow"}
    where = unit["Mount"]["Where"]
    assert where == unit["Mount"]["What"] == "/srv/bastion/restores"
    assert where[1:].replace("/", "-") + ".mount" == name  # or systemd refuses it
    script = (deploy / "scripts" / "bastion-restore.sh").read_text(encoding="utf-8")
    assert f'RESTORES="{where}"' in script and f'RESTORES_UNIT="{name}"' in script
    for installer in ("provision-appliance.sh", "ansible/playbook.yml"):
        assert name in (deploy / installer).read_text(encoding="utf-8")


def test_every_part_takes_the_same_ids() -> None:
    form = re.escape("[0-9a-f]{8}")
    for path in (
        "services/core/src/bastion_core/backup_list.py",
        "services/agent/src/bastion_agent/backup_list.py",
        "apps/desktop/src/actions.ts",
    ):
        assert re.search(form, (ROOT / path).read_text(encoding="utf-8")), path
    script = (ROOT / "deploy/scripts/bastion-restore.sh").read_text(encoding="utf-8")
    assert "^[0123456789abcdef]{8}$" in script
