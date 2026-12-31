"""Backups: they go where the owner said, nobody else turns them on, and a failure is not hidden."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from owner import complete_body, pair
from test_queue_integrity import Box
from test_scheduled_verify import DEPLOY, _unit

from bastion_core import scheduled_backup
from bastion_core.app import create_app

SECRET = "queue-test-secret"
RED = {"biometric_verified": True, "double_confirmed": True}


class LiveBox(Box):
    """A live box whose agent reports, and the environment that systemd gives to the timer."""

    def __init__(self, folder: Path, target: str | None = "usb") -> None:
        self.snapshot = folder / "snapshot.json"
        super().__init__(folder / "live.db")
        self.app.state.engine.snapshot_path = self.snapshot
        if target:
            assert self.set_up(target).status_code == 200

    def set_up(self, target: str):
        body = complete_body(
            self.client, self.key, self.public, self.device_id, backup_target=target
        )
        return self.client.post("/api/wizard/complete", json=body)

    def report(self, **snap: object) -> None:
        self.snapshot.write_text(json.dumps({"hardware": {"disks": []}, **snap}), encoding="utf-8")

    def backup(self) -> dict:
        return self.client.get("/api/state").json()["backup"]

    def jobs(self) -> list[dict]:
        return self.client.get("/api/queue").json()["items"]

    def ask(self, action: str, params: dict, **extra) -> str:
        proposal = self.propose(action, params)
        assert self.approve(proposal, action, params, **extra).status_code == 200
        return proposal

    def agent_answers(self, job: dict, status: str, message: str | None, **over: str) -> None:
        params = json.loads(job["params_json"])
        signature = self.app.state.engine.store.sign_action(
            proposal_id=job["id"],
            action=job["action"],
            tier=job["tier"],
            params=params,
            status=status,
        )
        self.sql(
            "UPDATE action_queue SET status=?, signature=?, resolved_at=?, result_message=? "
            "WHERE id=?",
            status,
            over.get("signature", signature),
            over.get("at", datetime.now(UTC).isoformat()),
            message,
            job["id"],
        )

    def results(self, action: str = "backup.run_now") -> list[dict]:
        events = self.client.get("/api/audit").json()["events"]
        return [e for e in events if e["action"] == action and "outcome" in e["details"]]

    def restarted(self) -> dict:
        again = create_app(db_path=self.db, mode="live", agent_secret=SECRET)
        again.state.engine.snapshot_path = self.snapshot
        client = TestClient(again, base_url="https://testserver")
        assert client.get("/api/audit/verify").json()["valid"] is True
        return client.get("/api/state").json()["backup"]


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> LiveBox:
    monkeypatch.setenv("BASTION_MODE", "live")
    monkeypatch.setenv("BASTION_AGENT_SECRET", SECRET)
    monkeypatch.setenv("BASTION_DB_PATH", str(tmp_path / "live.db"))
    return LiveBox(tmp_path)


def _healthy(target: str, at: datetime | str | None = None) -> dict:
    at = at or datetime.now(UTC)
    return {
        "target": target,
        "last_snapshot_at": at if isinstance(at, str) else at.isoformat(),
        "last_status": "healthy",
        "encrypted_aes256": True,
        "snapshots_count": 4,
    }


def test_a_full_disk_does_not_hide_how_the_box_is(
    box: LiveBox, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The result could not be recorded, and every reading of the state answered 500."""
    box.ask("backup.run_now", {"target": "usb"})
    [job] = box.jobs()
    box.agent_answers(job, "failed", "full: x")
    store = box.app.state.engine.store
    real = store.save_audit_event

    def full(_event: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(store, "save_audit_event", full)
    for _ in range(2):
        assert (box.backup()["running"], box.backup()["last_run"]) == (False, None)
        assert box.results() == []

    monkeypatch.setattr(store, "save_audit_event", real)
    assert box.backup()["last_run"]["outcome"] == "full"
    assert len(box.results()) == 1
    assert box.restarted()["last_run"]["outcome"] == "full"


# --- where they go -------------------------------------------------------------------------------


def test_the_owner_signs_where_the_backup_goes(box: LiveBox) -> None:
    # What is asked for does not count: the card shows where the box will really send it.
    asked = {"action": "backup.run_now", "params": {"target": "local", "enabled": True}}
    proposal = box.client.post("/api/actions/propose", json=asked).json()
    assert proposal["params"] == {"target": "usb"}

    assert box.approve(proposal["id"], "backup.run_now", {}).status_code == 403
    assert box.approve(proposal["id"], "backup.run_now", {"target": "local"}).status_code == 403
    assert box.approve(proposal["id"], "backup.run_now", {"target": "usb"}).status_code == 200
    [job] = box.jobs()
    assert (json.loads(job["params_json"]), job["signature_valid"]) == ({"target": "usb"}, True)
    assert box.backup()["running"] is True


def test_the_place_of_the_last_backup_does_not_become_the_choice(box: LiveBox) -> None:
    """A box up to 1.10.1 showed, and went on with, wherever the script had ended up."""
    box.report(backup=_healthy("local"))
    backup = box.backup()
    assert (backup["target"], backup["last_target"]) == ("usb", "local")

    box.ask("backup.change_target", {"target": "local"}, **RED)
    box.report(backup=_healthy("usb"))
    for shown in (box.backup(), box.restarted()):
        assert (shown["target"], shown["last_target"]) == ("local", "usb")
        assert (shown["snapshots_count"], shown["last_status"]) == (4, "healthy")


@pytest.mark.parametrize("params", [{}, {"target": "cloud"}, {"target": "none"}, {"target": 1}])
def test_a_place_that_does_not_exist_cannot_be_chosen(box: LiveBox, params: dict) -> None:
    body = {"action": "backup.change_target", "params": params}
    assert box.client.post("/api/actions/propose", json=body).status_code == 400
    assert box.jobs() == []


def test_the_setup_does_not_accept_a_cloud_that_never_was(tmp_path: Path) -> None:
    box = LiveBox(tmp_path, target=None)
    for action, params in (("backup.run_now", {}), ("backup.schedule", {"enabled": True})):
        body = {"action": action, "params": params}
        refused = box.client.post("/api/actions/propose", json=body)
        assert (refused.status_code, "Choose where" in refused.json()["detail"]) == (400, True)

    assert box.set_up("cloud").status_code == 400
    assert box.client.get("/api/state").json()["wizard_completed"] is False
    assert box.set_up("local").status_code == 200


def _as_1_10_1_left_it(box: LiveBox, overwritten_with: str) -> None:
    store = box.app.state.engine.store
    state = store.load_kv("appliance_state")
    old = ("target", "last_snapshot_at", "last_status", "encrypted_aes256", "snapshots_count")
    state["backup"] = {name: state["backup"][name] for name in old}
    state["backup"]["target"] = overwritten_with
    store.save_kv("appliance_state", state)


@pytest.mark.parametrize("change", [None, "local"])
def test_an_updated_box_remembers_what_the_owner_chose(box: LiveBox, change: str | None) -> None:
    if change:
        box.ask("backup.change_target", {"target": change}, **RED)
    _as_1_10_1_left_it(box, "local" if change is None else "usb")

    assert box.restarted()["target"] == (change or "usb")
    kept = box.app.state.engine.store.load_kv("appliance_state")["backup"]["target"]
    assert kept == (change or "usb")  # for the timer, which reads it there


def test_a_box_set_up_for_the_cloud_asks_for_another_place(box: LiveBox) -> None:
    _as_1_10_1_left_it(box, "local")
    box.sql(
        "UPDATE audit_log SET details_json = replace(details_json, '\"usb\"', '\"cloud\"') "
        "WHERE action = 'wizard.complete'"
    )
    again = create_app(db_path=box.db, mode="live", agent_secret=SECRET)
    client = TestClient(again, base_url="https://testserver")
    assert client.get("/api/state").json()["backup"]["target"] == "cloud"
    asked = client.post("/api/actions/propose", json={"action": "backup.run_now"})
    assert asked.status_code == 400
    assert scheduled_backup.main() == 0
    assert box.jobs() == []


@pytest.mark.parametrize("details", ["{}", '{"backup_target":[]}', '{"backup_target":"moon"}'])
def test_an_edited_choice_does_not_stop_the_core(box: LiveBox, details: str) -> None:
    _as_1_10_1_left_it(box, "local")
    box.sql("UPDATE audit_log SET details_json = ? WHERE action = 'wizard.complete'", details)
    again = create_app(db_path=box.db, mode="live", agent_secret=SECRET)
    state = TestClient(again, base_url="https://testserver").get("/api/state").json()
    assert state["backup"]["target"] == "local"


# --- how they end --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status, message, outcome",
    [
        ("executed", "ok: the encrypted backup is complete", "ok"),
        ("executed", "Encrypted Restic AES-256 backup completed", "ok"),  # up to 1.10.1
        ("failed", "unplugged: the USB drive is not connected", "unplugged"),
        ("failed", "full: there is no room for the backup", "full"),
        ("failed", "app: x", "app"),
        ("failed", "incomplete: x", "incomplete"),
        ("failed", "Interrupted: bastion-agent restarted", "error"),
        ("failed", "Fatal: unable to open /srv/bastion/apps/x", "error"),
        # Only the status is signed, so the text alone never makes a failure look good.
        ("failed", "ok: the encrypted backup is complete", "error"),
        ("failed", None, "error"),
    ],
)
def test_how_it_ended_is_audited_once_and_shown(
    box: LiveBox, status: str, message: str | None, outcome: str
) -> None:
    box.report(backup=_healthy("usb", "2026-12-01T02:00:00+00:00"))
    box.ask("backup.run_now", {"target": "usb"})
    [job] = box.jobs()
    at = "2026-12-31T02:10:00+00:00"
    box.agent_answers(job, status, message, at=at)

    [event] = box.results()
    assert (event["actor"], event["status"]) == ("bastion-agent", status)
    assert event["details"] == {
        "proposal_id": job["id"],
        "outcome": outcome,
        "finished_at": at,
        "params": {"target": "usb"},
    }
    for backup in (box.backup(), box.restarted()):
        assert (backup["last_run"]["outcome"], backup["last_run"]["scheduled"]) == (outcome, False)
        assert (backup["running"], backup["last_status"]) == (False, "healthy")
        assert backup["last_snapshot_at"].startswith("2026-12-01")
    assert len(box.results()) == 1


def test_a_result_that_the_agent_did_not_sign_is_ignored(box: LiveBox) -> None:
    box.ask("backup.run_now", {"target": "usb"})
    box.agent_answers(box.jobs()[0], "executed", "ok: forged", signature="0" * 64)
    assert box.backup()["last_run"] is None
    assert box.results() == []


def test_a_good_backup_clears_the_failure_before_it_even_with_a_wrong_clock(box: LiveBox) -> None:
    for at, status, message in (
        ("2099-01-01T00:00:00+00:00", "failed", "full: x"),
        ("2026-12-31T02:00:00+00:00", "executed", "ok: x"),
    ):
        box.ask("backup.run_now", {"target": "usb"})
        [job] = [j for j in box.jobs() if j["status"] == "approved"]
        box.agent_answers(job, status, message, at=at)
        assert box.backup()["last_run"]["outcome"] == message.partition(":")[0]


@pytest.mark.parametrize(
    "age, overdue",
    [
        (timedelta(hours=20), False),
        (timedelta(days=6, hours=23), False),
        (timedelta(days=7, hours=1), True),
        (timedelta(days=-400), True),  # a wrong clock does not make it new for ever
    ],
)
def test_an_old_backup_is_said_to_be_old(box: LiveBox, age: timedelta, overdue: bool) -> None:
    assert box.backup()["overdue"] is False  # there is none, which is said in another way
    box.report(backup=_healthy("usb", datetime.now(UTC) - age))
    assert box.backup()["overdue"] is overdue


# --- every night ---------------------------------------------------------------------------------


def test_only_a_paired_computer_turns_them_on_and_off(box: LiveBox) -> None:
    for enabled in (True, False):
        params = {"enabled": enabled}
        proposal = box.propose("backup.schedule", params)
        [card] = box.client.get("/api/state").json()["pending_actions"]
        for title in (card["title_pt"], card["reason_pt"]):
            assert title.startswith("Ligar as " if enabled else "Desligar as ")
        assert card["title_en"].startswith(f"Turn automatic backups {'on' if enabled else 'off'}")
        assert box.client.post(f"/api/actions/{proposal}/approve", json={}).status_code == 403
        assert box.approve(proposal, "backup.schedule", {"enabled": not enabled}).status_code == 403
        assert box.approve(proposal, "backup.schedule", params).status_code == 200
        job = box.jobs()[0]
        assert (json.loads(job["params_json"]), job["status"]) == (params, "approved")
        box.agent_answers(job, "executed", "ok: x")
        assert box.results("backup.schedule")[0]["details"]["params"] == params


@pytest.mark.parametrize("params", [{}, {"enabled": 1}, {"enabled": "true"}, {"enabled": None}])
def test_an_unclear_schedule_is_not_proposed(box: LiveBox, params: dict) -> None:
    body = {"action": "backup.schedule", "params": params}
    assert box.client.post("/api/actions/propose", json=body).status_code == 400


def test_what_is_shown_is_what_the_box_says_and_not_what_was_asked(box: LiveBox) -> None:
    box.ask("backup.schedule", {"enabled": True})
    assert box.backup()["automatic"] is None
    for said, shown in ((True, True), (False, False), ("yes", None), (None, None)):
        box.report(automatic_backups=said)
        assert box.backup()["automatic"] is shown
    box.report(automatic_backups=True)
    assert box.backup()["automatic"] is True
    box.snapshot.unlink()
    assert box.backup()["automatic"] is None


def test_the_timer_asks_for_one_signed_backup_to_the_chosen_place(box: LiveBox) -> None:
    assert scheduled_backup.main() == 0
    assert scheduled_backup.main() == 0  # the one from last night is still running

    [job] = box.jobs()
    assert (job["action"], job["tier"], job["params_json"]) == (
        "backup.run_now",
        "yellow",
        '{"target":"usb"}',
    )
    assert (job["status"], job["signature_valid"], job["source"]) == ("approved", True, "schedule")
    assert job["id"].startswith("sched-")
    assert box.client.get("/api/state").json()["pending_actions"] == []

    box.agent_answers(job, "failed", "unplugged: x")
    assert box.backup()["last_run"]["scheduled"] is True
    assert "(agendada)" in box.results()[0]["summary_pt"]
    box.ask("backup.change_target", {"target": "local"}, **RED)
    assert scheduled_backup.main() == 0
    assert json.loads(box.jobs()[0]["params_json"]) == {"target": "local"}


def test_the_timer_waits_for_a_backup_that_the_owner_asked_for(box: LiveBox) -> None:
    box.ask("backup.run_now", {"target": "usb"})
    assert scheduled_backup.main() == 0
    assert len(box.jobs()) == 1


@pytest.mark.parametrize(
    "name, value",
    [("BASTION_MODE", "sandbox"), ("BASTION_AGENT_SECRET", ""), ("BASTION_DB_PATH", "missing.db")],
)
def test_only_a_live_box_with_its_secret_makes_them(
    box: LiveBox, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert scheduled_backup.main() == 1
    assert box.jobs() == []


def test_a_box_without_an_owner_makes_none(
    box: LiveBox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box.ask("system.factory_reset", {}, **RED)
    assert scheduled_backup.main() == 0
    assert [job["action"] for job in box.jobs()] == ["system.factory_reset"]


def test_nobody_on_the_network_can_pass_for_the_timer(box: LiveBox) -> None:
    asked = {"action": "backup.run_now", "source": "schedule", "id": "sched-0000000000"}
    proposal = box.client.post("/api/actions/propose", json=asked).json()
    assert proposal["status"] == "pending" and proposal["source"] != "schedule"
    assert not proposal["id"].startswith("sched-")


def test_the_job_runs_without_root_or_network_and_before_the_weekly_check() -> None:
    backup, verify = _unit("bastion-backup.service"), _unit("bastion-verify.service")
    module = backup["Service"].pop("ExecStart").removesuffix("_backup")
    assert module == verify["Service"].pop("ExecStart").removesuffix("_verify")
    assert dict(backup["Service"]) == dict(verify["Service"])

    timer = _unit("bastion-backup.timer")
    assert timer["Timer"]["OnCalendar"] == "*-*-* 02:00:00"
    assert timer["Timer"]["Persistent"] == "true"
    assert timer["Install"]["WantedBy"] == "timers.target"


def test_the_provisioner_installs_the_timer_and_never_turns_it_on() -> None:
    script = (DEPLOY / "provision-appliance.sh").read_text(encoding="utf-8")
    lines = [line for line in script.splitlines() if "bastion-backup.timer" in line]
    assert len(lines) == 1 and lines[0].startswith("cp ")
    agent = DEPLOY.parent / "services" / "agent" / "src" / "bastion_agent" / "executor.py"
    assert 'BACKUP_TIMER = "bastion-backup.timer"' in agent.read_text(encoding="utf-8")
    playbook = (DEPLOY / "ansible" / "playbook.yml").read_text(encoding="utf-8")
    assert playbook.count("bastion-backup.timer") == 1  # copied


def test_the_provisioner_and_the_playbook_install_every_script() -> None:
    provisioner = (DEPLOY / "provision-appliance.sh").read_text(encoding="utf-8")
    playbook = (DEPLOY / "ansible" / "playbook.yml").read_text(encoding="utf-8")
    names = [path.name for path in (DEPLOY / "scripts").iterdir()]
    assert len(names) == 3
    for name in names:
        source = f'"$REPO_DIR/deploy/scripts/{name}"'
        assert f"install -m 0750 {source} /usr/local/sbin/{name}\n" in provisioner
        assert f"        - {name}\n" in playbook


def test_the_drive_is_mounted_where_the_scripts_look_for_it() -> None:
    unit = _unit("bastion-usb.mount")
    where = unit["Mount"]["Where"]
    assert set(unit["Mount"]["Options"].split(",")) == {
        "nosuid",
        "nodev",
        "noexec",
        "nosymfollow",
    }
    assert unit["Install"]["WantedBy"] == "dev-disk-by\\x2dlabel-bastion\\x2dusb.device"
    for name in ("backup", "restore", "verify"):
        script = (DEPLOY / "scripts" / f"bastion-{name}.sh").read_text(encoding="utf-8")
        assert f'="{where}' in script


# --- the sandbox ---------------------------------------------------------------------------------


def test_the_sandbox_shows_a_failure_and_the_switch() -> None:
    client = TestClient(create_app())
    pair(client, "ed25519-pub-sandbox-123456")
    client.post("/api/wizard/complete", json={"backup_target": "usb"})

    def do(action: str, params: dict | None = None) -> dict:
        body = {"action": action, "params": params or {}}
        proposal = client.post("/api/actions/propose", json=body).json()
        client.post(f"/api/actions/{proposal['id']}/approve", json=RED)
        return client.get("/api/state").json()["backup"]

    assert client.get("/api/state").json()["backup"]["automatic"] is False
    assert do("backup.run_now")["last_run"]["outcome"] == "ok"
    client.post("/api/sandbox/fault", json={"fault": "toggle_usb"})
    backup = do("backup.run_now")
    assert (backup["last_run"]["outcome"], backup["snapshots_count"]) == ("unplugged", 1)
    assert do("backup.change_target", {"target": "local"})["target"] == "local"
    assert do("backup.run_now")["last_run"]["outcome"] == "ok"
    assert do("backup.schedule", {"enabled": True})["automatic"] is True
    after = do("system.factory_reset")
    assert (after["automatic"], after["last_run"], after["target"]) == (False, None, "none")
