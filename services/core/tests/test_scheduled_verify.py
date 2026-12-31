"""The weekly check: what the timer may ask for, who can turn it on, and what the owner is told."""

from __future__ import annotations

import configparser
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_backup_verify import _agent_answers, _backup, _queued, _results
from test_queue_integrity import Box

from bastion_core import scheduled_verify
from bastion_core.app import create_app
from bastion_core.simulator import VERIFY_HISTORY

DEPLOY = Path(__file__).resolve().parents[3] / "deploy"


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    """A live box with one backup, and the environment that systemd gives to the job."""
    box = Box(tmp_path / "live.db")
    (tmp_path / "backup-status.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("BASTION_MODE", "live")
    monkeypatch.setenv("BASTION_AGENT_SECRET", "queue-test-secret")
    monkeypatch.setenv("BASTION_DB_PATH", str(box.db))
    return box


def _jobs(box: Box) -> list[dict]:
    return box.client.get("/api/queue").json()["items"]


def test_the_timer_asks_for_one_signed_check_and_nothing_else(box: Box) -> None:
    assert scheduled_verify.main() == 0

    [job] = _jobs(box)
    assert (job["action"], job["tier"], job["params_json"]) == ("backup.verify", "yellow", "{}")
    assert (job["status"], job["signature_valid"], job["source"]) == ("approved", True, "schedule")
    assert _backup(box.client)["verify_running"] is True
    assert box.client.get("/api/state").json()["pending_actions"] == []

    # The one from last week is still waiting for the agent, or running.
    assert scheduled_verify.main() == 0
    assert len(_jobs(box)) == 1


def test_its_result_is_audited_as_scheduled_and_the_chain_holds(box: Box) -> None:
    scheduled_verify.main()
    [job] = _jobs(box)
    _agent_answers(box, job["id"], "failed", "damaged: x", at="2026-12-27T04:10:00+00:00")

    [event] = _results(box.client)
    assert "(agendada)" in event["summary_pt"] and "(scheduled)" in event["summary_en"]
    assert event["actor"] == "bastion-agent"
    backup = _backup(box.client)
    assert backup["last_verify_status"] == "damaged"
    [record] = backup["verify_history"]
    assert (record["outcome"], record["scheduled"]) == ("damaged", True)
    assert box.client.get("/api/audit/verify").json()["valid"] is True

    assert scheduled_verify.main() == 0  # the next week
    assert len(_jobs(box)) == 2


def test_the_history_has_the_newest_first_and_survives_a_restart(box: Box) -> None:
    outcomes = ["ok", "timeout", "damaged", "unavailable"] * 3 + ["ok"]
    for number, outcome in enumerate(outcomes):
        at = f"2026-12-{number + 1:02}T04:00:00+00:00"
        status = "executed" if outcome == "ok" else "failed"
        _agent_answers(box, _queued(box), status, f"{outcome}: x", at=at)
        _backup(box.client)

    again = create_app(db_path=box.db, mode="live", agent_secret="queue-test-secret")
    for client in (box.client, TestClient(again, base_url="https://testserver")):
        history = _backup(client)["verify_history"]
        assert [h["outcome"] for h in history] == outcomes[::-1][:VERIFY_HISTORY]
        assert history[0]["finished_at"].startswith("2026-12-13T04:00")
        assert not any(h["scheduled"] for h in history)


def test_nobody_on_the_network_can_pass_for_the_timer(box: Box) -> None:
    asked = {"action": "backup.verify", "source": "schedule", "id": "sched-0000000000"}
    proposal = box.client.post("/api/actions/propose", json=asked).json()

    assert proposal["status"] == "pending" and proposal["source"] != "schedule"
    assert not proposal["id"].startswith("sched-")
    # Nor can a row that names itself so, without the secret that signs the queue.
    box.sql(
        "UPDATE action_queue SET id = 'sched-0000000000', status = 'approved' WHERE id = ?",
        proposal["id"],
    )
    [job] = _jobs(box)
    assert job["signature_valid"] is False


@pytest.mark.parametrize(
    "name, value",
    [("BASTION_MODE", "sandbox"), ("BASTION_MODE", ""), ("BASTION_AGENT_SECRET", "")],
)
def test_only_a_live_box_with_its_secret_checks(
    box: Box, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert scheduled_verify.main() == 1
    assert _jobs(box) == []


def test_there_is_nothing_to_check_before_the_first_backup(
    box: Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    (box.db.parent / "backup-status.json").unlink()
    assert scheduled_verify.main() == 0
    assert _jobs(box) == []

    missing = box.db.parent / "missing" / "core.db"
    monkeypatch.setenv("BASTION_DB_PATH", str(missing))
    assert scheduled_verify.main() == 1
    assert not missing.parent.exists()


def _unit(name: str) -> configparser.ConfigParser:
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.optionxform = str  # type: ignore[assignment,method-assign]
    unit.read_string((DEPLOY / "systemd" / name).read_text(encoding="utf-8"))
    return unit


def test_the_job_runs_without_root_or_network() -> None:
    service = _unit("bastion-verify.service")["Service"]
    core = _unit("bastion-core.service")["Service"]

    assert service["ExecStart"].endswith(" -m bastion_core.scheduled_verify")
    assert service["ExecStart"].split()[0] == core["ExecStart"].split()[0]
    assert (service["User"], service["Type"]) == ("bastion", "oneshot")
    assert service["CapabilityBoundingSet"] == ""
    for setting in ("NoNewPrivileges", "PrivateNetwork", "PrivateTmp", "ProtectHome"):
        assert service[setting] == "true"
    assert (service["ProtectSystem"], service["ReadWritePaths"]) == ("strict", "/var/lib/bastion")


def test_the_timer_is_weekly_and_only_root_turns_it_on() -> None:
    timer = _unit("bastion-verify.timer")
    calendar = timer["Timer"]["OnCalendar"]
    assert calendar == "Sun *-*-* 04:00:00" and timer["Timer"]["Persistent"] == "true"
    assert timer["Install"]["WantedBy"] == "timers.target"
    if shutil.which("systemd-analyze"):
        subprocess.run(["systemd-analyze", "calendar", calendar], check=True)  # nosec B603 B607

    box = (DEPLOY / "provision-appliance.sh").read_text(encoding="utf-8")
    switch = box.split('if [[ "$WEEKLY_VERIFY" == "1" ]]; then\n')[1].split("\nfi\n")[0]
    on, off = switch.split("elif")
    assert "systemctl enable --now bastion-verify.timer" in on
    assert '"$WEEKLY_VERIFY" == "0"' in off
    assert "systemctl disable --now bastion-verify.timer" in off
    assert box.count("bastion-verify.timer") == 4  # installed (twice in one line), on and off
    source = (DEPLOY.parent / "services" / "core" / "src" / "bastion_core").glob("*.py")
    assert not any("systemctl" in path.read_text(encoding="utf-8") for path in source)
