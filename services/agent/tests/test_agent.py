from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from bastion_agent.collector import collect_host_snapshot, write_snapshot_atomic
from bastion_agent.executor import BastionAgentExecutor, CommandResult, canonical_json


def _seed_queue_db(db_path: Path, secret: str, jobs: list[dict[str, object]]) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE action_queue (
            id TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            tier TEXT NOT NULL,
            status TEXT NOT NULL,
            params_json TEXT NOT NULL,
            source TEXT NOT NULL,
            title_pt TEXT NOT NULL,
            title_en TEXT NOT NULL,
            reason_pt TEXT NOT NULL,
            reason_en TEXT NOT NULL,
            signature TEXT NOT NULL,
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            result_message TEXT
        )
        """
    )
    now = datetime.now(UTC).isoformat()
    for job in jobs:
        params = job.get("params", {})
        payload = canonical_json(
            {
                "id": job["id"],
                "action": job["action"],
                "tier": job["tier"],
                "params": params,
                "status": job["status"],
            }
        ).encode("utf-8")
        sig = str(
            job.get("override_sig")
            or hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        )
        conn.execute(
            """
            INSERT INTO action_queue VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
            """,
            (
                job["id"],
                job["action"],
                job["tier"],
                job["status"],
                canonical_json(params),
                "test",
                "t",
                "t",
                "r",
                "r",
                sig,
                now,
            ),
        )
    conn.commit()
    conn.close()


def test_agent_executes_valid_hmac_and_blocks_tampered_job(tmp_path: Path) -> None:
    db_path = tmp_path / "core.db"
    apps_root = tmp_path / "apps"
    secret = "agent-hmac-test-secret"

    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-ok",
                "action": "app.enable",
                "tier": "yellow",
                "status": "approved",
                "params": {"app_id": "adguard"},
            },
            {
                "id": "job-evil",
                "action": "system.factory_reset",
                "tier": "red",
                "status": "approved",
                "params": {},
                "override_sig": "deadbeef" * 8,
            },
        ],
    )

    executed_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str], _cwd: Path | None) -> CommandResult:
        executed_cmds.append(cmd)
        return CommandResult(returncode=0, stdout="ok")

    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=fake_runner,
        health_checker=lambda _app: True,
    )
    results = agent.process_pending_jobs()
    by_id = {jid: (st, msg) for jid, st, msg in results}

    assert by_id["job-ok"][0] == "executed"
    assert (apps_root / "adguard" / "docker-compose.yml").is_file()
    assert by_id["job-evil"][0] == "failed"
    assert "SECURITY BLOCK" in by_id["job-evil"][1]


def test_agent_performs_automatic_rollback_on_unhealthy_update(tmp_path: Path) -> None:
    db_path = tmp_path / "core.db"
    apps_root = tmp_path / "apps"
    secret = "rollback-secret"

    # Pre-existing known-good compose manifest
    prev_dir = apps_root / "adguard"
    prev_dir.mkdir(parents=True)
    prev_compose = prev_dir / "docker-compose.yml"
    prev_compose.write_text("# KNOWN_GOOD_PREVIOUS_VERSION\n", encoding="utf-8")

    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-upd",
                "action": "app.update",
                "tier": "yellow",
                "status": "approved",
                "params": {"app_id": "adguard"},
            }
        ],
    )

    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=lambda _cmd, _cwd: CommandResult(returncode=0),
        health_checker=lambda _app: False,
    )
    results = agent.process_pending_jobs()
    assert results[0][1] == "failed"
    assert "automatic rollback applied" in results[0][2]
    assert prev_compose.read_text(encoding="utf-8") == "# KNOWN_GOOD_PREVIOUS_VERSION\n"


def test_atomic_snapshot_writer(tmp_path: Path) -> None:
    snap_file = tmp_path / "snapshot.json"
    snap = write_snapshot_atomic(snap_file, data_root=tmp_path)
    assert snap_file.is_file()
    loaded = json.loads(snap_file.read_text(encoding="utf-8"))
    assert loaded["hardware"]["ram_total_mb"] == snap["hardware"]["ram_total_mb"]
    assert "nextcloud" in loaded["apps"]


def test_agent_adguard_and_restic_actions(tmp_path: Path) -> None:
    db_path = tmp_path / "core.db"
    apps_root = tmp_path / "apps"
    secret = "adguard-restic-secret"

    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-pause",
                "action": "shield.pause",
                "tier": "yellow",
                "status": "approved",
                "params": {"minutes": 15},
            },
            {
                "id": "job-allow",
                "action": "shield.allow_domain",
                "tier": "yellow",
                "status": "approved",
                "params": {"domain": "banco.pt"},
            },
            {
                "id": "job-bkp",
                "action": "backup.run_now",
                "tier": "yellow",
                "status": "approved",
                "params": {"target": "usb"},
            },
            {
                "id": "job-rst",
                "action": "backup.restore",
                "tier": "red",
                "status": "approved",
                "params": {},
            },
        ],
    )

    ag_calls: list[tuple[str, str, dict[str, object] | None]] = []
    cmds: list[list[str]] = []

    def fake_ag(
        method: str,
        path: str,
        body: dict[str, object] | None,
    ) -> tuple[int, dict[str, object]]:
        ag_calls.append((method, path, body))
        if path == "/control/filtering/status":
            return (200, {"user_rules": []})
        return (200, {})

    def fake_run(cmd: list[str], _cwd: Path | None) -> CommandResult:
        cmds.append(cmd)
        return CommandResult(returncode=0, stdout="ok")

    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=fake_run,
        adguard_client=fake_ag,
        health_checker=lambda _a: True,
    )
    results = dict((jid, st) for jid, st, _ in agent.process_pending_jobs())
    assert results == {
        "job-pause": "executed",
        "job-allow": "executed",
        "job-bkp": "executed",
        "job-rst": "executed",
    }
    assert ("POST", "/control/protection", {"enabled": False, "duration": 900_000}) in ag_calls
    assert ("POST", "/control/filtering/set_rules", {"rules": ["@@||banco.pt^"]}) in ag_calls
    assert ["/usr/local/sbin/bastion-backup.sh", "usb"] in cmds
    assert ["/usr/local/sbin/bastion-restore.sh"] in cmds

def test_agent_blocks_adguard_rule_injection_payloads(tmp_path: Path) -> None:
    db_path = tmp_path / "inj.db"
    apps_root = tmp_path / "apps"
    secret = "inj-secret"
    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-nl",
                "action": "shield.allow_domain",
                "tier": "yellow",
                "status": "approved",
                "params": {"domain": "ok.pt\n@@||evil.example^"},
            },
            {
                "id": "job-opt",
                "action": "shield.allow_domain",
                "tier": "yellow",
                "status": "approved",
                "params": {"domain": "ok.pt$important"},
            },
        ],
    )
    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=lambda _c, _d: CommandResult(returncode=0),
        adguard_client=lambda _m, _p, _b: (200, {"user_rules": []}),
        health_checker=lambda _a: True,
    )
    results = dict((jid, st) for jid, st, _ in agent.process_pending_jobs())
    assert results == {"job-nl": "failed", "job-opt": "failed"}


def test_the_snapshot_says_what_the_apps_can_still_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Linux keeps a part of the disk for root, so what is used and what is free are not all of it.
    size = type("Usage", (), {"total": 100 * 2**30, "used": 90 * 2**30, "free": 5 * 2**30})
    monkeypatch.setattr("bastion_agent.collector.shutil.disk_usage", lambda _path: size)
    snap = collect_host_snapshot(data_root=tmp_path, apps_root=tmp_path, state_dir=tmp_path)
    [disk] = snap["hardware"]["disks"]
    assert (disk["size_gb"], disk["used_gb"], disk["free_gb"]) == (100, 90.0, 5.0)


def test_missing_compose_guard_warns_in_live_mode_and_reports_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    db_path = tmp_path / "gate.db"
    apps_root = tmp_path / "apps"
    secret = "gate-secret"
    monkeypatch.setenv("BASTION_MODE", "live")
    monkeypatch.setattr("bastion_agent.executor.find_compose_guard", lambda: None)
    monkeypatch.setattr("bastion_agent.collector.find_compose_guard", lambda: None)

    snap = collect_host_snapshot(data_root=tmp_path, apps_root=apps_root, state_dir=tmp_path)
    assert snap["compose_guard_available"] is False

    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-gate-missing",
                "action": "app.enable",
                "tier": "yellow",
                "status": "approved",
                "params": {"app_id": "adguard"},
            }
        ],
    )

    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=lambda _c, _d: CommandResult(returncode=0),
        health_checker=lambda _a: True,
    )
    with caplog.at_level(logging.WARNING, logger="bastion_agent.executor"):
        results = agent.process_pending_jobs()

    assert results[0][1] == "executed"
    assert any(
        "compose-guard" in record.message and "live mode" in record.message
        for record in caplog.records
    )


def test_available_compose_guard_runs_gate_and_reports_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "gate-ok.db"
    apps_root = tmp_path / "apps"
    secret = "gate-ok-secret"
    monkeypatch.setattr(
        "bastion_agent.executor.find_compose_guard", lambda: "/usr/local/bin/compose-guard"
    )
    monkeypatch.setattr(
        "bastion_agent.collector.find_compose_guard", lambda: "/usr/local/bin/compose-guard"
    )

    snap = collect_host_snapshot(data_root=tmp_path, apps_root=apps_root, state_dir=tmp_path)
    assert snap["compose_guard_available"] is True

    _seed_queue_db(
        db_path,
        secret,
        [
            {
                "id": "job-gate-run",
                "action": "app.enable",
                "tier": "yellow",
                "status": "approved",
                "params": {"app_id": "adguard"},
            }
        ],
    )

    executed_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str], _cwd: Path | None) -> CommandResult:
        executed_cmds.append(cmd)
        return CommandResult(returncode=0, stdout="ok")

    agent = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        runner=fake_runner,
        health_checker=lambda _a: True,
    )
    results = agent.process_pending_jobs()
    assert results[0][1] == "executed"
    assert any(
        cmd[0] == "/usr/local/bin/compose-guard" and "--min-score" in cmd
        for cmd in executed_cmds
    )


def _row(db_path: Path, job_id: str) -> dict[str, object]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        return dict(conn.execute("SELECT * FROM action_queue WHERE id = ?", (job_id,)).fetchone())
    finally:
        conn.close()


def test_running_claim_is_signed_while_the_job_executes(tmp_path: Path) -> None:
    db_path = tmp_path / "core.db"
    secret = "placeholder-secret"
    _seed_queue_db(
        db_path,
        secret,
        [{"id": "job-1", "action": "system.diagnose", "tier": "green", "status": "approved"}],
    )
    seen: dict[str, object] = {}
    executor = BastionAgentExecutor(
        db_path=db_path, apps_root=tmp_path / "apps", agent_secret=secret
    )
    original = executor._execute_verified_action

    def spy(action: str, params: dict[str, object]) -> str:
        row = _row(db_path, "job-1")
        seen["status"] = row["status"]
        seen["valid"] = executor.verify_row(row)
        return original(action, params)

    executor._execute_verified_action = spy  # type: ignore[method-assign]
    assert executor.process_pending_jobs() == [("job-1", "executed", "Host diagnostic completed")]
    assert seen == {"status": "running", "valid": True}
    final = _row(db_path, "job-1")
    assert final["status"] == "executed" and executor.verify_row(final)


def test_jobs_interrupted_by_a_restart_fail_instead_of_rerunning(tmp_path: Path) -> None:
    db_path = tmp_path / "core.db"
    secret = "placeholder-secret"
    _seed_queue_db(
        db_path,
        secret,
        [
            {"id": "stuck", "action": "backup.restore", "tier": "red", "status": "running"},
            {"id": "done", "action": "system.diagnose", "tier": "green", "status": "executed"},
        ],
    )
    calls: list[list[str]] = []
    executor = BastionAgentExecutor(
        db_path=db_path,
        apps_root=tmp_path / "apps",
        agent_secret=secret,
        runner=lambda cmd, cwd: calls.append(cmd) or CommandResult(0),
    )
    results = executor.fail_interrupted_jobs()
    assert [(job, status) for job, status, _ in results] == [("stuck", "failed")]
    stuck = _row(db_path, "stuck")
    assert stuck["status"] == "failed"
    assert "Interrupted" in str(stuck["result_message"])
    assert executor.verify_row(stuck)
    assert _row(db_path, "done")["status"] == "executed"
    assert executor.process_pending_jobs() == []
    assert calls == []


def test_recovery_without_database_is_a_no_op(tmp_path: Path) -> None:
    executor = BastionAgentExecutor(
        db_path=tmp_path / "missing.db", apps_root=tmp_path / "apps", agent_secret="x"
    )
    assert executor.fail_interrupted_jobs() == []


@pytest.mark.parametrize("bad", ["{bad", "[1, 2]", '"text"', "null"])
def test_malformed_params_fail_the_job_without_stalling_the_queue(
    tmp_path: Path, bad: str
) -> None:
    db_path = tmp_path / "core.db"
    secret = "placeholder-secret"
    _seed_queue_db(
        db_path,
        secret,
        [
            {"id": "a-bad", "action": "system.diagnose", "tier": "green", "status": "approved"},
            {"id": "b-ok", "action": "system.diagnose", "tier": "green", "status": "approved"},
        ],
    )
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE action_queue SET params_json = ?, created_at = '2000-01-01' WHERE id = 'a-bad'",
        (bad,),
    )
    conn.commit()
    conn.close()

    executor = BastionAgentExecutor(
        db_path=db_path, apps_root=tmp_path / "apps", agent_secret=secret
    )
    results = executor.process_pending_jobs()
    assert [(job, status) for job, status, _ in results] == [
        ("a-bad", "failed"),
        ("b-ok", "executed"),
    ]
    assert "params_json" in results[0][2]
    assert _row(db_path, "a-bad")["status"] == "failed"
    assert executor.verify_row(_row(db_path, "a-bad")) is False
    assert executor.process_pending_jobs() == []
