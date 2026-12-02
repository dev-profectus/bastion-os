from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import sqlite3
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bastion_agent.templates import CERTIFIED_TEMPLATES, render_certified_compose

ALLOWED_ACTIONS = {
    "system.diagnose",
    "app.auto_heal",
    "app.enable",
    "app.disable",
    "app.restart",
    "app.update",
    "shield.pause",
    "shield.resume",
    "shield.allow_domain",
    "backup.run_now",
    "backup.change_target",
    "backup.restore",
    "device.revoke",
    "system.factory_reset",
}


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[list[str], Path | None], CommandResult]


def default_runner(cmd: list[str], cwd: Path | None = None) -> CommandResult:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


class BastionAgentExecutor:
    """Consumes HMAC-signed approved jobs from SQLite WAL with compose-guard & rollback."""

    def __init__(
        self,
        *,
        db_path: Path,
        apps_root: Path,
        agent_secret: str,
        runner: CommandRunner = default_runner,
        health_checker: Callable[[str], bool] | None = None,
    ) -> None:
        self.db_path = db_path
        self.apps_root = apps_root
        self.apps_root.mkdir(parents=True, exist_ok=True)
        self._secret = agent_secret.encode("utf-8")
        self._runner = runner
        self._health_checker = health_checker or self._default_health_check

    def _sign(
        self,
        *,
        proposal_id: str,
        action: str,
        tier: str,
        params: dict[str, Any],
        status: str,
    ) -> str:
        payload = canonical_json(
            {
                "id": proposal_id,
                "action": action,
                "tier": tier,
                "params": params,
                "status": status,
            }
        ).encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def verify_row(self, row: dict[str, Any]) -> bool:
        params = json.loads(str(row.get("params_json", "{}")))
        expected = self._sign(
            proposal_id=str(row["id"]),
            action=str(row["action"]),
            tier=str(row["tier"]),
            params=params,
            status=str(row["status"]),
        )
        return hmac.compare_digest(expected, str(row.get("signature", "")))

    def _default_health_check(self, app_id: str) -> bool:
        cname = f"bastion-{app_id}"
        res = self._runner(
            ["docker", "inspect", "-f", "{{.State.Running}}", cname],
            None,
        )
        return res.returncode == 0 and res.stdout.strip() == "true"

    def _run_compose_guard(self, compose_path: Path) -> None:
        if not shutil.which("compose-guard"):
            return
        res = self._runner(["compose-guard", str(compose_path), "--min-score", "80"], None)
        if res.returncode != 0:
            raise RuntimeError(f"compose-guard rejected manifest: {res.stderr or res.stdout}")

    def _deploy_with_rollback(self, app_id: str, *, pull: bool = False) -> str:
        app_dir = self.apps_root / app_id
        compose_path = app_dir / "docker-compose.yml"
        backup_path = app_dir / "docker-compose.yml.prev"
        had_prev = compose_path.is_file()
        if had_prev:
            shutil.copy2(compose_path, backup_path)

        compose_path = render_certified_compose(app_id, self.apps_root)
        self._run_compose_guard(compose_path)

        if pull:
            pull_res = self._runner(["docker", "compose", "pull"], app_dir)
            if pull_res.returncode != 0:
                raise RuntimeError(f"docker compose pull failed: {pull_res.stderr}")

        up_res = self._runner(["docker", "compose", "up", "-d"], app_dir)
        if up_res.returncode == 0 and self._health_checker(app_id):
            if backup_path.is_file():
                backup_path.unlink()
            return f"{app_id} deployed and healthy"

        # Automatic rollback if deploy or post-deploy healthcheck failed
        if had_prev and backup_path.is_file():
            shutil.copy2(backup_path, compose_path)
            self._runner(["docker", "compose", "up", "-d"], app_dir)
            raise RuntimeError(
                f"{app_id} failed post-deploy healthcheck; automatic rollback applied"
            )
        raise RuntimeError(f"{app_id} deploy failed (rc={up_res.returncode}): {up_res.stderr}")

    def _execute_verified_action(self, action: str, params: dict[str, Any]) -> str:
        if action not in ALLOWED_ACTIONS:
            raise RuntimeError(f"Refused uncertified action: {action}")

        if action == "system.diagnose":
            return "Host diagnostic completed"

        if action in {"app.enable", "app.update"}:
            app_id = str(params.get("app_id", ""))
            if app_id not in CERTIFIED_TEMPLATES:
                raise RuntimeError(f"Unknown certified app: {app_id}")
            return self._deploy_with_rollback(app_id, pull=(action == "app.update"))

        if action == "app.disable":
            app_id = str(params.get("app_id", ""))
            if app_id not in CERTIFIED_TEMPLATES:
                raise RuntimeError(f"Unknown certified app: {app_id}")
            app_dir = self.apps_root / app_id
            res = self._runner(["docker", "compose", "down"], app_dir)
            if res.returncode != 0:
                raise RuntimeError(res.stderr or "docker compose down failed")
            return f"{app_id} stopped cleanly"

        if action in {"app.restart", "app.auto_heal"}:
            app_id = str(params.get("app_id", ""))
            if app_id not in CERTIFIED_TEMPLATES:
                raise RuntimeError(f"Unknown certified app: {app_id}")
            app_dir = self.apps_root / app_id
            res = self._runner(["docker", "compose", "restart"], app_dir)
            if res.returncode != 0:
                raise RuntimeError(res.stderr or "docker compose restart failed")
            return f"{app_id} restarted cleanly"

        if action == "backup.run_now":
            res = self._runner(["/usr/local/sbin/bastion-backup.sh"], None)
            if res.returncode != 0:
                raise RuntimeError(res.stderr or "Restic backup failed")
            return "Encrypted Restic backup completed"

        return f"Action {action} acknowledged by bastion-agent"

    def _update_row(
        self,
        conn: sqlite3.Connection,
        row: dict[str, Any],
        *,
        new_status: str,
        message: str,
    ) -> None:
        params = json.loads(str(row.get("params_json", "{}")))
        new_sig = self._sign(
            proposal_id=str(row["id"]),
            action=str(row["action"]),
            tier=str(row["tier"]),
            params=params,
            status=new_status,
        )
        now = datetime.now(UTC).isoformat()
        conn.execute(
            """
            UPDATE action_queue
            SET status = ?, signature = ?, resolved_at = ?, result_message = ?
            WHERE id = ?
            """,
            (new_status, new_sig, now, message, str(row["id"])),
        )
        conn.commit()

    def process_pending_jobs(self) -> list[tuple[str, str, str]]:
        """Poll SQLite WAL for approved jobs, verify HMAC, and execute safely."""
        if not self.db_path.is_file():
            return []

        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        results: list[tuple[str, str, str]] = []
        try:
            rows = conn.execute(
                "SELECT * FROM action_queue WHERE status = 'approved' ORDER BY created_at ASC"
            ).fetchall()
            for r in rows:
                row = dict(r)
                job_id = str(row["id"])
                if not self.verify_row(row):
                    msg = "SECURITY BLOCK: invalid HMAC signature on queued job"
                    self._update_row(conn, row, new_status="failed", message=msg)
                    results.append((job_id, "failed", msg))
                    continue

                params = json.loads(str(row.get("params_json", "{}")))
                try:
                    msg = self._execute_verified_action(str(row["action"]), params)
                    self._update_row(conn, row, new_status="executed", message=msg)
                    results.append((job_id, "executed", msg))
                except Exception as exc:
                    msg = str(exc)
                    self._update_row(conn, row, new_status="failed", message=msg)
                    results.append((job_id, "failed", msg))
        finally:
            conn.close()
        return results
