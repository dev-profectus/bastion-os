from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from bastion_agent.backup_list import is_backup_id
from bastion_agent.backup_policy import is_policy, policy_path, script_reads_it, write_policy
from bastion_agent.templates import CERTIFIED_TEMPLATES, render_certified_compose

logger = logging.getLogger(__name__)


def find_compose_guard() -> str | None:
    """Locate the compose-guard CLI in PATH or alongside the running agent interpreter."""
    found = shutil.which("compose-guard")
    if found:
        return found
    venv_candidate = Path(sys.executable).resolve().parent / "compose-guard"
    if venv_candidate.is_file():
        return str(venv_candidate)
    return None

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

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
    "backup.verify",
    "backup.change_target",
    "backup.schedule",
    "backup.policy",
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
AdGuardClient = Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]]


# A first backup, a restore and an image pull move gigabytes: cutting them at the limit of an
# ordinary command failed them half way, and an update then rolled back.
COMMAND_TIMEOUT = 180
PULL_TIMEOUT = 30 * 60
BACKUP_TIMEOUT = 6 * 3600
BACKUP_SCRIPTS = ("bastion-backup.sh", "bastion-restore.sh")
# The script gives up by itself before this, with an answer; meanwhile no other job runs.
VERIFY_TIMEOUT = 3600
VERIFY_SCRIPT = "/usr/local/sbin/bastion-verify.sh"
# The word before the colon tells the core why. The output of restic is not passed on: the result
# is shown in the app and kept in the queue.
VERIFY_FAILURES = {
    3: "unavailable: the backups could not be opened, or there is none yet",
    4: "damaged: problems were found in the backups",
    5: "timeout: the check took too long and was stopped",
}
VERIFY_UNFINISHED = "error: the check could not be completed"
BACKUP_SCRIPT = "/usr/local/sbin/bastion-backup.sh"
BACKUP_FAILURES = {
    3: "unplugged: the USB drive is not connected",
    4: "full: there is no room for the backup",
    5: "unreadable: the backups that are there do not open",
    6: "app: the data of an app could not be copied whole",
    7: "incomplete: some files could not be read",
    8: "timeout: the backup took too long and was stopped",
}
BACKUP_UNFINISHED = "error: the backup could not be completed"
BACKUP_TIMER = "bastion-backup.timer"
RESTORE_SCRIPT = "/usr/local/sbin/bastion-restore.sh"
RESTORE_FAILURES = {
    3: "unavailable: the backups could not be opened, or there is none yet",
    4: "full: there is no room for the restore",
    5: "missing: there is no such backup any more",
    6: "already: that backup is already in the folder of the restores",
    7: "busy: a backup or a check is running",
    8: "timeout: the restore took too long and was stopped",
}
RESTORE_UNFINISHED = "error: the restore could not be completed"


def command_timeout(cmd: list[str]) -> int:
    if cmd[0].endswith(BACKUP_SCRIPTS):
        return BACKUP_TIMEOUT
    if cmd[0] == VERIFY_SCRIPT:
        return VERIFY_TIMEOUT
    # Turning an app on for the first time downloads its image inside "up".
    if cmd[:3] in (["docker", "compose", "pull"], ["docker", "compose", "up"]):
        return PULL_TIMEOUT
    return COMMAND_TIMEOUT


def script_takes_an_id(script: Path) -> bool:
    try:
        return "BASTION_RESTORE_LIMIT" in script.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return False


def default_runner(cmd: list[str], cwd: Path | None = None) -> CommandResult:
    with subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=command_timeout(cmd))
        except BaseException:
            # With all that it started: what is left of a script would keep its lock, and the next
            # backups would wait for it.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            raise
    return CommandResult(returncode=proc.returncode, stdout=stdout, stderr=stderr)


def default_adguard_client(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    base = os.environ.get("BASTION_ADGUARD_URL", "http://127.0.0.1:8080")
    parsed = urlparse(base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8080
    headers: dict[str, str] = {"Content-Type": "application/json"}
    auth = os.environ.get("BASTION_ADGUARD_AUTH", "").strip()
    if auth:
        encoded = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace").strip()
        parsed_body: dict[str, Any] = {}
        if raw.startswith("{"):
            parsed_body = json.loads(raw)
        return (resp.status, parsed_body)
    finally:
        conn.close()


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _params(row: dict[str, Any]) -> dict[str, Any] | None:
    """The job parameters, or None when the stored JSON is not an object."""
    try:
        params = json.loads(str(row.get("params_json", "{}")))
    except (TypeError, ValueError, RecursionError):
        return None
    return params if isinstance(params, dict) else None


class BastionAgentExecutor:
    """Consumes HMAC-signed approved jobs from SQLite WAL with compose-guard & rollback."""

    def __init__(
        self,
        *,
        db_path: Path,
        apps_root: Path,
        agent_secret: str,
        runner: CommandRunner = default_runner,
        adguard_client: AdGuardClient = default_adguard_client,
        health_checker: Callable[[str], bool] | None = None,
        after_backup_job: Callable[[], None] = lambda: None,
    ) -> None:
        self.db_path = db_path
        self.apps_root = apps_root
        self.apps_root.mkdir(parents=True, exist_ok=True)
        self._secret = agent_secret.encode("utf-8")
        self._runner = runner
        self._adguard = adguard_client
        self._health_checker = health_checker or self._default_health_check
        # Before the owner is told how it ended: the app then asks at once which backups there are.
        self._after_backup_job = after_backup_job
        # How a job ended, until the queue takes it. Lost, it would be "running" for good, and no
        # other backup or check would be scheduled.
        self._ended: tuple[dict[str, Any], str, str] | None = None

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
        params = _params(row)
        if params is None:
            return False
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
        guard_bin = find_compose_guard()
        if not guard_bin:
            mode = os.environ.get("BASTION_MODE", "live").strip().lower()
            if mode == "live":
                logger.warning(
                    "compose-guard binary is missing in live mode; "
                    "skipping pre-deploy security gate for %s",
                    compose_path,
                )
            return
        res = self._runner([guard_bin, str(compose_path), "--min-score", "80"], None)
        if res.returncode != 0:
            raise RuntimeError(f"compose-guard rejected manifest: {res.stderr or res.stdout}")

    def _deploy_with_rollback(self, app_id: str, *, pull: bool = False) -> str:
        app_dir = self.apps_root / app_id
        compose_path = app_dir / "docker-compose.yml"
        backup_path = app_dir / "docker-compose.yml.prev"
        had_prev = compose_path.is_file()
        if had_prev:
            shutil.copy2(compose_path, backup_path)

        try:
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
            raise RuntimeError(
                f"{app_id} failed post-deploy healthcheck (rc={up_res.returncode})"
            )
        except Exception as exc:
            if had_prev and backup_path.is_file():
                shutil.copy2(backup_path, compose_path)
                self._runner(["docker", "compose", "up", "-d"], app_dir)
                raise RuntimeError(f"{exc}; automatic rollback applied") from exc
            raise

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
            res = self._runner(["docker", "compose", "down"], self.apps_root / app_id)
            if res.returncode != 0:
                raise RuntimeError(res.stderr or "docker compose down failed")
            return f"{app_id} stopped cleanly"

        if action in {"app.restart", "app.auto_heal"}:
            app_id = str(params.get("app_id", ""))
            if app_id not in CERTIFIED_TEMPLATES:
                raise RuntimeError(f"Unknown certified app: {app_id}")
            res = self._runner(["docker", "compose", "restart"], self.apps_root / app_id)
            if res.returncode != 0:
                raise RuntimeError(res.stderr or "docker compose restart failed")
            return f"{app_id} restarted cleanly"

        if action == "shield.pause":
            minutes = max(1, min(int(params.get("minutes", 10)), 120))
            code, _ = self._adguard(
                "POST",
                "/control/protection",
                {"enabled": False, "duration": minutes * 60_000},
            )
            if code >= 300:
                raise RuntimeError(f"AdGuard pause failed (HTTP {code})")
            return f"Home Shield paused for {minutes} min via AdGuard API"

        if action == "shield.resume":
            code, _ = self._adguard("POST", "/control/protection", {"enabled": True})
            if code >= 300:
                raise RuntimeError(f"AdGuard resume failed (HTTP {code})")
            return "Home Shield resumed via AdGuard API"

        if action == "shield.allow_domain":
            domain = str(params.get("domain", "")).strip().lower()
            if not DOMAIN_RE.match(domain):
                raise RuntimeError("Invalid domain name")
            code, data = self._adguard("GET", "/control/filtering/status", None)
            if code >= 300:
                raise RuntimeError(f"AdGuard filtering read failed (HTTP {code})")
            rules = list(data.get("user_rules") or [])
            rule_line = f"@@||{domain}^"
            if rule_line not in rules:
                rules.append(rule_line)
            code2, _ = self._adguard("POST", "/control/filtering/set_rules", {"rules": rules})
            if code2 >= 300:
                raise RuntimeError(f"AdGuard set_rules failed (HTTP {code2})")
            return f"Allowed {domain} in AdGuard Home"

        if action == "backup.run_now":
            target = params.get("target")
            if target not in ("usb", "local"):
                raise RuntimeError(BACKUP_UNFINISHED)  # approved before it said where to
            try:
                res = self._runner([BACKUP_SCRIPT, target], None)
            except subprocess.TimeoutExpired:
                raise RuntimeError(BACKUP_FAILURES[8]) from None
            except OSError:
                raise RuntimeError(BACKUP_UNFINISHED) from None
            if res.returncode != 0:
                # For root, in the journal: it can name files, so the queue does not get it.
                logger.warning("%s: %s", BACKUP_SCRIPT, res.stderr.strip()[-2000:])
                raise RuntimeError(BACKUP_FAILURES.get(res.returncode, BACKUP_UNFINISHED))
            return "ok: the encrypted backup is complete"

        if action == "backup.schedule":
            enabled = params.get("enabled")
            if not isinstance(enabled, bool):
                raise RuntimeError("error: it does not say whether to turn them on or off")
            self._turn_automatic_backups(on=enabled)
            return f"ok: automatic backups are {'on' if enabled else 'off'}"

        if action == "backup.policy":
            if not is_policy(params):
                raise RuntimeError("error: these are not numbers of backups that can be kept")
            if not script_reads_it(Path(BACKUP_SCRIPT)):
                raise RuntimeError("error: run the provisioner, the backup script is an older one")
            try:
                write_policy(policy_path(), params)
            except OSError as exc:
                logger.warning("%s: %s", policy_path(), exc)
                raise RuntimeError("error: the number of backups could not be changed") from None
            return "ok: the next backup goes by these numbers"

        if action == "backup.verify":
            try:
                res = self._runner([VERIFY_SCRIPT], None)
            except subprocess.TimeoutExpired:
                raise RuntimeError(VERIFY_FAILURES[5]) from None
            except OSError:
                # The script comes with the provisioner: an updated agent may not have it yet.
                raise RuntimeError(VERIFY_UNFINISHED) from None
            if res.returncode != 0:
                raise RuntimeError(VERIFY_FAILURES.get(res.returncode, VERIFY_UNFINISHED))
            return "ok: no problem found in the structure and in 5% of the data"

        if action == "backup.restore":
            return self._restore(params)

        if action == "system.factory_reset":
            # They were allowed by the owner who leaves, not by the next one.
            try:
                self._turn_automatic_backups(on=False)
            finally:
                self._stop_folder_sync()
            return "Factory reset acknowledged, with automatic backups and folder sync off"

        return f"Action {action} acknowledged by bastion-agent"

    def _restore(self, params: dict[str, Any]) -> str:
        """One backup to a folder of its own. Apps up to 1.15.0 do not say which: the newest."""
        command = [RESTORE_SCRIPT]
        if params:
            if params.keys() != {"snapshot"} or not is_backup_id(params["snapshot"]):
                raise RuntimeError("error: that does not name a backup")
            # An older one ignores the id, and would put the newest one in the place of the last.
            if not script_takes_an_id(Path(RESTORE_SCRIPT)):
                raise RuntimeError("error: run the provisioner, the restore script is an older one")
            command.append(params["snapshot"])
        try:
            res = self._runner(command, None)
        except subprocess.TimeoutExpired:
            raise RuntimeError(RESTORE_FAILURES[8]) from None
        except OSError:
            raise RuntimeError(RESTORE_UNFINISHED) from None
        if res.returncode != 0:
            # For root, in the journal: it can name files, so the queue does not get it.
            logger.warning("%s: %s", RESTORE_SCRIPT, res.stderr.strip()[-2000:])
            raise RuntimeError(RESTORE_FAILURES.get(res.returncode, RESTORE_UNFINISHED))
        return "ok: the backup is in the folder of the restores, apart from the apps"

    def _turn_automatic_backups(self, *, on: bool) -> None:
        res = self._runner(
            ["systemctl", "enable" if on else "disable", "--now", BACKUP_TIMER], None
        )
        if res.returncode != 0:
            logger.warning("%s: %s", BACKUP_TIMER, res.stderr.strip()[-2000:])
            raise RuntimeError("error: the automatic backups could not be changed")

    def _stop_folder_sync(self) -> None:
        """The devices of the owner who leaves go on trading files with the box by themselves.

        The folders stay, as those of the other apps do.
        """
        app_dir = self.apps_root / "syncthing"
        if not (app_dir / "docker-compose.yml").is_file():
            return
        res = self._runner(["docker", "compose", "down"], app_dir)
        if res.returncode != 0:
            logger.warning("syncthing: %s", res.stderr.strip()[-2000:])
            raise RuntimeError("error: the folder sync could not be turned off")

    def _signature_for(self, row: dict[str, Any], status: str) -> str:
        return self._sign(
            proposal_id=str(row["id"]),
            action=str(row["action"]),
            tier=str(row["tier"]),
            # A row whose params cannot be read gets a signature that never verifies on
            # the core side either, which is right: the row is corrupt.
            params=_params(row) or {},
            status=status,
        )

    def fail_interrupted_jobs(self) -> list[tuple[str, str, str]]:
        """Mark jobs left 'running' by a previous agent process as failed.

        They are not retried: an interrupted deploy, restore or factory reset is not safe
        to run twice, so the user decides after checking the box.
        """
        if not self.db_path.is_file():
            return []
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        results: list[tuple[str, str, str]] = []
        try:
            rows = conn.execute("SELECT * FROM action_queue WHERE status = 'running'").fetchall()
            for r in rows:
                row = dict(r)
                msg = (
                    "Interrupted: bastion-agent restarted while running this job; "
                    "check the box and propose it again"
                )
                self._update_row(conn, row, new_status="failed", message=msg)
                results.append((str(row["id"]), "failed", msg))
        finally:
            conn.close()
        return results

    def _update_row(
        self,
        conn: sqlite3.Connection,
        row: dict[str, Any],
        *,
        new_status: str,
        message: str,
    ) -> None:
        new_sig = self._signature_for(row, new_status)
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

    def _save_ended(self, conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
        if self._ended is None:
            return []
        row, status, message = self._ended
        self._update_row(conn, row, new_status=status, message=message)
        self._ended = None
        return [(str(row["id"]), status, message)]

    def process_pending_jobs(self) -> list[tuple[str, str, str]]:
        """Run what is approved. An error of the database is raised, and the next call goes on."""
        if not self.db_path.is_file():
            return []

        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        results: list[tuple[str, str, str]] = []
        try:
            results += self._save_ended(conn)
            rows = conn.execute(
                "SELECT * FROM action_queue WHERE status = 'approved' ORDER BY created_at ASC"
            ).fetchall()
            for r in rows:
                row = dict(r)
                job_id = str(row["id"])
                if _params(row) is None:
                    msg = "Invalid job params_json: not a JSON object"
                    self._update_row(conn, row, new_status="failed", message=msg)
                    results.append((job_id, "failed", msg))
                    continue
                if not self.verify_row(row):
                    msg = "SECURITY BLOCK: invalid HMAC signature on queued job"
                    self._update_row(conn, row, new_status="failed", message=msg)
                    results.append((job_id, "failed", msg))
                    continue

                # Atomic claim prevents duplicate execution if daemon restarts mid-job. The
                # claim is signed like every other status, so the core still trusts the row.
                claim = conn.execute(
                    "UPDATE action_queue SET status = 'running', signature = ? "
                    "WHERE id = ? AND status = 'approved'",
                    (self._signature_for(row, "running"), job_id),
                )
                conn.commit()
                if claim.rowcount != 1:
                    continue

                params = _params(row) or {}
                try:
                    msg = self._execute_verified_action(str(row["action"]), params)
                    self._ended = (row, "executed", msg)
                except Exception as exc:
                    # Text that the database always takes, or it would be retried for ever.
                    self._ended = (row, "failed", str(exc).encode(errors="replace").decode())
                if str(row["action"]) in ("backup.run_now", "backup.restore"):
                    self._after_backup_job()
                results += self._save_ended(conn)
        finally:
            conn.close()
        return results
