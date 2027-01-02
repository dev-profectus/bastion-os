from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path

from bastion_agent.app_logs import write_logs
from bastion_agent.backup_list import clear_cut_restore, write_backups
from bastion_agent.collector import AppSizes, last_seen, write_snapshot_atomic
from bastion_agent.executor import BastionAgentExecutor


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    db_path = Path(os.environ.get("BASTION_DB_PATH", "/var/lib/bastion/core.db"))
    snapshot_path = Path(os.environ.get("BASTION_SNAPSHOT_PATH", "/var/lib/bastion/snapshot.json"))
    # In memory, and gone when the box restarts.
    logs_path = Path(os.environ.get("BASTION_LOGS_PATH", "/run/bastion-agent/logs.json"))
    backups_path = Path(os.environ.get("BASTION_BACKUPS_PATH", "/run/bastion-agent/backups.json"))
    apps_root = Path(os.environ.get("BASTION_APPS_ROOT", "/srv/bastion/apps"))
    secret = os.environ.get("BASTION_AGENT_SECRET", "").strip()
    if not secret:
        key_file = Path(os.environ.get("BASTION_AGENT_KEY_FILE", "/etc/bastion/agent.key"))
        if key_file.is_file():
            secret = key_file.read_text(encoding="utf-8").strip()
    if not secret:
        raise SystemExit("FATAL: BASTION_AGENT_SECRET or /etc/bastion/agent.key is required")

    def list_backups() -> None:
        try:
            write_backups(backups_path, snapshot_path.parent)
        except Exception as exc:
            print(f"bastion-agent backup list error: {exc}", file=sys.stderr, flush=True)

    executor = BastionAgentExecutor(
        db_path=db_path,
        apps_root=apps_root,
        agent_secret=secret,
        after_backup_job=list_backups,
    )
    clear_cut_restore()
    try:
        for job_id, _, _ in executor.fail_interrupted_jobs():
            logging.warning("job %s was interrupted by a restart and is marked failed", job_id)
    except Exception as exc:
        print(f"bastion-agent recovery error: {exc}", file=sys.stderr, flush=True)
    last_snap = last_logs = 0.0
    snap = last_seen(snapshot_path)
    sizes = AppSizes(apps_root)
    sizes.start()
    while True:
        finished: list[tuple[str, str, str]] = []
        try:
            finished = executor.process_pending_jobs()
        except Exception as exc:
            print(f"bastion-agent queue error: {exc}", file=sys.stderr, flush=True)
        try:
            now = time.monotonic()
            if finished:
                sizes.look_again()
            if finished or now - last_snap >= 15.0:
                snap = write_snapshot_atomic(snapshot_path, before=snap, sizes=sizes)
                last_snap = now
        except Exception as exc:
            print(f"bastion-agent loop error: {exc}", file=sys.stderr, flush=True)
        now = time.monotonic()
        if finished or not last_logs or now - last_logs >= 60.0:
            last_logs = now
            try:
                write_logs(logs_path, snap["apps"])
            except Exception as exc:
                print(f"bastion-agent logs error: {exc}", file=sys.stderr, flush=True)
            list_backups()
        time.sleep(2.0)


if __name__ == "__main__":
    raise SystemExit(main())
