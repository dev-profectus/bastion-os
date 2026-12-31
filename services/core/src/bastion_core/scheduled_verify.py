"""Asks bastion-agent for the weekly check of the backups, for `bastion-verify.timer`.

No computer signs for it: root allows it by turning the timer on. So it takes no arguments, and
what it asks for is written here. The agent then runs it in
its turn, like an approved one, and the core audits the result.
"""

from __future__ import annotations

import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

from bastion_core.models import ActionProposal, ActionStatus
from bastion_core.simulator import ACTION_CATALOG, SCHEDULED_PREFIX
from bastion_core.store import BastionStore

ACTION = "backup.verify"


def queue_check(store: BastionStore) -> str | None:
    """The id of the new job, or None when a check is already waiting or running."""
    unfinished = (ActionStatus.APPROVED, ActionStatus.RUNNING)
    if any(p.action == ACTION and p.status in unfinished for p in store.load_proposals().values()):
        return None
    tier, title_pt, title_en = ACTION_CATALOG[ACTION]
    job = ActionProposal(
        id=f"{SCHEDULED_PREFIX}{secrets.token_hex(5)}",
        action=ACTION,
        tier=tier,
        status=ActionStatus.APPROVED,
        source="schedule",
        title_pt=title_pt,
        title_en=title_en,
        reason_pt=title_pt,
        reason_en=title_en,
        created_at=datetime.now(UTC),
        result_message="Signed and queued for bastion-agent",
    )
    store.upsert_action(job)
    return job.id


def main() -> int:
    secret = os.environ.get("BASTION_AGENT_SECRET")
    db = Path(os.environ.get("BASTION_DB_PATH", "/var/lib/bastion/core.db"))
    if os.environ.get("BASTION_MODE", "").strip().lower() != "live" or not secret:
        print("Only a live box, with its agent secret, checks its backups", file=sys.stderr)
        return 1
    if not db.is_file():
        print("bastion-core has not started yet: there is no queue", file=sys.stderr)
        return 1
    if not (db.parent / "backup-status.json").is_file():
        print("There is no backup yet: nothing to check")
        return 0
    job = queue_check(BastionStore(db, agent_secret=secret))
    print(f"Queued {job}" if job else "A check is already waiting or running")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
