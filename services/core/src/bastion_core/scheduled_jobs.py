"""What the timers of the box have in common: each adds one signed job to the queue.

No computer signs for these jobs, so they take no arguments, and what each one asks for is written
in its own module. The agent then runs it in its turn, like an approved one, and the core audits
the result.
"""

from __future__ import annotations

import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bastion_core.models import ActionProposal, ActionStatus
from bastion_core.simulator import ACTION_CATALOG, SCHEDULED_PREFIX
from bastion_core.store import BastionStore


def database() -> Path:
    return Path(os.environ.get("BASTION_DB_PATH", "/var/lib/bastion/core.db"))


def open_queue() -> BastionStore | None:
    """The queue of a live box that has started, or None after saying why not."""
    secret = os.environ.get("BASTION_AGENT_SECRET")
    if os.environ.get("BASTION_MODE", "").strip().lower() != "live" or not secret:
        print("Only a live box, with its agent secret, has scheduled jobs", file=sys.stderr)
        return None
    if not database().is_file():
        print("bastion-core has not started yet: there is no queue", file=sys.stderr)
        return None
    return BastionStore(database(), agent_secret=secret)


def queue_once(store: BastionStore, action: str, params: dict[str, Any]) -> str | None:
    """The id of the new job, or None when one like it is already waiting or running."""
    unfinished = (ActionStatus.APPROVED, ActionStatus.RUNNING)
    if any(p.action == action and p.status in unfinished for p in store.load_proposals().values()):
        return None
    tier, title_pt, title_en = ACTION_CATALOG[action]
    job = ActionProposal(
        id=f"{SCHEDULED_PREFIX}{secrets.token_hex(5)}",
        action=action,
        tier=tier,
        status=ActionStatus.APPROVED,
        params=params,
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
