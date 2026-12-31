"""Asks bastion-agent for the nightly backup, for `bastion-backup.timer`.

The owner allows it by approving `backup.schedule` on a paired computer. It goes where the owner
chose, which only a signed `backup.change_target` changes.
"""

from __future__ import annotations

from bastion_core.scheduled_jobs import open_queue, queue_once
from bastion_core.simulator import BACKUP_PLACES


def main() -> int:
    store = open_queue()
    if store is None:
        return 1
    state = store.load_kv("appliance_state") or {}
    target = (state.get("backup") or {}).get("target")
    if not state.get("wizard_completed") or target not in BACKUP_PLACES:
        print("Nobody chose where the backups go yet")
        return 0
    job = queue_once(store, "backup.run_now", {"target": target})
    print(f"Queued {job}" if job else "A backup is already waiting or running")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
