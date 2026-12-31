"""Asks bastion-agent for the weekly check of the backups, for `bastion-verify.timer`.

Root allows it by turning the timer on.
"""

from __future__ import annotations

from bastion_core.scheduled_jobs import database, open_queue, queue_once


def main() -> int:
    store = open_queue()
    if store is None:
        return 1
    if not (database().parent / "backup-status.json").is_file():
        print("There is no backup yet: nothing to check")
        return 0
    job = queue_once(store, "backup.verify", {})
    print(f"Queued {job}" if job else "A check is already waiting or running")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
