"""Hash-chain integrity edge cases for the append-only audit log."""

from __future__ import annotations

import threading
from pathlib import Path

from bastion_core.audit import GENESIS_HASH, AuditLog
from bastion_core.models import ActionTier
from bastion_core.store import BastionStore


def _record(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.record(
            actor="test",
            action=f"action.{i}",
            tier=ActionTier.GREEN,
            status="done",
            summary_pt=f"evento {i}",
            summary_en=f"event {i}",
            details={"i": i},
        )


def test_empty_log_is_valid_and_first_entry_links_to_genesis() -> None:
    log = AuditLog()
    assert log.verify_chain() is True
    _record(log, 1)
    assert log.list_events()[0].prev_hash == GENESIS_HASH


def test_tampered_details_break_the_chain() -> None:
    log = AuditLog()
    _record(log, 3)
    log._events[1].details["i"] = 999
    assert log.verify_chain() is False


def test_deleted_middle_entry_breaks_the_chain() -> None:
    log = AuditLog()
    _record(log, 3)
    del log._events[1]
    assert log.verify_chain() is False


def test_reordered_entries_break_the_chain() -> None:
    log = AuditLog()
    _record(log, 3)
    log._events[0], log._events[1] = log._events[1], log._events[0]
    assert log.verify_chain() is False


def test_list_events_clamps_limit_and_returns_newest_first() -> None:
    log = AuditLog()
    _record(log, 5)
    assert [e.seq for e in log.list_events(limit=0)] == [5]
    assert [e.seq for e in log.list_events(limit=-10)] == [5]
    assert [e.seq for e in log.list_events(limit=10_000)] == [5, 4, 3, 2, 1]


def test_concurrent_records_keep_unique_sequence_and_valid_chain() -> None:
    log = AuditLog()
    threads = [threading.Thread(target=_record, args=(log, 20)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    seqs = [e.seq for e in log.list_events(limit=500)]
    assert sorted(seqs) == list(range(1, 81))
    assert log.verify_chain() is True


def test_chain_survives_reload_from_sqlite(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    _record(AuditLog(BastionStore(db, agent_secret="test-only")), 3)
    reloaded = AuditLog(BastionStore(db, agent_secret="test-only"))
    assert len(reloaded.list_events()) == 3
    assert reloaded.verify_chain() is True
