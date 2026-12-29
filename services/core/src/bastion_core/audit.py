from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from bastion_core.models import ActionTier, AuditEvent, AuditVerification

if TYPE_CHECKING:
    from bastion_core.store import BastionStore

GENESIS_HASH = "0" * 64


class AuditLog:
    """Append-only SHA-256 hash-chained audit trail with thread-safe SQLite persistence."""

    def __init__(self, store: BastionStore | None = None) -> None:
        self._store = store
        self._lock = threading.RLock()
        self._events: list[AuditEvent] = store.load_audit_events() if store else []
        # Taken from the stored row, not from how many rows there are: with one missing, a
        # count would reuse a sequence number and every later action would fail.
        self._tail: tuple[int, str] = (store.audit_tail() if store else None) or (0, GENESIS_HASH)

    @staticmethod
    def _compute_hash(payload: dict[str, Any]) -> str:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def verify_persisted(self) -> AuditVerification:
        """Walk the whole stored chain and report the first entry that does not verify.

        Reads SQLite directly (not the in-memory cache), so edits made to the database
        after startup are detected. See ``export_persisted`` for the newest entries.
        """
        return self.export_persisted()[0]

    def export_persisted(self) -> tuple[AuditVerification, list[dict[str, Any]]]:
        """The stored rows and their verification, both from the same database snapshot.

        A chain that lost or rewrote its newest entries still links up, so it is also held
        against the last entry this process knows. What was removed while the core was
        stopped cannot be seen: compare ``head_hash`` with an earlier reading.
        """
        with self._lock:
            seq, entry_hash = self._tail  # read first: the rows can only be as new or newer
        try:
            rows = self._read_rows()
        except sqlite3.DatabaseError as exc:
            if "locked" in str(exc) or "busy" in str(exc):
                raise  # try again later: nothing says the chain was touched
            # A dropped table or a damaged file: there is no chain left that verifies.
            return AuditVerification(valid=False, entries_checked=0, broken_at=1), []
        report = self._verify_rows(rows)
        if report.valid and seq and not self._holds(rows, seq, entry_hash):
            last = int(rows[-1]["seq"]) if rows else 0
            report = AuditVerification(
                valid=False, entries_checked=len(rows), broken_at=min(last + 1, seq)
            )
        report.total_entries = len(rows)
        return report, rows

    @staticmethod
    def _holds(rows: list[dict[str, Any]], seq: int, entry_hash: str) -> bool:
        return any(r["seq"] == seq and r["entry_hash"] == entry_hash for r in reversed(rows))

    def _read_rows(self) -> list[dict[str, Any]]:
        if self._store is None:
            with self._lock:
                return [self._as_row(e) for e in self._events]
        return self._store.read_audit_rows()

    def _verify_rows(self, rows: list[dict[str, Any]]) -> AuditVerification:
        expected_prev = GENESIS_HASH
        for checked, row in enumerate(rows, start=1):
            if not self._row_is_intact(row, expected_prev):
                return AuditVerification(
                    valid=False, entries_checked=checked, broken_at=int(row["seq"])
                )
            expected_prev = row["entry_hash"]
        return AuditVerification(
            valid=True,
            entries_checked=len(rows),
            head_hash=expected_prev if rows else None,
        )

    @staticmethod
    def _as_row(event: AuditEvent) -> dict[str, Any]:
        row = event.model_dump(mode="python", exclude={"timestamp", "tier", "details"})
        row["timestamp"] = event.timestamp.isoformat()
        row["tier"] = event.tier.value
        row["details_json"] = json.dumps(event.details)
        return row

    def _row_is_intact(self, row: dict[str, Any], expected_prev: str) -> bool:
        try:
            if row["prev_hash"] != expected_prev:
                return False
            payload = {
                key: row[key]
                for key in (
                    "seq",
                    "timestamp",
                    "actor",
                    "action",
                    "tier",
                    "status",
                    "summary_pt",
                    "summary_en",
                    "prev_hash",
                )
            }
            payload["details"] = json.loads(row["details_json"])
            return self._compute_hash(payload) == row["entry_hash"]
        except (KeyError, TypeError, ValueError, RecursionError):
            # A missing column or a value that cannot be parsed or serialised: tampered with.
            return False

    @contextmanager
    def together(self) -> Iterator[None]:
        """What the caller stores inside is kept with its entries, or, on any error, neither is."""
        with self._lock:
            tail, kept = self._tail, len(self._events)
            try:
                with self._store.transaction() if self._store else nullcontext():
                    yield
            except BaseException:
                self._tail = tail
                del self._events[kept:]
                raise

    def record(
        self,
        *,
        actor: str,
        action: str,
        tier: ActionTier,
        status: str,
        summary_pt: str,
        summary_en: str,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        with self._lock:
            seq = self._tail[0] + 1
            timestamp = datetime.now(UTC)
            prev_hash = self._tail[1]
            clean_details = details or {}
            hash_payload = {
                "seq": seq,
                "timestamp": timestamp.isoformat(),
                "actor": actor,
                "action": action,
                "tier": tier.value,
                "status": status,
                "summary_pt": summary_pt,
                "summary_en": summary_en,
                "details": clean_details,
                "prev_hash": prev_hash,
            }
            entry_hash = self._compute_hash(hash_payload)
            event = AuditEvent(
                seq=seq,
                timestamp=timestamp,
                actor=actor,
                action=action,
                tier=tier,
                status=status,
                summary_pt=summary_pt,
                summary_en=summary_en,
                details=clean_details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            if self._store is not None:
                self._store.save_audit_event(event)
            self._events.append(event)
            self._tail = (seq, entry_hash)
            return event

    def events_for(self, action: str) -> list[AuditEvent]:
        with self._lock:
            return [e for e in self._events if e.action == action]

    def list_events(self, limit: int = 100) -> list[AuditEvent]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            return list(reversed(self._events[-safe_limit:]))

    def verify_chain(self) -> bool:
        return self.verify_persisted().valid
