from __future__ import annotations

import hashlib
import json
import threading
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

    @staticmethod
    def _compute_hash(payload: dict[str, Any]) -> str:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def verify_persisted(self) -> AuditVerification:
        """Walk the whole stored chain and report the first entry that does not verify.

        Reads SQLite directly (not the in-memory cache), so edits made to the database
        after startup are detected. Removing the newest entries leaves a valid shorter
        chain: compare ``head_hash`` / ``entries_checked`` with an earlier reading.
        """
        if self._store is None:
            with self._lock:
                rows = [self._as_row(e) for e in self._events]
        else:
            rows = self._store.read_audit_rows()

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
        if row["prev_hash"] != expected_prev:
            return False
        try:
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
        except (TypeError, ValueError, RecursionError):
            # A value that can no longer be parsed or serialised is a tampered value.
            return False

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
            seq = len(self._events) + 1
            timestamp = datetime.now(UTC)
            prev_hash = self._events[-1].entry_hash if self._events else GENESIS_HASH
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
            return event

    def list_events(self, limit: int = 100) -> list[AuditEvent]:
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            return list(reversed(self._events[-safe_limit:]))

    def verify_chain(self) -> bool:
        with self._lock:
            expected_prev = GENESIS_HASH
            for event in self._events:
                if event.prev_hash != expected_prev:
                    return False
                hash_payload = {
                    "seq": event.seq,
                    "timestamp": event.timestamp.isoformat(),
                    "actor": event.actor,
                    "action": event.action,
                    "tier": event.tier.value,
                    "status": event.status,
                    "summary_pt": event.summary_pt,
                    "summary_en": event.summary_en,
                    "details": event.details,
                    "prev_hash": event.prev_hash,
                }
                if self._compute_hash(hash_payload) != event.entry_hash:
                    return False
                expected_prev = event.entry_hash
            return True
