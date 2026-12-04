from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from bastion_core.models import ActionTier, AuditEvent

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
