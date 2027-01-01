from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bastion_core.models import (
    ActionProposal,
    ActionStatus,
    ActionTier,
    AuditEvent,
    params_problem,
)

logger = logging.getLogger(__name__)


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


class BastionStore:
    """SQLite WAL persistence for appliance config, hash-chained audit, and signed action queue."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        agent_secret: str | None = None,
    ) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._agent_secret = (
            agent_secret
            or os.environ.get("BASTION_AGENT_SECRET")
            or secrets.token_hex(32)
        ).encode("utf-8")
        self._lock = threading.RLock()
        self._together = False
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
            # Every commit reaches the disk. With NORMAL, a power cut undid the last seconds, and
            # an owner who had just recovered the box and destroyed the old Kit was locked out.
            cur.execute("PRAGMA synchronous=FULL;")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                tier TEXT NOT NULL,
                status TEXT NOT NULL,
                summary_pt TEXT NOT NULL,
                summary_en TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS action_queue (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                tier TEXT NOT NULL,
                status TEXT NOT NULL,
                params_json TEXT NOT NULL,
                source TEXT NOT NULL,
                title_pt TEXT NOT NULL,
                title_en TEXT NOT NULL,
                reason_pt TEXT NOT NULL,
                reason_en TEXT NOT NULL,
                signature TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                result_message TEXT
            )
            """
        )
        # A ring (`history.py`): a place is written over, so there are never more rows than places.
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS metric_samples (
                place INTEGER PRIMARY KEY CHECK (place BETWEEN 0 AND 287),
                taken_at INTEGER NOT NULL,
                mode TEXT NOT NULL,
                cpu_percent REAL,
                ram_percent REAL,
                disk_percent REAL
            )
            """
        )
        self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Everything written inside is committed at the end, or none of it."""
        with self._lock:
            if self._together:  # part of a larger one, which decides
                yield
                return
            self._together = True
            try:
                yield
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
            finally:
                self._together = False

    def _commit(self) -> None:
        if not self._together:
            self._conn.commit()

    def sign_action(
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
        return hmac.new(self._agent_secret, payload, hashlib.sha256).hexdigest()

    def verify_action_signature(self, row: dict[str, Any]) -> bool:
        try:
            params = json.loads(str(row.get("params_json", "{}")))
        except (TypeError, ValueError, RecursionError):
            return False
        if not isinstance(params, dict):
            return False
        expected = self.sign_action(
            proposal_id=str(row["id"]),
            action=str(row["action"]),
            tier=str(row["tier"]),
            params=params,
            status=str(row["status"]),
        )
        return hmac.compare_digest(expected, str(row.get("signature", "")))

    def save_kv(self, key: str, value: dict[str, Any]) -> None:
        with self._lock:
            self._save_kv_unlocked(key, value)

    def _save_kv_unlocked(self, key: str, value: dict[str, Any]) -> None:
        now = datetime.now(UTC).isoformat()
        self._conn.execute(
            """
            INSERT INTO kv_state (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
            """,
            (key, canonical_json(value), now),
        )
        self._commit()

    def load_kv(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            return self._load_kv_unlocked(key)

    def _load_kv_unlocked(self, key: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT value FROM kv_state WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        return json.loads(str(row["value"]))

    def save_audit_event(self, event: AuditEvent) -> None:
        with self._lock:
            self._save_audit_unlocked(event)

    def _save_audit_unlocked(self, event: AuditEvent) -> None:
        self._conn.execute(
            """
            INSERT INTO audit_log (
                seq, timestamp, actor, action, tier, status,
                summary_pt, summary_en, details_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.seq,
                event.timestamp.isoformat(),
                event.actor,
                event.action,
                event.tier.value,
                event.status,
                event.summary_pt,
                event.summary_en,
                canonical_json(event.details),
                event.prev_hash,
                event.entry_hash,
            ),
        )
        self._commit()

    def load_audit_events(self) -> list[AuditEvent]:
        with self._lock:
            return self._load_audit_unlocked()

    def _load_audit_unlocked(self) -> list[AuditEvent]:
        events: list[AuditEvent] = []
        for r in self.read_audit_rows():
            try:
                events.append(self._event_from_row(r))
            except (TypeError, ValueError, RecursionError):
                # A damaged row must not stop the core from starting: the verifier reads the
                # stored rows itself and reports it.
                logger.warning("skipping unreadable audit_log row %s", r["seq"])
        return events

    @staticmethod
    def _event_from_row(r: dict[str, Any]) -> AuditEvent:
        return AuditEvent(
            seq=int(r["seq"]),
            timestamp=datetime.fromisoformat(str(r["timestamp"])),
            actor=str(r["actor"]),
            action=str(r["action"]),
            tier=ActionTier(str(r["tier"])),
            status=str(r["status"]),
            summary_pt=str(r["summary_pt"]),
            summary_en=str(r["summary_en"]),
            details=json.loads(str(r["details_json"])),
            prev_hash=str(r["prev_hash"]),
            entry_hash=str(r["entry_hash"]),
        )

    def audit_tail(self) -> tuple[int, str] | None:
        """Sequence number and hash of the newest stored entry, whatever state it is in."""
        with self._lock:
            row = self._conn.execute(
                "SELECT seq, CAST(entry_hash AS BLOB) FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return (int(row[0]), row[1].decode("utf-8", errors="replace")) if row else None

    def read_audit_rows(self) -> list[dict[str, Any]]:
        """Raw persisted audit rows in chain order, without ever writing to the database.

        File-backed stores use a separate ``mode=ro`` connection: under WAL it reads one
        consistent snapshot and does not block the writer. Rows are returned unparsed so
        that a tampered value is reported by the verifier instead of crashing the loader.
        """
        query = "SELECT * FROM audit_log ORDER BY seq ASC"
        if self.db_path == ":memory:":
            with self._lock:
                return [dict(r) for r in self._conn.execute(query).fetchall()]
        conn = sqlite3.connect(f"{Path(self.db_path).resolve().as_uri()}?mode=ro", uri=True)
        try:
            conn.row_factory = sqlite3.Row
            conn.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
            return [dict(r) for r in conn.execute(query).fetchall()]
        finally:
            conn.close()

    def upsert_action(self, proposal: ActionProposal) -> str:
        with self._lock:
            return self._upsert_action_unlocked(proposal)

    def delete_actions(self, proposal_ids: list[str]) -> None:
        with self._lock:
            ids = [(proposal_id,) for proposal_id in proposal_ids]
            self._conn.executemany("DELETE FROM action_queue WHERE id = ?", ids)
            self._commit()

    def _upsert_action_unlocked(self, proposal: ActionProposal) -> str:
        sig = self.sign_action(
            proposal_id=proposal.id,
            action=proposal.action,
            tier=proposal.tier.value,
            params=proposal.params,
            status=proposal.status.value,
        )
        self._conn.execute(
            """
            INSERT INTO action_queue (
                id, action, tier, status, params_json, source,
                title_pt, title_en, reason_pt, reason_en, signature,
                created_at, resolved_at, result_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status=excluded.status,
                signature=excluded.signature,
                resolved_at=excluded.resolved_at,
                result_message=excluded.result_message
            """,
            (
                proposal.id,
                proposal.action,
                proposal.tier.value,
                proposal.status.value,
                canonical_json(proposal.params),
                proposal.source,
                proposal.title_pt,
                proposal.title_en,
                proposal.reason_pt,
                proposal.reason_en,
                sig,
                proposal.created_at.isoformat(),
                proposal.resolved_at.isoformat() if proposal.resolved_at else None,
                proposal.result_message,
            ),
        )
        self._commit()
        return sig

    def list_queue(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return self._list_queue_unlocked(status=status, limit=limit)

    def _list_queue_unlocked(
        self, *, status: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM action_queue WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM action_queue ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["signature_valid"] = self.verify_action_signature(item)
            out.append(item)
        return out

    def load_signed_proposal(self, proposal_id: str) -> tuple[ActionProposal | None, bool]:
        """One proposal and whether its stored signature holds, both from the same read."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM action_queue WHERE id = ?", (proposal_id,)
            ).fetchone()
        if row is None:
            return None, False
        try:
            proposal = self._proposal_from_row(row)
        except (TypeError, ValueError, RecursionError):
            return None, False
        return proposal, self.verify_action_signature(dict(row))

    def load_proposals(self) -> dict[str, ActionProposal]:
        with self._lock:
            return self._load_proposals_unlocked()

    def _load_proposals_unlocked(self) -> dict[str, ActionProposal]:
        rows = self._conn.execute("SELECT * FROM action_queue ORDER BY created_at ASC").fetchall()
        out: dict[str, ActionProposal] = {}
        for r in rows:
            try:
                out[str(r["id"])] = self._proposal_from_row(r)
            except (TypeError, ValueError, RecursionError):
                # The queue is also written by bastion-agent: one corrupt row must not take
                # the whole API down. It stays visible, flagged, in GET /api/queue.
                logger.warning("skipping unreadable action_queue row %s", r["id"])
        return out

    @staticmethod
    def _proposal_from_row(r: sqlite3.Row) -> ActionProposal:
        params = json.loads(str(r["params_json"]))
        # Stored by a version that did not check them: one such row broke GET /api/state.
        if not isinstance(params, dict) or params_problem(params):
            raise ValueError("unsafe action parameters")
        return ActionProposal(
            id=str(r["id"]),
            action=str(r["action"]),
            tier=ActionTier(str(r["tier"])),
            status=ActionStatus(str(r["status"])),
            params=params,
            source=str(r["source"]),
            title_pt=str(r["title_pt"]),
            title_en=str(r["title_en"]),
            reason_pt=str(r["reason_pt"]),
            reason_en=str(r["reason_en"]),
            created_at=datetime.fromisoformat(str(r["created_at"])),
            resolved_at=(
                datetime.fromisoformat(str(r["resolved_at"])) if r["resolved_at"] else None
            ),
            result_message=r["result_message"],
        )

    def save_sample(
        self, place: int, taken_at: int, mode: str, values: tuple[float | None, ...]
    ) -> None:
        with self.transaction():
            self._conn.execute(
                "INSERT OR REPLACE INTO metric_samples VALUES (?, ?, ?, ?, ?, ?)",
                (place, taken_at, mode, *values),
            )

    def load_samples(self, mode: str, *, after: int, until: int) -> list[tuple[Any, ...]]:
        """Of this mode only: simulated figures must never pass for those of a real box."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT taken_at, cpu_percent, ram_percent, disk_percent FROM metric_samples "
                "WHERE typeof(taken_at) = 'integer' AND taken_at > ? AND taken_at <= ? "
                "AND mode = ? ORDER BY taken_at",
                (after, until, mode),
            ).fetchall()
        return [tuple(row) for row in rows]

    def clear_samples(self) -> None:
        with self.transaction():
            self._conn.execute("DELETE FROM metric_samples")

    def clear_all(self) -> None:
        with self._lock:
            self._clear_all_unlocked()

    def _clear_all_unlocked(self) -> None:
        self._conn.execute("DELETE FROM kv_state")
        self._conn.execute("DELETE FROM audit_log")
        self._conn.execute("DELETE FROM action_queue")
        self._conn.execute("DELETE FROM metric_samples")
        self._conn.commit()
