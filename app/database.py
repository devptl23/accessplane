"""SQLite repository layer with tamper-evident SHA-256 hash-chained audit logging."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.models import AuditChainVerification

GENESIS_HASH = "GENESIS"


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(UTC)


def compute_entry_hash(
    *,
    timestamp: str,
    actor_id: str,
    action: str,
    tenant_id: str | None,
    target_id: str | None,
    outcome: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 digest linking each audit event to its predecessor."""
    payload = json.dumps(
        {
            "timestamp": timestamp,
            "actor_id": actor_id,
            "action": action,
            "tenant_id": tenant_id,
            "target_id": target_id,
            "outcome": outcome,
            "details_json": details_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AccessPlaneDB:
    """Lightweight stdlib sqlite3 database adapter with zero ORM magic."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # Keep a persistent connection when using :memory: so schema/data survive across calls.
        self._memory_conn: sqlite3.Connection | None = None
        if self.db_path == ":memory:":
            self._memory_conn = self._open_connection()
        self.init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a transactional SQLite connection."""
        if self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
            return

        conn = self._open_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def close(self) -> None:
        """Close persistent in-memory connection if open."""
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def init_schema(self) -> None:
        """Create normalized tables for users, groups, JIT grants, and audit log."""
        with self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    external_id TEXT NOT NULL UNIQUE,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    department TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    is_break_glass INTEGER NOT NULL DEFAULT 0,
                    last_login_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_groups (
                    user_id TEXT NOT NULL,
                    group_name TEXT NOT NULL,
                    assigned_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, group_name),
                    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS jit_grants (
                    grant_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    requester_id TEXT NOT NULL,
                    target_user_id TEXT NOT NULL,
                    role_name TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    ttl_minutes INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    approver_id TEXT,
                    requested_at TEXT NOT NULL,
                    approved_at TEXT,
                    expires_at TEXT,
                    revoked_at TEXT,
                    FOREIGN KEY (target_user_id) REFERENCES users (user_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    tenant_id TEXT,
                    target_id TEXT,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )

    def append_audit(
        self,
        *,
        actor_id: str,
        action: str,
        outcome: str,
        tenant_id: str | None = None,
        target_id: str | None = None,
        details: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
    ) -> str:
        """Append a tamper-evident hash-chained entry to audit_log."""
        ts = (timestamp or utc_now()).astimezone(UTC).isoformat()
        details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))

        with self.connection() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
            entry_hash = compute_entry_hash(
                timestamp=ts,
                actor_id=actor_id,
                action=action,
                tenant_id=tenant_id,
                target_id=target_id,
                outcome=outcome,
                details_json=details_json,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp, actor_id, action, tenant_id, target_id,
                    outcome, details_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    actor_id,
                    action,
                    tenant_id,
                    target_id,
                    outcome,
                    details_json,
                    prev_hash,
                    entry_hash,
                ),
            )
        return entry_hash

    def verify_audit_chain(self) -> AuditChainVerification:
        """Verify every row's SHA-256 hash and predecessor linkage in order."""
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, actor_id, action, tenant_id, target_id,
                       outcome, details_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        broken_ids: list[int] = []
        last_hash = GENESIS_HASH

        for row in rows:
            recomputed = compute_entry_hash(
                timestamp=str(row["timestamp"]),
                actor_id=str(row["actor_id"]),
                action=str(row["action"]),
                tenant_id=row["tenant_id"],
                target_id=row["target_id"],
                outcome=str(row["outcome"]),
                details_json=str(row["details_json"]),
                prev_hash=str(row["prev_hash"]),
            )
            if row["prev_hash"] != expected_prev or row["entry_hash"] != recomputed:
                broken_ids.append(int(row["id"]))
            expected_prev = str(row["entry_hash"])
            last_hash = expected_prev

        return AuditChainVerification(
            valid=len(broken_ids) == 0,
            total_events=len(rows),
            broken_event_ids=broken_ids,
            head_hash=last_hash,
        )

    def get_user_groups(self, conn: sqlite3.Connection, user_id: str) -> list[str]:
        """Return sorted list of group names for a user within an active connection."""
        rows = conn.execute(
            "SELECT group_name FROM user_groups WHERE user_id = ? ORDER BY group_name ASC",
            (user_id,),
        ).fetchall()
        return [str(r["group_name"]) for r in rows]
