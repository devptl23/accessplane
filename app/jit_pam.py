"""Just-In-Time (JIT) Privileged Access Management (PAM) broker with auto-expiry sweeper."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime, timedelta

from app.authz import (
    Authorizer,
    ResourceNotFoundError,
    ValidationConflictError,
)
from app.database import AccessPlaneDB, utc_now
from app.models import (
    ALLOWLISTED_JIT_ROLES,
    CallerContext,
    JITAccessRequestCreate,
    JITGrantResponse,
    JITSweepResponse,
)


def _row_to_grant(row: sqlite3.Row) -> JITGrantResponse:
    return JITGrantResponse(
        grant_id=str(row["grant_id"]),
        tenant_id=str(row["tenant_id"]),
        requester_id=str(row["requester_id"]),
        target_user_id=str(row["target_user_id"]),
        role_name=str(row["role_name"]),
        justification=str(row["justification"]),
        ttl_minutes=int(row["ttl_minutes"]),
        status=str(row["status"]),
        approver_id=str(row["approver_id"]) if row["approver_id"] else None,
        requested_at=datetime.fromisoformat(str(row["requested_at"])),
        approved_at=datetime.fromisoformat(str(row["approved_at"])) if row["approved_at"] else None,
        expires_at=datetime.fromisoformat(str(row["expires_at"])) if row["expires_at"] else None,
        revoked_at=datetime.fromisoformat(str(row["revoked_at"])) if row["revoked_at"] else None,
    )


class JITPAMService:
    """Eliminates standing admin privilege via Request -> SoD Approval -> TTL Auto-Expiry."""

    def __init__(self, db: AccessPlaneDB, authorizer: Authorizer) -> None:
        self.db = db
        self.authorizer = authorizer

    def request_elevation(
        self,
        *,
        caller: CallerContext,
        req: JITAccessRequestCreate,
        now: datetime | None = None,
    ) -> JITGrantResponse:
        """Create a pending time-bound privileged access request."""
        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role={"requester", "editor"},
            target_tenant_id=req.tenant_id,
            action="jit_request",
            target_id=req.target_user_id,
        )

        if req.role_name not in ALLOWLISTED_JIT_ROLES:
            raise ValidationConflictError(
                f"Role '{req.role_name}' is not allowlisted for JIT elevation."
            )

        ts = (now or utc_now()).astimezone(UTC).isoformat()

        with self.db.connection() as conn:
            user = conn.execute(
                "SELECT user_id, tenant_id, active FROM users WHERE user_id = ?",
                (req.target_user_id,),
            ).fetchone()
            if not user:
                raise ResourceNotFoundError(f"Target user '{req.target_user_id}' not found.")
            if str(user["tenant_id"]) != req.tenant_id:
                raise ValidationConflictError(
                    f"Target user '{req.target_user_id}' does not belong to "
                    f"tenant '{req.tenant_id}'."
                )
            if not bool(user["active"]):
                raise ValidationConflictError(
                    f"Target user '{req.target_user_id}' is inactive and cannot receive JIT access."
                )

            grant_id = f"jit_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO jit_grants (
                    grant_id, tenant_id, requester_id, target_user_id, role_name,
                    justification, ttl_minutes, status, requested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    grant_id,
                    req.tenant_id,
                    caller.actor_id,
                    req.target_user_id,
                    req.role_name,
                    req.justification,
                    req.ttl_minutes,
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            grant = _row_to_grant(row)

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="jit_request",
            tenant_id=req.tenant_id,
            target_id=grant.grant_id,
            outcome="pending",
            details={
                "target_user_id": req.target_user_id,
                "role_name": req.role_name,
                "ttl_minutes": req.ttl_minutes,
            },
            timestamp=now,
        )
        return grant

    def approve_elevation(
        self,
        *,
        caller: CallerContext,
        grant_id: str,
        now: datetime | None = None,
    ) -> JITGrantResponse:
        """Approve a pending JIT request after verifying tenant scope AND Separation of Duties."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if not row:
                raise ResourceNotFoundError(f"JIT grant '{grant_id}' not found.")
            tenant_id = str(row["tenant_id"])
            requester_id = str(row["requester_id"])
            target_user_id = str(row["target_user_id"])

        # Layer 1 + Layer 2 authorization (CWE-441/BOLA defense).
        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="approver",
            target_tenant_id=tenant_id,
            action="jit_approve",
            target_id=grant_id,
        )

        # Layer 3 Separation of Duties (no self-approval).
        self.authorizer.enforce_separation_of_duties(
            caller=caller,
            requester_id=requester_id,
            target_user_id=target_user_id,
            tenant_id=tenant_id,
            grant_id=grant_id,
        )

        current_time = (now or utc_now()).astimezone(UTC)

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if str(row["status"]) != "pending":
                raise ValidationConflictError(
                    f"JIT grant '{grant_id}' cannot be approved from status '{row['status']}'."
                )

            target_user = conn.execute(
                "SELECT active FROM users WHERE user_id = ?", (target_user_id,)
            ).fetchone()
            if not target_user or not bool(target_user["active"]):
                raise ValidationConflictError(
                    f"Cannot approve JIT grant for inactive user '{target_user_id}'."
                )

            expires_at = current_time + timedelta(minutes=int(row["ttl_minutes"]))
            conn.execute(
                """
                UPDATE jit_grants
                SET status = 'approved', approver_id = ?, approved_at = ?, expires_at = ?
                WHERE grant_id = ?
                """,
                (caller.actor_id, current_time.isoformat(), expires_at.isoformat(), grant_id),
            )
            updated = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            grant = _row_to_grant(updated)

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="jit_approve",
            tenant_id=tenant_id,
            target_id=grant_id,
            outcome="approved",
            details={
                "role_name": grant.role_name,
                "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
            },
            timestamp=current_time,
        )
        return grant

    def revoke_elevation(
        self,
        *,
        caller: CallerContext,
        grant_id: str,
        reason: str = "Task completed early",
        now: datetime | None = None,
    ) -> JITGrantResponse:
        """Manually revoke a pending or approved JIT grant before its TTL expires."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if not row:
                raise ResourceNotFoundError(f"JIT grant '{grant_id}' not found.")
            tenant_id = str(row["tenant_id"])

        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role={"approver", "editor"},
            target_tenant_id=tenant_id,
            action="jit_revoke",
            target_id=grant_id,
        )

        ts = (now or utc_now()).astimezone(UTC).isoformat()

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT status FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if str(row["status"]) not in {"pending", "approved"}:
                raise ValidationConflictError(
                    f"JIT grant '{grant_id}' cannot be revoked from status '{row['status']}'."
                )
            conn.execute(
                "UPDATE jit_grants SET status = 'revoked', revoked_at = ? WHERE grant_id = ?",
                (ts, grant_id),
            )
            updated = conn.execute(
                "SELECT * FROM jit_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            grant = _row_to_grant(updated)

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="jit_revoke",
            tenant_id=tenant_id,
            target_id=grant_id,
            outcome="revoked",
            details={"reason": reason},
            timestamp=now,
        )
        return grant

    def expire_stale_grants(self, *, now: datetime | None = None) -> JITSweepResponse:
        """Deterministically expire all approved JIT grants whose TTL has elapsed."""
        current_time = (now or utc_now()).astimezone(UTC)
        expired_ids: list[tuple[str, str]] = []

        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT grant_id, tenant_id, expires_at FROM jit_grants WHERE status = 'approved'"
            ).fetchall()
            for row in rows:
                exp = datetime.fromisoformat(str(row["expires_at"])).astimezone(UTC)
                if exp <= current_time:
                    conn.execute(
                        "UPDATE jit_grants SET status = 'expired' WHERE grant_id = ?",
                        (row["grant_id"],),
                    )
                    expired_ids.append((str(row["grant_id"]), str(row["tenant_id"])))

        for grant_id, tenant_id in expired_ids:
            self.db.append_audit(
                actor_id="system:ttl-sweeper",
                action="jit_grant_auto_expired",
                tenant_id=tenant_id,
                target_id=grant_id,
                outcome="expired",
                details={"swept_at": current_time.isoformat()},
                timestamp=current_time,
            )

        return JITSweepResponse(
            swept_at=current_time,
            expired_count=len(expired_ids),
            expired_grant_ids=[gid for gid, _ in expired_ids],
        )
