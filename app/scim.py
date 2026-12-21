"""SCIM 2.0 Joiner-Mover-Leaver (JML) lifecycle engine with break-glass lockout guard."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime

from app.authz import (
    Authorizer,
    BreakGlassProtectionError,
    ResourceNotFoundError,
    ValidationConflictError,
)
from app.database import AccessPlaneDB, utc_now
from app.models import (
    DEPARTMENT_BASELINE_GROUPS,
    CallerContext,
    SCIMJoinerRequest,
    SCIMMoveResponse,
    SCIMOffboardResponse,
    SCIMUserResponse,
)


def _row_to_user(
    conn: sqlite3.Connection,
    db: AccessPlaneDB,
    row: sqlite3.Row,
    *,
    created: bool = False,
) -> SCIMUserResponse:
    groups = db.get_user_groups(conn, str(row["user_id"]))
    last_login = (
        datetime.fromisoformat(str(row["last_login_at"])) if row["last_login_at"] else None
    )
    return SCIMUserResponse(
        user_id=str(row["user_id"]),
        external_id=str(row["external_id"]),
        username=str(row["username"]),
        email=str(row["email"]),
        tenant_id=str(row["tenant_id"]),
        department=str(row["department"]),
        active=bool(row["active"]),
        is_break_glass=bool(row["is_break_glass"]),
        groups=groups,
        last_login_at=last_login,
        created=created,
    )


class SCIMService:
    """Automated HR-driven Joiner, Mover, and Leaver identity lifecycle service."""

    def __init__(self, db: AccessPlaneDB, authorizer: Authorizer) -> None:
        self.db = db
        self.authorizer = authorizer

    def create_or_upsert_joiner(
        self,
        *,
        caller: CallerContext,
        req: SCIMJoinerRequest,
        now: datetime | None = None,
    ) -> SCIMUserResponse:
        """Create a new user idempotently on external_id with baseline department groups only."""
        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="editor",
            target_tenant_id=req.tenant_id,
            action="scim_joiner_upsert",
            target_id=req.external_id,
        )

        dept_key = req.department.strip().lower()
        if dept_key not in DEPARTMENT_BASELINE_GROUPS:
            raise ValidationConflictError(
                f"Unknown department '{req.department}'. Allowed: "
                f"{', '.join(sorted(DEPARTMENT_BASELINE_GROUPS))}."
            )

        ts = (now or utc_now()).astimezone(UTC).isoformat()

        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT * FROM users WHERE external_id = ?",
                (req.external_id,),
            ).fetchone()
            if existing:
                if str(existing["tenant_id"]) != req.tenant_id:
                    raise ValidationConflictError(
                        f"external_id '{req.external_id}' already exists in another tenant."
                    )
                user = _row_to_user(conn, self.db, existing, created=False)
                is_new = False
            else:
                user_id = f"usr_{uuid.uuid4().hex[:12]}"
                baseline_groups = DEPARTMENT_BASELINE_GROUPS[dept_key]
                try:
                    conn.execute(
                        """
                        INSERT INTO users (
                            user_id, external_id, username, email, tenant_id, department,
                            active, is_break_glass, last_login_at, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                        """,
                        (
                            user_id,
                            req.external_id,
                            req.username,
                            req.email,
                            req.tenant_id,
                            dept_key,
                            1 if req.is_break_glass else 0,
                            ts,
                            ts,
                            ts,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ValidationConflictError(
                        f"Username or email already exists: {exc}"
                    ) from exc

                for group_name in baseline_groups:
                    conn.execute(
                        "INSERT INTO user_groups (user_id, group_name, assigned_at) VALUES (?,?,?)",
                        (user_id, group_name, ts),
                    )
                created_row = conn.execute(
                    "SELECT * FROM users WHERE user_id = ?", (user_id,)
                ).fetchone()
                user = _row_to_user(conn, self.db, created_row, created=True)
                is_new = True

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="scim_joiner_upsert",
            tenant_id=req.tenant_id,
            target_id=user.user_id,
            outcome="created" if is_new else "idempotent_noop",
            details={
                "external_id": req.external_id,
                "department": dept_key,
                "groups": user.groups,
                "is_break_glass": user.is_break_glass,
            },
            timestamp=now,
        )
        return user

    def move_user_department(
        self,
        *,
        caller: CallerContext,
        user_id: str,
        new_department: str,
        now: datetime | None = None,
    ) -> SCIMMoveResponse:
        """Move user to a new department and strip old groups to stop privilege creep."""
        dept_key = new_department.strip().lower()
        if dept_key not in DEPARTMENT_BASELINE_GROUPS:
            raise ValidationConflictError(
                f"Unknown department '{new_department}'. Allowed: "
                f"{', '.join(sorted(DEPARTMENT_BASELINE_GROUPS))}."
            )

        ts = (now or utc_now()).astimezone(UTC).isoformat()

        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                raise ResourceNotFoundError(f"User '{user_id}' not found.")
            tenant_id = str(row["tenant_id"])

        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="editor",
            target_tenant_id=tenant_id,
            action="scim_mover_department",
            target_id=user_id,
        )

        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row["active"]:
                raise ValidationConflictError(f"Cannot move inactive user '{user_id}'.")

            prev_dept = str(row["department"])
            old_groups = set(self.db.get_user_groups(conn, user_id))
            new_groups = set(DEPARTMENT_BASELINE_GROUPS[dept_key])
            removed = sorted(old_groups - new_groups)
            added = sorted(new_groups - old_groups)

            for grp in removed:
                conn.execute(
                    "DELETE FROM user_groups WHERE user_id = ? AND group_name = ?",
                    (user_id, grp),
                )
            for grp in added:
                conn.execute(
                    "INSERT INTO user_groups (user_id, group_name, assigned_at) VALUES (?, ?, ?)",
                    (user_id, grp, ts),
                )
            conn.execute(
                "UPDATE users SET department = ?, updated_at = ? WHERE user_id = ?",
                (dept_key, ts, user_id),
            )
            updated_row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            user = _row_to_user(conn, self.db, updated_row)

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="scim_mover_department",
            tenant_id=tenant_id,
            target_id=user_id,
            outcome="moved",
            details={
                "previous_department": prev_dept,
                "new_department": dept_key,
                "removed_groups": removed,
                "added_groups": added,
            },
            timestamp=now,
        )
        return SCIMMoveResponse(
            user=user,
            previous_department=prev_dept,
            removed_groups=removed,
            added_groups=added,
        )

    def deprovision_leaver(
        self,
        *,
        caller: CallerContext,
        user_id: str,
        reason: str = "HRIS termination",
        now: datetime | None = None,
    ) -> SCIMOffboardResponse:
        """Disable user, strip all groups, and revoke all pending/approved JIT grants atomically."""
        ts = (now or utc_now()).astimezone(UTC).isoformat()

        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                raise ResourceNotFoundError(f"User '{user_id}' not found.")
            tenant_id = str(row["tenant_id"])

        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="editor",
            target_tenant_id=tenant_id,
            action="scim_leaver_deprovision",
            target_id=user_id,
        )

        if bool(row["is_break_glass"]):
            self.db.append_audit(
                actor_id=caller.actor_id,
                action="scim_leaver_deprovision",
                tenant_id=tenant_id,
                target_id=user_id,
                outcome="blocked_break_glass_offboard",
                details={"reason": reason},
                timestamp=now,
            )
            raise BreakGlassProtectionError(
                f"Refused: user '{user_id}' is a protected break-glass emergency account."
            )

        with self.db.connection() as conn:
            removed_groups = self.db.get_user_groups(conn, user_id)
            jit_rows = conn.execute(
                """
                SELECT grant_id FROM jit_grants
                WHERE target_user_id = ? AND status IN ('pending', 'approved')
                """,
                (user_id,),
            ).fetchall()
            revoked_grants = [str(r["grant_id"]) for r in jit_rows]

            conn.execute(
                "UPDATE users SET active = 0, updated_at = ? WHERE user_id = ?",
                (ts, user_id),
            )
            conn.execute("DELETE FROM user_groups WHERE user_id = ?", (user_id,))
            conn.execute(
                """
                UPDATE jit_grants
                SET status = 'revoked', revoked_at = ?
                WHERE target_user_id = ? AND status IN ('pending', 'approved')
                """,
                (ts, user_id),
            )
            updated_row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            user = _row_to_user(conn, self.db, updated_row)

        self.db.append_audit(
            actor_id=caller.actor_id,
            action="scim_leaver_deprovision",
            tenant_id=tenant_id,
            target_id=user_id,
            outcome="deprovisioned",
            details={
                "reason": reason,
                "removed_groups": removed_groups,
                "revoked_jit_grants": revoked_grants,
            },
            timestamp=now,
        )
        return SCIMOffboardResponse(
            user=user,
            removed_groups=removed_groups,
            revoked_jit_grants=revoked_grants,
        )

    def list_users(
        self,
        *,
        caller: CallerContext,
        tenant_id: str,
    ) -> list[SCIMUserResponse]:
        """List users strictly within the caller's authorized tenant scope."""
        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role={"auditor", "editor", "approver"},
            target_tenant_id=tenant_id,
            action="scim_list_users",
            target_id=tenant_id,
        )

        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM users WHERE tenant_id = ? ORDER BY username ASC",
                (tenant_id,),
            ).fetchall()
            return [_row_to_user(conn, self.db, row) for row in rows]
