"""Centralized fail-closed authorization, CWE-441/BOLA guard, and Separation of Duties."""

from __future__ import annotations

from app.database import AccessPlaneDB
from app.models import CallerContext

BREAK_GLASS_SUPERADMIN_ROLE = "break_glass_superadmin"


class AuthorizationError(Exception):
    """Raised on RBAC, tenant-scope (BOLA/CWE-441), or SoD violations (HTTP 403)."""


class ResourceNotFoundError(Exception):
    """Raised when a requested user or JIT grant does not exist (HTTP 404)."""


class BreakGlassProtectionError(Exception):
    """Raised when automation tries to offboard a protected break-glass account (HTTP 409)."""


class ValidationConflictError(Exception):
    """Raised when domain state forbids an operation (HTTP 409)."""


class Authorizer:
    """Two-layer fail-closed authorization engine mirroring zero-trust tenant isolation."""

    def __init__(self, db: AccessPlaneDB) -> None:
        self.db = db

    def require_tenant_scoped_role(
        self,
        *,
        caller: CallerContext,
        required_role: str | set[str],
        target_tenant_id: str,
        action: str,
        target_id: str | None = None,
    ) -> None:
        """Enforce BOTH functional role AND explicit tenant scope (fail-closed).

        Defends against Confused Deputy (CWE-441) and BOLA (OWASP API1) where a
        global functional role (e.g. 'editor' or 'approver') attempts to mutate
        or read another tenant's identity resources.
        """
        allowed_roles = {required_role} if isinstance(required_role, str) else set(required_role)

        # Explicitly audited break-glass escape hatch for emergency tenant recovery.
        if BREAK_GLASS_SUPERADMIN_ROLE in caller.roles:
            self.db.append_audit(
                actor_id=caller.actor_id,
                action=action,
                tenant_id=target_tenant_id,
                target_id=target_id,
                outcome="allowed_break_glass",
                details={"required_roles": sorted(allowed_roles)},
            )
            return

        # Layer 1: Functional RBAC role check.
        if not (caller.roles & allowed_roles):
            self.db.append_audit(
                actor_id=caller.actor_id,
                action=action,
                tenant_id=target_tenant_id,
                target_id=target_id,
                outcome="denied_missing_role",
                details={
                    "required_roles": sorted(allowed_roles),
                    "caller_roles": sorted(caller.roles),
                },
            )
            raise AuthorizationError(
                f"Access denied: actor '{caller.actor_id}' lacks required role "
                f"({', '.join(sorted(allowed_roles))})."
            )

        # Layer 2: Object / Tenant scope check (prevents cross-tenant BOLA / CWE-441).
        if target_tenant_id not in caller.tenant_scopes:
            self.db.append_audit(
                actor_id=caller.actor_id,
                action=action,
                tenant_id=target_tenant_id,
                target_id=target_id,
                outcome="denied_cross_tenant_scope",
                details={
                    "target_tenant_id": target_tenant_id,
                    "caller_tenant_scopes": sorted(caller.tenant_scopes),
                },
            )
            raise AuthorizationError(
                f"Access denied (BOLA/tenant-scope violation): actor '{caller.actor_id}' "
                f"is not scoped to tenant '{target_tenant_id}'."
            )

    def enforce_separation_of_duties(
        self,
        *,
        caller: CallerContext,
        requester_id: str,
        target_user_id: str,
        tenant_id: str,
        grant_id: str,
    ) -> None:
        """Prevent requesters or target users from approving their own JIT elevation."""
        if caller.actor_id in {requester_id, target_user_id}:
            self.db.append_audit(
                actor_id=caller.actor_id,
                action="jit_approve",
                tenant_id=tenant_id,
                target_id=grant_id,
                outcome="denied_sod_self_approval",
                details={
                    "requester_id": requester_id,
                    "target_user_id": target_user_id,
                },
            )
            raise AuthorizationError(
                f"Separation of Duties violation: actor '{caller.actor_id}' cannot approve "
                f"a JIT grant they requested or are the target of."
            )
