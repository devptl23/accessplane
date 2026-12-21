"""Pydantic v2 domain models and security invariants for AccessPlane."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# Baseline least-privilege RBAC groups assigned automatically by department.
# Never includes standing privileged admin groups.
DEPARTMENT_BASELINE_GROUPS: dict[str, list[str]] = {
    "cloud": ["cloud-engineers"],
    "security": ["sec-analysts", "readonly-auditors"],
    "finance": ["finance-readers"],
    "engineering": ["cloud-engineers", "readonly-auditors"],
}

# Groups considered standing high privilege; SOC 2 CC6.1 flags any non-break-glass
# active user holding membership in these groups.
STANDING_PRIVILEGED_GROUPS: frozenset[str] = frozenset(
    {
        "sec-admins",
        "root-admins",
        "aws-admin-standing",
    }
)

# Only explicitly allowlisted roles can be requested via the JIT PAM broker.
ALLOWLISTED_JIT_ROLES: frozenset[str] = frozenset(
    {
        "aws-prod-keyvault-cert-rotator",
        "aws-prod-readonly-breakglass",
        "k8s-prod-debug-reader",
        "db-prod-read-auditor",
    }
)


class CallerContext(BaseModel):
    """Authenticated caller identity passed into domain services."""

    model_config = ConfigDict(frozen=True)

    actor_id: str = Field(..., min_length=1)
    roles: frozenset[str] = Field(default_factory=frozenset)
    tenant_scopes: frozenset[str] = Field(default_factory=frozenset)
    auth_method: Literal["gateway_headers", "oidc_jwt"] = "gateway_headers"


class SCIMJoinerRequest(BaseModel):
    """SCIM 2.0 Joiner provisioning payload (idempotent on external_id)."""

    external_id: str = Field(..., min_length=2, max_length=64)
    username: str = Field(..., min_length=2, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    tenant_id: str = Field(..., min_length=2, max_length=64)
    department: str = Field(..., min_length=2, max_length=64)
    is_break_glass: bool = False


class SCIMMoveDepartmentRequest(BaseModel):
    """SCIM 2.0 Mover payload triggering automatic old-group stripping."""

    new_department: str = Field(..., min_length=2, max_length=64)


class SCIMOffboardRequest(BaseModel):
    """SCIM 2.0 Leaver deprovisioning payload."""

    reason: str = Field(default="HRIS termination", min_length=3, max_length=256)


class SCIMUserResponse(BaseModel):
    """Normalized SCIM user representation."""

    user_id: str
    external_id: str
    username: str
    email: str
    tenant_id: str
    department: str
    active: bool
    is_break_glass: bool
    groups: list[str]
    last_login_at: datetime | None
    created: bool = False


class SCIMMoveResponse(BaseModel):
    """Result of a department move showing exact privilege diff."""

    user: SCIMUserResponse
    previous_department: str
    removed_groups: list[str]
    added_groups: list[str]


class SCIMOffboardResponse(BaseModel):
    """Result of a leaver deprovisioning operation."""

    user: SCIMUserResponse
    removed_groups: list[str]
    revoked_jit_grants: list[str]


class JITAccessRequestCreate(BaseModel):
    """Just-In-Time elevated access request with deterministic 240-min max TTL."""

    target_user_id: str = Field(..., min_length=2)
    tenant_id: str = Field(..., min_length=2)
    role_name: str = Field(..., min_length=2)
    justification: str = Field(..., min_length=10, max_length=500)
    # Deterministic enforcement at the API boundary (never rely on prompt/doc guidelines alone).
    ttl_minutes: int = Field(..., ge=5, le=240)


class JITRevokeRequest(BaseModel):
    """Early manual revocation payload for an active/pending JIT grant."""

    reason: str = Field(default="Task completed early", min_length=3, max_length=256)


class JITGrantResponse(BaseModel):
    """Persisted JIT PAM grant record."""

    grant_id: str
    tenant_id: str
    requester_id: str
    target_user_id: str
    role_name: str
    justification: str
    ttl_minutes: int
    status: Literal["pending", "approved", "revoked", "expired"]
    approver_id: str | None = None
    requested_at: datetime
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None


class JITSweepResponse(BaseModel):
    """Summary returned by the deterministic TTL expiration sweeper."""

    swept_at: datetime
    expired_count: int
    expired_grant_ids: list[str]


class AuditChainVerification(BaseModel):
    """Verification result for the SHA-256 hash-chained audit_log table."""

    valid: bool
    total_events: int
    broken_event_ids: list[int] = Field(default_factory=list)
    head_hash: str


class ComplianceFinding(BaseModel):
    """Single SOC 2 CC6 control violation detected by automated audit."""

    control_id: str
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    resource_id: str
    tenant_id: str | None
    message: str


class SOC2EvidenceReport(BaseModel):
    """Deterministic SOC 2 CC6.1 / CC6.2 / CC6.3 compliance evidence artifact."""

    generated_at: datetime
    tenant_scope: str
    overall_status: Literal["PASS", "FAIL"]
    dormant_threshold_days: int
    total_users: int
    active_users: int
    inactive_users: int
    active_jit_grants: int
    audit_chain_valid: bool
    audit_events_verified: int
    findings: list[ComplianceFinding]
    metadata: dict[str, Any] = Field(default_factory=dict)
