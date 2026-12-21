"""Just-In-Time (JIT) PAM broker tests: TTL cap, allowlist, SoD, revocation & sweeper."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.authz import AuthorizationError, Authorizer, ValidationConflictError
from app.database import AccessPlaneDB
from app.jit_pam import JITPAMService
from app.models import CallerContext, JITAccessRequestCreate, SCIMJoinerRequest
from app.scim import SCIMService


def _setup() -> tuple[
    AccessPlaneDB, SCIMService, JITPAMService, str, CallerContext, CallerContext, CallerContext
]:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    scim = SCIMService(db, authz)
    jit = JITPAMService(db, authz)
    requester = CallerContext(
        actor_id="dev-requester",
        roles=frozenset({"editor", "requester", "approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    approver_a = CallerContext(
        actor_id="sec-approver-a",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    approver_b = CallerContext(
        actor_id="sec-approver-b",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-b"}),
    )
    user = scim.create_or_upsert_joiner(
        caller=requester,
        req=SCIMJoinerRequest(
            external_id="HR-701",
            username="dev.ops",
            email="dev.ops@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
    )
    return db, scim, jit, user.user_id, requester, approver_a, approver_b


def test_pydantic_enforces_deterministic_ttl_bounds() -> None:
    with pytest.raises(ValidationError):
        JITAccessRequestCreate(
            target_user_id="usr_1",
            tenant_id="tenant-a",
            role_name="k8s-prod-debug-reader",
            justification="Need standing admin access forever",
            ttl_minutes=1440,  # > 240m ceiling must fail!
        )
    with pytest.raises(ValidationError):
        JITAccessRequestCreate(
            target_user_id="usr_1",
            tenant_id="tenant-a",
            role_name="k8s-prod-debug-reader",
            justification="Too short TTL",
            ttl_minutes=1,  # < 5m must fail!
        )


def test_non_allowlisted_role_rejected() -> None:
    db, _scim, jit, uid, requester, _approver_a, _approver_b = _setup()
    with pytest.raises(ValidationConflictError, match="not allowlisted"):
        jit.request_elevation(
            caller=requester,
            req=JITAccessRequestCreate(
                target_user_id=uid,
                tenant_id="tenant-a",
                role_name="aws-administrator-access",
                justification="Attempting to request non-allowlisted role",
                ttl_minutes=30,
            ),
        )
    db.close()


def test_jit_approval_blocks_self_approval_and_wrong_tenant() -> None:
    db, _scim, jit, uid, requester, approver_a, approver_b = _setup()
    now = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
    grant = jit.request_elevation(
        caller=requester,
        req=JITAccessRequestCreate(
            target_user_id=uid,
            tenant_id="tenant-a",
            role_name="db-prod-read-auditor",
            justification="Verify failed migration row counts in prod read replica",
            ttl_minutes=45,
        ),
        now=now,
    )
    # Cross-tenant approver blocked (BOLA / CWE-441).
    with pytest.raises(AuthorizationError, match="not scoped to tenant"):
        jit.approve_elevation(caller=approver_b, grant_id=grant.grant_id, now=now)

    # Requester who ALSO holds approver role cannot self-approve (SoD).
    with pytest.raises(AuthorizationError, match="Separation of Duties"):
        jit.approve_elevation(caller=requester, grant_id=grant.grant_id, now=now)

    # Independent scoped approver succeeds.
    approved = jit.approve_elevation(caller=approver_a, grant_id=grant.grant_id, now=now)
    assert approved.status == "approved"
    assert approved.expires_at == now + timedelta(minutes=45)
    db.close()


def test_ttl_sweeper_expires_only_stale_grants_and_early_revoke_works() -> None:
    db, _scim, jit, uid, requester, approver_a, _approver_b = _setup()
    t0 = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)

    g_short = jit.request_elevation(
        caller=requester,
        req=JITAccessRequestCreate(
            target_user_id=uid,
            tenant_id="tenant-a",
            role_name="k8s-prod-debug-reader",
            justification="Inspect pod CrashLoopBackOff logs in cluster-1",
            ttl_minutes=30,
        ),
        now=t0,
    )
    g_long = jit.request_elevation(
        caller=requester,
        req=JITAccessRequestCreate(
            target_user_id=uid,
            tenant_id="tenant-a",
            role_name="aws-prod-keyvault-cert-rotator",
            justification="Rotate certificate across edge load balancers",
            ttl_minutes=120,
        ),
        now=t0,
    )
    g_revoked = jit.request_elevation(
        caller=requester,
        req=JITAccessRequestCreate(
            target_user_id=uid,
            tenant_id="tenant-a",
            role_name="aws-prod-readonly-breakglass",
            justification="Check CloudTrail logs after alert",
            ttl_minutes=60,
        ),
        now=t0,
    )
    jit.approve_elevation(caller=approver_a, grant_id=g_short.grant_id, now=t0)
    jit.approve_elevation(caller=approver_a, grant_id=g_long.grant_id, now=t0)

    revoked = jit.revoke_elevation(
        caller=approver_a,
        grant_id=g_revoked.grant_id,
        reason="False positive alert",
        now=t0 + timedelta(minutes=5),
    )
    assert revoked.status == "revoked"

    sweep = jit.expire_stale_grants(now=t0 + timedelta(minutes=45))
    assert sweep.expired_count == 1
    assert sweep.expired_grant_ids == [g_short.grant_id]

    with db.connection() as conn:
        statuses = {
            r["grant_id"]: r["status"]
            for r in conn.execute("SELECT grant_id, status FROM jit_grants").fetchall()
        }
    assert statuses[g_short.grant_id] == "expired"
    assert statuses[g_long.grant_id] == "approved"
    assert statuses[g_revoked.grant_id] == "revoked"
    db.close()
