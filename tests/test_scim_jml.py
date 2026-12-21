"""SCIM 2.0 Joiner-Mover-Leaver & break-glass protection tests."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.authz import (
    AuthorizationError,
    Authorizer,
    BreakGlassProtectionError,
    ResourceNotFoundError,
    ValidationConflictError,
)
from app.database import AccessPlaneDB
from app.jit_pam import JITPAMService
from app.models import CallerContext, JITAccessRequestCreate, SCIMJoinerRequest
from app.scim import SCIMService


def _setup() -> tuple[AccessPlaneDB, SCIMService, JITPAMService, CallerContext, CallerContext]:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    scim = SCIMService(db, authz)
    jit = JITPAMService(db, authz)
    editor_a = CallerContext(
        actor_id="hr-sync-a",
        roles=frozenset({"editor", "requester"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    approver_a = CallerContext(
        actor_id="sec-approver-a",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    return db, scim, jit, editor_a, approver_a


def test_joiner_is_idempotent_and_assigns_baseline_groups_only() -> None:
    db, scim, _jit, editor_a, _ = _setup()
    req = SCIMJoinerRequest(
        external_id="HR-101",
        username="maya.lin",
        email="maya.lin@example.com",
        tenant_id="tenant-a",
        department="cloud",
    )
    first = scim.create_or_upsert_joiner(caller=editor_a, req=req)
    second = scim.create_or_upsert_joiner(caller=editor_a, req=req)
    assert first.created is True
    assert second.created is False
    assert first.user_id == second.user_id
    assert first.groups == ["cloud-engineers"]
    db.close()


def test_joiner_rejects_unknown_department_and_duplicate_email() -> None:
    db, scim, _jit, editor_a, _ = _setup()
    with pytest.raises(ValidationConflictError, match="Unknown department"):
        scim.create_or_upsert_joiner(
            caller=editor_a,
            req=SCIMJoinerRequest(
                external_id="HR-900",
                username="bad.dept",
                email="bad.dept@example.com",
                tenant_id="tenant-a",
                department="root-admins",
            ),
        )
    scim.create_or_upsert_joiner(
        caller=editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-201",
            username="sam.k",
            email="sam.k@example.com",
            tenant_id="tenant-a",
            department="finance",
        ),
    )
    with pytest.raises(ValidationConflictError, match="already exists"):
        scim.create_or_upsert_joiner(
            caller=editor_a,
            req=SCIMJoinerRequest(
                external_id="HR-202",
                username="sam.k2",
                email="sam.k@example.com",
                tenant_id="tenant-a",
                department="finance",
            ),
        )
    db.close()


def test_mover_strips_old_department_groups_preventing_privilege_creep() -> None:
    db, scim, _jit, editor_a, _ = _setup()
    user = scim.create_or_upsert_joiner(
        caller=editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-301",
            username="alex.r",
            email="alex.r@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
    )
    moved = scim.move_user_department(
        caller=editor_a,
        user_id=user.user_id,
        new_department="finance",
    )
    assert moved.previous_department == "cloud"
    assert moved.removed_groups == ["cloud-engineers"]
    assert moved.added_groups == ["finance-readers"]
    assert moved.user.groups == ["finance-readers"]
    db.close()


def test_leaver_disables_user_strips_groups_and_revokes_active_jit_grants() -> None:
    db, scim, jit, editor_a, approver_a = _setup()
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    user = scim.create_or_upsert_joiner(
        caller=editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-401",
            username="jordan.p",
            email="jordan.p@example.com",
            tenant_id="tenant-a",
            department="security",
        ),
        now=now,
    )
    grant = jit.request_elevation(
        caller=editor_a,
        req=JITAccessRequestCreate(
            target_user_id=user.user_id,
            tenant_id="tenant-a",
            role_name="k8s-prod-debug-reader",
            justification="Investigate staging ingress 502 error logs",
            ttl_minutes=60,
        ),
        now=now,
    )
    jit.approve_elevation(caller=approver_a, grant_id=grant.grant_id, now=now)

    offboard = scim.deprovision_leaver(
        caller=editor_a,
        user_id=user.user_id,
        reason="Voluntary resignation",
        now=now,
    )
    assert offboard.user.active is False
    assert offboard.user.groups == []
    assert offboard.removed_groups == ["readonly-auditors", "sec-analysts"]
    assert offboard.revoked_jit_grants == [grant.grant_id]

    with db.connection() as conn:
        g_row = conn.execute(
            "SELECT status FROM jit_grants WHERE grant_id = ?", (grant.grant_id,)
        ).fetchone()
    assert g_row["status"] == "revoked"
    db.close()


def test_break_glass_account_protected_from_automated_offboarding() -> None:
    db, scim, _jit, editor_a, _ = _setup()
    bg = scim.create_or_upsert_joiner(
        caller=editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-BG-99",
            username="bg.emergency",
            email="bg.emergency@example.com",
            tenant_id="tenant-a",
            department="security",
            is_break_glass=True,
        ),
    )
    with pytest.raises(BreakGlassProtectionError, match="protected break-glass"):
        scim.deprovision_leaver(caller=editor_a, user_id=bg.user_id, reason="HRIS sync glitch")

    with db.connection() as conn:
        row = conn.execute("SELECT outcome FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["outcome"] == "blocked_break_glass_offboard"
    db.close()


def test_scim_list_users_enforces_tenant_isolation_and_not_found() -> None:
    db, scim, _jit, editor_a, _ = _setup()
    scim.create_or_upsert_joiner(
        caller=editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-501",
            username="priya.s",
            email="priya.s@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
    )
    users = scim.list_users(caller=editor_a, tenant_id="tenant-a")
    assert len(users) == 1

    with pytest.raises(AuthorizationError):
        scim.list_users(caller=editor_a, tenant_id="tenant-b")

    with pytest.raises(ResourceNotFoundError):
        scim.move_user_department(caller=editor_a, user_id="usr_missing", new_department="finance")
    db.close()
