"""Negative authorization (CWE-441 / BOLA / SoD) & RS256 OIDC JWT verification tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.auth_context import AuthenticationError, verify_oidc_jwt
from app.authz import AuthorizationError, Authorizer
from app.database import AccessPlaneDB
from app.models import CallerContext


def _generate_rsa_keypair() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem


def test_tenant_scoped_role_allows_matching_tenant() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    caller = CallerContext(
        actor_id="alice",
        roles=frozenset({"editor"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    authz.require_tenant_scoped_role(
        caller=caller,
        required_role="editor",
        target_tenant_id="tenant-a",
        action="scim_joiner_upsert",
        target_id="HR-1",
    )
    assert db.verify_audit_chain().valid is True
    db.close()


def test_global_editor_without_tenant_scope_blocked_confused_deputy() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    global_unscoped_editor = CallerContext(
        actor_id="global-editor-no-scope",
        roles=frozenset({"editor"}),
        tenant_scopes=frozenset(),
    )
    with pytest.raises(AuthorizationError, match="BOLA/tenant-scope violation"):
        authz.require_tenant_scoped_role(
            caller=global_unscoped_editor,
            required_role="editor",
            target_tenant_id="tenant-prod",
            action="scim_leaver_deprovision",
            target_id="usr_123",
        )
    with db.connection() as conn:
        row = conn.execute("SELECT outcome FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["outcome"] == "denied_cross_tenant_scope"
    db.close()


def test_wrong_tenant_approver_blocked_bola() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    approver_b = CallerContext(
        actor_id="approver-b",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-b"}),
    )
    with pytest.raises(AuthorizationError, match="not scoped to tenant 'tenant-a'"):
        authz.require_tenant_scoped_role(
            caller=approver_b,
            required_role="approver",
            target_tenant_id="tenant-a",
            action="jit_approve",
            target_id="jit_1",
        )
    db.close()


def test_missing_functional_role_blocked() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    auditor_a = CallerContext(
        actor_id="auditor-a",
        roles=frozenset({"auditor"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    with pytest.raises(AuthorizationError, match="lacks required role"):
        authz.require_tenant_scoped_role(
            caller=auditor_a,
            required_role="editor",
            target_tenant_id="tenant-a",
            action="scim_joiner_upsert",
            target_id="HR-9",
        )
    db.close()


def test_separation_of_duties_blocks_self_approval() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    caller = CallerContext(
        actor_id="alice",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    with pytest.raises(AuthorizationError, match="Separation of Duties"):
        authz.enforce_separation_of_duties(
            caller=caller,
            requester_id="alice",
            target_user_id="bob",
            tenant_id="tenant-a",
            grant_id="jit_99",
        )
    with pytest.raises(AuthorizationError, match="Separation of Duties"):
        authz.enforce_separation_of_duties(
            caller=caller,
            requester_id="manager",
            target_user_id="alice",
            tenant_id="tenant-a",
            grant_id="jit_100",
        )
    db.close()


def test_break_glass_superadmin_bypass_is_audited() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    bg = CallerContext(
        actor_id="emergency-root",
        roles=frozenset({"break_glass_superadmin"}),
        tenant_scopes=frozenset(),
    )
    authz.require_tenant_scoped_role(
        caller=bg,
        required_role="editor",
        target_tenant_id="tenant-z",
        action="emergency_recovery",
        target_id="usr_999",
    )
    with db.connection() as conn:
        row = conn.execute("SELECT outcome, actor_id FROM audit_log LIMIT 1").fetchone()
    assert row["outcome"] == "allowed_break_glass"
    assert row["actor_id"] == "emergency-root"
    db.close()


def test_oidc_jwt_verification_valid_and_invalid_tokens() -> None:
    priv_pem, pub_pem = _generate_rsa_keypair()
    other_priv_pem, _ = _generate_rsa_keypair()
    now = datetime.now(UTC)

    valid_token = jwt.encode(
        {
            "sub": "keycloak-user-42",
            "iss": "http://localhost:8080/realms/accessplane",
            "aud": "accessplane-portal",
            "exp": now + timedelta(minutes=5),
            "groups": ["editor", "auditor"],
            "tenant_scopes": ["tenant-a"],
        },
        priv_pem,
        algorithm="RS256",
    )
    ctx = verify_oidc_jwt(
        token=valid_token,
        public_key_pem=pub_pem,
        issuer="http://localhost:8080/realms/accessplane",
        audience="accessplane-portal",
    )
    assert ctx.actor_id == "keycloak-user-42"
    assert ctx.auth_method == "oidc_jwt"
    assert "editor" in ctx.roles
    assert "tenant-a" in ctx.tenant_scopes

    # Expired token must raise AuthenticationError.
    expired_token = jwt.encode(
        {
            "sub": "keycloak-user-42",
            "iss": "http://localhost:8080/realms/accessplane",
            "aud": "accessplane-portal",
            "exp": now - timedelta(minutes=1),
        },
        priv_pem,
        algorithm="RS256",
    )
    with pytest.raises(AuthenticationError, match="Invalid OIDC JWT"):
        verify_oidc_jwt(
            token=expired_token,
            public_key_pem=pub_pem,
            issuer="http://localhost:8080/realms/accessplane",
            audience="accessplane-portal",
        )

    # Wrong audience must raise AuthenticationError.
    bad_aud_token = jwt.encode(
        {
            "sub": "keycloak-user-42",
            "iss": "http://localhost:8080/realms/accessplane",
            "aud": "wrong-client",
            "exp": now + timedelta(minutes=5),
        },
        priv_pem,
        algorithm="RS256",
    )
    with pytest.raises(AuthenticationError, match="Invalid OIDC JWT"):
        verify_oidc_jwt(
            token=bad_aud_token,
            public_key_pem=pub_pem,
            issuer="http://localhost:8080/realms/accessplane",
            audience="accessplane-portal",
        )

    # Forged signature (signed with attacker's key) must raise AuthenticationError.
    forged_token = jwt.encode(
        {
            "sub": "attacker",
            "iss": "http://localhost:8080/realms/accessplane",
            "aud": "accessplane-portal",
            "exp": now + timedelta(minutes=5),
            "roles": ["break_glass_superadmin"],
        },
        other_priv_pem,
        algorithm="RS256",
    )
    with pytest.raises(AuthenticationError, match="Invalid OIDC JWT"):
        verify_oidc_jwt(
            token=forged_token,
            public_key_pem=pub_pem,
            issuer="http://localhost:8080/realms/accessplane",
            audience="accessplane-portal",
        )
