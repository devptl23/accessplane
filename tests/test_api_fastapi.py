"""FastAPI TestClient integration tests covering both gateway_headers and oidc_jwt modes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth_context import AuthMode
from app.main import create_app


def _make_keypair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub


def test_full_http_lifecycle_gateway_headers(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "test.db", auth_mode=AuthMode.GATEWAY_HEADERS)
    client = TestClient(app)

    assert client.get("/health").json()["status"] == "ok"

    # Missing header -> 401
    unauth = client.get("/scim/v2/Users?tenant_id=tenant-a")
    assert unauth.status_code == 401

    hr_headers = {
        "X-Actor-Id": "hr-sync-a",
        "X-Actor-Roles": "editor,requester",
        "X-Actor-Tenants": "tenant-a",
    }
    approver_b_headers = {
        "X-Actor-Id": "approver-b",
        "X-Actor-Roles": "approver",
        "X-Actor-Tenants": "tenant-b",
    }
    approver_a_headers = {
        "X-Actor-Id": "approver-a",
        "X-Actor-Roles": "approver",
        "X-Actor-Tenants": "tenant-a",
    }
    auditor_headers = {
        "X-Actor-Id": "soc2-auditor",
        "X-Actor-Roles": "auditor",
        "X-Actor-Tenants": "tenant-a,*",
    }

    # Joiner create (201) + idempotent retry (200)
    join_payload = {
        "external_id": "HR-API-1",
        "username": "api.user",
        "email": "api.user@example.com",
        "tenant_id": "tenant-a",
        "department": "cloud",
    }
    r1 = client.post("/scim/v2/Users", json=join_payload, headers=hr_headers)
    assert r1.status_code == 201
    uid = r1.json()["user_id"]

    r2 = client.post("/scim/v2/Users", json=join_payload, headers=hr_headers)
    assert r2.status_code == 200
    assert r2.json()["created"] is False

    # List users scoped to tenant-a succeeds, tenant-b blocked (403)
    assert len(client.get("/scim/v2/Users?tenant_id=tenant-a", headers=hr_headers).json()) == 1
    assert client.get("/scim/v2/Users?tenant_id=tenant-b", headers=hr_headers).status_code == 403

    # Mover
    r_move = client.patch(
        f"/scim/v2/Users/{uid}/department",
        json={"new_department": "security"},
        headers=hr_headers,
    )
    assert r_move.status_code == 200
    assert r_move.json()["removed_groups"] == ["cloud-engineers"]

    # JIT request TTL > 240 rejected by Pydantic (422)
    r_bad_ttl = client.post(
        "/jit/requests",
        json={
            "target_user_id": uid,
            "tenant_id": "tenant-a",
            "role_name": "k8s-prod-debug-reader",
            "justification": "Trying to bypass 4-hour hard ceiling",
            "ttl_minutes": 999,
        },
        headers=hr_headers,
    )
    assert r_bad_ttl.status_code == 422

    # Valid JIT request (201)
    r_jit = client.post(
        "/jit/requests",
        json={
            "target_user_id": uid,
            "tenant_id": "tenant-a",
            "role_name": "k8s-prod-debug-reader",
            "justification": "Debug ingress latency regression in cluster-a",
            "ttl_minutes": 60,
        },
        headers=hr_headers,
    )
    assert r_jit.status_code == 201
    gid = r_jit.json()["grant_id"]

    # Cross-tenant approval blocked (403)
    assert (
        client.post(f"/jit/requests/{gid}/approve", headers=approver_b_headers).status_code == 403
    )
    # Scoped approval succeeds (200)
    assert (
        client.post(f"/jit/requests/{gid}/approve", headers=approver_a_headers).status_code == 200
    )
    # Early revoke succeeds (200)
    assert (
        client.post(
            f"/jit/requests/{gid}/revoke",
            json={"reason": "Done debugging"},
            headers=approver_a_headers,
        ).status_code
        == 200
    )

    # Sweep + SOC 2 + Audit Verify
    assert client.post("/jit/sweep", headers=auditor_headers).status_code == 200
    soc2 = client.get("/compliance/soc2-cc6", headers=auditor_headers)
    assert soc2.status_code == 200
    assert soc2.json()["overall_status"] == "PASS"

    audit = client.get("/audit/verify", headers=auditor_headers)
    assert audit.status_code == 200
    assert audit.json()["valid"] is True

    # Break-glass protection returns 409
    bg_resp = client.post(
        "/scim/v2/Users",
        json={
            "external_id": "HR-BG-API",
            "username": "bg.api",
            "email": "bg.api@example.com",
            "tenant_id": "tenant-a",
            "department": "security",
            "is_break_glass": True,
        },
        headers=hr_headers,
    )
    bg_id = bg_resp.json()["user_id"]
    off_bg = client.post(
        f"/scim/v2/Users/{bg_id}/offboard",
        json={"reason": "Mistake"},
        headers=hr_headers,
    )
    assert off_bg.status_code == 409

    # Non-existent user offboard returns 404
    assert (
        client.post(
            "/scim/v2/Users/usr_nope/offboard",
            json={"reason": "Test missing"},
            headers=hr_headers,
        ).status_code
        == 404
    )

    # Normal leaver offboard returns 200
    assert (
        client.post(
            f"/scim/v2/Users/{uid}/offboard",
            json={"reason": "End of contract"},
            headers=hr_headers,
        ).status_code
        == 200
    )


def test_oidc_jwt_mode_enforces_bearer_signature(tmp_path: Path) -> None:
    priv_pem, pub_pem = _make_keypair()
    issuer = "http://localhost:8080/realms/accessplane"
    audience = "accessplane-portal"
    app = create_app(
        db_path=tmp_path / "jwt.db",
        auth_mode=AuthMode.OIDC_JWT,
        jwt_public_key_pem=pub_pem,
        jwt_issuer=issuer,
        jwt_audience=audience,
    )
    client = TestClient(app)

    # Spoofed gateway headers MUST be rejected when auth_mode=oidc_jwt!
    spoof = client.get(
        "/audit/verify",
        headers={
            "X-Actor-Id": "spoofed-admin",
            "X-Actor-Roles": "break_glass_superadmin",
            "X-Actor-Tenants": "*",
        },
    )
    assert spoof.status_code == 401

    token = jwt.encode(
        {
            "sub": "ci-auditor-oidc",
            "iss": issuer,
            "aud": audience,
            "exp": datetime.now(UTC) + timedelta(minutes=5),
            "roles": ["auditor"],
            "tenant_scopes": ["*"],
        },
        priv_pem,
        algorithm="RS256",
    )
    ok = client.get("/audit/verify", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200
    assert ok.json()["valid"] is True
