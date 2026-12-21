"""Pluggable authentication context extraction (Gateway Headers vs. RS256 OIDC JWT)."""

from __future__ import annotations

from enum import StrEnum

import jwt
from jwt import InvalidTokenError

from app.models import CallerContext


class AuthMode(StrEnum):
    """Authentication mode for the FastAPI edge adapter."""

    GATEWAY_HEADERS = "gateway_headers"
    OIDC_JWT = "oidc_jwt"


class AuthenticationError(Exception):
    """Raised when caller identity cannot be cryptographically verified (HTTP 401)."""


def _parse_csv_claim(value: str | list[str] | None) -> frozenset[str]:
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset(item.strip() for item in value.split(",") if item.strip())
    return frozenset(str(item).strip() for item in value if str(item).strip())


def extract_gateway_headers(
    *,
    actor_id: str | None,
    actor_roles: str | None,
    actor_tenants: str | None,
) -> CallerContext:
    """Build CallerContext from API-gateway-injected identity headers.

    NOTE: Only safe in local dev/testing or behind mTLS where a trusted gateway
    (Envoy, Azure APIM, AWS API Gateway) validates the OIDC JWT and overwrites headers.
    """
    if not actor_id or not actor_id.strip():
        raise AuthenticationError("Missing required X-Actor-Id header.")

    return CallerContext(
        actor_id=actor_id.strip(),
        roles=_parse_csv_claim(actor_roles),
        tenant_scopes=_parse_csv_claim(actor_tenants),
        auth_method="gateway_headers",
    )


def verify_oidc_jwt(
    *,
    token: str,
    public_key_pem: str,
    issuer: str,
    audience: str,
) -> CallerContext:
    """Verify an RS256 OIDC Bearer JWT and extract RBAC roles + tenant scopes."""
    if not token or not token.strip():
        raise AuthenticationError("Missing Bearer token.")

    try:
        claims = jwt.decode(
            token.strip(),
            public_key_pem,
            algorithms=["RS256"],
            audience=audience,
            issuer=issuer,
            options={"require": ["sub", "exp", "iss", "aud"]},
        )
    except InvalidTokenError as exc:
        raise AuthenticationError(f"Invalid OIDC JWT: {exc}") from exc

    subject = str(claims.get("sub", "")).strip()
    if not subject:
        raise AuthenticationError("OIDC JWT is missing a non-empty 'sub' claim.")

    roles = _parse_csv_claim(claims.get("roles")) | _parse_csv_claim(claims.get("groups"))
    tenant_scopes = _parse_csv_claim(claims.get("tenant_scopes"))

    return CallerContext(
        actor_id=subject,
        roles=roles,
        tenant_scopes=tenant_scopes,
        auth_method="oidc_jwt",
    )
