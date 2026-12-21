"""Thin FastAPI HTTP adapter wrapping AccessPlane's decoupled domain services."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, Query, Response, status
from fastapi.responses import JSONResponse

from app.auth_context import (
    AuthenticationError,
    AuthMode,
    extract_gateway_headers,
    verify_oidc_jwt,
)
from app.authz import (
    AuthorizationError,
    Authorizer,
    BreakGlassProtectionError,
    ResourceNotFoundError,
    ValidationConflictError,
)
from app.compliance import SOC2ComplianceAuditor
from app.database import AccessPlaneDB
from app.jit_pam import JITPAMService
from app.models import (
    AuditChainVerification,
    CallerContext,
    JITAccessRequestCreate,
    JITGrantResponse,
    JITRevokeRequest,
    JITSweepResponse,
    SCIMJoinerRequest,
    SCIMMoveDepartmentRequest,
    SCIMMoveResponse,
    SCIMOffboardRequest,
    SCIMOffboardResponse,
    SCIMUserResponse,
    SOC2EvidenceReport,
)
from app.scim import SCIMService


def create_app(
    *,
    db_path: str | Path | None = None,
    auth_mode: AuthMode | None = None,
    jwt_public_key_pem: str | None = None,
    jwt_issuer: str | None = None,
    jwt_audience: str | None = None,
) -> FastAPI:
    """Application factory supporting both local dev and RS256 OIDC JWT enforcement."""
    resolved_db = db_path or os.getenv("ACCESSPLANE_DB_PATH", "accessplane.db")
    resolved_mode = auth_mode or AuthMode(
        os.getenv("ACCESSPLANE_AUTH_MODE", AuthMode.GATEWAY_HEADERS.value)
    )
    resolved_pubkey = jwt_public_key_pem or os.getenv("ACCESSPLANE_JWT_PUBLIC_KEY_PEM", "")
    resolved_issuer = jwt_issuer or os.getenv("ACCESSPLANE_JWT_ISSUER", "")
    resolved_audience = jwt_audience or os.getenv("ACCESSPLANE_JWT_AUDIENCE", "")

    db = AccessPlaneDB(resolved_db)
    authorizer = Authorizer(db)
    scim_service = SCIMService(db, authorizer)
    jit_service = JITPAMService(db, authorizer)
    compliance_auditor = SOC2ComplianceAuditor(db, authorizer)

    app = FastAPI(
        title="AccessPlane — Zero-Trust IAM & PAM API",
        version="1.0.0",
        description=(
            "SCIM 2.0 Joiner-Mover-Leaver, Just-In-Time PAM, tenant-scoped CWE-441/BOLA "
            "authorization, SHA-256 hash-chained audit logs, and SOC 2 CC6 evidence."
        ),
    )

    # Store references for introspection/testing without global singletons.
    app.state.db = db
    app.state.authorizer = authorizer
    app.state.scim_service = scim_service
    app.state.jit_service = jit_service
    app.state.compliance_auditor = compliance_auditor

    def get_caller(
        authorization: str | None = Header(default=None, alias="Authorization"),
        x_actor_id: str | None = Header(default=None, alias="X-Actor-Id"),
        x_actor_roles: str | None = Header(default=None, alias="X-Actor-Roles"),
        x_actor_tenants: str | None = Header(default=None, alias="X-Actor-Tenants"),
    ) -> CallerContext:
        if resolved_mode == AuthMode.OIDC_JWT:
            if not authorization or not authorization.lower().startswith("bearer "):
                raise AuthenticationError("Missing Bearer token in Authorization header.")
            token = authorization.split(" ", 1)[1].strip()
            return verify_oidc_jwt(
                token=token,
                public_key_pem=resolved_pubkey,
                issuer=resolved_issuer,
                audience=resolved_audience,
            )
        return extract_gateway_headers(
            actor_id=x_actor_id,
            actor_roles=x_actor_roles,
            actor_tenants=x_actor_tenants,
        )

    @app.exception_handler(AuthenticationError)
    async def _auth_error_handler(_request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def _authz_error_handler(_request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(ResourceNotFoundError)
    async def _not_found_handler(_request, exc: ResourceNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(BreakGlassProtectionError)
    async def _break_glass_handler(_request, exc: BreakGlassProtectionError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(ValidationConflictError)
    async def _conflict_handler(_request, exc: ValidationConflictError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.get("/health", tags=["Health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "auth_mode": resolved_mode.value}

    @app.post("/scim/v2/Users", response_model=SCIMUserResponse, tags=["SCIM 2.0 JML"])
    def scim_joiner_upsert(
        payload: SCIMJoinerRequest,
        response: Response,
        caller: CallerContext = Depends(get_caller),
    ) -> SCIMUserResponse:
        user = scim_service.create_or_upsert_joiner(caller=caller, req=payload)
        response.status_code = status.HTTP_201_CREATED if user.created else status.HTTP_200_OK
        return user

    @app.get("/scim/v2/Users", response_model=list[SCIMUserResponse], tags=["SCIM 2.0 JML"])
    def scim_list_users(
        tenant_id: str = Query(..., min_length=2),
        caller: CallerContext = Depends(get_caller),
    ) -> list[SCIMUserResponse]:
        return scim_service.list_users(caller=caller, tenant_id=tenant_id)

    @app.patch(
        "/scim/v2/Users/{user_id}/department",
        response_model=SCIMMoveResponse,
        tags=["SCIM 2.0 JML"],
    )
    def scim_move_department(
        user_id: str,
        payload: SCIMMoveDepartmentRequest,
        caller: CallerContext = Depends(get_caller),
    ) -> SCIMMoveResponse:
        return scim_service.move_user_department(
            caller=caller,
            user_id=user_id,
            new_department=payload.new_department,
        )

    @app.post(
        "/scim/v2/Users/{user_id}/offboard",
        response_model=SCIMOffboardResponse,
        tags=["SCIM 2.0 JML"],
    )
    def scim_offboard_leaver(
        user_id: str,
        payload: SCIMOffboardRequest,
        caller: CallerContext = Depends(get_caller),
    ) -> SCIMOffboardResponse:
        return scim_service.deprovision_leaver(
            caller=caller,
            user_id=user_id,
            reason=payload.reason,
        )

    @app.post(
        "/jit/requests",
        response_model=JITGrantResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["JIT PAM"],
    )
    def jit_request_elevation(
        payload: JITAccessRequestCreate,
        caller: CallerContext = Depends(get_caller),
    ) -> JITGrantResponse:
        return jit_service.request_elevation(caller=caller, req=payload)

    @app.post(
        "/jit/requests/{grant_id}/approve",
        response_model=JITGrantResponse,
        tags=["JIT PAM"],
    )
    def jit_approve_elevation(
        grant_id: str,
        caller: CallerContext = Depends(get_caller),
    ) -> JITGrantResponse:
        return jit_service.approve_elevation(caller=caller, grant_id=grant_id)

    @app.post(
        "/jit/requests/{grant_id}/revoke",
        response_model=JITGrantResponse,
        tags=["JIT PAM"],
    )
    def jit_revoke_elevation(
        grant_id: str,
        payload: JITRevokeRequest,
        caller: CallerContext = Depends(get_caller),
    ) -> JITGrantResponse:
        return jit_service.revoke_elevation(
            caller=caller,
            grant_id=grant_id,
            reason=payload.reason,
        )

    @app.post("/jit/sweep", response_model=JITSweepResponse, tags=["JIT PAM"])
    def jit_sweep_expired(caller: CallerContext = Depends(get_caller)) -> JITSweepResponse:
        authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role={"approver", "editor", "auditor"},
            target_tenant_id="*",
            action="jit_sweep",
            target_id="all_grants",
        )
        return jit_service.expire_stale_grants()

    @app.get(
        "/compliance/soc2-cc6",
        response_model=SOC2EvidenceReport,
        tags=["SOC 2 Compliance"],
    )
    def soc2_cc6_report(
        tenant_id: str | None = Query(default=None),
        dormant_days: int = Query(default=90, ge=1, le=365),
        caller: CallerContext = Depends(get_caller),
    ) -> SOC2EvidenceReport:
        return compliance_auditor.generate_cc6_report(
            caller=caller,
            tenant_id=tenant_id,
            dormant_days=dormant_days,
        )

    @app.get("/audit/verify", response_model=AuditChainVerification, tags=["Audit Log"])
    def verify_audit(caller: CallerContext = Depends(get_caller)) -> AuditChainVerification:
        authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="auditor",
            target_tenant_id="*",
            action="audit_chain_verify",
            target_id="audit_log",
        )
        return db.verify_audit_chain()

    return app


app = create_app()
