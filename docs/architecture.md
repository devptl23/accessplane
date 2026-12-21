# AccessPlane — Architecture & STRIDE Threat Model

## 1. End-to-End Identity & Authorization Flow

```mermaid
sequenceDiagram
    participant U as User / Client
    participant IdP as Keycloak IdP (OIDC + PKCE S256)
    participant API as FastAPI Edge (app/main.py)
    participant Auth as auth_context.py
    participant Authz as authz.py (Fail-Closed)
    participant Svc as scim.py / jit_pam.py
    participant DB as SQLite + SHA-256 Audit Chain

    U->>IdP: Authorization Code Request + code_challenge (S256)
    IdP-->>U: Authorization Code
    U->>IdP: Token Exchange + code_verifier
    IdP-->>U: RS256 Access JWT (5m TTL, groups, tenant_scopes)
    U->>API: HTTP Request + Bearer JWT
    API->>Auth: verify_oidc_jwt (sig, exp, iss, aud)
    Auth-->>API: CallerContext (actor_id, roles, tenant_scopes)
    API->>Svc: Execute domain action
    Svc->>Authz: require_tenant_scoped_role(role, target_tenant_id)
    Authz->>DB: Append audit event (allow / deny / break_glass)
    Authz-->>Svc: Pass or raise AuthorizationError (403)
    Svc->>DB: Atomic state change + SHA-256 chained audit entry
    Svc-->>U: Response (200/201/403/409)
```

## 2. AWS IAM Policy Evaluation Intersection (Module 1B)

When GitHub Actions assumes `AccessPlaneSOC2AuditorRole` via `sts:AssumeRoleWithWebIdentity`:

```mermaid
flowchart TD
    REQ["API Call by GitHub Actions"] --> DENY{"Explicit Deny in\nSCP, Boundary, or Policy?"}
    DENY -->|Yes| BLOCK["DENY (Always Wins)"]
    DENY -->|No| SCP{"Allowed by Org SCP?\n(if in AWS Orgs)"}
    SCP -->|No| BLOCK
    SCP -->|Yes| BOUND{"Allowed by\nAccessPlaneAuditPermissionBoundary?"}
    BOUND -->|No| BLOCK
    BOUND -->|Yes| IDPOL{"Allowed by Attached\nIdentity Policy?"}
    IDPOL -->|No| BLOCK
    IDPOL -->|Yes| ALLOW["ALLOW (Strictly Read-Only)"]
```

Even if someone later mistakenly attaches `AdministratorAccess` to `AccessPlaneSOC2AuditorRole`, the Permission Boundary explicitly **Denies** all 11 privilege-escalation actions (`iam:CreatePolicyVersion`, `iam:PassRole`, `iam:AttachRolePolicy`, `iam:DeleteRolePermissionsBoundary`, etc.), guaranteeing least privilege holds at evaluation time.

## 3. STRIDE Threat Model

| STRIDE Category | Concrete Threat | AccessPlane Mitigation | Code / IaC Location |
| --- | --- | --- | --- |
| **Spoofing** | Forged JWT, stolen OAuth auth code, spoofed `X-Actor-*` headers, or fork PR minting an AWS OIDC token | PKCE `S256` + ROPC/Implicit disabled; RS256 JWT verification (`iss`, `aud`, `exp`, `sub`); AWS OIDC `StringEquals` trust pinned strictly to `repo:devptl23/accessplane:ref:refs/heads/main` | `terraform/idp/main.tf`, `terraform/aws-oidc/main.tf`, `app/auth_context.py` |
| **Tampering** | Insider modifies or deletes historical `audit_log` rows to conceal unauthorized JIT approvals | Canonical SHA-256 hash chain (`entry_hash = sha256(payload + prev_hash)`) checked end-to-end by `verify_audit_chain()` | `app/database.py`, `app/compliance.py` |
| **Repudiation** | Approver or admin denies granting access or using emergency break-glass bypass | Every allow, deny, cross-tenant violation, SoD violation, break-glass bypass, and offboard writes an immutable UTC audit event with `actor_id`, `tenant_id`, `target_id`, and `outcome` | `app/authz.py`, `app/scim.py`, `app/jit_pam.py` |
| **Information Disclosure** | Global editor or Tenant-B auditor enumerates or reads Tenant-A identities | Fail-closed `require_tenant_scoped_role()` checks explicit `tenant_scopes` membership on reads (`list_users`, `generate_cc6_report`) and writes | `app/authz.py`, `app/scim.py`, `app/compliance.py` |
| **Denial of Service** | Faulty HRIS sync fires mass offboarding and disables emergency break-glass admin accounts | `is_break_glass` flag blocks automated SCIM deprovisioning (`BreakGlassProtectionError` → HTTP `409`) and logs `blocked_break_glass_offboard` | `app/scim.py` |
| **Elevation of Privilege** | (a) Self-approving JIT admin; (b) PR introducing `Action: "*"` or `iam:PassRole`; (c) Moving teams while retaining old cloud groups | (a) SoD check in `enforce_separation_of_duties()`; (b) 6 OPA/Rego PR rules + AWS Permission Boundary; (c) SCIM Mover computes `old_groups - new_groups` and strips old access automatically | `app/authz.py`, `policies/iam_guardrails.rego`, `app/scim.py` |
