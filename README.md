# AccessPlane — Zero-Trust IAM, Just-In-Time PAM & Policy-as-Code Platform

[![AccessPlane CI](https://github.com/devptl23/accessplane/actions/workflows/ci.yml/badge.svg)](https://github.com/devptl23/accessplane/actions/workflows/ci.yml)
[![IaC Policy Gate](https://github.com/devptl23/accessplane/actions/workflows/iac-policy-gate.yml/badge.svg)](https://github.com/devptl23/accessplane/actions/workflows/iac-policy-gate.yml)

**AccessPlane** is an end-to-end Zero-Trust Identity & Access Management (IAM), Privileged Access Management (PAM), Policy-as-Code, and Compliance-as-Code platform built with **Python (FastAPI, Pydantic v2, SQLite)**, **Terraform (Keycloak & AWS IAM OIDC)**, and **OPA / Rego v1**.

It solves four real-world enterprise security problems:
1. **Click-ops identity drift** → Declarative Terraform IdP (OIDC + PKCE S256 & signed SAML 2.0) and keyless GitHub-to-AWS OIDC federation.
2. **Standing admin privileges & privilege creep** → SCIM 2.0 Joiner-Mover-Leaver automation + Just-In-Time (JIT) PAM broker with hard 4-hour TTL caps and auto-expiry.
3. **Cross-tenant Confused-Deputy / BOLA flaws (CWE-441 / API1)** → Centralized fail-closed two-layer authorization (`role` + `tenant_scopes`) + Separation of Duties (SoD).
4. **Manual SOC 2 audits & undetected tampering** → Pre-merge OPA/Rego guardrails + SHA-256 hash-chained audit logs + automated SOC 2 CC6.1 / CC6.2 / CC6.3 JSON & Markdown evidence artifacts.

---

## Architecture Overview

```mermaid
flowchart LR
    HR["HRIS / Lifecycle Events"] --> API["FastAPI Edge Adapter (app/main.py)"]
    GH["GitHub Actions CI/CD"] -->|"OIDC JWT (refs/heads/main)"| AWS["AWS STS + Permission Boundary"]
    KC["Keycloak IdP (Terraform)\nOIDC PKCE S256 + SAML 2.0"] -->|"RS256 JWT"| API
    API --> AUTH["auth_context.py\n(OIDC JWT or Gateway Headers)"]
    AUTH --> AUTHZ["authz.py\nRole + Tenant Scope + SoD"]
    AUTHZ --> SCIM["scim.py\nJoiner / Mover / Leaver"]
    AUTHZ --> JIT["jit_pam.py\nRequest / Approve / TTL Sweep"]
    AUTHZ --> COMP["compliance.py\nSOC 2 CC6.1 / 6.2 / 6.3"]
    SCIM --> DB[("SQLite + SHA-256\nHash-Chained audit_log")]
    JIT --> DB
    COMP --> DB
    PR["Pull Request\n(Terraform Plan JSON)"] --> OPA["OPA / Rego v1\n(6 Guardrail Rules)"]
```

---

## Security Invariants Enforced

| Layer | Control | Risk / Vulnerability Eliminated |
| --- | --- | --- |
| **Declarative IdP** (`terraform/idp/`) | OIDC Auth Code + PKCE S256, ROPC & Implicit disabled, 5-min access tokens, RSA-SHA256 signed SAML 2.0, brute-force lockout | Token interception, click-ops drift, credential stuffing |
| **Workload Identity** (`terraform/aws-oidc/`) | Keyless GitHub Actions → AWS IAM OIDC pinned strictly to `repo:devptl23/accessplane:ref:refs/heads/main` + Permission Boundary + 1h max session | Static `AWS_ACCESS_KEY_ID` leakage, fork/PR OIDC hijacking, role escalation |
| **Auth Edge** (`app/auth_context.py`) | Pluggable RS256 OIDC JWT verifier (`exp`, `iss`, `aud`, `sub`) + dev gateway-header mode | Spoofed identity headers when exposed beyond a trusted API gateway |
| **Authorization** (`app/authz.py`) | Two-layer fail-closed check: Functional Role **AND** explicit `tenant_scopes` + Separation of Duties (SoD) + audited break-glass | Confused Deputy (CWE-441), BOLA / IDOR (OWASP API1), self-approved admin access |
| **SCIM 2.0 JML** (`app/scim.py`) | Idempotent `external_id` upserts, automatic old-group stripping on Move, instant group + JIT revocation on Leaver, break-glass protection | Duplicate accounts, privilege creep, orphan terminated access, accidental admin lockout |
| **JIT PAM Broker** (`app/jit_pam.py`) | Allowlisted roles, justification, hard `<= 240m` TTL enforced in Pydantic, deterministic expiration sweeper | Standing admin privileges, policy bypass via docs-only guidelines |
| **Policy-as-Code** (`policies/iam_guardrails.rego`) | 6 Rego v1 rules blocking `*` actions, non-read `*` resources, 11 IAM privesc actions, missing boundaries, `>3600s` sessions, wildcard OIDC `sub` | Insecure IAM changes merging into production |
| **Compliance-as-Code** (`app/compliance.py`) | Automated SOC 2 CC6.1 / CC6.2 / CC6.3 checks + SHA-256 hash-chain verifier exporting JSON & Markdown | Manual audit spreadsheets, silent access drift, insider log tampering |

---

## 60-Second Quickstart

### Option A: Windows PowerShell
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ruff check app tests scripts
pytest --cov=app --cov-report=term-missing --cov-fail-under=90
python scripts\run_demo.py --export-dir reports
```

### Option B: WSL2 / Linux / macOS
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
ruff check app tests scripts
pytest --cov=app --cov-report=term-missing --cov-fail-under=90
python scripts/run_demo.py --export-dir reports/
```

### Optional: Full Local Stack (Keycloak IdP + Terraform + OPA)
```bash
docker compose up -d
cd terraform/idp && terraform init && terraform apply -auto-approve

# Run OPA unit tests and Conftest Terraform plan fixture gates:
opa test policies/ --ignore '*.json' -v
conftest test policies/fixtures/good_plan.json --policy policies/iam_guardrails.rego
conftest test policies/fixtures/bad_plan_privesc.json --policy policies/iam_guardrails.rego  # Fails loudly (6 policy IDs!)
```

---

## API Endpoints

| Method & Path | Purpose | Required Role + Tenant Scope |
| --- | --- | --- |
| `GET /health` | Liveness & active `auth_mode` | Public |
| `POST /scim/v2/Users` | Idempotent SCIM Joiner upsert (`201` created / `200` no-op) | `editor` + `tenant_id` |
| `GET /scim/v2/Users?tenant_id=...` | List users within authorized tenant | `auditor` / `editor` / `approver` + `tenant_id` |
| `PATCH /scim/v2/Users/{id}/department` | SCIM Mover (strips old department groups) | `editor` + user's `tenant_id` |
| `POST /scim/v2/Users/{id}/offboard` | SCIM Leaver (`409` if break-glass protected) | `editor` + user's `tenant_id` |
| `POST /jit/requests` | Request allowlisted JIT elevation (`5–240m` TTL) | `requester` / `editor` + `tenant_id` |
| `POST /jit/requests/{id}/approve` | Approve pending JIT grant (enforces SoD) | `approver` + grant's `tenant_id` |
| `POST /jit/requests/{id}/revoke` | Manually revoke active/pending JIT grant | `approver` / `editor` + grant's `tenant_id` |
| `POST /jit/sweep` | Run deterministic TTL expiration sweeper | `approver` / `editor` / `auditor` + `*` |
| `GET /compliance/soc2-cc6` | Generate SOC 2 CC6.1 / CC6.2 / CC6.3 report | `auditor` + `tenant_id` (or `*`) |
| `GET /audit/verify` | Verify SHA-256 hash-chained `audit_log` | `auditor` + `*` |

---

## Repository Structure

```text
accessplane/
├── .github/workflows/
│   ├── ci.yml                  # ruff, pytest (90%+ cov), demo, terraform validate, OPA/conftest
│   ├── iac-policy-gate.yml     # PR gate on terraform/** & policies/**
│   └── aws-oidc-audit.yml      # Weekly keyless AWS OIDC + SOC 2 artifact upload
├── app/
│   ├── models.py               # Pydantic v2 schemas & security invariants
│   ├── database.py             # SQLite repository + SHA-256 hash-chained audit_log
│   ├── auth_context.py         # Pluggable RS256 OIDC JWT verifier & gateway-header adapter
│   ├── authz.py                # Two-layer fail-closed RBAC + tenant-scope + SoD guard
│   ├── scim.py                 # SCIM 2.0 Joiner-Mover-Leaver + break-glass protection
│   ├── jit_pam.py              # JIT PAM broker + TTL expiration sweeper
│   ├── compliance.py           # SOC 2 CC6.1 / CC6.2 / CC6.3 auditor & JSON/MD exporter
│   └── main.py                 # Thin FastAPI HTTP adapter
├── terraform/
│   ├── idp/                    # Keycloak realm, RBAC groups, OIDC+PKCE S256, signed SAML 2.0
│   └── aws-oidc/               # GitHub OIDC provider, main-only trust policy, Permission Boundary
├── policies/
│   ├── iam_guardrails.rego     # 6 Rego v1 guardrails (POLICY-001 through POLICY-006)
│   ├── iam_guardrails_test.rego# Native OPA unit tests
│   └── fixtures/               # good_plan.json (0 violations) & bad_plan_privesc.json (all 6 caught)
├── scripts/
│   └── run_demo.py             # 9-step end-to-end simulation & evidence exporter
├── tests/                      # Domain, negative-authz, JWT, API, SOC 2 & OPA fixture suites
├── docs/
│   └── architecture.md         # Diagrams + STRIDE threat model
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

## Architecture & Threat Model

- See [`docs/architecture.md`](docs/architecture.md) for sequence diagrams, the AWS IAM policy evaluation model, and the STRIDE threat model.
- Local IdP provisioning targets **Keycloak** in Docker for reproducible zero-cost testing; all OIDC, PKCE, SAML 2.0, RBAC, and Terraform-as-code patterns transfer directly to Okta and Microsoft Entra ID.

## License

Licensed under the [MIT License](LICENSE).
