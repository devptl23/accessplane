"""End-to-end 9-step AccessPlane simulation & SOC 2 CC6 evidence exporter."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Allow running directly as `python scripts/run_demo.py`.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.authz import AuthorizationError, Authorizer, BreakGlassProtectionError  # noqa: E402
from app.compliance import SOC2ComplianceAuditor  # noqa: E402
from app.database import AccessPlaneDB  # noqa: E402
from app.jit_pam import JITPAMService  # noqa: E402
from app.models import (  # noqa: E402
    CallerContext,
    JITAccessRequestCreate,
    SCIMJoinerRequest,
)
from app.scim import SCIMService  # noqa: E402


def run_simulation(export_dir: str | Path) -> int:
    """Execute the full Zero-Trust IAM lifecycle and export SOC 2 CC6 evidence."""
    print("=== AccessPlane Zero-Trust IAM & SOC 2 CC6 Simulation ===")

    db = AccessPlaneDB(":memory:")
    authorizer = Authorizer(db)
    scim = SCIMService(db, authorizer)
    jit = JITPAMService(db, authorizer)
    auditor = SOC2ComplianceAuditor(db, authorizer)

    base_time = datetime(2026, 12, 21, 14, 0, 0, tzinfo=UTC)

    hr_editor_a = CallerContext(
        actor_id="hris-scim-sync-a",
        roles=frozenset({"editor", "requester"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    wrong_tenant_approver = CallerContext(
        actor_id="global-approver-tenant-b",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-b"}),
    )
    sec_lead_a = CallerContext(
        actor_id="sec-lead-a",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    auditor_all = CallerContext(
        actor_id="soc2-ci-auditor",
        roles=frozenset({"auditor"}),
        tenant_scopes=frozenset({"tenant-a", "*"}),
    )

    # [1] SCIM Joiner (idempotent baseline least-privilege provisioning)
    dev_user = scim.create_or_upsert_joiner(
        caller=hr_editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-1001",
            username="dev.patel",
            email="dev.patel@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
        now=base_time,
    )
    bg_user = scim.create_or_upsert_joiner(
        caller=hr_editor_a,
        req=SCIMJoinerRequest(
            external_id="HR-BG-01",
            username="breakglass.admin",
            email="breakglass@example.com",
            tenant_id="tenant-a",
            department="security",
            is_break_glass=True,
        ),
        now=base_time,
    )
    print(
        f"[1] SCIM Joiner: Created {dev_user.username} ({dev_user.user_id}) "
        f"-> baseline groups={dev_user.groups}"
    )

    # [2] SCIM Mover (automatic old-group stripping to stop privilege creep)
    move = scim.move_user_department(
        caller=hr_editor_a,
        user_id=dev_user.user_id,
        new_department="security",
        now=base_time + timedelta(minutes=5),
    )
    print(
        f"[2] SCIM Mover: {move.previous_department} -> {move.user.department} "
        f"| removed={move.removed_groups} | now={move.user.groups}"
    )

    # [3] JIT PAM Request (allowlisted role + hard 240m ceiling enforced by Pydantic)
    grant = jit.request_elevation(
        caller=hr_editor_a,
        req=JITAccessRequestCreate(
            target_user_id=dev_user.user_id,
            tenant_id="tenant-a",
            role_name="aws-prod-keyvault-cert-rotator",
            justification="Rotate expiring TLS certificate for staging gateway",
            ttl_minutes=60,
        ),
        now=base_time + timedelta(minutes=10),
    )
    print(
        f"[3] JIT Request: Created {grant.grant_id} "
        f"(role={grant.role_name}, ttl={grant.ttl_minutes}m)"
    )

    # [4] CWE-441 / BOLA Defense (block cross-tenant approver)
    try:
        jit.approve_elevation(
            caller=wrong_tenant_approver,
            grant_id=grant.grant_id,
            now=base_time + timedelta(minutes=12),
        )
    except AuthorizationError as exc:
        print(f"[4] CWE-441/BOLA Defense: BLOCKED cross-tenant approver -> {exc}")

    # [5] Scoped JIT Approval (independent approver in tenant-a)
    approved = jit.approve_elevation(
        caller=sec_lead_a,
        grant_id=grant.grant_id,
        now=base_time + timedelta(minutes=15),
    )
    exp_str = approved.expires_at.isoformat() if approved.expires_at else "N/A"
    print(f"[5] JIT Approved: Granted by {approved.approver_id}, auto-expires at {exp_str}")

    # [6] Deterministic TTL Auto-Expiry Sweeper
    sweep = jit.expire_stale_grants(now=base_time + timedelta(minutes=76))
    print(
        f"[6] TTL Sweeper: Auto-expired {sweep.expired_count} stale grant(s) "
        f"-> {sweep.expired_grant_ids}"
    )

    # [7] Break-Glass Lockout Guard
    try:
        scim.deprovision_leaver(
            caller=hr_editor_a,
            user_id=bg_user.user_id,
            reason="Erroneous HRIS bulk termination",
            now=base_time + timedelta(minutes=80),
        )
    except BreakGlassProtectionError as exc:
        print(f"[7] Lockout Guard: BLOCKED automated break-glass offboarding -> {exc}")

    # [8] SCIM Leaver Deprovisioning
    offboard = scim.deprovision_leaver(
        caller=hr_editor_a,
        user_id=dev_user.user_id,
        reason="End of co-op work term",
        now=base_time + timedelta(minutes=85),
    )
    print(
        f"[8] SCIM Leaver: Offboarded {offboard.user.username} "
        f"-> active={offboard.user.active}, groups={offboard.user.groups}"
    )

    # [9] SOC 2 CC6 Evidence Export + SHA-256 Hash Chain Check
    report = auditor.generate_cc6_report(
        caller=auditor_all,
        now=base_time + timedelta(minutes=90),
    )
    json_path, md_path = auditor.export_evidence(report, export_dir)
    chain_label = "VALID" if report.audit_chain_valid else "TAMPERED"
    print(
        f"[9] SOC 2 CC6 Report: status={report.overall_status} | "
        f"findings={len(report.findings)} | audit_chain={chain_label} "
        f"({report.audit_events_verified} hash-chained events)"
    )
    print(f"Exported compliance artifacts to: {json_path} and {md_path}")

    db.close()
    return 0 if report.overall_status == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AccessPlane end-to-end IAM simulation.")
    parser.add_argument(
        "--export-dir",
        default="reports",
        help="Directory to write soc2_cc6_evidence.json and .md",
    )
    args = parser.parse_args()
    return run_simulation(args.export_dir)


if __name__ == "__main__":
    raise SystemExit(main())
