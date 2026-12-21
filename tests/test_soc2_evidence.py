"""SOC 2 CC6.1 / CC6.2 / CC6.3 drift & SHA-256 audit-log tamper-detection tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.authz import Authorizer
from app.compliance import SOC2ComplianceAuditor
from app.database import AccessPlaneDB
from app.jit_pam import JITPAMService
from app.models import CallerContext, JITAccessRequestCreate, SCIMJoinerRequest
from app.scim import SCIMService


def test_clean_state_passes_and_exports_json_and_markdown(tmp_path: Path) -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    scim = SCIMService(db, authz)
    auditor = SOC2ComplianceAuditor(db, authz)
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)

    editor = CallerContext(
        actor_id="hr-sync",
        roles=frozenset({"editor"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    aud_caller = CallerContext(
        actor_id="soc2-bot",
        roles=frozenset({"auditor"}),
        tenant_scopes=frozenset({"tenant-a", "*"}),
    )
    scim.create_or_upsert_joiner(
        caller=editor,
        req=SCIMJoinerRequest(
            external_id="HR-1",
            username="clean.user",
            email="clean.user@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
        now=now,
    )

    report = auditor.generate_cc6_report(caller=aud_caller, now=now)
    assert report.overall_status == "PASS"
    assert report.findings == []
    assert report.audit_chain_valid is True

    json_path, md_path = auditor.export_evidence(report, tmp_path)
    assert json_path.exists()
    assert md_path.exists()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["overall_status"] == "PASS"
    assert "No control violations detected" in md_path.read_text(encoding="utf-8")
    db.close()


def test_out_of_band_drift_and_audit_tampering_caught() -> None:
    db = AccessPlaneDB(":memory:")
    authz = Authorizer(db)
    scim = SCIMService(db, authz)
    jit = JITPAMService(db, authz)
    auditor = SOC2ComplianceAuditor(db, authz)
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)

    editor = CallerContext(
        actor_id="hr-sync",
        roles=frozenset({"editor", "requester"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    approver = CallerContext(
        actor_id="sec-approver",
        roles=frozenset({"approver"}),
        tenant_scopes=frozenset({"tenant-a"}),
    )
    aud_caller = CallerContext(
        actor_id="soc2-bot",
        roles=frozenset({"auditor"}),
        tenant_scopes=frozenset({"tenant-a", "*"}),
    )

    dormant = scim.create_or_upsert_joiner(
        caller=editor,
        req=SCIMJoinerRequest(
            external_id="HR-10",
            username="dormant.user",
            email="dormant@example.com",
            tenant_id="tenant-a",
            department="cloud",
        ),
        now=now - timedelta(days=120),
    )
    terminated = scim.create_or_upsert_joiner(
        caller=editor,
        req=SCIMJoinerRequest(
            external_id="HR-11",
            username="orphan.leaver",
            email="orphan@example.com",
            tenant_id="tenant-a",
            department="security",
        ),
        now=now - timedelta(days=5),
    )
    grant = jit.request_elevation(
        caller=editor,
        req=JITAccessRequestCreate(
            target_user_id=terminated.user_id,
            tenant_id="tenant-a",
            role_name="db-prod-read-auditor",
            justification="Check billing export discrepancy in staging DB",
            ttl_minutes=30,
        ),
        now=now - timedelta(hours=3),
    )
    jit.approve_elevation(
        caller=approver,
        grant_id=grant.grant_id,
        now=now - timedelta(hours=2),
    )

    # Simulate out-of-band DB corruption:
    # 1) Inject standing admin group on active user (CC6.1)
    # 2) Flip user inactive directly in SQL leaving orphan group + expired JIT (CC6.3 + CC6.1)
    # 3) Mutate historical audit_log row directly in SQL (CC6.1-AUDIT)
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO user_groups (user_id, group_name, assigned_at) VALUES (?, ?, ?)",
            (dormant.user_id, "sec-admins", now.isoformat()),
        )
        conn.execute(
            "UPDATE users SET active = 0 WHERE user_id = ?",
            (terminated.user_id,),
        )
        conn.execute(
            "UPDATE audit_log SET outcome = 'tampered_by_insider' WHERE id = 1"
        )

    report = auditor.generate_cc6_report(caller=aud_caller, now=now)
    control_ids = {f.control_id for f in report.findings}
    assert report.overall_status == "FAIL"
    assert report.audit_chain_valid is False
    assert "CC6.1" in control_ids
    assert "CC6.2" in control_ids
    assert "CC6.3" in control_ids
    assert "CC6.1-AUDIT" in control_ids

    md = auditor.render_markdown(report)
    assert "CC6.1-AUDIT" in md
    assert "FAIL" in md
    db.close()
