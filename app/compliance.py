"""Automated SOC 2 CC6.1 / CC6.2 / CC6.3 Compliance-as-Code evidence generator."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.authz import Authorizer
from app.database import AccessPlaneDB, utc_now
from app.models import (
    STANDING_PRIVILEGED_GROUPS,
    CallerContext,
    ComplianceFinding,
    SOC2EvidenceReport,
)


class SOC2ComplianceAuditor:
    """Deterministically evaluates identity controls and exports JSON + Markdown evidence."""

    def __init__(self, db: AccessPlaneDB, authorizer: Authorizer) -> None:
        self.db = db
        self.authorizer = authorizer

    def generate_cc6_report(
        self,
        *,
        caller: CallerContext,
        tenant_id: str | None = None,
        now: datetime | None = None,
        dormant_days: int = 90,
    ) -> SOC2EvidenceReport:
        """Run SOC 2 CC6.1, CC6.2, CC6.3, and hash-chain integrity checks."""
        scope_target = tenant_id if tenant_id else "*"
        self.authorizer.require_tenant_scoped_role(
            caller=caller,
            required_role="auditor",
            target_tenant_id=scope_target,
            action="soc2_cc6_audit",
            target_id=scope_target,
        )

        current_time = (now or utc_now()).astimezone(UTC)
        dormant_cutoff = current_time - timedelta(days=dormant_days)
        findings: list[ComplianceFinding] = []

        with self.db.connection() as conn:
            if tenant_id:
                users = conn.execute(
                    "SELECT * FROM users WHERE tenant_id = ? ORDER BY user_id ASC",
                    (tenant_id,),
                ).fetchall()
                jit_rows = conn.execute(
                    "SELECT * FROM jit_grants WHERE tenant_id = ? ORDER BY grant_id ASC",
                    (tenant_id,),
                ).fetchall()
            else:
                users = conn.execute("SELECT * FROM users ORDER BY user_id ASC").fetchall()
                jit_rows = conn.execute("SELECT * FROM jit_grants ORDER BY grant_id ASC").fetchall()

            active_count = 0
            inactive_count = 0

            for u in users:
                uid = str(u["user_id"])
                u_tenant = str(u["tenant_id"])
                is_active = bool(u["active"])
                is_bg = bool(u["is_break_glass"])
                groups = self.db.get_user_groups(conn, uid)

                if is_active:
                    active_count += 1
                    # CC6.1: Detect standing privileged group membership on non-break-glass users.
                    standing = sorted(set(groups) & STANDING_PRIVILEGED_GROUPS)
                    if standing and not is_bg:
                        findings.append(
                            ComplianceFinding(
                                control_id="CC6.1",
                                severity="HIGH",
                                resource_id=uid,
                                tenant_id=u_tenant,
                                message=(
                                    f"Standing privileged group(s) detected on active user "
                                    f"'{u['username']}': {', '.join(standing)}."
                                ),
                            )
                        )

                    # CC6.2: Detect dormant active accounts (>90 days since last login).
                    if not is_bg and u["last_login_at"]:
                        last_login = datetime.fromisoformat(str(u["last_login_at"])).astimezone(UTC)
                        if last_login < dormant_cutoff:
                            days_idle = (current_time - last_login).days
                            findings.append(
                                ComplianceFinding(
                                    control_id="CC6.2",
                                    severity="MEDIUM",
                                    resource_id=uid,
                                    tenant_id=u_tenant,
                                    message=(
                                        f"Dormant active account '{u['username']}' has not "
                                        f"logged in for {days_idle} days (>{dormant_days}d policy)."
                                    ),
                                )
                            )
                else:
                    inactive_count += 1
                    # CC6.3: Detect orphan group memberships on terminated users.
                    if groups:
                        findings.append(
                            ComplianceFinding(
                                control_id="CC6.3",
                                severity="HIGH",
                                resource_id=uid,
                                tenant_id=u_tenant,
                                message=(
                                    f"Terminated user '{u['username']}' retains orphan group(s): "
                                    f"{', '.join(groups)}."
                                ),
                            )
                        )

            users_by_id = {str(u["user_id"]): u for u in users}
            active_jit_count = 0

            for g in jit_rows:
                gid = str(g["grant_id"])
                g_tenant = str(g["tenant_id"])
                status = str(g["status"])
                target_uid = str(g["target_user_id"])
                target_user = users_by_id.get(target_uid)

                if status == "approved":
                    active_jit_count += 1
                    # CC6.1: Approved JIT grant past expires_at without revocation.
                    if g["expires_at"]:
                        exp = datetime.fromisoformat(str(g["expires_at"])).astimezone(UTC)
                        if exp <= current_time:
                            findings.append(
                                ComplianceFinding(
                                    control_id="CC6.1",
                                    severity="HIGH",
                                    resource_id=gid,
                                    tenant_id=g_tenant,
                                    message=(
                                        f"Expired JIT grant '{gid}' remains in 'approved' state "
                                        f"(expired at {exp.isoformat()})."
                                    ),
                                )
                            )

                # CC6.3: Terminated user retains pending or approved JIT grant.
                if (
                    status in {"pending", "approved"}
                    and target_user is not None
                    and not bool(target_user["active"])
                ):
                    findings.append(
                        ComplianceFinding(
                            control_id="CC6.3",
                            severity="HIGH",
                            resource_id=gid,
                            tenant_id=g_tenant,
                            message=(
                                f"Terminated user '{target_user['username']}' retains "
                                f"'{status}' JIT grant '{gid}'."
                            ),
                        )
                    )

        # CC6.1-AUDIT: Verify SHA-256 tamper-evident audit chain.
        chain = self.db.verify_audit_chain()
        if not chain.valid:
            findings.append(
                ComplianceFinding(
                    control_id="CC6.1-AUDIT",
                    severity="HIGH",
                    resource_id="audit_log",
                    tenant_id=tenant_id,
                    message=(
                        f"Audit log hash chain integrity FAILED at row ID(s): "
                        f"{chain.broken_event_ids}."
                    ),
                )
            )

        status_label = "PASS" if not findings else "FAIL"
        return SOC2EvidenceReport(
            generated_at=current_time,
            tenant_scope=scope_target,
            overall_status=status_label,
            dormant_threshold_days=dormant_days,
            total_users=len(users),
            active_users=active_count,
            inactive_users=inactive_count,
            active_jit_grants=active_jit_count,
            audit_chain_valid=chain.valid,
            audit_events_verified=chain.total_events,
            findings=findings,
            metadata={"audit_head_hash": chain.head_hash},
        )

    @staticmethod
    def render_markdown(report: SOC2EvidenceReport) -> str:
        """Render a human-readable SOC 2 CC6 evidence summary in Markdown."""
        lines = [
            "# AccessPlane — SOC 2 CC6 Compliance Evidence Report",
            "",
            f"- **Overall Status:** `{report.overall_status}`",
            f"- **Generated At (UTC):** `{report.generated_at.isoformat()}`",
            f"- **Tenant Scope:** `{report.tenant_scope}`",
            f"- **Users Evaluated:** `{report.total_users}` "
            f"(active: `{report.active_users}`, inactive: `{report.inactive_users}`)",
            f"- **Approved JIT Grants:** `{report.active_jit_grants}`",
            f"- **Dormant Threshold:** `{report.dormant_threshold_days}` days",
            f"- **Audit Chain Valid:** `{report.audit_chain_valid}` "
            f"(`{report.audit_events_verified}` SHA-256 hash-chained events)",
            f"- **Audit Head Hash:** `{report.metadata.get('audit_head_hash', 'N/A')}`",
            "",
            "## Findings",
            "",
        ]
        if not report.findings:
            lines.append("No control violations detected. All SOC 2 CC6 checks passed.")
        else:
            lines.append("| Control ID | Severity | Resource | Tenant | Description |")
            lines.append("| --- | --- | --- | --- | --- |")
            for f in report.findings:
                lines.append(
                    f"| `{f.control_id}` | **{f.severity}** | `{f.resource_id}` | "
                    f"`{f.tenant_id or '*'}` | {f.message} |"
                )
        lines.append("")
        return "\n".join(lines)

    @classmethod
    def export_evidence(
        cls, report: SOC2EvidenceReport, export_dir: str | Path
    ) -> tuple[Path, Path]:
        """Write JSON (for Vanta/Drata ingestion) and Markdown (for human auditors)."""
        out = Path(export_dir)
        out.mkdir(parents=True, exist_ok=True)
        json_path = out / "soc2_cc6_evidence.json"
        md_path = out / "soc2_cc6_evidence.md"

        json_path.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
        md_path.write_text(cls.render_markdown(report), encoding="utf-8")
        return json_path, md_path
