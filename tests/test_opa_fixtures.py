"""Structural & Python-mirror verification of OPA/Rego guardrails and Terraform plan fixtures."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
REGO_PATH = REPO_ROOT / "policies" / "iam_guardrails.rego"
GOOD_FIXTURE = REPO_ROOT / "policies" / "fixtures" / "good_plan.json"
BAD_FIXTURE = REPO_ROOT / "policies" / "fixtures" / "bad_plan_privesc.json"

PRIVESC_ACTIONS = {
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PassRole",
    "iam:UpdateAssumeRolePolicy",
    "iam:DeleteRolePermissionsBoundary",
    "iam:DeleteUserPermissionsBoundary",
}

READONLY_PREFIXES = (
    "iam:List",
    "iam:Get",
    "iam:Generate",
    "s3:List",
    "s3:Get",
    "cloudtrail:Describe",
    "cloudtrail:Lookup",
    "securityhub:Get",
)


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else [val]


def _evaluate_opa_mirror(plan: dict[str, Any]) -> list[str]:
    """Deterministic Python mirror of policies/iam_guardrails.rego (all 6 rules)."""
    violations: list[str] = []
    for rc in plan["resource_changes"]:
        after = rc["change"]["after"]
        rc_type = rc["type"]
        address = rc["address"]

        if rc_type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"}:
            raw_policy = after.get("policy", "")
            if raw_policy:
                doc = json.loads(raw_policy)
                for stmt in _as_list(doc.get("Statement", [])):
                    if stmt.get("Effect") != "Allow":
                        continue
                    actions = _as_list(stmt.get("Action", []))
                    resources = _as_list(stmt.get("Resource", []))
                    for action in actions:
                        if action == "*":
                            violations.append(f"POLICY-001 on {address}")
                        if action in PRIVESC_ACTIONS:
                            violations.append(f"POLICY-003 ({action}) on {address}")
                        if "*" in resources and not action.startswith(READONLY_PREFIXES):
                            violations.append(f"POLICY-002 ({action}) on {address}")

        if rc_type == "aws_iam_role":
            if not after.get("permissions_boundary"):
                violations.append(f"POLICY-004 on {address}")
            if after.get("max_session_duration", 3600) > 3600:
                violations.append(f"POLICY-005 on {address}")
            raw_trust = after.get("assume_role_policy", "")
            if raw_trust:
                trust = json.loads(raw_trust)
                for stmt in _as_list(trust.get("Statement", [])):
                    for _op, cmap in stmt.get("Condition", {}).items():
                        for key, val in cmap.items():
                            if key.endswith(":sub") and any("*" in v for v in _as_list(val)):
                                violations.append(f"POLICY-006 on {address}")

    return violations


def test_rego_file_contains_all_six_policy_rules() -> None:
    content = REGO_PATH.read_text(encoding="utf-8")
    assert "import rego.v1" in content
    for idx in range(1, 7):
        assert f"POLICY-00{idx}" in content


def test_good_plan_fixture_has_zero_violations() -> None:
    plan = json.loads(GOOD_FIXTURE.read_text(encoding="utf-8"))
    violations = _evaluate_opa_mirror(plan)
    assert violations == []


def test_bad_plan_fixture_triggers_all_six_policies() -> None:
    plan = json.loads(BAD_FIXTURE.read_text(encoding="utf-8"))
    violations = _evaluate_opa_mirror(plan)
    triggered_ids = {v.split()[0] for v in violations}
    assert triggered_ids == {f"POLICY-00{i}" for i in range(1, 7)}
    assert len(violations) >= 6
