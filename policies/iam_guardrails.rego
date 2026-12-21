package main

import rego.v1

# 11 classic AWS IAM privilege-escalation actions (direct and indirect via PassRole).
privesc_actions := {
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

iam_policy_types := {
	"aws_iam_policy",
	"aws_iam_role_policy",
	"aws_iam_user_policy",
}

# Helper: normalize single string or list into a list.
as_list(val) := val if {
	is_array(val)
} else := [val] if {
	not is_array(val)
}

# Helper: check if an IAM action is strictly read-only.
is_readonly_action(action) if {
	startswith(action, "iam:List")
}

is_readonly_action(action) if {
	startswith(action, "iam:Get")
}

is_readonly_action(action) if {
	startswith(action, "iam:Generate")
}

is_readonly_action(action) if {
	startswith(action, "s3:List")
}

is_readonly_action(action) if {
	startswith(action, "s3:Get")
}

is_readonly_action(action) if {
	startswith(action, "cloudtrail:Describe")
}

is_readonly_action(action) if {
	startswith(action, "cloudtrail:Lookup")
}

is_readonly_action(action) if {
	startswith(action, "securityhub:Get")
}

# Helper: yield each Allow statement from a Terraform IAM policy resource.
allow_statements(rc) := [stmt |
	rc.type in iam_policy_types
	raw_policy := object.get(rc.change.after, "policy", "")
	raw_policy != ""
	doc := json.unmarshal(raw_policy)
	some stmt in as_list(object.get(doc, "Statement", []))
	object.get(stmt, "Effect", "") == "Allow"
]

# POLICY-001: Block wildcard Action: "*" on Allow statements.
deny contains msg if {
	some rc in input.resource_changes
	some stmt in allow_statements(rc)
	some action in as_list(object.get(stmt, "Action", []))
	action == "*"
	msg := sprintf("POLICY-001: Wildcard Action '*' is forbidden on %s", [rc.address])
}

# POLICY-002: Block Resource: "*" paired with non-read-only actions.
deny contains msg if {
	some rc in input.resource_changes
	some stmt in allow_statements(rc)
	some resource in as_list(object.get(stmt, "Resource", []))
	resource == "*"
	some action in as_list(object.get(stmt, "Action", []))
	not is_readonly_action(action)
	msg := sprintf("POLICY-002: Non-read-only action '%s' with Resource '*' is forbidden on %s", [action, rc.address])
}

# POLICY-003: Block AWS IAM privilege-escalation actions on Allow statements.
deny contains msg if {
	some rc in input.resource_changes
	some stmt in allow_statements(rc)
	some action in as_list(object.get(stmt, "Action", []))
	action in privesc_actions
	msg := sprintf("POLICY-003: Privilege-escalation action '%s' is forbidden on %s", [action, rc.address])
}

# POLICY-004: Require every aws_iam_role to attach a non-empty permissions_boundary.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role"
	boundary := object.get(rc.change.after, "permissions_boundary", "")
	boundary_is_empty(boundary)
	msg := sprintf("POLICY-004: Role %s must attach a permissions_boundary ceiling", [rc.address])
}

boundary_is_empty(val) if {
	val == null
}

boundary_is_empty(val) if {
	val == ""
}

# POLICY-005: Cap aws_iam_role max_session_duration at 3600 seconds (1 hour).
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role"
	duration := object.get(rc.change.after, "max_session_duration", 3600)
	duration > 3600
	msg := sprintf("POLICY-005: Role %s max_session_duration (%d) exceeds 3600s limit", [rc.address, duration])
}

# POLICY-006: Block wildcard GitHub OIDC :sub trust claims (prevents repo/fork hijacking).
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role"
	raw_trust := object.get(rc.change.after, "assume_role_policy", "")
	raw_trust != ""
	trust := json.unmarshal(raw_trust)
	some stmt in as_list(object.get(trust, "Statement", []))
	conds := object.get(stmt, "Condition", {})
	some _op, cmap in conds
	some key, val in cmap
	endswith(key, ":sub")
	some sub_val in as_list(val)
	contains(sub_val, "*")
	msg := sprintf("POLICY-006: Wildcard OIDC sub claim '%s' is forbidden on %s", [sub_val, rc.address])
}
