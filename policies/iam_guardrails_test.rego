package main

import rego.v1

test_good_policy_and_role_pass if {
	plan := {
		"resource_changes": [
			{
				"address": "aws_iam_policy.readonly",
				"type": "aws_iam_policy",
				"change": {
					"after": {
						"policy": json.marshal({
							"Version": "2012-10-17",
							"Statement": [{
								"Effect": "Allow",
								"Action": ["iam:ListUsers", "s3:ListAllMyBuckets"],
								"Resource": "*",
							}],
						}),
					},
				},
			},
			{
				"address": "aws_iam_role.auditor",
				"type": "aws_iam_role",
				"change": {
					"after": {
						"permissions_boundary": "arn:aws:iam::123456789012:policy/AccessPlaneAuditPermissionBoundary",
						"max_session_duration": 3600,
						"assume_role_policy": json.marshal({
							"Version": "2012-10-17",
							"Statement": [{
								"Effect": "Allow",
								"Action": "sts:AssumeRoleWithWebIdentity",
								"Condition": {
									"StringEquals": {
										"token.actions.githubusercontent.com:sub": "repo:devptl23/accessplane:ref:refs/heads/main",
									},
								},
							}],
						}),
					},
				},
			},
		],
	}
	count(deny) == 0 with input as plan
}

test_policy_001_blocks_wildcard_action if {
	plan := {"resource_changes": [{
		"address": "aws_iam_policy.bad",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::demo"}],
		})}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-001")
}

test_policy_002_blocks_write_with_star_resource if {
	plan := {"resource_changes": [{
		"address": "aws_iam_policy.bad_s3",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{"Effect": "Allow", "Action": ["s3:DeleteBucket"], "Resource": "*"}],
		})}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-002")
}

test_policy_003_blocks_passrole_privesc if {
	plan := {"resource_changes": [{
		"address": "aws_iam_policy.bad_privesc",
		"type": "aws_iam_policy",
		"change": {"after": {"policy": json.marshal({
			"Version": "2012-10-17",
			"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "arn:aws:iam::123456789012:role/*"}],
		})}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-003")
}

test_policy_004_requires_permissions_boundary if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role.unbounded",
		"type": "aws_iam_role",
		"change": {"after": {"permissions_boundary": "", "max_session_duration": 3600}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-004")
}

test_policy_005_caps_max_session_duration if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role.long_session",
		"type": "aws_iam_role",
		"change": {"after": {
			"permissions_boundary": "arn:aws:iam::123456789012:policy/Boundary",
			"max_session_duration": 43200,
		}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-005")
}

test_policy_006_blocks_wildcard_oidc_sub if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role.wild_oidc",
		"type": "aws_iam_role",
		"change": {"after": {
			"permissions_boundary": "arn:aws:iam::123456789012:policy/Boundary",
			"max_session_duration": 3600,
			"assume_role_policy": json.marshal({
				"Version": "2012-10-17",
				"Statement": [{
					"Effect": "Allow",
					"Action": "sts:AssumeRoleWithWebIdentity",
					"Condition": {
						"StringLike": {
							"token.actions.githubusercontent.com:sub": "repo:devptl23/*",
						},
					},
				}],
			}),
		}},
	}]}
	msgs := deny with input as plan
	some msg in msgs
	startswith(msg, "POLICY-006")
}
