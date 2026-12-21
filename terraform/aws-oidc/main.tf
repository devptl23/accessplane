terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# GitHub Actions OIDC Identity Provider (eliminates static AWS_ACCESS_KEY_ID secrets)
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = var.github_oidc_thumbprints
}

# IAM Permission Boundary — Hard ceiling even if someone attaches AdministratorAccess later
data "aws_iam_policy_document" "permission_boundary" {
  statement {
    sid    = "AllowReadOnlySecurityAuditing"
    effect = "Allow"
    actions = [
      "iam:Get*",
      "iam:List*",
      "iam:GenerateCredentialReport",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:ListAllMyBuckets",
      "cloudtrail:LookupEvents",
      "cloudtrail:DescribeTrails",
      "securityhub:GetFindings",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyPrivilegeEscalationPaths"
    effect = "Deny"
    actions = [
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
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "permission_boundary" {
  name        = "AccessPlaneAuditPermissionBoundary"
  description = "Caps workload identity maximum permissions and explicitly denies IAM privesc."
  policy      = data.aws_iam_policy_document.permission_boundary.json
}

# Strict OIDC trust policy pinned to a SINGLE repo AND refs/heads/main (no wildcards!)
data "aws_iam_policy_document" "github_oidc_trust" {
  statement {
    sid     = "AllowGitHubActionsMainBranchOnly"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_org}/${var.github_repo}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "soc2_auditor" {
  name                 = "AccessPlaneSOC2AuditorRole"
  description          = "Keyless short-lived read-only role for GitHub Actions SOC 2 CC6 audits."
  assume_role_policy   = data.aws_iam_policy_document.github_oidc_trust.json
  permissions_boundary = aws_iam_policy.permission_boundary.arn
  max_session_duration = 3600 # 1-hour maximum STS credential lifespan
}

data "aws_iam_policy_document" "soc2_audit_readonly" {
  statement {
    sid    = "ReadOnlyIdentityAndPosture"
    effect = "Allow"
    actions = [
      "iam:GetAccountSummary",
      "iam:ListUsers",
      "iam:ListRoles",
      "iam:ListPolicies",
      "iam:ListAttachedRolePolicies",
      "iam:GenerateCredentialReport",
      "s3:GetBucketPublicAccessBlock",
      "s3:ListAllMyBuckets",
      "cloudtrail:DescribeTrails",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "soc2_audit_readonly" {
  name        = "AccessPlaneSOC2ReadOnlyAudit"
  description = "Least-privilege read-only posture checks for AccessPlane SOC 2 CC6 evidence."
  policy      = data.aws_iam_policy_document.soc2_audit_readonly.json
}

resource "aws_iam_role_policy_attachment" "soc2_audit_readonly" {
  role       = aws_iam_role.soc2_auditor.name
  policy_arn = aws_iam_policy.soc2_audit_readonly.arn
}
