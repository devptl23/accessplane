output "auditor_role_arn" {
  description = "ARN of the keyless GitHub Actions SOC 2 auditor role."
  value       = aws_iam_role.soc2_auditor.arn
}

output "permission_boundary_arn" {
  description = "ARN of the IAM Permission Boundary ceiling."
  value       = aws_iam_policy.permission_boundary.arn
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC identity provider."
  value       = aws_iam_openid_connect_provider.github.arn
}
