variable "aws_region" {
  description = "AWS region for the IAM resources."
  type        = string
  default     = "ca-central-1"
}

variable "github_org" {
  description = "GitHub username or organization allowed to assume the audit role."
  type        = string
  default     = "devptl23"
}

variable "github_repo" {
  description = "Single GitHub repository name allowed to assume the audit role."
  type        = string
  default     = "accessplane"
}

variable "github_oidc_thumbprints" {
  description = "SHA-1 root CA thumbprints for token.actions.githubusercontent.com."
  type        = list(string)
  default     = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
