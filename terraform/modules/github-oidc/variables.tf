variable "github_org" {
  description = "GitHub organization name (used to scope the federated role trust policy)"
  type        = string
}

variable "github_repo" {
  description = "GitHub repository name (used to scope the federated role trust policy)"
  type        = string
}

variable "github_branch" {
  description = "Branch authorized to assume the CI role (e.g. main)"
  type        = string
  default     = "main"
}

variable "role_name" {
  description = "Name for the CI federated IAM role"
  type        = string
}

variable "ecr_repository_arns" {
  description = "ARNs of ECR repositories the CI role may push to"
  type        = list(string)
  default     = []
}

variable "cloudtrail_trail_arn" {
  description = <<-EOT
    ARN of an existing CloudTrail trail that covers this region (Req 4.4, 4.7).
    The plan fails if the trail is not actively logging — signing operations must
    be auditable. CloudTrail logs KMS Sign calls automatically once enabled.
  EOT
  type    = string
  default = ""
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default     = {}
}
