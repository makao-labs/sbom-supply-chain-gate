variable "aws_region" {
  description = "AWS region for all resources"
  type        = string
  default     = "us-east-1"
}

variable "cluster_name" {
  description = "EKS cluster name"
  type        = string
  default     = "sbom-gate-staging"
}

variable "vpc_id" {
  description = "VPC ID for the EKS cluster"
  type        = string
}

variable "subnet_ids" {
  description = "Subnet IDs for the EKS cluster and node groups"
  type        = list(string)
}

variable "github_org" {
  description = "GitHub organization that owns the service repositories"
  type        = string
}

variable "github_repo" {
  description = "GitHub repository authorized to sign images"
  type        = string
}

variable "github_branch" {
  description = "Branch authorized to assume the CI signing role"
  type        = string
  default     = "main"
}

variable "ecr_service_repos" {
  description = "List of service names for which ECR repositories will be created"
  type        = list(string)
  default     = []
}

variable "enforcement_mode" {
  description = "Kyverno admission policy mode: audit or enforce"
  type        = string
  default     = "audit"
}

variable "postgresql_password" {
  description = "Dependency-Track PostgreSQL password"
  type        = string
  sensitive   = true
}

variable "cloudtrail_trail_arn" {
  description = "ARN of an active CloudTrail trail (precondition for signing audit, Req 4.4)"
  type        = string
  default     = ""
}
