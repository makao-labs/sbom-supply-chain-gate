output "cluster_name" {
  description = "EKS cluster name"
  value       = module.eks.cluster_name
}

output "cluster_endpoint" {
  description = "EKS API server endpoint"
  value       = module.eks.cluster_endpoint
}

output "ecr_repository_urls" {
  description = "ECR repository URLs keyed by service name"
  value       = module.ecr.repository_urls
}

output "ci_role_arn" {
  description = "CI federated IAM role ARN (use as AWS_ROLE_ARN in the Golden CI Template)"
  value       = module.github_oidc.ci_role_arn
}

output "kms_key_arn" {
  description = "KMS signing key ARN (use in cosign awskms:/// reference)"
  value       = module.kms_signing.key_arn
}

output "kms_key_alias" {
  description = "KMS signing key alias"
  value       = module.kms_signing.key_alias
}
