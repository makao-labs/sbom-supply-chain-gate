output "ci_role_arn" {
  description = "ARN of the CI federated IAM role (passed to the Golden CI Template as AWS_ROLE_ARN)"
  value       = aws_iam_role.ci.arn
}

output "ci_role_name" {
  description = "Name of the CI federated IAM role (used to attach additional policies)"
  value       = aws_iam_role.ci.name
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub OIDC IAM identity provider"
  value       = aws_iam_openid_connect_provider.github.arn
}
