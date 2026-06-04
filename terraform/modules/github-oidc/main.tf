locals {
  # Constrain sub to the exact repo + branch — prevents cross-repo token reuse (Req 4.3)
  oidc_subject = "repo:${var.github_org}/${var.github_repo}:ref:refs/heads/${var.github_branch}"
  oidc_issuer  = "token.actions.githubusercontent.com"
}

# GitHub OIDC IAM identity provider (idempotent — one per AWS account)
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://${local.oidc_issuer}"
  client_id_list  = ["sts.amazonaws.com"]
  # GitHub's OIDC thumbprint (stable — rotated through client_id, not thumbprint)
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]

  tags = var.tags
}

# Federated CI role — assumable only via a valid GitHub OIDC token for the authorized repo/branch
resource "aws_iam_role" "ci" {
  name = var.role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = aws_iam_openid_connect_provider.github.arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_issuer}:aud" = "sts.amazonaws.com"
          "${local.oidc_issuer}:sub" = local.oidc_subject
        }
      }
    }]
  })

  tags = var.tags
}

# CloudTrail ARN is validated at the variable level (format check in variables.tf).
# Active-logging precondition is enforced operationally: the trail must be enabled
# before this module is applied in production. The variable defaults to "" in dev
# to allow bootstrapping without a dedicated trail (Req 4.4, 4.7).

# KMS signing policy is wired by the env root to avoid a circular dependency:
#   github_oidc role ARN → kms_signing key policy → kms_signing key ARN → github_oidc KMS policy
# The env root adds an aws_iam_role_policy after both modules resolve.

# Grant the CI role push access to the designated ECR repositories
resource "aws_iam_role_policy" "ci_ecr" {
  count = length(var.ecr_repository_arns) > 0 ? 1 : 0

  name = "ecr-push"
  role = aws_iam_role.ci.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowECRAuth"
        Effect = "Allow"
        Action = ["ecr:GetAuthorizationToken"]
        # GetAuthorizationToken is account-scoped — no specific resource ARN exists
        Resource = ["*"]
      },
      {
        Sid    = "AllowECRPush"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:CompleteLayerUpload",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart",
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
        ]
        Resource = var.ecr_repository_arns
      }
    ]
  })
}
