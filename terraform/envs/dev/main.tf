locals {
  env = "dev"
  common_tags = {
    Project     = "sbom-supply-chain-gate"
    Environment = local.env
    ManagedBy   = "terraform"
  }
}

# ── VPC ───────────────────────────────────────────────────────────────────────

module "vpc" {
  source = "../../modules/vpc"

  name         = "sbom-gate-${local.env}"
  cluster_name = var.cluster_name
  azs          = ["us-east-1a", "us-east-1b"]

  public_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24"]
  private_subnet_cidrs = ["10.0.11.0/24", "10.0.12.0/24"]

  tags = local.common_tags
}

# ── EKS cluster + IRSA OIDC provider ─────────────────────────────────────────

module "eks" {
  source = "../../modules/eks"

  cluster_name      = var.cluster_name
  subnet_ids        = module.vpc.all_subnet_ids
  node_min_size     = 1
  node_desired_size = 2
  node_max_size     = 4
  tags              = local.common_tags
}

# ── ECR repositories (one per service) ───────────────────────────────────────

module "ecr" {
  source = "../../modules/ecr"

  repository_names = var.ecr_service_repos
  tags             = local.common_tags
}

# ── GitHub OIDC federated CI role ────────────────────────────────────────────
# Created before kms_signing to supply ci_role_arn to the key policy.
# KMS IAM policy is attached below after both modules resolve (breaks the cycle).

module "github_oidc" {
  source = "../../modules/github-oidc"

  github_org           = var.github_org
  github_repo          = var.github_repo
  github_branch        = var.github_branch
  role_name            = "sbom-gate-ci-${local.env}"
  ecr_repository_arns  = values(module.ecr.repository_arns)
  cloudtrail_trail_arn = var.cloudtrail_trail_arn
  tags                 = local.common_tags
}

# ── KMS signing key ───────────────────────────────────────────────────────────

module "kms_signing" {
  source = "../../modules/kms-signing"

  key_alias   = "alias/sbom-supply-chain-signing-${local.env}"
  ci_role_arn = module.github_oidc.ci_role_arn
  tags        = local.common_tags
}

# Attach KMS signing permission to the CI role (wired here to break the module cycle).
resource "aws_iam_role_policy" "ci_kms" {
  name = "kms-signing"
  role = module.github_oidc.ci_role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AllowSigning"
      Effect = "Allow"
      Action = [
        "kms:Sign",
        "kms:GetPublicKey",
        "kms:DescribeKey",
      ]
      Resource = [module.kms_signing.key_arn]
    }]
  })
}

# ── Dependency-Track secrets (created first so IRSA can reference the exact ARN) ──

resource "aws_secretsmanager_secret" "dependency_track_db" {
  name                    = "sbom-gate/${local.env}/dependency-track/db-password"
  description             = "Dependency-Track PostgreSQL password — managed by Terraform"
  recovery_window_in_days = 7
  tags                    = local.common_tags
}

resource "aws_secretsmanager_secret_version" "dependency_track_db" {
  secret_id     = aws_secretsmanager_secret.dependency_track_db.id
  secret_string = var.postgresql_password
}

# ── IRSA role for Dependency-Track ───────────────────────────────────────────

module "irsa_dependency_track" {
  source = "../../modules/irsa"

  role_name            = "dependency-track-${local.env}"
  namespace            = "dependency-track"
  service_account_name = "dependency-track"
  oidc_provider_arn    = module.eks.oidc_provider_arn
  oidc_provider_url    = module.eks.oidc_provider_url
  tags                 = local.common_tags

  policy_statements = [
    {
      sid     = "AllowDTSecretsRead"
      actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      # Exact ARN (including the AWS-appended suffix) — no wildcard needed
      resources = [aws_secretsmanager_secret.dependency_track_db.arn]
    }
  ]
}

# ── Dependency-Track ──────────────────────────────────────────────────────────

module "dependency_track" {
  source = "../../modules/dependency-track"

  namespace           = "dependency-track"
  irsa_role_arn       = module.irsa_dependency_track.role_arn
  postgresql_password = var.postgresql_password
  tags                = local.common_tags
}

# ── Kyverno admission controller + ClusterPolicy ──────────────────────────────

module "kyverno" {
  source = "../../modules/kyverno"

  enforcement_mode       = var.enforcement_mode
  trusted_public_key_pem = module.kms_signing.public_key_pem
  tags                   = local.common_tags
}
