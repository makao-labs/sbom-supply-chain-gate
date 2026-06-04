locals {
  env = "prod"
  common_tags = {
    Project     = "sbom-supply-chain-gate"
    Environment = local.env
    ManagedBy   = "terraform"
  }
}

# ── EKS cluster + IRSA OIDC provider ────────────────────────────────────────
module "eks" {
  source = "../../modules/eks"

  cluster_name      = var.cluster_name
  vpc_id            = var.vpc_id
  subnet_ids        = var.subnet_ids
  node_min_size     = var.node_min_size
  node_desired_size = var.node_desired_size
  node_max_size     = var.node_max_size
  tags              = local.common_tags
}

# ── ECR repositories (one per service) ──────────────────────────────────────
module "ecr" {
  source = "../../modules/ecr"

  repository_names = var.ecr_service_repos
  force_delete     = false
  tags             = local.common_tags
}

# ── GitHub OIDC federated CI role ─────────────────────────────────────────────
module "github_oidc" {
  source = "../../modules/github-oidc"

  github_org          = var.github_org
  github_repo         = var.github_repo
  github_branch       = var.github_branch
  role_name           = "sbom-gate-ci-${local.env}"
  ecr_repository_arns  = values(module.ecr.repository_arns)
  cloudtrail_trail_arn = var.cloudtrail_trail_arn
  tags                 = local.common_tags
}

# ── KMS signing key ──────────────────────────────────────────────────────────
module "kms_signing" {
  source = "../../modules/kms-signing"

  key_alias               = "alias/sbom-supply-chain-signing-${local.env}"
  ci_role_arn             = module.github_oidc.ci_role_arn
  deletion_window_in_days = 30
  tags                    = local.common_tags
}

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
      sid       = "AllowSecretsRead"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = ["arn:aws:secretsmanager:${var.aws_region}:*:secret:dependency-track/*"]
    }
  ]
}

# ── Dependency-Track ─────────────────────────────────────────────────────────
module "dependency_track" {
  source = "../../modules/dependency-track"

  namespace              = "dependency-track"
  irsa_role_arn          = module.irsa_dependency_track.role_arn
  postgresql_password    = var.postgresql_password
  api_memory_limit       = "8192Mi"
  frontend_replica_count = 2
  tags                   = local.common_tags
}

# ── Kyverno admission controller + ClusterPolicy ─────────────────────────────
module "kyverno" {
  source = "../../modules/kyverno"

  enforcement_mode       = var.enforcement_mode
  trusted_public_key_pem = module.kms_signing.public_key_pem
  replica_count          = 3
  tags                   = local.common_tags
}
