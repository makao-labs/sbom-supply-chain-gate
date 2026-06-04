cluster_name      = "sbom-gate-dev"
github_org        = "makao-labs"
github_repo       = "sbom-supply-chain-gate"
github_branch     = "main"
ecr_service_repos = []
enforcement_mode  = "audit"

# postgresql_password — pass via environment variable to avoid committing secrets:
#   export TF_VAR_postgresql_password="<your-password>"
# or use AWS Secrets Manager / SSM Parameter Store to retrieve it in CI.

# cloudtrail_trail_arn — leave empty to skip CloudTrail precondition check in dev.
cloudtrail_trail_arn = ""
