# Deployment Guide

## Prerequisites (manual, before any Terraform)

- An AWS VPC with subnets — the EKS module takes `vpc_id` and `subnet_ids` as inputs; it does not create the network
- An S3 bucket + DynamoDB table for Terraform remote state (referenced in the `backend "s3"` blocks in each env)
- A GitHub org/repo where service teams will call the Golden CI Template
- AWS credentials with enough permission to bootstrap IAM and EKS

---

## Stack

| Layer | Technology | Provisioned by |
|---|---|---|
| Network | VPC, subnets (pre-existing) | You / separate IaC |
| Compute | EKS cluster + managed node group | Terraform `eks` module |
| Registry | Amazon ECR (one repo per service) | Terraform `ecr` module |
| Signing key | AWS KMS asymmetric SIGN_VERIFY key | Terraform `kms-signing` module |
| CI identity | GitHub OIDC federated IAM role | Terraform `github-oidc` module |
| IRSA roles | Least-privilege IAM roles per workload | Terraform `irsa` module |
| Admission control | Kyverno (Helm) + `verifyImages` ClusterPolicy | Terraform `kyverno` module |
| SBOM monitoring | OWASP Dependency-Track (Helm) + PostgreSQL | Terraform `dependency-track` module |
| CI pipeline | GitHub Actions reusable workflow | Service teams reference `supply-chain-gate.yml` |

---

## Deployment Sequence

### Step 1 — Bootstrap state backend (once, manual)

Create the S3 bucket and DynamoDB table for Terraform remote state, then update the `backend "s3"` blocks in `terraform/envs/*/versions.tf` with the real bucket name and table name.

### Step 2 — `terraform init && terraform apply` (one env at a time)

Terraform resolves the internal dependency order automatically. The logical order is:

```
EKS cluster
  └─► OIDC provider (for IRSA)
  └─► GitHub OIDC federation
        └─► KMS signing key        (key policy references the CI role ARN)
              └─► KMS signing permission attached to the CI role
  └─► IRSA role: Dependency-Track
        └─► Dependency-Track Helm release
  └─► Kyverno Helm release
        └─► verifyImages ClusterPolicy  (enforcement_mode=audit by default)
        └─► RBAC ClusterRole + ClusterRoleBinding (Platform_Team only)

ECR repositories  (no cluster dependency — provisioned in parallel)
```

Run one env at a time:

```bash
cd terraform/envs/dev
terraform init
terraform apply -var-file=dev.tfvars
```

Repeat for `staging` and `prod`.

### Step 3 — Extract outputs for service teams

```bash
terraform output kms_public_key_pem    # already wired into the Kyverno ClusterPolicy
terraform output ci_role_arn           # service teams pass as aws_role_arn
terraform output ecr_repository_arns   # service teams pass as ecr_repository
terraform output kms_key_arn           # service teams pass as kms_key_arn
```

### Step 4 — Service teams wire the Golden CI Template

In each service repo's workflow file:

```yaml
jobs:
  gate:
    uses: <platform-repo>/.github/workflows/supply-chain-gate.yml@v1
    with:
      image_name:     my-service
      ecr_repository: <ecr_repository from step 3>
      aws_role_arn:   <ci_role_arn from step 3>
      kms_key_arn:    <kms_key_arn from step 3>
```

### Step 5 — Audit-mode soak

Run CI for all services. Unsigned or unattested images are admitted but generate PolicyReport violations in the cluster. Review violations until all services are clean — every image must pass both `verify-image-signature` and `verify-sbom-attestation`.

```bash
kubectl get policyreport -A
```

### Step 6 — Flip to enforce mode

Once audit-mode violations are remediated for all services:

```bash
terraform apply -var enforcement_mode=enforce
```

Kyverno picks up the ClusterPolicy change within seconds — no cluster restart required. From this point, unsigned or unattested pods are denied at admission.

---

## Environment progression

Run the same sequence three times:

```
terraform/envs/dev  →  terraform/envs/staging  →  terraform/envs/prod
```

Each environment has its own KMS key, ECR repositories, IRSA roles, and Terraform state file. The Golden CI Template (`supply-chain-gate.yml`) is shared and referenced by version tag from the platform repo.

---

## Rollback

| What to roll back | How |
|---|---|
| Enforce → Audit | `terraform apply -var enforcement_mode=audit` |
| Kyverno version | Change `chart_version` in the `kyverno` module call and re-apply |
| ClusterPolicy change | `git revert` the Terraform change and re-apply; Kyverno syncs within seconds |
| Entire platform | `terraform destroy` per env (ECR images and KMS key material are retained by default) |
