#!/usr/bin/env bash
# bootstrap-state.sh — Create the S3 bucket and DynamoDB table for Terraform remote state.
# Run once before the first "terraform init". Safe to re-run (idempotent).
#
# Usage:
#   bash scripts/bootstrap-state.sh
set -euo pipefail

ACCOUNT_ID="207785581113"
REGION="us-east-1"
BUCKET="sbom-supply-chain-gate-tfstate-${ACCOUNT_ID}"
TABLE="sbom-supply-chain-gate-tflock"

echo "=== Terraform State Bootstrap ==="
echo "  Bucket : ${BUCKET}"
echo "  Table  : ${TABLE}"
echo "  Region : ${REGION}"
echo ""

# ── S3 bucket ─────────────────────────────────────────────────────────────────

if aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  echo "S3 bucket already exists — skipping creation."
else
  echo "Creating S3 bucket..."
  # us-east-1 must NOT pass --create-bucket-configuration (AWS quirk)
  aws s3api create-bucket \
    --bucket "$BUCKET" \
    --region "$REGION"

  echo "Enabling versioning..."
  aws s3api put-bucket-versioning \
    --bucket "$BUCKET" \
    --versioning-configuration Status=Enabled

  echo "Enabling server-side encryption (AES-256)..."
  aws s3api put-bucket-encryption \
    --bucket "$BUCKET" \
    --server-side-encryption-configuration '{
      "Rules": [{
        "ApplyServerSideEncryptionByDefault": {
          "SSEAlgorithm": "AES256"
        }
      }]
    }'

  echo "Blocking all public access..."
  aws s3api put-public-access-block \
    --bucket "$BUCKET" \
    --public-access-block-configuration \
      "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

  echo "S3 bucket created: s3://${BUCKET}"
fi

# ── DynamoDB table ────────────────────────────────────────────────────────────

if aws dynamodb describe-table --table-name "$TABLE" --region "$REGION" &>/dev/null; then
  echo "DynamoDB table already exists — skipping creation."
else
  echo "Creating DynamoDB lock table..."
  aws dynamodb create-table \
    --table-name "$TABLE" \
    --attribute-definitions AttributeName=LockID,AttributeType=S \
    --key-schema AttributeName=LockID,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST \
    --region "$REGION"

  echo "Waiting for table to become ACTIVE..."
  aws dynamodb wait table-exists --table-name "$TABLE" --region "$REGION"
  echo "DynamoDB table created: ${TABLE}"
fi

echo ""
echo "=== Bootstrap complete. Run next: ==="
echo "  cd terraform/envs/dev"
echo "  terraform init"
echo "  terraform plan -var-file=dev.tfvars"
