data "aws_caller_identity" "current" {}

# Asymmetric SIGN_VERIFY key — Origin prevents private key export (Req 4.1)
resource "aws_kms_key" "signing" {
  description              = "SBOM supply-chain signing key (asymmetric ECC_NIST_P256)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  deletion_window_in_days  = var.deletion_window_in_days
  enable_key_rotation      = false # rotation not supported for asymmetric keys

  # Key policy: only the CI federated role may Sign/GetPublicKey (Req 4.2)
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowKeyAdminByAccountRoot"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCISigningOnly"
        Effect = "Allow"
        Principal = {
          AWS = var.ci_role_arn
        }
        Action = [
          "kms:Sign",
          "kms:GetPublicKey",
          "kms:DescribeKey",
        ]
        Resource = "*"
      },
      {
        # Explicitly deny private key export for all principals (Req 4.1, 4.5)
        Sid    = "DenyKeyExport"
        Effect = "Deny"
        Principal = { AWS = "*" }
        Action = [
          "kms:GetParametersForImport",
          "kms:ImportKeyMaterial",
          "kms:ExportKey",
        ]
        Resource = "*"
      }
    ]
  })

  tags = var.tags
}

resource "aws_kms_alias" "signing" {
  name          = var.key_alias
  target_key_id = aws_kms_key.signing.key_id
}

# Retrieve the public key so Kyverno can verify signatures without key material (Req 4.1)
data "aws_kms_public_key" "signing" {
  key_id = aws_kms_key.signing.key_id
}
