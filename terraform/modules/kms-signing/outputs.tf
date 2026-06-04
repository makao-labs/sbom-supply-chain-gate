output "key_arn" {
  description = "ARN of the KMS signing key"
  value       = aws_kms_key.signing.arn
}

output "key_id" {
  description = "ID of the KMS signing key"
  value       = aws_kms_key.signing.key_id
}

output "key_alias" {
  description = "Alias of the KMS signing key (for use with cosign awskms:/// reference)"
  value       = aws_kms_alias.signing.name
}

output "public_key_pem" {
  description = "PEM-encoded public key for Kyverno verifyImages (Trusted_CI_Identity)"
  value       = data.aws_kms_public_key.signing.public_key_pem
  sensitive   = true
}
