variable "key_alias" {
  description = "KMS key alias (e.g. alias/sbom-supply-chain-signing)"
  type        = string
}

variable "ci_role_arn" {
  description = "ARN of the CI federated IAM role granted kms:Sign and kms:GetPublicKey"
  type        = string
}

variable "deletion_window_in_days" {
  description = "Key deletion window in days (7–30)"
  type        = number
  default     = 30

  validation {
    condition     = var.deletion_window_in_days >= 7 && var.deletion_window_in_days <= 30
    error_message = "deletion_window_in_days must be between 7 and 30."
  }
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default     = {}
}
