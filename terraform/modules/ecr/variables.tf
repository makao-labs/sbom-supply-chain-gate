variable "repository_names" {
  description = "List of ECR repository names (one per service)"
  type        = list(string)
}

variable "image_tag_mutability" {
  description = "Tag mutability for repositories — must be IMMUTABLE (Req 5)"
  type        = string
  default     = "IMMUTABLE"

  validation {
    condition     = var.image_tag_mutability == "IMMUTABLE"
    error_message = "image_tag_mutability must be IMMUTABLE to ensure signatures are digest-bound."
  }
}

variable "lifecycle_untagged_days" {
  description = "Days after which untagged images are expired (removes orphaned referrers)"
  type        = number
  default     = 14
}

variable "scan_on_push" {
  description = "Enable ECR basic scan on push (not the primary gate — Grype is)"
  type        = bool
  default     = false
}

variable "force_delete" {
  description = "Allow deleting non-empty repositories (use false in prod)"
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default     = {}
}
