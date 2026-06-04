variable "role_name" {
  description = "Name for the IRSA IAM role"
  type        = string
}

variable "namespace" {
  description = "Kubernetes namespace of the service account"
  type        = string
}

variable "service_account_name" {
  description = "Kubernetes service account name that will assume this role"
  type        = string
}

variable "oidc_provider_arn" {
  description = "ARN of the EKS cluster OIDC provider"
  type        = string
}

variable "oidc_provider_url" {
  description = "URL of the EKS cluster OIDC provider (without https://)"
  type        = string
}

variable "policy_statements" {
  description = <<-EOT
    Explicit IAM policy statements for this role. Each statement must specify
    exact actions and resources — wildcards in actions or resources are rejected
    (Req 11.5, 11.6). The factory fails the plan if any statement contains '*'.
  EOT
  type = list(object({
    sid       = string
    actions   = list(string)
    resources = list(string)
    effect    = optional(string, "Allow")
  }))

  validation {
    condition = alltrue([
      for stmt in var.policy_statements : alltrue([
        for action in stmt.actions : !strcontains(action, "*")
      ])
    ])
    error_message = "Wildcard actions are not permitted in IRSA policy statements (Req 11.6). Specify exact actions."
  }

  validation {
    condition = alltrue([
      for stmt in var.policy_statements : alltrue([
        for resource in stmt.resources : !strcontains(resource, "*")
      ])
    ])
    error_message = "Wildcard resources are not permitted in IRSA policy statements (Req 11.6). Specify exact resource ARNs."
  }
}

variable "tags" {
  description = "Tags to apply to the IAM role"
  type        = map(string)
  default     = {}
}
