variable "chart_version" {
  description = "Kyverno Helm chart version to install"
  type        = string
  default     = "3.2.6"
}

variable "namespace" {
  description = "Kubernetes namespace for Kyverno"
  type        = string
  default     = "kyverno"
}

variable "replica_count" {
  description = "Number of Kyverno admission controller replicas (minimum 2 for HA)"
  type        = number
  default     = 2

  validation {
    condition     = var.replica_count >= 2
    error_message = "replica_count must be at least 2 for high-availability (Req 8.3 mitigation)."
  }
}

variable "enforcement_mode" {
  description = "Admission policy operating state: audit or enforce (Req 7)"
  type        = string
  default     = "audit"

  validation {
    condition     = contains(["audit", "enforce"], var.enforcement_mode)
    error_message = "enforcement_mode must be either 'audit' or 'enforce'."
  }
}

variable "trusted_public_key_pem" {
  description = "KMS public key PEM for the Trusted_CI_Identity used in verifyImages (Req 6.2, 6.3)"
  type        = string
  sensitive   = true
}

variable "exempt_namespaces" {
  description = "Platform_Team-designated namespaces exempt from admission policy (kube-system and kyverno are always excluded)"
  type        = list(string)
  default     = []
}

variable "platform_team_subjects" {
  description = <<-EOT
    Kubernetes RBAC subjects (User, Group, or ServiceAccount) authorized to
    create, update, patch, or delete the 'require-signed-sbom' ClusterPolicy.
    Req 8.1, 8.2: only Platform_Team identities may manage the policy.
    Service_Team identities must NOT be included here.
  EOT
  type = list(object({
    kind      = string
    name      = string
    namespace = optional(string, "")
  }))
  default = []

  validation {
    condition = alltrue([
      for s in var.platform_team_subjects :
        contains(["User", "Group", "ServiceAccount"], s.kind)
    ])
    error_message = "Each subject kind must be 'User', 'Group', or 'ServiceAccount'."
  }

  validation {
    condition = alltrue([
      for s in var.platform_team_subjects :
        s.kind != "ServiceAccount" || s.namespace != ""
    ])
    error_message = "ServiceAccount subjects require a non-empty namespace."
  }
}

variable "tags" {
  description = "Tags (applied as Helm chart labels)"
  type        = map(string)
  default     = {}
}
