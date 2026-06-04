variable "chart_version" {
  description = "Dependency-Track Helm chart version to install"
  type        = string
  default     = "1.6.2"
}

variable "namespace" {
  description = "Kubernetes namespace for Dependency-Track"
  type        = string
  default     = "dependency-track"
}

variable "irsa_role_arn" {
  description = "IRSA role ARN for the Dependency-Track service account"
  type        = string
}

variable "storage_class" {
  description = "Kubernetes StorageClass for PostgreSQL and Dependency-Track persistent volumes"
  type        = string
  default     = "gp3"
}

variable "api_memory_limit" {
  description = "Memory limit for the Dependency-Track API server container"
  type        = string
  default     = "4096Mi"
}

variable "frontend_replica_count" {
  description = "Number of Dependency-Track frontend replicas"
  type        = number
  default     = 1
}

variable "postgresql_password" {
  description = "Password for the Dependency-Track PostgreSQL database"
  type        = string
  sensitive   = true
}

variable "api_service_type" {
  description = <<-EOT
    Kubernetes Service type for the Dependency-Track API server.
    Use 'ClusterIP' (default) for cluster-internal access only.
    Use 'LoadBalancer' to create an internal AWS NLB reachable from CI running in the VPC.
  EOT
  type    = string
  default = "ClusterIP"

  validation {
    condition     = contains(["ClusterIP", "LoadBalancer"], var.api_service_type)
    error_message = "api_service_type must be 'ClusterIP' or 'LoadBalancer'."
  }
}

variable "tags" {
  description = "Tags (applied as Helm chart labels)"
  type        = map(string)
  default     = {}
}
