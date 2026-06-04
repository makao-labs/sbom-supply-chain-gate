output "namespace" {
  description = "Kubernetes namespace where Dependency-Track is installed"
  value       = kubernetes_namespace.dependency_track.metadata[0].name
}

output "service_account_name" {
  description = "Kubernetes service account name used by Dependency-Track (for IRSA)"
  value       = kubernetes_service_account.dependency_track.metadata[0].name
}

output "release_name" {
  description = "Helm release name for Dependency-Track"
  value       = helm_release.dependency_track.name
}

output "api_service_type" {
  description = "Service type of the Dependency-Track API server"
  value       = var.api_service_type
}

output "api_endpoint_note" {
  description = "How CI reaches the Dependency-Track API (depends on api_service_type)"
  value = (
    var.api_service_type == "LoadBalancer"
    ? "Internal NLB provisioned — query the Kubernetes Service for the hostname after apply"
    : "ClusterIP only — CI must run inside the cluster or VPN to reach the API"
  )
}
