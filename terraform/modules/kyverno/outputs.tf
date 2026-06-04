output "namespace" {
  description = "Kubernetes namespace where Kyverno is installed"
  value       = kubernetes_namespace_v1.kyverno.metadata[0].name
}

output "release_name" {
  description = "Helm release name for Kyverno"
  value       = helm_release.kyverno.name
}

output "cluster_policy_name" {
  description = "Name of the verifyImages ClusterPolicy"
  value       = "require-signed-sbom"
}

output "enforcement_mode" {
  description = "Current validationFailureAction applied to the ClusterPolicy: Audit or Enforce"
  value       = local.validation_failure_action
}

output "policy_admin_cluster_role" {
  description = "ClusterRole name granting Platform_Team permission to manage the ClusterPolicy (Req 8.1, 8.2)"
  value       = kubernetes_cluster_role_v1.policy_admin.metadata[0].name
}

output "policy_admin_cluster_role_binding" {
  description = "ClusterRoleBinding name binding Platform_Team subjects to the policy-admin ClusterRole (empty string when no subjects configured)"
  value       = length(kubernetes_cluster_role_binding_v1.platform_team_policy_admin) > 0 ? kubernetes_cluster_role_binding_v1.platform_team_policy_admin[0].metadata[0].name : ""
}
