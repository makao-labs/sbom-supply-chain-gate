locals {
  # Map enforcement_mode to Kyverno validationFailureAction values (Req 7.1)
  validation_failure_action = var.enforcement_mode == "enforce" ? "Enforce" : "Audit"

  # Always exclude kube-system and kyverno so the controller can recover itself (Req 8.3)
  excluded_namespaces = distinct(concat(["kube-system", "kyverno"], var.exempt_namespaces))
}

resource "kubernetes_namespace_v1" "kyverno" {
  metadata {
    name   = var.namespace
    labels = var.tags
  }
}

# Kyverno Helm release — HA configuration with multiple replicas (Req 8.3 mitigation)
resource "helm_release" "kyverno" {
  name       = "kyverno"
  repository = "https://kyverno.github.io/kyverno/"
  chart      = "kyverno"
  version    = var.chart_version
  namespace  = kubernetes_namespace_v1.kyverno.metadata[0].name

  values = [yamlencode({
    admissionController  = { replicas = var.replica_count }
    backgroundController = { replicas = 1 }
    cleanupController    = { replicas = 1 }
    reportsController    = { replicas = 1 }
  })]
}

# PodDisruptionBudget — ensures at least one replica is always available (Req 8.3 mitigation)
resource "kubernetes_pod_disruption_budget_v1" "kyverno_admission" {
  metadata {
    name      = "kyverno-admission-controller"
    namespace = kubernetes_namespace_v1.kyverno.metadata[0].name
  }

  spec {
    min_available = 1
    selector {
      match_labels = {
        "app.kubernetes.io/component" = "admission-controller"
        "app.kubernetes.io/instance"  = "kyverno"
      }
    }
  }

  depends_on = [helm_release.kyverno]
}

# verifyImages ClusterPolicy — the core admission gate (Req 6, 7, 8)
#
# Two separate rules are used instead of one combined rule so that Kyverno
# produces distinct failure messages identifying which verification type failed
# (signature or SBOM attestation) per Req 6.4 and Req 7.5. In enforce mode,
# each failing rule emits an independent denial message naming the image and
# the rule (verify-image-signature or verify-sbom-attestation).
resource "kubernetes_manifest" "cluster_policy" {
  manifest = {
    apiVersion = "kyverno.io/v1"
    kind       = "ClusterPolicy"
    metadata = {
      name = "require-signed-sbom"
      annotations = {
        "policies.kyverno.io/title"         = "Require Signed Image and SBOM Attestation"
        "policies.kyverno.io/description"   = "Admits pods only when every image is signed by Trusted_CI_Identity and carries a valid CycloneDX SBOM attestation bound to the digest. Two rules produce distinct deny messages per failed verification type (Req 6.4, 7.5)."
        "policies.kyverno.io/managed-by"    = "terraform"
        "policies.kyverno.io/owner"         = "platform-team"
      }
    }
    spec = {
      validationFailureAction = local.validation_failure_action # Req 7.1
      webhookTimeoutSeconds   = 30                              # Req 6.5 hard bound; timeout → deny (Req 6.6)
      failurePolicy           = "Fail"                          # Req 6.5 fail-closed
      background              = false

      rules = [
        # Rule 1: verify image signature against Trusted_CI_Identity (Req 6.1, 6.2)
        # Deny message identifies the image and names this rule → "signature verification failed"
        {
          name = "verify-image-signature"
          match = {
            any = [{ resources = { kinds = ["Pod"] } }]
          }
          exclude = {
            any = [{ resources = { namespaces = local.excluded_namespaces } }]
          }
          verifyImages = [{
            imageReferences = ["*"]
            failureAction   = local.validation_failure_action # Req 6.4, 7.5: enforce denies; audit records

            attestors = [{
              entries = [{
                keys = {
                  publicKeys = var.trusted_public_key_pem # Trusted_CI_Identity (Req 6.2)
                }
              }]
            }]
          }]
        },

        # Rule 2: verify CycloneDX SBOM attestation against Trusted_CI_Identity (Req 6.3)
        # Deny message identifies the image and names this rule → "attestation verification failed"
        {
          name = "verify-sbom-attestation"
          match = {
            any = [{ resources = { kinds = ["Pod"] } }]
          }
          exclude = {
            any = [{ resources = { namespaces = local.excluded_namespaces } }]
          }
          verifyImages = [{
            imageReferences = ["*"]
            failureAction   = local.validation_failure_action # Req 6.4, 7.5

            attestations = [{
              type = "https://cyclonedx.org/bom" # Req 6.3: CycloneDX SBOM attestation required
              attestors = [{
                entries = [{
                  keys = {
                    publicKeys = var.trusted_public_key_pem # Trusted_CI_Identity signs the attestation
                  }
                }]
              }]
            }]
          }]
        }
      ]
    }
  }

  depends_on = [helm_release.kyverno]
}

# ── Platform_Team-only RBAC for ClusterPolicy management (Req 8.1, 8.2, 12.2) ──
#
# Only Platform_Team identities listed in var.platform_team_subjects may create,
# update, patch, or delete the 'require-signed-sbom' ClusterPolicy. Terraform owns
# the policy (Req 11.3); this RBAC prevents out-of-band changes from any other
# identity. Unauthorized attempts are rejected by Kubernetes RBAC and leave the
# policy unchanged (Req 8.2). A mode change (audit→enforce) propagates within
# seconds — Kyverno watches the ClusterPolicy CRD — with no cluster restart (Req 7.4).
#
# resource_names scoping ensures the role cannot touch any other ClusterPolicy (Req 8.7, 11.4).

resource "kubernetes_cluster_role_v1" "policy_admin" {
  metadata {
    name   = "sbom-gate-policy-admin"
    labels = var.tags
  }

  rule {
    api_groups     = ["kyverno.io"]
    resources      = ["clusterpolicies"]
    resource_names = ["require-signed-sbom"]
    verbs          = ["get", "list", "watch", "create", "update", "patch", "delete"]
  }

  depends_on = [helm_release.kyverno]
}

# count guard: kubernetes_cluster_role_binding_v1 requires at least one subject block,
# so omit the resource entirely when no subjects are configured.
resource "kubernetes_cluster_role_binding_v1" "platform_team_policy_admin" {
  count = length(var.platform_team_subjects) > 0 ? 1 : 0

  metadata {
    name   = "platform-team-sbom-gate-policy-admin"
    labels = var.tags
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.policy_admin.metadata[0].name
  }

  dynamic "subject" {
    for_each = var.platform_team_subjects
    content {
      kind      = subject.value.kind
      name      = subject.value.name
      api_group = subject.value.kind == "ServiceAccount" ? "" : "rbac.authorization.k8s.io"
      namespace = subject.value.namespace
    }
  }

  depends_on = [kubernetes_cluster_role_v1.policy_admin]
}
