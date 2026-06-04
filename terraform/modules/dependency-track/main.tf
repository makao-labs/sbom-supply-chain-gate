locals {
  # Internal NLB annotation — creates an AWS-internal load balancer accessible only from within the VPC
  nlb_annotations = var.api_service_type == "LoadBalancer" ? {
    "service.beta.kubernetes.io/aws-load-balancer-type"   = "nlb"
    "service.beta.kubernetes.io/aws-load-balancer-scheme" = "internal"
  } : {}
}

resource "kubernetes_namespace" "dependency_track" {
  metadata {
    name   = var.namespace
    labels = var.tags
  }
}

# Service account annotated for IRSA (Req 11.5)
resource "kubernetes_service_account" "dependency_track" {
  metadata {
    name      = "dependency-track"
    namespace = kubernetes_namespace.dependency_track.metadata[0].name
    annotations = {
      "eks.amazonaws.com/role-arn" = var.irsa_role_arn
    }
  }
}

# Dependency-Track Helm release (API server + frontend + bundled PostgreSQL)
# Req 10.1, 11.2: installed into EKS via Helm; API server reachable by CI.
resource "helm_release" "dependency_track" {
  name       = "dependency-track"
  repository = "https://evryfs.github.io/helm-charts/"
  chart      = "dependency-track"
  version    = var.chart_version
  namespace  = kubernetes_namespace.dependency_track.metadata[0].name

  values = [
    yamlencode({
      apiServer = {
        resources = {
          requests = { memory = "2048Mi", cpu = "500m" }
          limits   = { memory = var.api_memory_limit }
        }
        serviceAccountName = kubernetes_service_account.dependency_track.metadata[0].name
        persistence = {
          storageClass = var.storage_class
        }
        # Expose the API server via an internal NLB when requested (Req 10.1: reachable by CI)
        service = {
          type        = var.api_service_type
          annotations = local.nlb_annotations
        }
      }
      frontend = {
        replicaCount = var.frontend_replica_count
        service = {
          type = "ClusterIP"  # frontend always cluster-internal; CI talks to the API, not the UI
        }
      }
      postgresql = {
        auth = {
          password = var.postgresql_password
        }
        primary = {
          persistence = {
            storageClass = var.storage_class
          }
        }
      }
    })
  ]

  depends_on = [kubernetes_service_account.dependency_track]
}
