# enforcement_mode.tftest.hcl — Validates enforce-mode decision behavior (Task 11.3)
#
# Requirements verified:
#   6.4 — enforce mode: deny + message identifying each failed image and verification type
#   7.1 — enforcement_mode variable drives validationFailureAction
#   7.2 — audit mode: record violation, admit pod
#   7.5 — enforce mode: deny with error identifying failed verification types
#   8.3 — replica_count >= 2 for HA

mock_provider "kubernetes" {}
mock_provider "helm" {}

variables {
  trusted_public_key_pem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest==\n-----END PUBLIC KEY-----"
}

# ── Audit mode (default) ──────────────────────────────────────────────────────

run "audit_mode_is_default" {
  command = plan

  assert {
    condition     = local.validation_failure_action == "Audit"
    error_message = "Default enforcement_mode must produce 'Audit' validationFailureAction (Req 7.2)."
  }

  assert {
    condition     = output.enforcement_mode == "Audit"
    error_message = "enforcement_mode output must expose the resolved validationFailureAction."
  }
}

run "audit_mode_explicit" {
  command = plan
  variables {
    enforcement_mode = "audit"
  }

  assert {
    condition     = local.validation_failure_action == "Audit"
    error_message = "enforcement_mode='audit' must resolve to 'Audit' for validationFailureAction (Req 7.2)."
  }
}

# ── Enforce mode ──────────────────────────────────────────────────────────────

run "enforce_mode_sets_enforce_action" {
  command = plan
  variables {
    enforcement_mode = "enforce"
  }

  assert {
    condition     = local.validation_failure_action == "Enforce"
    error_message = "enforcement_mode='enforce' must resolve to 'Enforce' for validationFailureAction (Req 6.4, 7.5)."
  }

  assert {
    condition     = output.enforcement_mode == "Enforce"
    error_message = "enforcement_mode output must reflect Enforce when enforcement_mode='enforce'."
  }
}

# ── Two-rule structure for distinct error messages (Req 6.4, 7.5) ─────────────

run "cluster_policy_has_two_rules" {
  command = plan
  variables {
    enforcement_mode = "enforce"
  }

  assert {
    condition     = length(kubernetes_manifest.cluster_policy.manifest.spec.rules) == 2
    error_message = "ClusterPolicy must have exactly two rules (verify-image-signature and verify-sbom-attestation) so each failure type produces a distinct deny message (Req 6.4, 7.5)."
  }

  assert {
    condition     = kubernetes_manifest.cluster_policy.manifest.spec.rules[0].name == "verify-image-signature"
    error_message = "First rule must be named 'verify-image-signature' to identify signature failures in deny messages."
  }

  assert {
    condition     = kubernetes_manifest.cluster_policy.manifest.spec.rules[1].name == "verify-sbom-attestation"
    error_message = "Second rule must be named 'verify-sbom-attestation' to identify attestation failures in deny messages."
  }
}

run "cluster_policy_fail_closed" {
  command = plan

  assert {
    condition     = kubernetes_manifest.cluster_policy.manifest.spec.failurePolicy == "Fail"
    error_message = "failurePolicy must be 'Fail' — webhook timeout or error must deny, never admit (Req 6.5, 6.6)."
  }

  assert {
    condition     = kubernetes_manifest.cluster_policy.manifest.spec.webhookTimeoutSeconds == 30
    error_message = "webhookTimeoutSeconds must be 30 — verification timeout triggers fail-closed denial (Req 6.5, 6.6)."
  }

  assert {
    condition     = kubernetes_manifest.cluster_policy.manifest.spec.background == false
    error_message = "background must be false — policy must not run against existing resources outside of admission."
  }
}

# ── Invalid enforcement_mode is rejected at plan time ─────────────────────────

run "invalid_enforcement_mode_rejected" {
  command = plan
  variables {
    enforcement_mode = "permissive"
  }
  expect_failures = [var.enforcement_mode]
}

# ── HA: replica_count validation ──────────────────────────────────────────────

run "replica_count_below_2_rejected" {
  command = plan
  variables {
    replica_count = 1
  }
  expect_failures = [var.replica_count]
}

# ── Task 12.2: Platform_Team-only RBAC ────────────────────────────────────────

run "rbac_cluster_role_scoped_to_policy_name" {
  command = plan

  assert {
    condition     = toset(kubernetes_cluster_role_v1.policy_admin.rule[0].resource_names) == toset(["require-signed-sbom"])
    error_message = "ClusterRole must be scoped to 'require-signed-sbom' resource name only — prevents modification of any other ClusterPolicy (Req 8.7, 11.4)."
  }

  assert {
    condition     = contains(kubernetes_cluster_role_v1.policy_admin.rule[0].api_groups, "kyverno.io")
    error_message = "ClusterRole must target the 'kyverno.io' API group."
  }

  assert {
    condition     = contains(kubernetes_cluster_role_v1.policy_admin.rule[0].resources, "clusterpolicies")
    error_message = "ClusterRole must grant access to 'clusterpolicies' resources."
  }
}

run "rbac_cluster_role_output_matches_resource" {
  command = plan

  assert {
    condition     = output.policy_admin_cluster_role == "sbom-gate-policy-admin"
    error_message = "policy_admin_cluster_role output must match the ClusterRole name."
  }
}

run "invalid_subject_kind_rejected" {
  command = plan
  variables {
    platform_team_subjects = [{
      kind = "Robot"
      name = "builder"
    }]
  }
  expect_failures = [var.platform_team_subjects]
}

run "service_account_without_namespace_rejected" {
  command = plan
  variables {
    platform_team_subjects = [{
      kind = "ServiceAccount"
      name = "platform-deployer"
    }]
  }
  expect_failures = [var.platform_team_subjects]
}

run "valid_platform_team_subjects_accepted" {
  command = plan
  variables {
    platform_team_subjects = [
      { kind = "Group",          name = "platform-team" },
      { kind = "ServiceAccount", name = "tf-deployer", namespace = "platform" },
    ]
  }

  assert {
    condition     = length(kubernetes_cluster_role_binding_v1.platform_team_policy_admin[0].subject) == 2
    error_message = "ClusterRoleBinding must have one subject entry per platform_team_subjects element."
  }
}
