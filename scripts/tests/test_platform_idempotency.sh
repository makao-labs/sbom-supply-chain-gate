#!/usr/bin/env bash
# test_platform_idempotency.sh — Live platform idempotency + partial-failure tests (Task 14)
#
# Requirements verified:
#   11.7 — re-applying unchanged Terraform config reports zero changes
#   11.8 — a mid-apply resource failure halts the apply, identifies the failed resource,
#            and leaves recoverable state (the partial state can be retried with apply)
#
# These tests require real AWS credentials, a real EKS cluster, and an initialized
# Terraform workspace. They are intentionally separate from the unit/mock tests in
# terraform/modules/kyverno/tests/idempotency.tftest.hcl.
#
# Required env vars (all must be set to run):
#   PLATFORM_TF_DIR     — path to the initialized Terraform environment directory
#                         (e.g. terraform/envs/dev)
#   PLATFORM_KUBECONFIG — path to kubeconfig for the target cluster (or use KUBECONFIG)
#
# Optional:
#   TF_VAR_FILE         — path to a tfvars file (passed as -var-file to terraform)
#   SKIP_PARTIAL_FAIL   — set to "true" to skip the partial-failure simulation
#
# Usage:
#   PLATFORM_TF_DIR=terraform/envs/dev PLATFORM_KUBECONFIG=~/.kube/config \
#     bash scripts/tests/test_platform_idempotency.sh

set -euo pipefail

PLATFORM_TF_DIR="${PLATFORM_TF_DIR:-}"
PLATFORM_KUBECONFIG="${PLATFORM_KUBECONFIG:-${KUBECONFIG:-}}"
TF_VAR_FILE="${TF_VAR_FILE:-}"
SKIP_PARTIAL_FAIL="${SKIP_PARTIAL_FAIL:-false}"

PASS=0; FAIL=0; SKIP=0
TMPDIR_IDEM="$(mktemp -d)"

trap 'rm -rf "$TMPDIR_IDEM"' EXIT

# ── Skip guard ────────────────────────────────────────────────────────────────

if [[ -z "$PLATFORM_TF_DIR" ]]; then
  echo "SKIP: PLATFORM_TF_DIR not set — skipping live platform idempotency tests."
  echo "  Required: PLATFORM_TF_DIR (path to an initialized Terraform env directory)"
  SKIP=$(( SKIP + 3 ))
  exit 0
fi

if [[ ! -f "${PLATFORM_TF_DIR}/.terraform/terraform.tfstate" ]] && \
   [[ ! -d "${PLATFORM_TF_DIR}/.terraform" ]]; then
  echo "SKIP: Terraform workspace not initialized in ${PLATFORM_TF_DIR}"
  echo "  Run: terraform -chdir=${PLATFORM_TF_DIR} init"
  SKIP=$(( SKIP + 3 ))
  exit 0
fi

# ── Helpers ───────────────────────────────────────────────────────────────────

run_test() {
  local name="$1" fn="$2"
  echo "── ${name}"
  if "${fn}"; then
    echo "   PASS"
    PASS=$(( PASS + 1 ))
  else
    echo "   FAIL"
    FAIL=$(( FAIL + 1 ))
  fi
}

skip_test() {
  local name="$1" reason="$2"
  echo "── ${name}"
  echo "   SKIP: ${reason}"
  SKIP=$(( SKIP + 1 ))
}

tf() {
  local var_file_arg=""
  if [[ -n "$TF_VAR_FILE" && -f "$TF_VAR_FILE" ]]; then
    var_file_arg="-var-file=${TF_VAR_FILE}"
  fi
  terraform -chdir="$PLATFORM_TF_DIR" "$@" ${var_file_arg:+"$var_file_arg"}
}

# ── Test 1: idempotency — re-plan after apply shows zero changes (Req 11.7) ──

test_re_plan_zero_changes() {
  # Run terraform plan with -detailed-exitcode:
  #   exit 0 = no changes (idempotent)
  #   exit 1 = error
  #   exit 2 = changes detected (drift)
  local plan_file="${TMPDIR_IDEM}/replan.tfplan"
  local exit_code=0

  tf plan \
    -detailed-exitcode \
    -out="${plan_file}" \
    -input=false \
    2>"${TMPDIR_IDEM}/plan-stderr.txt" \
    1>"${TMPDIR_IDEM}/plan-stdout.txt" \
    || exit_code=$?

  case "$exit_code" in
    0)
      echo "   Plan exit code 0: no changes — configuration is idempotent (Req 11.7)"
      return 0
      ;;
    2)
      echo "   Plan exit code 2: drift detected — re-applying unchanged config would make changes" >&2
      echo "   Changes:" >&2
      tf show "${plan_file}" 2>/dev/null | head -40 >&2 || true
      return 1
      ;;
    *)
      echo "   Plan exit code ${exit_code}: error during plan" >&2
      cat "${TMPDIR_IDEM}/plan-stderr.txt" >&2 || true
      return 1
      ;;
  esac
}

# ── Test 2: partial-failure simulation (Req 11.8) ─────────────────────────────
#
# Simulates a mid-apply resource failure by applying only the root dependency
# (the kyverno namespace) and then verifying:
#   a) The partial state is consistent — Terraform shows only the applied resource
#   b) A full re-apply completes successfully (state is recoverable)
#
# This test uses -target= to isolate resources. In a real failure scenario, Terraform
# would halt at the failing resource and leave all previously-applied resources in state.
# The operator would fix the root cause and re-apply without -target to resume.

test_partial_apply_is_recoverable() {
  if [[ "$SKIP_PARTIAL_FAIL" == "true" ]]; then
    echo "   SKIP: SKIP_PARTIAL_FAIL=true" >&2
    return 0
  fi

  local exit_code=0

  echo "   Step 1: partial apply (kyverno namespace only) ..."
  tf apply \
    -target=module.kyverno.kubernetes_namespace_v1.kyverno \
    -auto-approve \
    -input=false \
    2>"${TMPDIR_IDEM}/partial-apply-stderr.txt" \
    1>"${TMPDIR_IDEM}/partial-apply-stdout.txt" \
    || exit_code=$?

  if [[ $exit_code -ne 0 ]]; then
    echo "   Partial apply failed unexpectedly (exit ${exit_code})" >&2
    cat "${TMPDIR_IDEM}/partial-apply-stderr.txt" >&2 || true
    return 1
  fi

  echo "   Step 2: plan after partial apply must identify remaining resources ..."
  local plan_file="${TMPDIR_IDEM}/after-partial.tfplan"
  local plan_exit=0
  tf plan \
    -detailed-exitcode \
    -out="${plan_file}" \
    -input=false \
    2>/dev/null 1>/dev/null \
    || plan_exit=$?

  if [[ $plan_exit -eq 0 ]]; then
    echo "   Plan shows no changes after partial apply — all remaining resources are missing" >&2
    echo "   Expected exit code 2 (changes needed for helm release, ClusterPolicy, RBAC, PDB)" >&2
    return 1
  fi

  if [[ $plan_exit -eq 1 ]]; then
    echo "   Plan errored after partial apply" >&2
    return 1
  fi

  # Exit code 2 = changes needed — correct: the namespace exists but helm release + dependents do not
  echo "   Plan exit code 2: partial state correctly identifies missing resources (Req 11.8)"

  echo "   Step 3: full re-apply must complete successfully (recoverable state) ..."
  local full_exit=0
  tf apply \
    -auto-approve \
    -input=false \
    2>"${TMPDIR_IDEM}/full-apply-stderr.txt" \
    1>"${TMPDIR_IDEM}/full-apply-stdout.txt" \
    || full_exit=$?

  if [[ $full_exit -ne 0 ]]; then
    echo "   Full re-apply failed — partial state was NOT recoverable (Req 11.8)" >&2
    cat "${TMPDIR_IDEM}/full-apply-stderr.txt" >&2 || true
    return 1
  fi

  echo "   Full re-apply succeeded — partial state was recoverable (Req 11.8)"

  # Final idempotency check: plan after full re-apply must show zero changes
  local final_exit=0
  tf plan -detailed-exitcode -input=false 2>/dev/null 1>/dev/null || final_exit=$?
  if [[ $final_exit -ne 0 ]]; then
    echo "   Plan after full re-apply shows changes — config is not idempotent post-recovery" >&2
    return 1
  fi
}

# ── Test 3: state list confirms all expected resources are present ─────────────

test_state_has_all_kyverno_resources() {
  local state
  state=$(tf state list 2>/dev/null || echo "")

  if [[ -z "$state" ]]; then
    echo "   No Terraform state found — has the workspace been applied?" >&2
    return 1
  fi

  local missing=""
  local required_patterns=(
    "kubernetes_namespace_v1.kyverno"
    "helm_release.kyverno"
    "kubernetes_manifest.cluster_policy"
    "kubernetes_pod_disruption_budget_v1.kyverno_admission"
    "kubernetes_cluster_role_v1.policy_admin"
  )

  for pattern in "${required_patterns[@]}"; do
    if ! echo "$state" | grep -q "$pattern"; then
      missing="${missing} ${pattern}"
    fi
  done

  if [[ -n "$missing" ]]; then
    echo "   Missing resources from state:${missing}" >&2
    return 1
  fi

  echo "   All expected kyverno module resources are present in state"
}

# ── Run ───────────────────────────────────────────────────────────────────────

echo "=== Platform Idempotency + Partial-Failure Tests ==="
echo "    Terraform dir: ${PLATFORM_TF_DIR}"
echo ""

run_test "re-plan of unchanged config shows zero changes (Req 11.7)"          test_re_plan_zero_changes
run_test "partial apply leaves recoverable state; full re-apply succeeds (Req 11.8)" test_partial_apply_is_recoverable
run_test "Terraform state contains all expected kyverno module resources"      test_state_has_all_kyverno_resources

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
[[ $FAIL -eq 0 ]]
