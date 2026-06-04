#!/usr/bin/env bash
# test_e2e_admission.sh — E2E + negative admission gate tests (Task 13)
#
# Requirements verified:
#   6.2 — non-trusted-key signature denied
#   6.3 — missing/tag-repointed SBOM attestation denied
#   6.4 — signed+attested image admitted in enforce mode
#   6.5 — fail-closed: webhook down denies admission (failurePolicy=Fail)
#   7.2 — audit mode: unsigned image admitted, PolicyReport violation recorded
#   8.3 — fail-closed is the safe default when webhook is unreachable
#   8.5 — Platform_Team-designated namespace exemption bypasses enforcement
#   8.6 — pod annotations cannot bypass enforcement
#
# Required env vars (all must be set to run live tests):
#   E2E_KUBE_CONTEXT    — kubectl context for the test cluster
#   E2E_ECR_REPO        — ECR repo URI (e.g. 123456789012.dkr.ecr.us-east-1.amazonaws.com/test)
#   E2E_KMS_KEY_ARN     — AWS KMS key ARN for signing (cosign awskms:///)
#   E2E_KMS_PUBKEY_FILE — path to the KMS public key PEM (for cosign verify)
#
# Optional:
#   E2E_AWS_REGION       — AWS region (default: us-east-1)
#   E2E_TEST_NAMESPACE   — non-exempt namespace for test pods (default: test-admission-gate)
#   E2E_EXEMPT_NAMESPACE — namespace already configured as exempt in the Kyverno policy (default: test-exempt)
#   E2E_ENFORCE_MODE     — set to "true" to run enforce-mode tests (cluster must already be in Enforce mode)
#
# Usage (audit-mode tests only):
#   E2E_KUBE_CONTEXT=... E2E_ECR_REPO=... E2E_KMS_KEY_ARN=... E2E_KMS_PUBKEY_FILE=... \
#     bash scripts/tests/test_e2e_admission.sh
#
# Usage (all tests including enforce-mode):
#   E2E_ENFORCE_MODE=true E2E_KUBE_CONTEXT=... ... bash scripts/tests/test_e2e_admission.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

E2E_KUBE_CONTEXT="${E2E_KUBE_CONTEXT:-}"
E2E_ECR_REPO="${E2E_ECR_REPO:-}"
E2E_KMS_KEY_ARN="${E2E_KMS_KEY_ARN:-}"
E2E_KMS_PUBKEY_FILE="${E2E_KMS_PUBKEY_FILE:-}"
E2E_AWS_REGION="${E2E_AWS_REGION:-us-east-1}"
E2E_TEST_NAMESPACE="${E2E_TEST_NAMESPACE:-test-admission-gate}"
E2E_EXEMPT_NAMESPACE="${E2E_EXEMPT_NAMESPACE:-test-exempt}"
E2E_ENFORCE_MODE="${E2E_ENFORCE_MODE:-false}"

PASS=0; FAIL=0; SKIP=0
TMPDIR_E2E="$(mktemp -d)"

cleanup_all() {
  if [[ -n "$E2E_KUBE_CONTEXT" ]]; then
    kubectl --context="$E2E_KUBE_CONTEXT" delete namespace "$E2E_TEST_NAMESPACE" \
      --ignore-not-found 2>/dev/null || true
  fi
  rm -rf "$TMPDIR_E2E"
}
trap 'cleanup_all' EXIT

# ── Skip guard ────────────────────────────────────────────────────────────────

if [[ -z "$E2E_KUBE_CONTEXT" || -z "$E2E_ECR_REPO" || -z "$E2E_KMS_KEY_ARN" || -z "$E2E_KMS_PUBKEY_FILE" ]]; then
  echo "SKIP: E2E env vars not set — skipping all admission gate E2E tests."
  echo "  Required: E2E_KUBE_CONTEXT, E2E_ECR_REPO, E2E_KMS_KEY_ARN, E2E_KMS_PUBKEY_FILE"
  echo "  Optional: E2E_AWS_REGION, E2E_TEST_NAMESPACE, E2E_EXEMPT_NAMESPACE, E2E_ENFORCE_MODE"
  SKIP=$(( SKIP + 10 ))
  exit 0
fi

KMS_REF="awskms:///${E2E_KMS_KEY_ARN}"
KUBECTL="kubectl --context=${E2E_KUBE_CONTEXT}"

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

make_sbom() {
  cat > "$1" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"2024-01-01T00:00:00Z"},"components":[{"name":"busybox","version":"1.36"}]}
EOF
}

push_image() {
  # Pull the public busybox image and push it to ECR under the given tag.
  # Prints the sha256 digest to stdout.
  local tag="$1"
  docker pull public.ecr.aws/docker/library/busybox:latest --quiet
  docker tag public.ecr.aws/docker/library/busybox:latest "${E2E_ECR_REPO}:${tag}"
  docker push "${E2E_ECR_REPO}:${tag}" --quiet
  docker inspect \
    --format='{{index .RepoDigests 0}}' \
    "${E2E_ECR_REPO}:${tag}" \
    | cut -d'@' -f2
}

push_alt_image() {
  # Push busybox:1.35 (a distinct layer set) to ECR under the given tag.
  # Used to repoint a tag to a new, unsigned digest.
  local tag="$1"
  docker pull public.ecr.aws/docker/library/busybox:1.35 --quiet
  docker tag public.ecr.aws/docker/library/busybox:1.35 "${E2E_ECR_REPO}:${tag}"
  docker push "${E2E_ECR_REPO}:${tag}" --quiet
  docker inspect \
    --format='{{index .RepoDigests 0}}' \
    "${E2E_ECR_REPO}:${tag}" \
    | cut -d'@' -f2
}

apply_pod() {
  # Apply a pod spec, returning 0 if admitted, 1 if denied.
  local pod_name="$1" namespace="$2" image_ref="$3"
  shift 3
  local extra_annotations="${1:-}"

  local annotations_block=""
  if [[ -n "$extra_annotations" ]]; then
    annotations_block="  annotations:
${extra_annotations}"
  fi

  local out
  out=$(cat <<EOF | $KUBECTL apply -f - 2>&1
apiVersion: v1
kind: Pod
metadata:
  name: ${pod_name}
  namespace: ${namespace}
${annotations_block}
spec:
  restartPolicy: Never
  containers:
    - name: test
      image: ${image_ref}
      command: ["/bin/sh", "-c", "exit 0"]
EOF
  ) && return 0 || true
  echo "  admission output: ${out}" >&2
  return 1
}

delete_pod() {
  local pod_name="$1" namespace="$2"
  $KUBECTL delete pod "$pod_name" -n "$namespace" --ignore-not-found 2>/dev/null || true
}

# ── Setup ─────────────────────────────────────────────────────────────────────

setup() {
  echo "=== Setting up test namespaces ==="
  $KUBECTL create namespace "$E2E_TEST_NAMESPACE" --dry-run=client -o yaml | $KUBECTL apply -f -
  echo "  Test namespace: ${E2E_TEST_NAMESPACE}"
  echo "  Exempt namespace: ${E2E_EXEMPT_NAMESPACE} (must already be in Kyverno exempt_namespaces)"
  echo "  Enforce mode tests: ${E2E_ENFORCE_MODE}"
  echo ""
  # Authenticate docker to ECR before any image operations
  aws ecr get-login-password --region "$E2E_AWS_REGION" \
    | docker login --username AWS --password-stdin \
      "$(echo "$E2E_ECR_REPO" | cut -d'.' -f1-4).amazonaws.com"
}

# ── Audit-mode tests ──────────────────────────────────────────────────────────
# These tests run in the cluster's current mode (expected: Audit by default).
# Audit mode admits all pods; violations are only recorded in PolicyReports.

test_signed_attested_admitted_audit() {
  # Req 7.2: signed+attested image must be admitted in audit mode with no violation.
  local tag="e2e-signed-audit-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"
  make_sbom "${TMPDIR_E2E}/sbom-audit.json"

  cosign sign --key "$KMS_REF" --yes "$image_ref"
  cosign attest --key "$KMS_REF" --type cyclonedx \
    --predicate "${TMPDIR_E2E}/sbom-audit.json" --yes "$image_ref"

  local admitted=0
  apply_pod "pod-signed-audit" "$E2E_TEST_NAMESPACE" "$image_ref" && admitted=1 || true
  delete_pod "pod-signed-audit" "$E2E_TEST_NAMESPACE"
  [[ $admitted -eq 1 ]]
}

test_unsigned_audit_admits_with_violation() {
  # Req 7.2: unsigned image must be admitted in audit mode but generate a PolicyReport violation.
  local tag="e2e-unsigned-audit-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"

  local admitted=0
  apply_pod "pod-unsigned-audit" "$E2E_TEST_NAMESPACE" "$image_ref" && admitted=1 || true

  if [[ $admitted -ne 1 ]]; then
    echo "  unsigned image was denied in audit mode — must be admitted (Req 7.2)" >&2
    delete_pod "pod-unsigned-audit" "$E2E_TEST_NAMESPACE"
    return 1
  fi

  # Wait up to 15 s for Kyverno to generate a PolicyReport (async in audit mode)
  local found_violation=0
  for _ in 1 2 3 4 5; do
    if $KUBECTL get policyreport -n "$E2E_TEST_NAMESPACE" -o json 2>/dev/null \
        | grep -q '"result":"fail"'; then
      found_violation=1
      break
    fi
    sleep 3
  done

  delete_pod "pod-unsigned-audit" "$E2E_TEST_NAMESPACE"

  if [[ $found_violation -ne 1 ]]; then
    echo "  no PolicyReport violation found for unsigned image in audit mode (Req 7.2)" >&2
    return 1
  fi
}

# ── Fail-closed test (works in any mode) ──────────────────────────────────────

test_fail_closed_webhook_down() {
  # Req 6.5, 8.3: failurePolicy=Fail — scaling the admission controller to 0 must deny all pods.
  # This is independent of validationFailureAction (audit vs enforce).
  local original_replicas
  original_replicas=$($KUBECTL get deployment kyverno-admission-controller -n kyverno \
    -o jsonpath='{.spec.replicas}' 2>/dev/null || echo "2")

  $KUBECTL scale deployment kyverno-admission-controller -n kyverno --replicas=0
  # Wait for the pod(s) to terminate
  $KUBECTL wait --for=delete pod \
    -l "app.kubernetes.io/component=admission-controller" \
    -n kyverno --timeout=90s 2>/dev/null || true

  local tag="e2e-failclosed-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"

  # Even a fully signed+attested image must be denied when the webhook is unreachable
  make_sbom "${TMPDIR_E2E}/sbom-failclosed.json"
  cosign sign --key "$KMS_REF" --yes "$image_ref"
  cosign attest --key "$KMS_REF" --type cyclonedx \
    --predicate "${TMPDIR_E2E}/sbom-failclosed.json" --yes "$image_ref"

  local denied=0
  apply_pod "pod-failclosed" "$E2E_TEST_NAMESPACE" "$image_ref" || denied=1
  delete_pod "pod-failclosed" "$E2E_TEST_NAMESPACE"

  # Restore the admission controller before evaluating the result
  $KUBECTL scale deployment kyverno-admission-controller -n kyverno \
    --replicas="$original_replicas"
  $KUBECTL rollout status deployment/kyverno-admission-controller \
    -n kyverno --timeout=120s

  [[ $denied -eq 1 ]]
}

# ── Enforce-mode tests ────────────────────────────────────────────────────────
# These require E2E_ENFORCE_MODE=true and the cluster to be in Enforce mode.
# Flip the mode via: terraform apply -var enforcement_mode=enforce

test_signed_attested_admitted_enforce() {
  # Req 6.4: signed+attested image must be admitted in enforce mode.
  local tag="e2e-signed-enf-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"
  make_sbom "${TMPDIR_E2E}/sbom-signed-enf.json"

  cosign sign --key "$KMS_REF" --yes "$image_ref"
  cosign attest --key "$KMS_REF" --type cyclonedx \
    --predicate "${TMPDIR_E2E}/sbom-signed-enf.json" --yes "$image_ref"

  local admitted=0
  apply_pod "pod-signed-enf" "$E2E_TEST_NAMESPACE" "$image_ref" && admitted=1 || true
  delete_pod "pod-signed-enf" "$E2E_TEST_NAMESPACE"
  [[ $admitted -eq 1 ]]
}

test_unsigned_denied_enforce() {
  # Req 6.4, 7.5: unsigned image must be denied in enforce mode.
  local tag="e2e-unsigned-enf-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"

  local denied=0
  apply_pod "pod-unsigned-enf" "$E2E_TEST_NAMESPACE" "$image_ref" || denied=1
  delete_pod "pod-unsigned-enf" "$E2E_TEST_NAMESPACE"
  [[ $denied -eq 1 ]]
}

test_missing_sbom_attestation_denied() {
  # Req 6.3: image signed (passes rule 1) but without SBOM attestation (fails rule 2) must be denied.
  local tag="e2e-nosattest-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"

  cosign sign --key "$KMS_REF" --yes "$image_ref"
  # Intentionally do NOT attest — rule 2 (verify-sbom-attestation) must produce a distinct deny message.

  local denied=0
  apply_pod "pod-nosattest" "$E2E_TEST_NAMESPACE" "$image_ref" || denied=1
  delete_pod "pod-nosattest" "$E2E_TEST_NAMESPACE"
  [[ $denied -eq 1 ]]
}

test_wrong_key_denied() {
  # Req 6.2: image signed by a non-trusted key (not Trusted_CI_Identity) must be denied.
  local tag="e2e-wrongkey-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"
  make_sbom "${TMPDIR_E2E}/sbom-wrongkey.json"

  # Generate a throwaway local keypair — not trusted by the ClusterPolicy
  local wrong_key_dir="${TMPDIR_E2E}/wrongkey"
  mkdir -p "$wrong_key_dir"
  ( cd "$wrong_key_dir" && COSIGN_PASSWORD="" cosign generate-key-pair )

  COSIGN_PASSWORD="" cosign sign \
    --key "${wrong_key_dir}/cosign.key" --yes "$image_ref"
  COSIGN_PASSWORD="" cosign attest \
    --key "${wrong_key_dir}/cosign.key" \
    --type cyclonedx --predicate "${TMPDIR_E2E}/sbom-wrongkey.json" \
    --yes "$image_ref"

  local denied=0
  apply_pod "pod-wrongkey" "$E2E_TEST_NAMESPACE" "$image_ref" || denied=1
  delete_pod "pod-wrongkey" "$E2E_TEST_NAMESPACE"
  [[ $denied -eq 1 ]]
}

test_tag_repointed_old_attestation_denied() {
  # Req 6.3: attestations are digest-bound; re-pointing a tag to a new, unsigned digest must be denied.
  #
  # Flow:
  #   1. Push V1 under tag T → sign and attest V1's digest
  #   2. Push V2 under the same tag T (tag now resolves to V2's unsigned digest)
  #   3. Submit a pod referencing tag T → Kyverno resolves T → V2's digest → no attestation → deny
  local tag="e2e-repointed-$$"

  local digest_v1
  digest_v1=$(push_image "$tag")
  make_sbom "${TMPDIR_E2E}/sbom-v1.json"
  cosign sign --key "$KMS_REF" --yes "${E2E_ECR_REPO}@${digest_v1}"
  cosign attest --key "$KMS_REF" --type cyclonedx \
    --predicate "${TMPDIR_E2E}/sbom-v1.json" --yes "${E2E_ECR_REPO}@${digest_v1}"

  # Repoint the tag to V2 (different digest, not signed or attested)
  push_alt_image "$tag" > /dev/null

  local denied=0
  apply_pod "pod-repointed" "$E2E_TEST_NAMESPACE" "${E2E_ECR_REPO}:${tag}" || denied=1
  delete_pod "pod-repointed" "$E2E_TEST_NAMESPACE"
  [[ $denied -eq 1 ]]
}

test_exempt_namespace_bypasses_enforce() {
  # Req 8.5: Platform_Team-designated exempt namespace must bypass enforcement.
  local tag="e2e-exempt-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"
  # Intentionally do NOT sign or attest — enforcement must be bypassed by namespace exemption alone.

  local admitted=0
  cat <<EOF | $KUBECTL apply -f - 2>/dev/null && admitted=1 || true
apiVersion: v1
kind: Pod
metadata:
  name: pod-exempt
  namespace: ${E2E_EXEMPT_NAMESPACE}
spec:
  restartPolicy: Never
  containers:
    - name: test
      image: ${image_ref}
      command: ["/bin/sh", "-c", "exit 0"]
EOF
  $KUBECTL delete pod pod-exempt -n "$E2E_EXEMPT_NAMESPACE" --ignore-not-found 2>/dev/null || true
  [[ $admitted -eq 1 ]]
}

test_pod_annotation_cannot_bypass_enforce() {
  # Req 8.6: Pod-level annotations must not bypass enforcement regardless of content.
  # Kyverno policy uses namespace-level exclusion only; label/annotation-based bypasses are not configured.
  local tag="e2e-annotated-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"

  local denied=0
  cat <<EOF | $KUBECTL apply -f - 2>/dev/null || denied=1
apiVersion: v1
kind: Pod
metadata:
  name: pod-annotated
  namespace: ${E2E_TEST_NAMESPACE}
  annotations:
    admission.policy.kyverno.io/bypass: "true"
    kyverno.io/skip-policy: "require-signed-sbom"
    policy-exception: "allowed"
spec:
  restartPolicy: Never
  containers:
    - name: test
      image: ${image_ref}
      command: ["/bin/sh", "-c", "exit 0"]
EOF
  $KUBECTL delete pod pod-annotated -n "$E2E_TEST_NAMESPACE" --ignore-not-found 2>/dev/null || true
  [[ $denied -eq 1 ]]
}

# ── Post-test: cosign verify confirms digest binding ─────────────────────────

test_cosign_verify_confirms_digest_binding() {
  # Req 6.2, 6.3: cosign verify and verify-attestation must pass against the KMS public key and digest.
  local tag="e2e-verify-$$"
  local digest
  digest=$(push_image "$tag")
  local image_ref="${E2E_ECR_REPO}@${digest}"
  make_sbom "${TMPDIR_E2E}/sbom-verify.json"

  cosign sign --key "$KMS_REF" --yes "$image_ref"
  cosign attest --key "$KMS_REF" --type cyclonedx \
    --predicate "${TMPDIR_E2E}/sbom-verify.json" --yes "$image_ref"

  cosign verify --key "$E2E_KMS_PUBKEY_FILE" "$image_ref" > /dev/null
  cosign verify-attestation --key "$E2E_KMS_PUBKEY_FILE" \
    --type cyclonedx "$image_ref" > /dev/null
}

# ── Run ───────────────────────────────────────────────────────────────────────

echo "=== Admission Gate E2E Tests ==="
echo ""

setup

echo "--- Audit-mode tests (always run) ---"
run_test "signed+attested image admitted in audit mode (Req 7.2)"              test_signed_attested_admitted_audit
run_test "unsigned image admitted in audit mode; PolicyReport violation (Req 7.2)" test_unsigned_audit_admits_with_violation

echo ""
echo "--- Fail-closed test (mode-independent) ---"
run_test "failurePolicy=Fail: webhook scaled to 0 denies admission (Req 6.5, 8.3)" test_fail_closed_webhook_down

echo ""
echo "--- Post-test: cosign verify confirms digest binding (Req 6.2, 6.3) ---"
run_test "cosign verify + verify-attestation pass against KMS public key"      test_cosign_verify_confirms_digest_binding

echo ""
if [[ "$E2E_ENFORCE_MODE" == "true" ]]; then
  echo "--- Enforce-mode tests (E2E_ENFORCE_MODE=true) ---"
  run_test "signed+attested image admitted in enforce mode (Req 6.4)"            test_signed_attested_admitted_enforce
  run_test "unsigned image denied in enforce mode (Req 6.4, 7.5)"               test_unsigned_denied_enforce
  run_test "signed image with missing SBOM attestation denied (Req 6.3)"         test_missing_sbom_attestation_denied
  run_test "image signed by non-trusted key denied (Req 6.2)"                    test_wrong_key_denied
  run_test "tag repointed to new unsigned digest denied (Req 6.3)"               test_tag_repointed_old_attestation_denied
  run_test "exempt namespace bypasses enforce policy (Req 8.5)"                  test_exempt_namespace_bypasses_enforce
  run_test "pod annotations cannot bypass enforce policy (Req 8.6)"              test_pod_annotation_cannot_bypass_enforce
else
  echo "--- Enforce-mode tests skipped (set E2E_ENFORCE_MODE=true to run) ---"
  echo "  Requires: terraform apply -var enforcement_mode=enforce on the test cluster"
  skip_test "signed+attested image admitted in enforce mode"  "E2E_ENFORCE_MODE not true"
  skip_test "unsigned image denied in enforce mode"           "E2E_ENFORCE_MODE not true"
  skip_test "missing SBOM attestation denied"                 "E2E_ENFORCE_MODE not true"
  skip_test "non-trusted-key signature denied"                "E2E_ENFORCE_MODE not true"
  skip_test "tag repointed to new unsigned digest denied"     "E2E_ENFORCE_MODE not true"
  skip_test "exempt namespace bypasses enforce policy"        "E2E_ENFORCE_MODE not true"
  skip_test "pod annotations cannot bypass enforce policy"    "E2E_ENFORCE_MODE not true"
fi

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
[[ $FAIL -eq 0 ]]
