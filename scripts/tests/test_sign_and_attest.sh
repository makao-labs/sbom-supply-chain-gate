#!/usr/bin/env bash
# test_sign_and_attest.sh — Unit tests for sign-and-attest.sh
#
# Unit tests run without real AWS credentials and mock cosign via PATH override.
# Integration tests (at the bottom) require COSIGN_KEY_ARN and COSIGN_TEST_IMAGE env vars
# and verify Req 3.6 (cosign verify/verify-attestation against the KMS public key).
#
# Usage:
#   bash scripts/tests/test_sign_and_attest.sh
#   COSIGN_KEY_ARN=arn:... COSIGN_TEST_IMAGE=<image>@sha256:<digest> COSIGN_SBOM=/path/sbom.json \
#     bash scripts/tests/test_sign_and_attest.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../sign-and-attest.sh"

PASS=0
FAIL=0

TMPDIR_TESTS="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_TESTS"' EXIT

run_test() {
  local name="$1" fn="$2"
  echo "── $name"
  if "$fn" 2>/dev/null; then
    echo "  PASS"
    PASS=$(( PASS + 1 ))
  else
    echo "  FAIL"
    FAIL=$(( FAIL + 1 ))
  fi
}

# ── Fixtures ──────────────────────────────────────────────────────────────────

make_sbom() {
  cat > "$1" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"test","version":"1.0"}]}
EOF
}

DIGEST_REF="123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp@sha256:abc123def456abc123def456abc123def456abc123def456abc123def456abc123"
KEY_ARN="arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001"

# ── Input validation tests ────────────────────────────────────────────────────

test_rejects_missing_image_ref() {
  local exit_code=0
  bash "$SCRIPT" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_missing_sbom_arg() {
  local exit_code=0
  bash "$SCRIPT" "$DIGEST_REF" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_missing_key_arn() {
  local d="${TMPDIR_TESTS}/t_no_key"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" "$DIGEST_REF" "${d}/sbom.json" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_tag_only_ref() {
  local d="${TMPDIR_TESTS}/t_tag_ref"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  # Tag ref without @sha256: must be rejected (Req 3.3)
  bash "$SCRIPT" "123.dkr.ecr.us-east-1.amazonaws.com/myapp:latest" \
    "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_nonexistent_sbom_file() {
  local exit_code=0
  bash "$SCRIPT" "$DIGEST_REF" "/nonexistent/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

# ── Signing and attestation behavior tests ────────────────────────────────────

test_sign_and_attest_succeed() {
  local d="${TMPDIR_TESTS}/t_succeed"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  # Mock cosign: always succeeds
  cat > "${d}/cosign" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 0 ]]
}

test_sign_retries_twice_then_succeeds() {
  local d="${TMPDIR_TESTS}/t_retry"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"
  local count_file="${d}/sign_count"
  echo "0" > "$count_file"

  # Mock cosign: sign fails on the first two attempts, succeeds on the third
  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$1" >> "${logfile}"
if [ "\$1" = "sign" ]; then
  c=\$(cat "${count_file}")
  c=\$(( c + 1 ))
  echo "\$c" > "${count_file}"
  if [ "\$c" -le 2 ]; then exit 1; fi
fi
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?

  [[ $exit_code -eq 0 ]] || return 1

  # Sign must have been called exactly 3 times (two failures + one success)
  local sign_calls
  sign_calls="$(grep -c '^sign' "${logfile}" || true)"
  [[ $sign_calls -eq 3 ]]
}

test_sign_exhausted_no_attest_called() {
  # Req 3.5: when sign exhausts retries, attestation must NOT be published
  local d="${TMPDIR_TESTS}/t_no_attest"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  # Mock cosign: always fails — sign will exhaust MAX_ATTEMPTS
  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$1" >> "${logfile}"
exit 1
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?

  [[ $exit_code -eq 1 ]] || return 1

  # 'attest' must never appear in the log (no partial artifacts)
  ! grep -q '^attest' "${logfile}"
}

test_attest_exhausted_exits_1() {
  local d="${TMPDIR_TESTS}/t_attest_fail"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  # Mock cosign: sign succeeds, attest always fails
  cat > "${d}/cosign" <<'MOCK'
#!/usr/bin/env bash
if [ "$1" = "attest" ]; then exit 1; fi
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 1 ]]
}

# ── Correctness property tests ────────────────────────────────────────────────

test_uses_awskms_triple_slash() {
  # Req 3.6: cosign must use awskms:/// key ref so private key never leaves KMS
  local d="${TMPDIR_TESTS}/t_kms_ref"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  # Both sign and attest calls must reference the key as awskms:/// (triple slash)
  grep -q "awskms:///${KEY_ARN}" "${logfile}"
}

test_digest_ref_passed_to_cosign() {
  # Req 3.3: the @sha256: digest reference must be passed to cosign, not stripped
  local d="${TMPDIR_TESTS}/t_digest_pass"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  # The digest ref with @sha256: must appear in both sign and attest calls
  local digest_lines
  digest_lines="$(grep -c '@sha256:' "${logfile}" || true)"
  [[ $digest_lines -ge 2 ]]
}

test_cosign_called_with_yes_flag() {
  # cosign requires --yes in non-interactive CI mode to skip confirmation prompts
  local d="${TMPDIR_TESTS}/t_yes_flag"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  # Both sign and attest must include --yes
  local yes_lines
  yes_lines="$(grep -c -- '--yes' "${logfile}" || true)"
  [[ $yes_lines -ge 2 ]]
}

test_attest_uses_cyclonedx_type() {
  # Req 3.2: attestation must declare CycloneDX type
  local d="${TMPDIR_TESTS}/t_cdx_type"
  mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    "$DIGEST_REF" "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  # The attest call must include --type cyclonedx
  grep -q -- '--type cyclonedx' "${logfile}"
}

# ── Integration tests (requires real KMS key and pushed image) ────────────────
# Set these env vars to run:
#   COSIGN_KEY_ARN    — KMS key ARN to sign with
#   COSIGN_TEST_IMAGE — image@sha256:<digest> already pushed to ECR
#   COSIGN_SBOM       — path to a valid CycloneDX SBOM JSON file
#   COSIGN_PUBKEY     — path to the KMS public key PEM (from kms-signing module output)

test_integration_cosign_verify() {
  # Req 3.6: cosign verify and verify-attestation succeed; artifacts are digest-bound
  if [[ -z "${COSIGN_KEY_ARN:-}" ]] || [[ -z "${COSIGN_TEST_IMAGE:-}" ]] || \
     [[ -z "${COSIGN_SBOM:-}" ]]    || [[ -z "${COSIGN_PUBKEY:-}" ]]; then
    echo "  SKIP (set COSIGN_KEY_ARN, COSIGN_TEST_IMAGE, COSIGN_SBOM, COSIGN_PUBKEY to run)"
    return 0
  fi

  # Run the full sign+attest against the real KMS key
  bash "$SCRIPT" "$COSIGN_TEST_IMAGE" "$COSIGN_SBOM" --key-arn "$COSIGN_KEY_ARN" || return 1

  # Verify signature against the KMS public key
  cosign verify --key "$COSIGN_PUBKEY" "$COSIGN_TEST_IMAGE" || return 1

  # Verify CycloneDX SBOM attestation against the KMS public key
  cosign verify-attestation --key "$COSIGN_PUBKEY" --type cyclonedx "$COSIGN_TEST_IMAGE" || return 1

  # Confirm digest binding: strip digest, verify tag-only ref is NOT accepted
  local tag_ref
  tag_ref="$(echo "$COSIGN_TEST_IMAGE" | sed 's/@sha256:.*//')"
  if cosign verify --key "$COSIGN_PUBKEY" "${tag_ref}:latest" 2>/dev/null; then
    echo "  ERROR: tag-bound ref was accepted — digest binding not enforced" >&2
    return 1
  fi

  return 0
}

# ── Test runner ───────────────────────────────────────────────────────────────

echo "=== sign-and-attest.sh unit tests ==="

run_test "rejects missing image-ref argument"    test_rejects_missing_image_ref
run_test "rejects missing sbom-file argument"    test_rejects_missing_sbom_arg
run_test "rejects missing --key-arn flag"        test_rejects_missing_key_arn
run_test "rejects tag-only image ref (Req 3.3)"  test_rejects_tag_only_ref
run_test "rejects nonexistent SBOM file"         test_rejects_nonexistent_sbom_file
run_test "sign and attest succeed (exit 0)"      test_sign_and_attest_succeed
run_test "sign retries twice then succeeds"      test_sign_retries_twice_then_succeeds
run_test "sign exhausted: attest not called (Req 3.5)" test_sign_exhausted_no_attest_called
run_test "attest exhausted: exit 1"              test_attest_exhausted_exits_1
run_test "uses awskms:/// triple-slash prefix"   test_uses_awskms_triple_slash
run_test "digest ref passed unchanged to cosign" test_digest_ref_passed_to_cosign
run_test "cosign called with --yes flag"         test_cosign_called_with_yes_flag
run_test "attest uses --type cyclonedx (Req 3.2)" test_attest_uses_cyclonedx_type

echo ""
echo "=== integration tests ==="
run_test "cosign verify + verify-attestation against KMS key (Req 3.6)" test_integration_cosign_verify

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
if [[ $FAIL -gt 0 ]]; then
  exit 1
fi
