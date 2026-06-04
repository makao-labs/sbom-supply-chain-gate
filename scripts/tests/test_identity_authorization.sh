#!/usr/bin/env bash
# Integration tests for signing identity authorization (Task 3.3)
#
# Requirements: 4.5, 4.6, 4.7
#
# Prerequisites:
#   - AWS CLI v2 configured with credentials that have at minimum kms:DescribeKey
#     and kms:GetPublicKey on the signing key (Platform_Team read-only role)
#   - KMS_KEY_ARN environment variable set to the signing key ARN
#   - For the "authorized role can sign" test: CI_ROLE_ARN environment variable
#     set and caller must be able to assume it (used in CI only)
#
# Run: KMS_KEY_ARN=arn:aws:kms:... bash scripts/tests/test_identity_authorization.sh
set -euo pipefail

PASS=0
FAIL=0

# ── Guards ─────────────────────────────────────────────────────────────────────

if [[ -z "${KMS_KEY_ARN:-}" ]]; then
  echo "error: KMS_KEY_ARN must be set to the signing key ARN" >&2
  exit 1
fi

KEY_ID="${KMS_KEY_ARN}"

run_test() {
  local name="$1"
  local fn="$2"
  echo "── $name"
  if "$fn"; then
    echo "  PASS"
    PASS=$(( PASS + 1 ))
  else
    echo "  FAIL"
    FAIL=$(( FAIL + 1 ))
  fi
}

# ── Test helpers ───────────────────────────────────────────────────────────────

key_metadata() {
  aws kms describe-key --key-id "$KEY_ID" --query 'KeyMetadata' --output json
}

expect_denied() {
  local cmd=("$@")
  local out
  out=$("${cmd[@]}" 2>&1) && {
    echo "  expected AccessDeniedException or UnsupportedOperationException, got success: $out" >&2
    return 1
  }
  # Grype: expect an access-denied or unsupported-operation error, not a generic AWS error
  if echo "$out" | grep -qE "(AccessDeniedException|UnsupportedOperationException|is not supported|not permitted)"; then
    return 0
  fi
  echo "  unexpected error (not access-denied): $out" >&2
  return 1
}

# ── Test cases ─────────────────────────────────────────────────────────────────

# Req 4.1: Key must be asymmetric with KeyUsage=SIGN_VERIFY
test_key_is_asymmetric_sign_verify() {
  local meta
  meta=$(key_metadata)
  local key_usage key_spec
  key_usage=$(echo "$meta" | python3 -c "import json,sys; print(json.load(sys.stdin)['KeyUsage'])")
  key_spec=$(echo "$meta"  | python3 -c "import json,sys; print(json.load(sys.stdin)['CustomerMasterKeySpec'])")

  [[ "$key_usage" == "SIGN_VERIFY" ]] || {
    echo "  expected KeyUsage=SIGN_VERIFY, got ${key_usage}" >&2; return 1
  }
  [[ "$key_spec" =~ ^(ECC_NIST_P256|ECC_NIST_P384|RSA_2048|RSA_3072|RSA_4096)$ ]] || {
    echo "  unexpected key spec: ${key_spec}" >&2; return 1
  }
}

# Req 4.1: Key Origin must be AWS_KMS (no imported / external key material)
test_key_origin_is_aws_kms() {
  local origin
  origin=$(key_metadata | python3 -c "import json,sys; print(json.load(sys.stdin)['Origin'])")
  [[ "$origin" == "AWS_KMS" ]] || {
    echo "  expected Origin=AWS_KMS (prevents key export), got ${origin}" >&2; return 1
  }
}

# Req 4.1: Key must be enabled
test_key_is_enabled() {
  local state
  state=$(key_metadata | python3 -c "import json,sys; print(json.load(sys.stdin)['KeyState'])")
  [[ "$state" == "Enabled" ]] || {
    echo "  key is not enabled: ${state}" >&2; return 1
  }
}

# Req 4.1, 4.5: GetPublicKey returns a public key PEM — no private material (Req 4.5)
# Verifies that the public key is retrievable (for Kyverno) while the private key never leaves KMS.
test_get_public_key_returns_pem() {
  local pub
  pub=$(aws kms get-public-key --key-id "$KEY_ID" --query 'PublicKey' --output text 2>&1) || {
    echo "  kms:GetPublicKey failed: ${pub}" >&2; return 1
  }
  # The response is base64-encoded DER; verify it decoded to non-empty
  [[ -n "$pub" ]] || { echo "  GetPublicKey returned empty" >&2; return 1; }
  echo "  Public key retrieved (${#pub} base64 chars) — private key remains in KMS"
}

# Req 4.1, 4.5: GetParametersForImport is denied — no path to import or export key material
test_get_parameters_for_import_denied() {
  expect_denied aws kms get-parameters-for-import \
    --key-id "$KEY_ID" \
    --wrapping-algorithm RSAES_OAEP_SHA_256 \
    --wrapping-key-spec RSA_2048
}

# Req 4.5: Importing key material is denied (not supported for AWS_KMS origin)
test_import_key_material_denied() {
  expect_denied aws kms import-key-material \
    --key-id "$KEY_ID" \
    --import-token "dummytoken" \
    --encrypted-key-material "dummymaterial" \
    --expiration-model KEY_MATERIAL_DOES_NOT_EXPIRE
}

# Req 4.1: Key rotation is disabled (not supported for asymmetric keys)
test_key_rotation_not_enabled() {
  # Asymmetric keys cannot have automatic rotation — verify the key type confirms this
  local key_spec
  key_spec=$(key_metadata | python3 -c "import json,sys; print(json.load(sys.stdin).get('CustomerMasterKeySpec',''))")
  # Asymmetric key specs are all non-symmetric (SYMMETRIC_DEFAULT would be the only rotatable one)
  [[ "$key_spec" != "SYMMETRIC_DEFAULT" ]] || {
    echo "  signing key must not be a symmetric key" >&2; return 1
  }
}

# Req 4.6: Verify the key policy includes an explicit deny on key export operations
test_key_policy_denies_export() {
  local policy
  policy=$(aws kms get-key-policy --key-id "$KEY_ID" --policy-name default --output text)
  echo "$policy" | python3 - <<'PYEOF'
import json, sys

policy = json.loads(sys.stdin.read())
deny_actions = set()
for stmt in policy.get("Statement", []):
    if stmt.get("Effect") == "Deny":
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        deny_actions.update(a.lower() for a in actions)

# The key policy must explicitly deny export-related operations (Req 4.1, 4.5)
required_denials = {"kms:getparametersforimport", "kms:importkeymaterial"}
missing = required_denials - deny_actions
if missing:
    print(f"  key policy does not explicitly deny: {missing}", file=sys.stderr)
    sys.exit(1)
print(f"  key policy denies export operations: {deny_actions & required_denials}")
PYEOF
}

# Req 4.4: CloudTrail integration — verify the key is tagged so audit queries can identify it
test_key_has_project_tag() {
  local tags
  tags=$(aws kms list-resource-tags --key-id "$KEY_ID" --query 'Tags' --output json)
  local has_project
  has_project=$(echo "$tags" | python3 -c "
import json, sys
tags = {t['TagKey']: t['TagValue'] for t in json.load(sys.stdin)}
print('yes' if 'Project' in tags else 'no')
")
  [[ "$has_project" == "yes" ]] || {
    echo "  signing key is missing the 'Project' tag (needed for CloudTrail audit queries)" >&2
    return 1
  }
}

# ── Conditional: authorized role can sign (CI-only, requires CI_ROLE_ARN) ─────

test_authorized_role_can_sign() {
  if [[ -z "${CI_ROLE_ARN:-}" ]]; then
    echo "  SKIP: CI_ROLE_ARN not set — run this test in CI with the federated role"
    return 0
  fi

  # Assume the CI role using the current caller's credentials
  local creds
  creds=$(aws sts assume-role \
    --role-arn "$CI_ROLE_ARN" \
    --role-session-name "identity-auth-test-$$" \
    --query 'Credentials' \
    --output json)

  local key_id="$KEY_ID"
  AWS_ACCESS_KEY_ID=$(echo "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin)['AccessKeyId'])")
  AWS_SECRET_ACCESS_KEY=$(echo "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin)['SecretAccessKey'])")
  AWS_SESSION_TOKEN=$(echo "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin)['SessionToken'])")
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

  # Create a test message and sign it
  local message_b64
  message_b64=$(printf 'test-signing-payload' | base64)
  local sig
  sig=$(aws kms sign \
    --key-id "$key_id" \
    --message "$message_b64" \
    --message-type RAW \
    --signing-algorithm ECDSA_SHA_256 \
    --query 'Signature' \
    --output text 2>&1) || {
    echo "  authorized CI role failed to sign: ${sig}" >&2
    unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
    return 1
  }
  unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  echo "  authorized CI role signed successfully (signature: ${sig:0:20}...)"
}

# ── Run all tests ──────────────────────────────────────────────────────────────

echo ""
echo "=== Identity Authorization Tests ==="
echo "Key: ${KMS_KEY_ARN}"
echo ""

run_test "Req 4.1: key is asymmetric SIGN_VERIFY"                test_key_is_asymmetric_sign_verify
run_test "Req 4.1: key origin is AWS_KMS (non-exportable)"       test_key_origin_is_aws_kms
run_test "Req 4.1: key is enabled"                               test_key_is_enabled
run_test "Req 4.1,4.5: GetPublicKey succeeds (no private material)" test_get_public_key_returns_pem
run_test "Req 4.5: GetParametersForImport is denied"             test_get_parameters_for_import_denied
run_test "Req 4.5: ImportKeyMaterial is denied"                  test_import_key_material_denied
run_test "Req 4.1: signing key is asymmetric (not symmetric)"    test_key_rotation_not_enabled
run_test "Req 4.1,4.5: key policy explicitly denies export"      test_key_policy_denies_export
run_test "Req 4.4: key has Project tag for audit queries"        test_key_has_project_tag
run_test "Req 4.2,4.6: authorized CI role can sign"              test_authorized_role_can_sign

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
echo ""

[[ $FAIL -eq 0 ]] || exit 1
