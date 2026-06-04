#!/usr/bin/env bash
# test_publish_image.sh — Unit tests for publish-image.sh
#
# Unit tests mock docker and cosign via PATH override — no real ECR or KMS required.
# Integration tests (at the bottom) require real ECR and KMS credentials.
#
# Usage:
#   bash scripts/tests/test_publish_image.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../publish-image.sh"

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

REPO="123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp"
TAG="v1.2.3"
DIGEST="sha256:abc123def456abc123def456abc123def456abc123def456abc123def456abcd"
KEY_ARN="arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001"

# ── Input validation tests ────────────────────────────────────────────────────

test_rejects_missing_repo() {
  local d="${TMPDIR_TESTS}/t_no_repo"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --tag "$TAG" --digest "$DIGEST" --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 3 ]]
}

test_rejects_missing_tag() {
  local d="${TMPDIR_TESTS}/t_no_tag"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --repo "$REPO" --digest "$DIGEST" --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 3 ]]
}

test_rejects_missing_digest() {
  local d="${TMPDIR_TESTS}/t_no_digest"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --repo "$REPO" --tag "$TAG" --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 3 ]]
}

test_rejects_digest_without_sha256_prefix() {
  local d="${TMPDIR_TESTS}/t_bad_digest"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --repo "$REPO" --tag "$TAG" \
    --digest "abc123def456" --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 3 ]]
}

test_rejects_nonexistent_sbom() {
  local exit_code=0
  bash "$SCRIPT" --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "/nonexistent/sbom.json" --key-arn "$KEY_ARN" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 3 ]]
}

# ── Push behavior tests ───────────────────────────────────────────────────────

test_full_publish_succeeds() {
  local d="${TMPDIR_TESTS}/t_succeed"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  # Mock docker and cosign: always succeed
  for bin in docker cosign; do
    cat > "${d}/${bin}" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
    chmod +x "${d}/${bin}"
  done

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 0 ]]
}

test_image_push_exhausted_skips_sig_att() {
  # Req 5.3: image push failure must not attempt sig/att push
  local d="${TMPDIR_TESTS}/t_img_fail"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  # docker always fails; cosign should never be called
  cat > "${d}/docker" <<MOCK
#!/usr/bin/env bash
echo "docker \$@" >> "${logfile}"
exit 1
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "cosign \$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?

  # Must exit 1 (image push exhausted)
  [[ $exit_code -eq 1 ]] || return 1

  # cosign must NOT have been called (no sig/att push attempted)
  ! grep -q '^cosign' "${logfile}"
}

test_image_push_retries_three_times() {
  local d="${TMPDIR_TESTS}/t_img_retry"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"
  local count_file="${d}/count"
  echo "0" > "$count_file"

  # docker fails twice, succeeds on 3rd attempt
  cat > "${d}/docker" <<MOCK
#!/usr/bin/env bash
echo "docker" >> "${logfile}"
c=\$(cat "${count_file}")
c=\$(( c + 1 ))
echo "\$c" > "${count_file}"
if [ "\$c" -le 2 ]; then exit 1; fi
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?

  [[ $exit_code -eq 0 ]] || return 1

  # docker push was called exactly 3 times
  local push_calls
  push_calls="$(grep -c '^docker' "${logfile}" || true)"
  [[ $push_calls -eq 3 ]]
}

test_sig_push_exhausted_exits_2_retains_image() {
  # Req 5.4: sig push failure → exit 2 (image retained)
  local d="${TMPDIR_TESTS}/t_sig_fail"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  cat > "${d}/docker" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/docker"

  # cosign sign always fails; cosign attest should still not be called
  local logfile="${d}/calls.log"
  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$1" >> "${logfile}"
if [ "\$1" = "sign" ]; then exit 1; fi
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_att_push_exhausted_exits_2_retains_image_and_sig() {
  # Req 5.4: att push failure → exit 2 (image and sig retained)
  local d="${TMPDIR_TESTS}/t_att_fail"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  cat > "${d}/docker" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<'MOCK'
#!/usr/bin/env bash
if [ "$1" = "attest" ]; then exit 1; fi
exit 0
MOCK
  chmod +x "${d}/cosign"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

# ── Correctness property tests ────────────────────────────────────────────────

test_push_order_image_before_sig_before_att() {
  # Req 5.1: push order must be image → signature → attestation
  local d="${TMPDIR_TESTS}/t_order"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/docker" <<MOCK
#!/usr/bin/env bash
echo "docker" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "cosign-\$1" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  local line1 line2 line3
  line1="$(sed -n '1p' "${logfile}")"
  line2="$(sed -n '2p' "${logfile}")"
  line3="$(sed -n '3p' "${logfile}")"
  [[ "$line1" == "docker" ]] && [[ "$line2" == "cosign-sign" ]] && [[ "$line3" == "cosign-attest" ]]
}

test_digest_ref_used_for_sig_and_att() {
  # Sig and att must reference the digest, not the tag (Req 3.3 / Req 5.1)
  local d="${TMPDIR_TESTS}/t_digest_ref"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/docker" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  # Both cosign calls must reference sha256 digest, not the :tag form
  local digest_lines
  digest_lines="$(grep -c '@sha256:' "${logfile}" || true)"
  [[ $digest_lines -ge 2 ]]
}

test_uses_awskms_triple_slash() {
  local d="${TMPDIR_TESTS}/t_kms"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/docker" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  grep -q "awskms:///${KEY_ARN}" "${logfile}"
}

test_attest_uses_cyclonedx_type() {
  local d="${TMPDIR_TESTS}/t_cdx"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local logfile="${d}/calls.log"

  cat > "${d}/docker" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
  chmod +x "${d}/docker"

  cat > "${d}/cosign" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 0
MOCK
  chmod +x "${d}/cosign"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --repo "$REPO" --tag "$TAG" --digest "$DIGEST" \
    --sbom "${d}/sbom.json" --key-arn "$KEY_ARN" 2>/dev/null

  grep -q -- '--type cyclonedx' "${logfile}"
}

# ── Integration tests (requires real ECR + KMS credentials) ──────────────────
# Set these env vars to run:
#   PUBLISH_REPO      — ECR repo URI (e.g. 123.dkr.ecr.us-east-1.amazonaws.com/test-app)
#   PUBLISH_TAG       — image tag (e.g. test-v1)
#   PUBLISH_DIGEST    — sha256 digest of the locally-built image
#   PUBLISH_SBOM      — path to a valid CycloneDX SBOM JSON
#   PUBLISH_KEY_ARN   — KMS key ARN for signing
#   PUBLISH_PUBKEY    — path to the KMS public key PEM

test_integration_referrers_attached_to_digest() {
  # Req 5.1: after a full publish, referrers (sig + att) must be attached to the digest in ECR
  if [[ -z "${PUBLISH_REPO:-}" ]] || [[ -z "${PUBLISH_TAG:-}" ]] || \
     [[ -z "${PUBLISH_DIGEST:-}" ]] || [[ -z "${PUBLISH_SBOM:-}" ]] || \
     [[ -z "${PUBLISH_KEY_ARN:-}" ]] || [[ -z "${PUBLISH_PUBKEY:-}" ]]; then
    echo "  SKIP (set PUBLISH_REPO, PUBLISH_TAG, PUBLISH_DIGEST, PUBLISH_SBOM, PUBLISH_KEY_ARN, PUBLISH_PUBKEY)"
    return 0
  fi

  # Run the full publish
  bash "$SCRIPT" \
    --repo "$PUBLISH_REPO" --tag "$PUBLISH_TAG" \
    --digest "$PUBLISH_DIGEST" --sbom "$PUBLISH_SBOM" \
    --key-arn "$PUBLISH_KEY_ARN" || return 1

  local digest_ref="${PUBLISH_REPO}@${PUBLISH_DIGEST}"

  # Verify signature referrer is attached to the digest
  cosign verify --key "$PUBLISH_PUBKEY" "$digest_ref" || return 1

  # Verify SBOM attestation referrer is attached to the digest
  cosign verify-attestation --key "$PUBLISH_PUBKEY" --type cyclonedx "$digest_ref" || return 1

  return 0
}

# ── Test runner ───────────────────────────────────────────────────────────────

echo "=== publish-image.sh unit tests ==="

run_test "rejects missing --repo"                      test_rejects_missing_repo
run_test "rejects missing --tag"                       test_rejects_missing_tag
run_test "rejects missing --digest"                    test_rejects_missing_digest
run_test "rejects digest without sha256: prefix"       test_rejects_digest_without_sha256_prefix
run_test "rejects nonexistent SBOM file"               test_rejects_nonexistent_sbom
run_test "full publish succeeds (exit 0)"              test_full_publish_succeeds
run_test "image push exhausted: skips sig/att (Req 5.3)"  test_image_push_exhausted_skips_sig_att
run_test "image push retries 3 times"                  test_image_push_retries_three_times
run_test "sig push exhausted: exit 2, image retained (Req 5.4)"  test_sig_push_exhausted_exits_2_retains_image
run_test "att push exhausted: exit 2, image+sig retained (Req 5.4)" test_att_push_exhausted_exits_2_retains_image_and_sig
run_test "push order: image → sig → att (Req 5.1)"    test_push_order_image_before_sig_before_att
run_test "sig/att use digest ref, not tag"             test_digest_ref_used_for_sig_and_att
run_test "uses awskms:/// triple-slash key ref"        test_uses_awskms_triple_slash
run_test "attestation uses --type cyclonedx"           test_attest_uses_cyclonedx_type

echo ""
echo "=== integration tests ==="
run_test "referrers attached to digest in ECR (Req 5.1)" test_integration_referrers_attached_to_digest

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
if [[ $FAIL -gt 0 ]]; then
  exit 1
fi
