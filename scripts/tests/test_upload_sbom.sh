#!/usr/bin/env bash
# test_upload_sbom.sh — Unit tests for upload-sbom.sh
#
# Unit tests mock curl via PATH override — no real Dependency-Track required.
# Integration tests (at the bottom) require a live DTrack instance.
#
# Usage:
#   bash scripts/tests/test_upload_sbom.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT_DIR}/../upload-sbom.sh"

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

DTRACK_URL="http://dtrack.internal"
IMAGE_REF="123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp@sha256:abc123"
KEY="test-api-key"

# Mock curl helpers: the script captures $(curl ... --write-out "%{http_code}")
# so the mock just prints the HTTP status code to stdout.

make_curl_200() {
  local dir="$1" logfile="${1}/curl.log"
  cat > "${dir}/curl" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
printf "200"
MOCK
  chmod +x "${dir}/curl"
}

make_curl_500() {
  local dir="$1" logfile="${1}/curl.log"
  cat > "${dir}/curl" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
printf "500"
MOCK
  chmod +x "${dir}/curl"
}

# Simulates a network-level failure (curl exits non-zero without writing to --output file)
make_curl_fail() {
  local dir="$1" logfile="${1}/curl.log"
  cat > "${dir}/curl" <<MOCK
#!/usr/bin/env bash
echo "\$@" >> "${logfile}"
exit 6
MOCK
  chmod +x "${dir}/curl"
}

# Fails the first N calls then succeeds; tracks call count via a counter file
make_curl_fail_n_then_succeed() {
  local dir="$1" fail_count="$2"
  local logfile="${dir}/curl.log"
  local count_file="${dir}/curl_count"
  echo "0" > "$count_file"
  cat > "${dir}/curl" <<MOCK
#!/usr/bin/env bash
echo "call" >> "${logfile}"
c=\$(cat "${count_file}")
c=\$(( c + 1 ))
echo "\$c" > "${count_file}"
if [ "\$c" -le ${fail_count} ]; then
  printf "500"
else
  printf "200"
fi
MOCK
  chmod +x "${dir}/curl"
}

# ── Input validation tests ────────────────────────────────────────────────────

test_rejects_missing_sbom_arg() {
  local exit_code=0
  bash "$SCRIPT" --image "$IMAGE_REF" --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_missing_image_arg() {
  local d="${TMPDIR_TESTS}/t_no_image"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --sbom "${d}/sbom.json" --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_missing_dtrack_url() {
  local d="${TMPDIR_TESTS}/t_no_url"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  local exit_code=0
  bash "$SCRIPT" --sbom "${d}/sbom.json" --image "$IMAGE_REF" --api-key "$KEY" \
    2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

test_rejects_nonexistent_sbom_file() {
  local exit_code=0
  bash "$SCRIPT" --sbom "/nonexistent/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 2 ]]
}

# ── Upload behavior tests ─────────────────────────────────────────────────────

test_upload_succeeds_with_team_and_service() {
  local d="${TMPDIR_TESTS}/t_succeed"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "platform" --service "myapp" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 0 ]]
}

test_project_name_is_team_slash_service() {
  # Req 10.2: project maps to <team>/<service>
  local d="${TMPDIR_TESTS}/t_mapping"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "backend" --service "api" 2>/dev/null

  grep -q 'backend/api' "${d}/curl.log"
}

test_missing_team_routes_to_unassigned() {
  # Req 10.2: missing team/service → project "unassigned"
  local d="${TMPDIR_TESTS}/t_unassigned"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" 2>/dev/null

  grep -q 'unassigned' "${d}/curl.log"
}

test_missing_service_routes_to_unassigned() {
  local d="${TMPDIR_TESTS}/t_no_svc"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "backend" 2>/dev/null

  grep -q 'unassigned' "${d}/curl.log"
}

test_upload_retries_on_http_500() {
  local d="${TMPDIR_TESTS}/t_retry_500"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_fail_n_then_succeed "$d" 2   # fail twice, succeed on 3rd

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "t" --service "s" 2>/dev/null || exit_code=$?

  [[ $exit_code -eq 0 ]] || return 1

  local calls
  calls="$(grep -c '^call' "${d}/curl.log" || true)"
  [[ $calls -eq 3 ]]
}

test_upload_exhausted_exits_1_logs_image() {
  # Req 10.5: on all-retries failure, log the image id and exit 1
  local d="${TMPDIR_TESTS}/t_exhausted"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_500 "$d"

  local exit_code=0
  # Capture stderr (redirected to stdout via 2>&1 1>/dev/null) to verify image ref is logged
  local log_output
  log_output="$(
    PATH="${d}:${PATH}" bash "$SCRIPT" \
      --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
      --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
      --team "t" --service "s" 2>&1 1>/dev/null
  )" || exit_code=$?

  [[ $exit_code -eq 1 ]] || return 1
  echo "$log_output" | grep -q "sha256:abc123"
}

test_network_error_retries_then_exits_1() {
  local d="${TMPDIR_TESTS}/t_net_err"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_fail "$d"

  local exit_code=0
  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "t" --service "s" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 1 ]]
}

test_api_key_env_var_accepted() {
  local d="${TMPDIR_TESTS}/t_env_key"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  local exit_code=0
  DTRACK_API_KEY="env-key" PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" \
    --team "t" --service "s" 2>/dev/null || exit_code=$?
  [[ $exit_code -eq 0 ]]
}

test_trailing_slash_stripped_from_url() {
  local d="${TMPDIR_TESTS}/t_url_slash"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "${DTRACK_URL}/" \
    --api-key "$KEY" --team "t" --service "s" 2>/dev/null

  # URL passed to curl must not contain double slash before /api
  ! grep -q '//api' "${d}/curl.log"
}

test_autocreate_flag_is_set() {
  # DTrack must be told to create the project if it doesn't exist
  local d="${TMPDIR_TESTS}/t_autocreate"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"
  make_curl_200 "$d"

  PATH="${d}:${PATH}" bash "$SCRIPT" \
    --sbom "${d}/sbom.json" --image "$IMAGE_REF" \
    --dtrack-url "$DTRACK_URL" --api-key "$KEY" \
    --team "t" --service "s" 2>/dev/null

  grep -q 'autoCreate=true' "${d}/curl.log"
}

# ── Integration tests (requires live Dependency-Track) ────────────────────────
# Set these env vars to run:
#   DTRACK_TEST_URL       — Dependency-Track API URL
#   DTRACK_TEST_API_KEY   — valid API key
#   DTRACK_TEST_IMAGE     — image reference to use as the image id

test_integration_sbom_lands_in_mapped_project() {
  if [[ -z "${DTRACK_TEST_URL:-}" ]] || [[ -z "${DTRACK_TEST_API_KEY:-}" ]] || \
     [[ -z "${DTRACK_TEST_IMAGE:-}" ]]; then
    echo "  SKIP (set DTRACK_TEST_URL, DTRACK_TEST_API_KEY, DTRACK_TEST_IMAGE)"
    return 0
  fi

  local d="${TMPDIR_TESTS}/t_integration"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  bash "$SCRIPT" \
    --sbom "${d}/sbom.json" \
    --image "$DTRACK_TEST_IMAGE" \
    --dtrack-url "$DTRACK_TEST_URL" \
    --api-key "$DTRACK_TEST_API_KEY" \
    --team "integration-test" \
    --service "upload-sbom" || return 1

  local http_status
  http_status="$(
    curl -s -o /dev/null -w "%{http_code}" \
      -H "X-Api-Key: ${DTRACK_TEST_API_KEY}" \
      "${DTRACK_TEST_URL}/api/v1/project?name=integration-test%2Fupload-sbom"
  )"
  [[ "$http_status" -eq 200 ]]
}

test_integration_outage_does_not_block_publish() {
  # Req 10.5: upload failure must not block publish (CI uses continue-on-error)
  if [[ -z "${DTRACK_TEST_IMAGE:-}" ]]; then
    echo "  SKIP (set DTRACK_TEST_IMAGE)"
    return 0
  fi

  local d="${TMPDIR_TESTS}/t_outage"; mkdir -p "$d"
  make_sbom "${d}/sbom.json"

  local exit_code=0
  bash "$SCRIPT" \
    --sbom "${d}/sbom.json" \
    --image "$DTRACK_TEST_IMAGE" \
    --dtrack-url "http://127.0.0.1:19999" \
    --api-key "dummy-key" \
    --team "t" --service "s" 2>/dev/null || exit_code=$?

  [[ $exit_code -eq 1 ]]
}

# ── Test runner ───────────────────────────────────────────────────────────────

echo "=== upload-sbom.sh unit tests ==="

run_test "rejects missing --sbom argument"              test_rejects_missing_sbom_arg
run_test "rejects missing --image argument"             test_rejects_missing_image_arg
run_test "rejects missing --dtrack-url argument"        test_rejects_missing_dtrack_url
run_test "rejects nonexistent SBOM file"                test_rejects_nonexistent_sbom_file
run_test "upload succeeds with team and service"        test_upload_succeeds_with_team_and_service
run_test "project name is <team>/<service> (Req 10.2)"  test_project_name_is_team_slash_service
run_test "missing team routes to 'unassigned' (Req 10.2)" test_missing_team_routes_to_unassigned
run_test "missing service routes to 'unassigned'"       test_missing_service_routes_to_unassigned
run_test "retries on HTTP 500, succeeds on 3rd"         test_upload_retries_on_http_500
run_test "exhausted: exit 1, image id logged (Req 10.5)" test_upload_exhausted_exits_1_logs_image
run_test "network error: retry then exit 1"             test_network_error_retries_then_exits_1
run_test "DTRACK_API_KEY env var accepted"              test_api_key_env_var_accepted
run_test "trailing slash stripped from URL"             test_trailing_slash_stripped_from_url
run_test "autoCreate=true flag present"                 test_autocreate_flag_is_set

echo ""
echo "=== integration tests ==="
run_test "SBOM lands in mapped project (Req 10.2)"       test_integration_sbom_lands_in_mapped_project
run_test "upload outage does not block publish (Req 10.5)" test_integration_outage_does_not_block_publish

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
if [[ $FAIL -gt 0 ]]; then
  exit 1
fi
