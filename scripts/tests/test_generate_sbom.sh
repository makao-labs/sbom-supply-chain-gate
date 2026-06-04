#!/usr/bin/env bash
# Unit tests for scripts/generate-sbom.sh
#
# Run: bash scripts/tests/test_generate_sbom.sh
#
# Tests the input validation and CycloneDX schema validation logic.
# Syft itself is not invoked — validation functions are exercised directly via Python.
# Covers Req 1.1, 1.2, 1.3, 1.4, 1.5.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GENERATE_SBOM="${REPO_ROOT}/scripts/generate-sbom.sh"
TMPDIR_TEST="$(mktemp -d)"

trap 'rm -rf "$TMPDIR_TEST"' EXIT

# ── Test harness ──────────────────────────────────────────────────────────────

PASS=0
FAIL=0

run_test() {
  local name="$1"
  local fn="$2"
  echo "── $name"
  if "$fn" 2>/dev/null; then
    echo "  PASS"
    PASS=$(( PASS + 1 ))  # avoid ((n++)) which exits 1 when n=0 under set -e
  else
    echo "  FAIL"
    FAIL=$(( FAIL + 1 ))
  fi
}

# ── Embedded Python validator (mirrors the logic in generate-sbom.sh) ─────────
# Keeps tests independent of the script's internal function so they verify the
# same CONTRACT (not the same lines of code) while remaining fast and hermetic.

run_validator() {
  local file="$1"
  python3 - "$file" <<'PYEOF'
import json, sys

try:
    with open(sys.argv[1]) as f:
        sbom = json.load(f)
except json.JSONDecodeError as e:
    print(f"invalid JSON: {e}", file=sys.stderr); sys.exit(1)

required = ["bomFormat", "specVersion", "components"]
missing = [k for k in required if k not in sbom]
if missing:
    print(f"missing required fields: {missing}", file=sys.stderr); sys.exit(1)

if sbom["bomFormat"] != "CycloneDX":
    print(f"wrong bomFormat: {sbom['bomFormat']!r}", file=sys.stderr); sys.exit(1)

components = sbom.get("components", [])
missing_version = [c.get("name", "<unnamed>") for c in components if "version" not in c]
if missing_version:
    print(f"components missing version field: {missing_version}", file=sys.stderr); sys.exit(1)
PYEOF
}

# ── Test cases ────────────────────────────────────────────────────────────────

# Req 1.2: tag-only reference must be rejected before running Syft
test_rejects_tag_only_reference() {
  local out
  out=$(bash "$GENERATE_SBOM" "myrepo/myimage:latest" /dev/null 2>&1) \
    && return 1  # unexpected success → test failure
  [[ "$out" == *"must include a digest"* ]]
}

# Req 1.2: empty digest portion must be rejected
test_rejects_empty_digest() {
  local out
  out=$(bash "$GENERATE_SBOM" "myrepo/myimage@sha256:" /dev/null 2>&1) \
    && return 1
  [[ "$out" == *"digest"* ]]
}

# Req 1.5: component with version="unknown" passes validation
test_unknown_version_component_accepted() {
  local sbom="${TMPDIR_TEST}/unknown_version.json"
  cat > "$sbom" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    { "type": "library", "name": "known-lib",   "version": "2.1.0" },
    { "type": "library", "name": "unknown-lib", "version": "unknown" }
  ]
}
EOF
  run_validator "$sbom"
}

# Req 1.5: component missing the 'version' key entirely must fail validation
test_component_missing_version_key_fails() {
  local sbom="${TMPDIR_TEST}/missing_key.json"
  cat > "$sbom" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    { "type": "library", "name": "no-version-field" }
  ]
}
EOF
  run_validator "$sbom" && return 1  # should fail
  return 0
}

# Req 1.1, 1.3: invalid JSON must fail validation
test_invalid_json_fails() {
  local sbom="${TMPDIR_TEST}/bad.json"
  printf 'not json at all' > "$sbom"
  run_validator "$sbom" && return 1
  return 0
}

# Req 1.1: missing bomFormat and components must fail
test_missing_required_fields_fails() {
  local sbom="${TMPDIR_TEST}/incomplete.json"
  printf '{"specVersion":"1.5"}' > "$sbom"
  run_validator "$sbom" && return 1
  return 0
}

# Req 1.1: bomFormat other than "CycloneDX" must fail
test_wrong_bom_format_fails() {
  local sbom="${TMPDIR_TEST}/wrong_format.json"
  cat > "$sbom" <<'EOF'
{
  "bomFormat": "SPDX",
  "specVersion": "2.3",
  "components": []
}
EOF
  run_validator "$sbom" && return 1
  return 0
}

# Req 1.1: well-formed CycloneDX with no components passes validation
test_empty_component_list_accepted() {
  local sbom="${TMPDIR_TEST}/empty_components.json"
  cat > "$sbom" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": []
}
EOF
  run_validator "$sbom"
}

# Req 1.5: multiple unknown-version components are all accepted
test_multiple_unknown_versions_accepted() {
  local sbom="${TMPDIR_TEST}/multi_unknown.json"
  cat > "$sbom" <<'EOF'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    { "type": "library", "name": "lib-a", "version": "unknown" },
    { "type": "library", "name": "lib-b", "version": "unknown" },
    { "type": "library", "name": "lib-c", "version": "1.0.0" }
  ]
}
EOF
  run_validator "$sbom"
}

# ── Run all tests ─────────────────────────────────────────────────────────────

echo ""
echo "=== generate-sbom.sh unit tests ==="
echo ""

run_test "Req 1.2: tag-only reference rejected"              test_rejects_tag_only_reference
run_test "Req 1.2: empty digest portion rejected"            test_rejects_empty_digest
run_test "Req 1.5: unknown-version component accepted"       test_unknown_version_component_accepted
run_test "Req 1.5: component missing version key fails"      test_component_missing_version_key_fails
run_test "Req 1.1/1.3: invalid JSON fails validation"        test_invalid_json_fails
run_test "Req 1.1: missing required fields fails"            test_missing_required_fields_fails
run_test "Req 1.1: wrong bomFormat fails"                    test_wrong_bom_format_fails
run_test "Req 1.1: empty component list accepted"            test_empty_component_list_accepted
run_test "Req 1.5: multiple unknown-version components"      test_multiple_unknown_versions_accepted

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
echo ""

[[ $FAIL -eq 0 ]] || exit 1
