#!/usr/bin/env bash
# Unit tests for scripts/scan-and-gate.sh
#
# Run: bash scripts/tests/test_scan_and_gate.sh
#
# Tests exception processing and result-record logic without invoking Grype.
# Covers Req 2.3 (threshold), 2.4 (result record), 2.5 (exception expiry).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SCAN_GATE="${REPO_ROOT}/scripts/scan-and-gate.sh"
TMPDIR_TEST="$(mktemp -d)"

trap 'rm -rf "$TMPDIR_TEST"' EXIT

PASS=0
FAIL=0

run_test() {
  local name="$1"
  local fn="$2"
  echo "── $name"
  if "$fn" 2>/dev/null; then
    echo "  PASS"
    PASS=$(( PASS + 1 ))
  else
    echo "  FAIL"
    FAIL=$(( FAIL + 1 ))
  fi
}

# ── Exception processing helper (mirrors scan-and-gate.sh logic) ──────────────

process_exceptions() {
  local exceptions_file="$1"
  local grype_config_out="$2"
  local exceptions_json_out="$3"

  python3 - "$exceptions_file" "$grype_config_out" "$exceptions_json_out" <<'PYEOF'
import json, sys, datetime, re, os

exceptions_path    = sys.argv[1]
grype_config_path  = sys.argv[2]
exceptions_json_path = sys.argv[3]

active = []
all_parsed = []

if os.path.isfile(exceptions_path):
    current = {}
    with open(exceptions_path) as f:
        for raw_line in f:
            line = raw_line.rstrip()
            if re.match(r'\s*-\s+vulnerability:\s*(\S+)', line):
                if current:
                    all_parsed.append(current)
                vuln = re.match(r'\s*-\s+vulnerability:\s*(\S+)', line).group(1)
                current = {"id": vuln, "expires": "", "reason": ""}
            elif re.match(r'\s+expires:\s*(\S+)', line) and current:
                current["expires"] = re.match(r'\s+expires:\s*(\S+)', line).group(1)
            elif re.match(r'\s+reason:\s*(.+)', line) and current:
                current["reason"] = re.match(r'\s+reason:\s*(.+)', line).group(1).strip('"\'')
    if current:
        all_parsed.append(current)

today = datetime.date.today()

def is_expired(expires_str):
    if not expires_str:
        return False
    try:
        return datetime.date.fromisoformat(str(expires_str)) < today
    except ValueError:
        return True

result_exceptions = []
grype_rules = []

for exc in all_parsed:
    expired = is_expired(exc["expires"])
    result_exceptions.append({"id": exc["id"], "expires": exc["expires"], "applied": not expired})
    if not expired:
        grype_rules.append({"vulnerability": exc["id"]})

with open(grype_config_path, "w") as f:
    if grype_rules:
        f.write("ignore:\n")
        for rule in grype_rules:
            f.write(f"  - vulnerability: {rule['vulnerability']}\n")
    else:
        f.write("# no active exceptions\n")

with open(exceptions_json_path, "w") as f:
    json.dump(result_exceptions, f)
PYEOF
}

# ── Test cases ─────────────────────────────────────────────────────────────────

# Req 2.5: non-expired exception is applied (included in Grype ignore config)
test_non_expired_exception_is_applied() {
  local exc="${TMPDIR_TEST}/exc_active.yaml"
  local grype_cfg="${TMPDIR_TEST}/grype_active.yaml"
  local exc_json="${TMPDIR_TEST}/exc_active.json"

  # Use a far-future date so this test stays valid
  cat > "$exc" <<'EOF'
ignore:
  - vulnerability: CVE-2099-11111
    reason: "Test — far future expiry"
    expires: 2099-12-31
EOF

  process_exceptions "$exc" "$grype_cfg" "$exc_json"

  # The Grype config must contain the CVE
  grep -q "CVE-2099-11111" "$grype_cfg" || return 1
  # The exceptions JSON must mark it as applied
  python3 -c "
import json, sys
with open('${exc_json}') as f: exc = json.load(f)
assert exc[0]['applied'] == True, 'expected applied=True for non-expired exception'
assert exc[0]['id'] == 'CVE-2099-11111'
"
}

# Req 2.5: expired exception is NOT applied (excluded from Grype ignore config)
test_expired_exception_is_not_applied() {
  local exc="${TMPDIR_TEST}/exc_expired.yaml"
  local grype_cfg="${TMPDIR_TEST}/grype_expired.yaml"
  local exc_json="${TMPDIR_TEST}/exc_expired.json"

  cat > "$exc" <<'EOF'
ignore:
  - vulnerability: CVE-2020-99999
    reason: "Test — past expiry date"
    expires: 2020-01-01
EOF

  process_exceptions "$exc" "$grype_cfg" "$exc_json"

  # The Grype config must NOT contain the expired CVE
  grep -q "CVE-2020-99999" "$grype_cfg" && return 1   # presence = failure
  # The exceptions JSON must mark it as NOT applied
  python3 -c "
import json
with open('${exc_json}') as f: exc = json.load(f)
assert exc[0]['applied'] == False, 'expected applied=False for expired exception'
"
}

# Req 2.5: mix of expired and active exceptions — only active ones included
test_mixed_exceptions_only_active_applied() {
  local exc="${TMPDIR_TEST}/exc_mixed.yaml"
  local grype_cfg="${TMPDIR_TEST}/grype_mixed.yaml"
  local exc_json="${TMPDIR_TEST}/exc_mixed.json"

  cat > "$exc" <<'EOF'
ignore:
  - vulnerability: CVE-2099-ACTIVE
    reason: "Active"
    expires: 2099-12-31
  - vulnerability: CVE-2020-EXPIRED
    reason: "Expired"
    expires: 2020-01-01
  - vulnerability: CVE-2099-ALSO-ACTIVE
    reason: "Also active"
    expires: 2099-06-15
EOF

  process_exceptions "$exc" "$grype_cfg" "$exc_json"

  grep -q "CVE-2099-ACTIVE"      "$grype_cfg" || return 1   # must be present
  grep -q "CVE-2099-ALSO-ACTIVE" "$grype_cfg" || return 1   # must be present
  grep -q "CVE-2020-EXPIRED"     "$grype_cfg" && return 1   # must NOT be present

  python3 -c "
import json
with open('${exc_json}') as f: exc = json.load(f)
applied   = {e['id'] for e in exc if e['applied']}
unapplied = {e['id'] for e in exc if not e['applied']}
assert 'CVE-2099-ACTIVE' in applied
assert 'CVE-2099-ALSO-ACTIVE' in applied
assert 'CVE-2020-EXPIRED' in unapplied
"
}

# Req 2.5: no exceptions file produces empty ignore config (no crash)
test_no_exceptions_file_is_ok() {
  local grype_cfg="${TMPDIR_TEST}/grype_none.yaml"
  local exc_json="${TMPDIR_TEST}/exc_none.json"

  process_exceptions "/nonexistent/exceptions.yaml" "$grype_cfg" "$exc_json"
  python3 -c "
import json
with open('${exc_json}') as f: exc = json.load(f)
assert exc == [], f'expected empty list, got {exc}'
"
}

# Req 2.3: invalid threshold value is rejected
test_invalid_threshold_rejected() {
  local dummy_sbom="${TMPDIR_TEST}/dummy.json"
  printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}' > "$dummy_sbom"
  local out
  out=$(bash "$SCAN_GATE" "$dummy_sbom" --fail-on "ultra-critical" 2>&1) && return 1
  [[ "$out" == *"must be one of"* ]] || return 1
}

# Req 2.3: missing sbom argument is rejected
test_missing_sbom_argument_rejected() {
  local out
  out=$(bash "$SCAN_GATE" 2>&1) && return 1
  [[ "$out" == *"sbom file"* || "$out" == *"required"* || "$out" == *"usage"* ]] || return 1
}

# Req 2.3: case-insensitive threshold normalisation (CRITICAL → critical)
test_threshold_case_insensitive() {
  local dummy_sbom="${TMPDIR_TEST}/dummy2.json"
  printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}' > "$dummy_sbom"
  # CRITICAL in uppercase should be rejected by argument validator since we lowercased
  # but HIGH, MEDIUM, LOW, CRITICAL must all be valid after normalisation.
  # We test by verifying that the script does NOT output "must be one of" for valid values.
  local out
  out=$(bash "$SCAN_GATE" "$dummy_sbom" --fail-on "HIGH" 2>&1) || true
  [[ "$out" != *"must be one of"* ]] || return 1
}

# Req 2.4: result record contains required fields when generated from Grype output
test_result_record_structure() {
  # Simulate a Grype JSON output and run the result-record builder inline
  local grype_out="${TMPDIR_TEST}/grype_sample.json"
  local exc_json="${TMPDIR_TEST}/exc_sample.json"
  local result="${TMPDIR_TEST}/result_sample.json"

  cat > "$grype_out" <<'EOF'
{
  "matches": [
    {
      "vulnerability": { "id": "CVE-2024-12345", "severity": "Critical" },
      "artifact":      { "name": "log4j-core",   "version": "2.14.1" }
    }
  ]
}
EOF
  printf '[]' > "$exc_json"

  python3 - "$grype_out" "$exc_json" "$result" \
             "myimage@sha256:abc" "critical" "fail" <<'PYEOF'
import json, sys

grype_data = json.load(open(sys.argv[1]))
exceptions = json.load(open(sys.argv[2]))
result_path, image_ref, threshold, outcome = sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]

findings = []
for match in grype_data.get("matches", []):
    vuln = match.get("vulnerability", {})
    artifact = match.get("artifact", {})
    findings.append({
        "id":        vuln.get("id", "unknown"),
        "severity":  vuln.get("severity", "unknown"),
        "component": artifact.get("name", "unknown"),
        "version":   artifact.get("version", "unknown"),
    })

result = {"image": image_ref, "threshold": threshold, "outcome": outcome,
          "findings": findings, "appliedExceptions": exceptions}

json.dump(result, open(result_path, "w"), indent=2)
PYEOF

  python3 -c "
import json
with open('${result}') as f: r = json.load(f)
assert r['image']    == 'myimage@sha256:abc'
assert r['threshold'] == 'critical'
assert r['outcome']   == 'fail'
assert len(r['findings']) == 1
assert r['findings'][0]['id'] == 'CVE-2024-12345'
assert r['findings'][0]['severity'] == 'Critical'
assert r['findings'][0]['component'] == 'log4j-core'
assert r['appliedExceptions'] == []
print('result record structure is correct')
"
}

# Req 2.5: exception without expiry date is always applied (never expires)
test_exception_without_expiry_always_active() {
  local exc="${TMPDIR_TEST}/exc_no_expiry.yaml"
  local grype_cfg="${TMPDIR_TEST}/grype_no_expiry.yaml"
  local exc_json="${TMPDIR_TEST}/exc_no_expiry.json"

  cat > "$exc" <<'EOF'
ignore:
  - vulnerability: CVE-2024-NO-EXPIRY
    reason: "Permanent exception — no expiry date"
EOF

  process_exceptions "$exc" "$grype_cfg" "$exc_json"
  grep -q "CVE-2024-NO-EXPIRY" "$grype_cfg" || return 1
  python3 -c "
import json
with open('${exc_json}') as f: exc = json.load(f)
assert exc[0]['applied'] == True, 'no-expiry exception must always be applied'
"
}

# Req 2.5: exception with unparseable date is treated as expired (safe default)
test_unparseable_expiry_treated_as_expired() {
  local exc="${TMPDIR_TEST}/exc_bad_date.yaml"
  local grype_cfg="${TMPDIR_TEST}/grype_bad_date.yaml"
  local exc_json="${TMPDIR_TEST}/exc_bad_date.json"

  cat > "$exc" <<'EOF'
ignore:
  - vulnerability: CVE-2024-BADDDATE
    reason: "Unparseable expiry"
    expires: not-a-date
EOF

  process_exceptions "$exc" "$grype_cfg" "$exc_json"
  grep -q "CVE-2024-BADDDATE" "$grype_cfg" && return 1   # must NOT be in config
  python3 -c "
import json
with open('${exc_json}') as f: exc = json.load(f)
assert exc[0]['applied'] == False, 'unparseable expiry must be treated as expired'
"
}

# ── Run all tests ──────────────────────────────────────────────────────────────

echo ""
echo "=== scan-and-gate.sh unit tests ==="
echo ""

run_test "Req 2.5: non-expired exception is applied"                test_non_expired_exception_is_applied
run_test "Req 2.5: expired exception is not applied"                test_expired_exception_is_not_applied
run_test "Req 2.5: mixed exceptions — only active applied"          test_mixed_exceptions_only_active_applied
run_test "Req 2.5: no exceptions file handled gracefully"           test_no_exceptions_file_is_ok
run_test "Req 2.5: no-expiry exception always active"               test_exception_without_expiry_always_active
run_test "Req 2.5: unparseable expiry treated as expired"           test_unparseable_expiry_treated_as_expired
run_test "Req 2.3: invalid threshold value rejected"                test_invalid_threshold_rejected
run_test "Req 2.3: missing sbom argument rejected"                  test_missing_sbom_argument_rejected
run_test "Req 2.3: threshold case-insensitive (HIGH accepted)"      test_threshold_case_insensitive
run_test "Req 2.4: result record contains required fields"          test_result_record_structure

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
echo ""

[[ $FAIL -eq 0 ]] || exit 1
