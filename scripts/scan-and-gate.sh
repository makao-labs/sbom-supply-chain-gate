#!/usr/bin/env bash
# scan-and-gate.sh — Grype vulnerability scanner with exception handling.
#
# Usage:
#   scan-and-gate.sh <sbom-file> [--fail-on <severity>] [--exceptions <file>]
#                    [--image-ref <ref>] [--result-file <path>]
#
# Exit codes:
#   0  — scan passed (no findings at/above threshold, after exceptions applied)
#   1  — scan failed (findings at/above threshold remain after exceptions)
#   2  — scanner error or timeout (fail closed — Req 2.6)
#
# Requirements satisfied: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6
set -euo pipefail

TIMEOUT=300         # Req 2.1, 2.6: fail if scan exceeds 300 seconds
VALID_SEVERITIES="critical high medium low"

# ── Argument parsing ──────────────────────────────────────────────────────────

SBOM_FILE=""
FAIL_ON="critical"  # Req 2.3: default threshold
EXCEPTIONS_FILE=""
IMAGE_REF="unknown"
RESULT_FILE="${SCAN_RESULT_FILE:-scan-result.json}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fail-on)     FAIL_ON="${2:?--fail-on requires a value}";     shift 2 ;;
    --exceptions)  EXCEPTIONS_FILE="${2:?--exceptions requires a value}"; shift 2 ;;
    --image-ref)   IMAGE_REF="${2:?--image-ref requires a value}"; shift 2 ;;
    --result-file) RESULT_FILE="${2:?--result-file requires a value}"; shift 2 ;;
    -*)            echo "error: unknown flag: $1" >&2; exit 2 ;;
    *)             SBOM_FILE="$1"; shift ;;
  esac
done

if [[ -z "$SBOM_FILE" ]]; then
  echo "error: sbom file argument required" >&2
  echo "usage: scan-and-gate.sh <sbom-file> [--fail-on <severity>] [--exceptions <file>] [--image-ref <ref>] [--result-file <path>]" >&2
  exit 2
fi

if [[ ! -f "$SBOM_FILE" ]]; then
  echo "error: SBOM file not found: ${SBOM_FILE}" >&2
  exit 2
fi

# Req 2.3: validate and normalise the threshold value (tr for bash 3 compat)
FAIL_ON="$(echo "$FAIL_ON" | tr '[:upper:]' '[:lower:]')"
if ! echo "$VALID_SEVERITIES" | grep -qw "$FAIL_ON"; then
  echo "error: --fail-on must be one of: ${VALID_SEVERITIES} (got '${FAIL_ON}')" >&2
  exit 2
fi

# ── Exception processing ──────────────────────────────────────────────────────
# Req 2.5: parse exceptions.yaml, filter expired entries, build Grype ignore config.

TMPDIR_GATE="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_GATE"' EXIT

GRYPE_CONFIG="${TMPDIR_GATE}/grype-config.yaml"
EXCEPTIONS_JSON="${TMPDIR_GATE}/exceptions.json"   # machine-readable for result record

# Parse exceptions.yaml → filter expired → write active-exceptions JSON + Grype config
python3 - "$EXCEPTIONS_FILE" "$GRYPE_CONFIG" "$EXCEPTIONS_JSON" <<'PYEOF'
import json, sys, datetime, re, os

exceptions_path = sys.argv[1]
grype_config_path = sys.argv[2]
exceptions_json_path = sys.argv[3]

active = []    # will become Grype ignore rules
all_parsed = []  # for the result record

if exceptions_path and os.path.isfile(exceptions_path):
    # Simple line-by-line YAML parser for our known exceptions.yaml shape.
    # Avoids requiring pyyaml in CI environments that don't have it.
    current = {}
    with open(exceptions_path) as f:
        for raw_line in f:
            line = raw_line.rstrip()
            # New list item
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
    """Return True if the exception is expired — expired entries are NOT applied (Req 2.5)."""
    if not expires_str:
        return False  # no expiry means always active
    try:
        return datetime.date.fromisoformat(str(expires_str)) < today
    except ValueError:
        return True  # unparseable date → treat as expired (safe default)

result_exceptions = []
grype_rules = []

for exc in all_parsed:
    expired = is_expired(exc["expires"])
    result_exceptions.append({
        "id": exc["id"],
        "expires": exc["expires"],
        "applied": not expired,
    })
    if not expired:
        # Grype ignore rule format
        grype_rules.append({"vulnerability": exc["id"]})

# Write Grype config with active ignore rules
with open(grype_config_path, "w") as f:
    if grype_rules:
        f.write("ignore:\n")
        for rule in grype_rules:
            f.write(f"  - vulnerability: {rule['vulnerability']}\n")
    else:
        f.write("# no active exceptions\n")

# Write exceptions JSON for the result record
with open(exceptions_json_path, "w") as f:
    json.dump(result_exceptions, f)

applied = [e for e in result_exceptions if e["applied"]]
expired_count = len(result_exceptions) - len(applied)
print(f"Exceptions: {len(all_parsed)} total, {len(applied)} active, {expired_count} expired")
PYEOF

# ── Grype scan ────────────────────────────────────────────────────────────────

GRYPE_OUT="${TMPDIR_GATE}/grype.json"

echo "Scanning SBOM: ${SBOM_FILE} (threshold: ${FAIL_ON})"

SCAN_OUTCOME="pass"
GRYPE_EXIT=0

set +e
timeout "$TIMEOUT" grype "sbom:${SBOM_FILE}" \
  --fail-on "$FAIL_ON" \
  --config "$GRYPE_CONFIG" \
  --output json \
  > "$GRYPE_OUT" 2>&1
GRYPE_EXIT=$?
set -e

if [[ $GRYPE_EXIT -eq 124 ]]; then
  echo "error: scanner timed out after ${TIMEOUT}s — failing closed (Req 2.6)" >&2
  # Write partial result record before exiting
  echo '{"outcome":"error","error":"scanner_timeout"}' > "$RESULT_FILE"
  exit 2
elif [[ $GRYPE_EXIT -eq 2 ]]; then
  echo "error: Grype internal error (exit 2) — failing closed (Req 2.6)" >&2
  echo '{"outcome":"error","error":"scanner_error"}' > "$RESULT_FILE"
  exit 2
elif [[ $GRYPE_EXIT -eq 1 ]]; then
  SCAN_OUTCOME="fail"
elif [[ $GRYPE_EXIT -ne 0 ]]; then
  echo "error: Grype exited with unexpected code ${GRYPE_EXIT} — failing closed (Req 2.6)" >&2
  echo '{"outcome":"error","error":"scanner_error"}' > "$RESULT_FILE"
  exit 2
fi

# ── Build scan result record (Req 2.4) ────────────────────────────────────────

python3 - "$GRYPE_OUT" "$EXCEPTIONS_JSON" "$RESULT_FILE" \
         "$IMAGE_REF" "$FAIL_ON" "$SCAN_OUTCOME" <<'PYEOF'
import json, sys

grype_out_path    = sys.argv[1]
exceptions_path   = sys.argv[2]
result_path       = sys.argv[3]
image_ref         = sys.argv[4]
threshold         = sys.argv[5]
outcome           = sys.argv[6]

try:
    with open(grype_out_path) as f:
        grype_data = json.load(f)
except (json.JSONDecodeError, FileNotFoundError):
    grype_data = {}

with open(exceptions_path) as f:
    exceptions = json.load(f)

# Extract findings from Grype matches (Req 2.4)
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

result = {
    "image":             image_ref,
    "threshold":         threshold,
    "outcome":           outcome,
    "findings":          findings,
    "appliedExceptions": exceptions,
}

with open(result_path, "w") as f:
    json.dump(result, f, indent=2)

above = [f for f in findings if f["severity"].lower() in ("critical","high","medium","low")
         and ("critical high medium low".split().index(f["severity"].lower()) <=
              "critical high medium low".split().index(threshold.lower()))]
print(f"Findings: {len(findings)} total, {len(above)} at/above threshold '{threshold}'")
print(f"Scan result written to: {result_path}")
PYEOF

# ── Final exit ────────────────────────────────────────────────────────────────

if [[ "$SCAN_OUTCOME" == "fail" ]]; then
  echo "GATE: FAIL — ${FAIL_ON}+ vulnerabilities found (Req 2.2)" >&2
  exit 1
fi

echo "GATE: PASS"
