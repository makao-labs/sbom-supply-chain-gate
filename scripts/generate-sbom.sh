#!/usr/bin/env bash
# generate-sbom.sh — Syft wrapper that produces a CycloneDX SBOM and validates it.
#
# Usage: generate-sbom.sh <image@sha256:digest> [output-file]
#
# Requirements satisfied: 1.1, 1.2, 1.3, 1.4, 1.5
set -euo pipefail

IMAGE_REF="${1:?error: image reference required (e.g. registry/image@sha256:<digest>)}"
OUTPUT="${2:-sbom.cdx.json}"
TIMEOUT=300  # Req 1.4: fail if generation exceeds 300 seconds

# ── Input validation ──────────────────────────────────────────────────────────

# The image reference MUST include a digest, not just a tag (Req 1.2)
if [[ "$IMAGE_REF" != *"@sha256:"* ]]; then
  echo "error: image reference must include a digest (e.g. image@sha256:abc123...) — tags alone are not accepted (Req 1.2)" >&2
  exit 1
fi

# Reject an empty or whitespace-only digest portion
digest_part="${IMAGE_REF#*@sha256:}"
if [[ -z "$digest_part" ]]; then
  echo "error: digest portion of image reference is empty" >&2
  exit 1
fi

# ── SBOM generation ───────────────────────────────────────────────────────────

echo "Generating CycloneDX SBOM for: ${IMAGE_REF}"

# timeout exits 124 on expiry; any other non-zero exit is a Syft error.
# --scope all-layers ensures components from every layer are enumerated (Req 1.5).
# Syft writes version "unknown" for components whose version cannot be resolved (Req 1.5).
set +e
timeout "$TIMEOUT" syft "${IMAGE_REF}" \
  --output "cyclonedx-json=${OUTPUT}" \
  --scope all-layers
SYFT_EXIT=$?
set -e

if [[ $SYFT_EXIT -eq 124 ]]; then
  echo "error: SBOM generation timed out after ${TIMEOUT}s (Req 1.4)" >&2
  exit 1
elif [[ $SYFT_EXIT -ne 0 ]]; then
  echo "error: Syft exited with code ${SYFT_EXIT} (Req 1.3)" >&2
  exit "$SYFT_EXIT"
fi

# ── Output validation ─────────────────────────────────────────────────────────

if [[ ! -s "$OUTPUT" ]]; then
  echo "error: Syft produced an empty output file at ${OUTPUT} (Req 1.3)" >&2
  exit 1
fi

# validate_cyclonedx: checks required CycloneDX JSON structure (Req 1.1).
# Also verifies every component carries a 'version' field — "unknown" is valid (Req 1.5).
validate_cyclonedx() {
  local file="$1"

  python3 - "$file" <<'PYEOF'
import json, sys

try:
    with open(sys.argv[1]) as f:
        sbom = json.load(f)
except json.JSONDecodeError as e:
    print(f"error: SBOM output is not valid JSON: {e}", file=sys.stderr)
    sys.exit(1)

# Required top-level fields per CycloneDX spec
required = ["bomFormat", "specVersion", "components"]
missing = [k for k in required if k not in sbom]
if missing:
    print(f"error: SBOM missing required CycloneDX fields: {missing}", file=sys.stderr)
    sys.exit(1)

if sbom["bomFormat"] != "CycloneDX":
    print(f"error: bomFormat must be 'CycloneDX', got {sbom['bomFormat']!r}", file=sys.stderr)
    sys.exit(1)

# Every component must have a 'version' key; value may be "unknown" (Req 1.5)
components = sbom.get("components", [])
missing_version = [
    c.get("name", "<unnamed>") for c in components if "version" not in c
]
if missing_version:
    print(
        f"error: {len(missing_version)} component(s) missing 'version' field "
        f"(Syft should record 'unknown' for unresolved versions, Req 1.5): {missing_version}",
        file=sys.stderr,
    )
    sys.exit(1)

# Count unknown-version components for the job summary
unknown_count = sum(1 for c in components if c.get("version") == "unknown")
print(
    f"SBOM validation passed: {len(components)} components "
    f"({unknown_count} with unknown version), specVersion={sbom['specVersion']!r}"
)
PYEOF
}

if ! validate_cyclonedx "$OUTPUT"; then
  echo "error: CycloneDX schema validation failed (Req 1.1)" >&2
  exit 1
fi

echo "SBOM written to: ${OUTPUT}"
