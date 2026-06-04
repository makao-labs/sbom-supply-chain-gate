#!/usr/bin/env bash
# upload-sbom.sh — Upload a CycloneDX SBOM to Dependency-Track (non-blocking).
#
# Usage:
#   upload-sbom.sh --sbom <file> --image <image-ref> --dtrack-url <url> \
#                  [--team <team>] [--service <service>] [--api-key <key>] \
#                  [--project-version <version>]
#
# Project mapping (Req 10.2):
#   Both --team and --service provided → project name "<team>/<service>"
#   Either missing                    → project name "unassigned"; mapping failure logged
#
# Retry: up to 3 attempts, each with a 60-second timeout (Req 10.1, 10.3).
# On exhaustion: logs the image identifier and exits 1.
# The CI template runs this job with continue-on-error: true so publish is unaffected (Req 10.5).
#
# Exit codes:
#   0  — SBOM uploaded successfully
#   1  — upload failed after 3 attempts (image id logged to stderr)
#   2  — invalid input or prerequisite failure
#
# Requirements satisfied: 10.1, 10.2, 10.3, 10.5
set -euo pipefail

MAX_ATTEMPTS=3
UPLOAD_TIMEOUT=60  # Req 10.1, 10.3: curl --max-time enforces per-attempt timeout

# ── Argument parsing ──────────────────────────────────────────────────────────

SBOM_FILE=""
IMAGE_REF=""
DTRACK_URL=""
TEAM=""
SERVICE=""
API_KEY="${DTRACK_API_KEY:-}"    # also accepted via env var
PROJECT_VERSION="latest"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sbom)             SBOM_FILE="${2:?--sbom requires a value}";            shift 2 ;;
    --image)            IMAGE_REF="${2:?--image requires a value}";           shift 2 ;;
    --dtrack-url)       DTRACK_URL="${2:?--dtrack-url requires a value}";     shift 2 ;;
    --team)             TEAM="${2:?--team requires a value}";                 shift 2 ;;
    --service)          SERVICE="${2:?--service requires a value}";           shift 2 ;;
    --api-key)          API_KEY="${2:?--api-key requires a value}";           shift 2 ;;
    --project-version)  PROJECT_VERSION="${2:?--project-version requires a value}"; shift 2 ;;
    *)                  echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done

# ── Input validation ──────────────────────────────────────────────────────────

_missing=""
[[ -z "$SBOM_FILE" ]]   && _missing="${_missing} --sbom"
[[ -z "$IMAGE_REF" ]]   && _missing="${_missing} --image"
[[ -z "$DTRACK_URL" ]]  && _missing="${_missing} --dtrack-url"

if [[ -n "$_missing" ]]; then
  echo "error: missing required arguments:${_missing}" >&2
  echo "usage: upload-sbom.sh --sbom <file> --image <ref> --dtrack-url <url> [--team <t> --service <s>] [--api-key <k>]" >&2
  exit 2
fi

if [[ ! -f "$SBOM_FILE" ]]; then
  echo "error: SBOM file not found: ${SBOM_FILE}" >&2
  exit 2
fi

# Remove trailing slash from URL to ensure consistent endpoint construction
DTRACK_URL="${DTRACK_URL%/}"

# ── Project name resolution (Req 10.2) ────────────────────────────────────────

MAPPING_FAILURE=false

if [[ -n "$TEAM" && -n "$SERVICE" ]]; then
  PROJECT_NAME="${TEAM}/${SERVICE}"
  echo "Project mapping: ${PROJECT_NAME}"
else
  PROJECT_NAME="unassigned"
  MAPPING_FAILURE=true
  echo "warning: --team and/or --service not provided — uploading to 'unassigned' project (Req 10.2)" >&2
  echo "  image: ${IMAGE_REF}" >&2
  echo "  team:    ${TEAM:-<missing>}" >&2
  echo "  service: ${SERVICE:-<missing>}" >&2
fi

# ── Upload with retry (Req 10.1, 10.3) ────────────────────────────────────────

do_upload() {
  local http_status response_body tmpfile
  tmpfile="$(mktemp)"

  # PUT /api/v1/bom — multipart upload; autoCreate=true provisions the project if absent
  # --max-time enforces the 60-second per-attempt timeout (Req 10.1, 10.3)
  http_status="$(
    curl \
      --silent \
      --max-time "$UPLOAD_TIMEOUT" \
      --output "$tmpfile" \
      --write-out "%{http_code}" \
      --request PUT \
      --header "X-Api-Key: ${API_KEY}" \
      -F "projectName=${PROJECT_NAME}" \
      -F "projectVersion=${PROJECT_VERSION}" \
      -F "autoCreate=true" \
      -F "bom=@${SBOM_FILE};type=application/vnd.cyclonedx+json" \
      "${DTRACK_URL}/api/v1/bom"
  )" || { rm -f "$tmpfile"; return 1; }

  response_body="$(cat "$tmpfile")"
  rm -f "$tmpfile"

  case "$http_status" in
    200|201) return 0 ;;
    *)
      echo "warning: Dependency-Track returned HTTP ${http_status}" >&2
      [[ -n "$response_body" ]] && echo "  response: ${response_body}" >&2
      return 1
      ;;
  esac
}

UPLOAD_OUTCOME=0
attempt=1
while [[ $attempt -le $MAX_ATTEMPTS ]]; do
  echo "Upload attempt ${attempt}/${MAX_ATTEMPTS}: ${DTRACK_URL}/api/v1/bom → project '${PROJECT_NAME}'"
  if do_upload; then
    echo "SBOM uploaded: ${IMAGE_REF} → project '${PROJECT_NAME}'"
    [[ "$MAPPING_FAILURE" == "true" ]] && echo "MAPPING_FAILURE: image uploaded to 'unassigned' — update team/service mapping (Req 10.2)"
    exit 0
  fi
  echo "warning: upload attempt ${attempt}/${MAX_ATTEMPTS} failed" >&2
  attempt=$(( attempt + 1 ))
done

# Req 10.5: log the image id; exit 1; CI template runs this with continue-on-error
echo "error: SBOM upload failed after ${MAX_ATTEMPTS} attempts — image: ${IMAGE_REF}" >&2
exit 1
