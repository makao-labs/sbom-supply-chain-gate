#!/usr/bin/env bash
# publish-image.sh — Push image, signature, and SBOM attestation to Amazon ECR.
#
# Usage:
#   publish-image.sh --repo <ecr-repo-uri> --tag <tag> --digest <sha256:...> \
#                    --sbom <sbom-file> --key-arn <kms-key-arn>
#
# Push order (Req 5.1): image first → signature → attestation.
# Each step retries up to 3 times with the following failure semantics (Req 5.3, 5.4):
#   - Image push exhausted  → exit 1  (signature and attestation push are skipped)
#   - Sig/att push exhausted → exit 2  (image is retained; failed artifact is named in stderr)
#
# Exit codes:
#   0  — image, signature, and attestation all pushed successfully
#   1  — image push exhausted retries (sig/att push skipped)
#   2  — signature or attestation push exhausted retries (image is retained in ECR)
#   3  — invalid input or prerequisite failure
#
# Requirements satisfied: 5.1, 5.3, 5.4
set -euo pipefail

MAX_ATTEMPTS=3

# ── Argument parsing ──────────────────────────────────────────────────────────

REPO=""
TAG=""
DIGEST=""
SBOM_FILE=""
KEY_ARN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)    REPO="${2:?--repo requires a value}";    shift 2 ;;
    --tag)     TAG="${2:?--tag requires a value}";      shift 2 ;;
    --digest)  DIGEST="${2:?--digest requires a value}"; shift 2 ;;
    --sbom)    SBOM_FILE="${2:?--sbom requires a value}"; shift 2 ;;
    --key-arn) KEY_ARN="${2:?--key-arn requires a value}"; shift 2 ;;
    *)         echo "error: unknown argument: $1" >&2; exit 3 ;;
  esac
done

# ── Input validation ──────────────────────────────────────────────────────────

_missing=""
[[ -z "$REPO" ]]     && _missing="${_missing} --repo"
[[ -z "$TAG" ]]      && _missing="${_missing} --tag"
[[ -z "$DIGEST" ]]   && _missing="${_missing} --digest"
[[ -z "$SBOM_FILE" ]] && _missing="${_missing} --sbom"
[[ -z "$KEY_ARN" ]]  && _missing="${_missing} --key-arn"

if [[ -n "$_missing" ]]; then
  echo "error: missing required arguments:${_missing}" >&2
  echo "usage: publish-image.sh --repo <uri> --tag <tag> --digest <sha256:...> --sbom <file> --key-arn <arn>" >&2
  exit 3
fi

if ! echo "$DIGEST" | grep -q '^sha256:'; then
  echo "error: --digest must start with 'sha256:' (got '${DIGEST}')" >&2
  exit 3
fi

if [[ ! -f "$SBOM_FILE" ]]; then
  echo "error: SBOM file not found: ${SBOM_FILE}" >&2
  exit 3
fi

# Derived refs
FULL_IMAGE_REF="${REPO}:${TAG}"
DIGEST_REF="${REPO}@${DIGEST}"
KMS_REF="awskms:///${KEY_ARN}"

# ── Retry helper ──────────────────────────────────────────────────────────────

run_with_retry() {
  local op_name="$1"
  shift
  local attempt=1

  while [[ $attempt -le $MAX_ATTEMPTS ]]; do
    echo "${op_name}: attempt ${attempt}/${MAX_ATTEMPTS}"
    if "$@"; then
      echo "${op_name}: succeeded on attempt ${attempt}"
      return 0
    fi
    echo "warning: ${op_name} attempt ${attempt}/${MAX_ATTEMPTS} failed" >&2
    attempt=$(( attempt + 1 ))
  done

  echo "error: ${op_name} exhausted ${MAX_ATTEMPTS} attempts" >&2
  return 1
}

# ── Step 1: Push image (Req 5.1) ──────────────────────────────────────────────
# Image must be pushed before signature and attestation referrers (Req 5.1).
# On exhaustion: fail build and skip all sig/att push (Req 5.3).

echo "Pushing image: ${FULL_IMAGE_REF}"
if ! run_with_retry "docker-push" docker push "${FULL_IMAGE_REF}"; then
  echo "error: image push failed — signature and attestation will not be pushed (Req 5.3)" >&2
  exit 1
fi

# ── Step 2: Push signature referrer (Req 5.1) ─────────────────────────────────
# cosign sign pushes the OCI signature referrer bound to the digest.
# On exhaustion: fail build; image is retained (Req 5.4).

echo "Pushing signature referrer: ${DIGEST_REF}"
if ! run_with_retry "cosign-sign" \
      cosign sign --key "$KMS_REF" --yes "${DIGEST_REF}"; then
  echo "error: signature push failed after ${MAX_ATTEMPTS} attempts; image retained in ECR (Req 5.4)" >&2
  echo "  image:  ${FULL_IMAGE_REF}" >&2
  echo "  digest: ${DIGEST_REF}" >&2
  exit 2
fi

# ── Step 3: Push attestation referrer (Req 5.1) ───────────────────────────────
# cosign attest pushes the CycloneDX SBOM attestation as an OCI referrer.
# On exhaustion: fail build; image and signature referrer are retained (Req 5.4).

echo "Pushing SBOM attestation referrer: ${DIGEST_REF}"
if ! run_with_retry "cosign-attest" \
      cosign attest --key "$KMS_REF" --type cyclonedx --predicate "${SBOM_FILE}" --yes "${DIGEST_REF}"; then
  echo "error: attestation push failed after ${MAX_ATTEMPTS} attempts; image and signature retained in ECR (Req 5.4)" >&2
  echo "  image:  ${FULL_IMAGE_REF}" >&2
  echo "  digest: ${DIGEST_REF}" >&2
  exit 2
fi

echo "PUBLISH: SUCCESS"
echo "  image:       ${FULL_IMAGE_REF}"
echo "  digest:      ${DIGEST_REF}"
echo "  signature:   OCI referrer attached"
echo "  attestation: OCI referrer attached (CycloneDX)"
