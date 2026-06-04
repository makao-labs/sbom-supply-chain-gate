#!/usr/bin/env bash
# sign-and-attest.sh — cosign image signing and SBOM attestation via AWS KMS.
#
# Usage:
#   sign-and-attest.sh <image-ref> <sbom-file> --key-arn <arn>
#
# <image-ref> MUST include the digest: <registry>/<image>@sha256:<digest>
# Signs the image digest, then attaches the CycloneDX SBOM as a signed attestation.
# Both operations target the digest, never a mutable tag (Req 3.3).
#
# Exit codes:
#   0  — signed and attested successfully
#   1  — KMS operation exhausted retries (Req 3.4, 3.5)
#   2  — invalid input or prerequisite failure
#
# Requirements satisfied: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6
set -euo pipefail

MAX_ATTEMPTS=3

# ── Argument parsing ──────────────────────────────────────────────────────────

IMAGE_REF=""
SBOM_FILE=""
KEY_ARN=""
_POS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key-arn)
      KEY_ARN="${2:?--key-arn requires a value}"
      shift 2
      ;;
    -*)
      echo "error: unknown flag: $1" >&2
      exit 2
      ;;
    *)
      _POS=$(( _POS + 1 ))
      if [[ $_POS -eq 1 ]]; then
        IMAGE_REF="$1"
      elif [[ $_POS -eq 2 ]]; then
        SBOM_FILE="$1"
      else
        echo "error: unexpected positional argument: $1" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

# ── Input validation ──────────────────────────────────────────────────────────

if [[ -z "$IMAGE_REF" ]]; then
  echo "error: image-ref argument required" >&2
  echo "usage: sign-and-attest.sh <image-ref> <sbom-file> --key-arn <arn>" >&2
  exit 2
fi

if [[ -z "$SBOM_FILE" ]]; then
  echo "error: sbom-file argument required" >&2
  echo "usage: sign-and-attest.sh <image-ref> <sbom-file> --key-arn <arn>" >&2
  exit 2
fi

if [[ -z "$KEY_ARN" ]]; then
  echo "error: --key-arn is required" >&2
  exit 2
fi

# Req 3.3: signing must target a digest, not a mutable tag — re-tagging must invalidate verification
if ! echo "$IMAGE_REF" | grep -q '@sha256:'; then
  echo "error: image-ref must include a digest (@sha256:...) — re-tagging must invalidate verification (Req 3.3)" >&2
  echo "  got: ${IMAGE_REF}" >&2
  exit 2
fi

if [[ ! -f "$SBOM_FILE" ]]; then
  echo "error: SBOM file not found: ${SBOM_FILE}" >&2
  exit 2
fi

# ── Retry helper ──────────────────────────────────────────────────────────────
# Retries a command up to MAX_ATTEMPTS times with immediate failure propagation (Req 3.4).
# Prints attempt progress to stdout; errors to stderr.
# Returns 0 on first success, 1 after all attempts fail.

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

  echo "error: ${op_name} exhausted ${MAX_ATTEMPTS} attempts — failing closed (Req 3.4)" >&2
  return 1
}

# cosign uses awskms:/// (triple slash) — key material never leaves KMS (Req 3.6)
KMS_REF="awskms:///${KEY_ARN}"

# ── Step 1: Sign the image digest (Req 3.1) ───────────────────────────────────
# Fail immediately on exhaustion; attestation is NOT attempted (Req 3.5 — no partial artifacts).

echo "Signing: ${IMAGE_REF}"
if ! run_with_retry "cosign-sign" \
      cosign sign --key "$KMS_REF" --yes "${IMAGE_REF}"; then
  echo "error: image signing failed — attestation will not be published (Req 3.5)" >&2
  exit 1
fi

# ── Step 2: Attest the SBOM (Req 3.2) ────────────────────────────────────────
# CycloneDX attestation is bound to the same digest; fails with exit 1 on exhaustion.

echo "Attesting SBOM: ${SBOM_FILE} → ${IMAGE_REF}"
if ! run_with_retry "cosign-attest" \
      cosign attest --key "$KMS_REF" --type cyclonedx --predicate "${SBOM_FILE}" --yes "${IMAGE_REF}"; then
  echo "error: SBOM attestation exhausted ${MAX_ATTEMPTS} attempts (Req 3.4)" >&2
  exit 1
fi

echo "SIGN+ATTEST: SUCCESS — ${IMAGE_REF}"
