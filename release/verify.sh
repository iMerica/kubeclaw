#!/usr/bin/env bash
# Independent verifier for KubeClaw release artifacts.
# Verifies:
#   1. Cosign keyless bundle signature on checksums.txt
#   2. SHA-256 digest of the target archive against checksums.txt
#   3. Optional SPDX SBOM presence
set -euo pipefail

REPO="${KUBECLAW_REPO:-iMerica/kubeclaw}"
IDENTITY_REGEXP="${KUBECLAW_COSIGN_IDENTITY_REGEXP:-^https://github.com/${REPO}/.github/workflows/release-cli.yaml@refs/tags/}"
OIDC_ISSUER="${KUBECLAW_COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

usage() {
  cat <<EOF
Usage: verify.sh --archive <path> --checksums <path> --bundle <path> [--sbom <path>]

Independently verifies a KubeClaw release archive using cosign and SHA-256.
EOF
}

die() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

ARCHIVE=""
CHECKSUMS=""
BUNDLE=""
SBOM=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive)
      [[ $# -ge 2 ]] || die "--archive requires a path"
      ARCHIVE="$2"
      shift 2
      ;;
    --checksums)
      [[ $# -ge 2 ]] || die "--checksums requires a path"
      CHECKSUMS="$2"
      shift 2
      ;;
    --bundle)
      [[ $# -ge 2 ]] || die "--bundle requires a path"
      BUNDLE="$2"
      shift 2
      ;;
    --sbom)
      [[ $# -ge 2 ]] || die "--sbom requires a path"
      SBOM="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

[[ -f "$ARCHIVE" ]] || die "archive not found: ${ARCHIVE}"
[[ -f "$CHECKSUMS" ]] || die "checksums file not found: ${CHECKSUMS}"
[[ -f "$BUNDLE" ]] || die "cosign bundle not found: ${BUNDLE}"

command -v cosign >/dev/null 2>&1 || die "cosign is required for signature verification"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "sha256sum or shasum is required"
  fi
}

cosign verify-blob \
  --bundle "$BUNDLE" \
  --certificate-identity-regexp "$IDENTITY_REGEXP" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "$CHECKSUMS" >/dev/null \
  || die "cosign signature verification failed"

ARCHIVE_NAME="$(basename "$ARCHIVE")"
EXPECTED_SHA="$(awk -v f="$ARCHIVE_NAME" '$2 == f || $2 == ("*" f) { print $1; exit }' "$CHECKSUMS")"
[[ -n "$EXPECTED_SHA" ]] || die "no checksum entry found for ${ARCHIVE_NAME}"
[[ "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]] || die "malformed SHA-256 entry for ${ARCHIVE_NAME}"

ACTUAL_SHA="$(sha256_file "$ARCHIVE" | tr '[:upper:]' '[:lower:]')"
EXPECTED_SHA="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  die "checksum mismatch for ${ARCHIVE_NAME}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi

if [[ -n "$SBOM" ]]; then
  [[ -s "$SBOM" ]] || die "SBOM file missing or empty: ${SBOM}"
fi

printf 'VERIFIED: %s (sha256=%s, cosign=ok)\n' "$ARCHIVE_NAME" "$ACTUAL_SHA"
