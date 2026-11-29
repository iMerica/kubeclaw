#!/usr/bin/env bash
# KubeClaw minimal verified web bootstrapper.
# Downloads and verifies the KubeClaw CLI only; no secrets, no cluster mutations.
# Usage:
#   curl -fsSL https://kubeclaw.ai/install.sh | bash
#   curl -fsSL https://kubeclaw.ai/install.sh | bash -s -- --version v0.1.0 --preflight
set -euo pipefail

REPO="iMerica/kubeclaw"
BINARY="kubeclaw"
DEFAULT_VERSION="v0.1.0"
VERSION="${KUBECLAW_VERSION:-$DEFAULT_VERSION}"
INSTALL_DIR="${KUBECLAW_INSTALL_DIR:-/usr/local/bin}"
BASE_URL="${KUBECLAW_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download}"
VERIFY_SIGNATURE="${KUBECLAW_VERIFY_SIGNATURE:-0}"
COSIGN_IDENTITY_REGEXP="${KUBECLAW_COSIGN_IDENTITY_REGEXP:-^https://github.com/${REPO}/.github/workflows/release-cli.yaml@refs/tags/}"
COSIGN_OIDC_ISSUER="${KUBECLAW_COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"
RUN_PREFLIGHT="0"

usage() {
  cat <<EOF
Usage: web-install.sh [--version <tag>] [--install-dir <dir>] [--verify-signature] [--preflight]

Options:
  --version <tag>       Release tag to install (default: ${DEFAULT_VERSION})
  --install-dir <dir>   Target directory (default: /usr/local/bin)
  --verify-signature    Require cosign bundle verification for checksums.txt
  --preflight           Run 'kubeclaw doctor' after installing the verified CLI
  -h, --help            Show this help
EOF
}

die() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || die "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || die "--install-dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --verify-signature)
      VERIFY_SIGNATURE="1"
      shift
      ;;
    --preflight)
      RUN_PREFLIGHT="1"
      shift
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

[[ -n "$VERSION" && "$VERSION" != "latest" ]] || die "an explicit version is required (never 'latest')"
[[ "$VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid version format: ${VERSION}"

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux|darwin) ;;
  *) die "unsupported OS: ${OS}" ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "unsupported architecture: ${ARCH}" ;;
esac

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "sha256sum or shasum is required for checksum verification"
  fi
}

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

ARCHIVE="${BINARY}_${OS}_${ARCH}.tar.gz"
RELEASE_URL="${BASE_URL%/}/${VERSION}"

printf 'Downloading %s (%s/%s, %s)...\n' "$BINARY" "$OS" "$ARCH" "$VERSION"
curl -fsSL "${RELEASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${RELEASE_URL}/checksums.txt" -o "${TMPDIR}/checksums.txt"

if [[ "$VERIFY_SIGNATURE" == "1" ]]; then
  command -v cosign >/dev/null 2>&1 || die "cosign is required when signature verification is enabled"
  curl -fsSL "${RELEASE_URL}/checksums.txt.bundle" -o "${TMPDIR}/checksums.txt.bundle"
  cosign verify-blob \
    --bundle "${TMPDIR}/checksums.txt.bundle" \
    --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
    "${TMPDIR}/checksums.txt" >/dev/null \
    || die "cosign signature verification failed for checksums.txt"
fi

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMPDIR}/checksums.txt")"
[[ -n "$EXPECTED_SHA" ]] || die "checksum entry not found for ${ARCHIVE}"
[[ "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]] || die "malformed SHA-256 entry for ${ARCHIVE}"

ACTUAL_SHA="$(sha256_file "${TMPDIR}/${ARCHIVE}" | tr '[:upper:]' '[:lower:]')"
EXPECTED_SHA="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  die "checksum mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR" "$BINARY"
[[ -f "${TMPDIR}/${BINARY}" ]] || die "archive did not contain ${BINARY}"
chmod 0755 "${TMPDIR}/${BINARY}"

if [[ ! -d "$INSTALL_DIR" ]]; then
  mkdir -p "$INSTALL_DIR" 2>/dev/null || sudo mkdir -p "$INSTALL_DIR"
fi

if [[ -w "$INSTALL_DIR" ]]; then
  install -m 0755 "${TMPDIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
elif command -v sudo >/dev/null 2>&1; then
  sudo install -m 0755 "${TMPDIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  install -m 0755 "${TMPDIR}/${BINARY}" "${INSTALL_DIR}/${BINARY}"
fi

printf 'Installed %s to %s/%s\n' "$BINARY" "$INSTALL_DIR" "$BINARY"
"${INSTALL_DIR}/${BINARY}" version

if [[ "$RUN_PREFLIGHT" == "1" ]]; then
  "${INSTALL_DIR}/${BINARY}" doctor
else
  printf '\nNext steps:\n  kubeclaw doctor\n  kubeclaw dev\n  kubeclaw deploy\n'
fi
