#!/usr/bin/env bash
# Offline `pulumi preview` of a GCP size with the compiled policy pack. No cloud calls, no credentials:
# file:// backend in a temp dir, passphrase secrets, fake gcp:accessToken. Never runs `up` or `destroy`.
# Usage: scripts/preview-offline.sh [small|medium|large]   (default: small)
set -euo pipefail

size="${1:-small}"
case "$size" in small | medium | large) ;; *) echo "size must be small|medium|large" >&2; exit 2 ;; esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
example="Pulumi.gcp-${size}.yaml.example"
[ -f "$example" ] || { echo "missing $example" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

npm run --silent build
pack="bin/policy"
cp policy/PulumiPolicy.yaml "$pack/PulumiPolicy.yaml"
sed 's/"index.ts"/"index.js"/' policy/package.json >"$pack/package.json"

# Throwaway config copied from the example (placeholders only).
cfg="$work/Pulumi.gcp-${size}.yaml"
cp "$example" "$cfg"

export PULUMI_BACKEND_URL="file://$work/state"
export PULUMI_CONFIG_PASSPHRASE="offline-preview"
export PULUMI_SKIP_UPDATE_CHECK=true
export PULUMI_AUTOMATION_API_SKIP_VERSION_CHECK=true
# The gcp provider reads this env var as its access token; the value is not a real credential.
export GOOGLE_OAUTH_ACCESS_TOKEN="fake-offline-token"
export GOOGLE_PROJECT="offline-project"
mkdir -p "$work/state"

pulumi stack init "gcp-${size}" --secrets-provider=passphrase --non-interactive >/dev/null
pulumi preview --stack "gcp-${size}" --config-file "$cfg" --policy-pack "$pack" \
  --non-interactive --diff=false --suppress-progress 2>&1
