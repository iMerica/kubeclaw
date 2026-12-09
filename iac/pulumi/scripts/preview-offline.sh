#!/usr/bin/env bash
# Offline `pulumi preview` of a GCP, AWS or Azure size with the compiled policy pack. No cloud calls, no credentials:
# file:// backend in a temp dir, passphrase secrets, fake gcp access token / fake AWS keys with credential,
# account-id and metadata checks skipped, fake Azure service principal (ARM_*) with no real tenant. Never runs `up` or `destroy`.
# Azure: the S3Proxy object store (Phase 6.3) previews offline; the baseline/handoff wiring for azure arrives in 6.4
# (so `handoff` is undefined and a warning is expected).
# Usage: scripts/preview-offline.sh [small|medium|large] [gcp|aws|azure]   (defaults: small gcp)
set -euo pipefail

size="${1:-small}"
cloud="${2:-gcp}"
case "$size" in small | medium | large) ;; *) echo "size must be small|medium|large" >&2; exit 2 ;; esac
case "$cloud" in gcp | aws | azure) ;; *) echo "cloud must be gcp|aws|azure" >&2; exit 2 ;; esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
example="Pulumi.${cloud}-${size}.yaml.example"
[ -f "$example" ] || { echo "missing $example" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

npm run --silent build
pack="bin/policy"
cp policy/PulumiPolicy.yaml "$pack/PulumiPolicy.yaml"
sed 's/"index.ts"/"index.js"/' policy/package.json >"$pack/package.json"

# Throwaway config copied from the example (placeholders only).
cfg="$work/Pulumi.${cloud}-${size}.yaml"
cp "$example" "$cfg"

export PULUMI_BACKEND_URL="file://$work/state"
export PULUMI_CONFIG_PASSPHRASE="offline-preview"
export PULUMI_SKIP_UPDATE_CHECK=true
export PULUMI_AUTOMATION_API_SKIP_VERSION_CHECK=true
if [ "$cloud" = gcp ]; then
  # The gcp provider reads this env var as its access token; the value is not a real credential.
  export GOOGLE_OAUTH_ACCESS_TOKEN="fake-offline-token"
  export GOOGLE_PROJECT="offline-project"
elif [ "$cloud" = azure ]; then
  # Fake service principal. Nothing is contacted at preview; the values are not real credentials.
  export ARM_CLIENT_ID="00000000-0000-0000-0000-000000000000"
  export ARM_CLIENT_SECRET="offline-fake-secret"
  export ARM_TENANT_ID="00000000-0000-0000-0000-000000000000"
  export ARM_SUBSCRIPTION_ID="00000000-0000-0000-0000-000000000000"
  export ARM_USE_CLI=false ARM_USE_MSI=false ARM_USE_OIDC=false
else
  # Fake keys; the provider is told not to validate them or call STS/IMDS (see Pulumi config below).
  export AWS_ACCESS_KEY_ID="AKIAOFFLINEFAKE00000"
  export AWS_SECRET_ACCESS_KEY="offline-fake-secret"
  export AWS_REGION="us-east-1"
  export AWS_EC2_METADATA_DISABLED=true
  export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
fi
mkdir -p "$work/state"
if [ "$cloud" = aws ]; then
  cat >>"$cfg" <<'YAML'
  aws:skipCredentialsValidation: "true"
  aws:skipRequestingAccountId: "true"
  aws:skipMetadataApiCheck: "true"
  aws:skipRegionValidation: "true"
YAML
fi

pulumi stack init "${cloud}-${size}" --secrets-provider=passphrase --non-interactive >/dev/null
pulumi preview --stack "${cloud}-${size}" --config-file "$cfg" --policy-pack "$pack" \
  --non-interactive --diff=false --suppress-progress 2>&1
