# KubeClaw Release Artifacts & Verification

Every KubeClaw release publishes immutable, verifiable artifacts:

- **CLI archives**: `kubeclaw_<os>_<arch>.tar.gz` (`linux`/`darwin`, `amd64`/`arm64`)
- **Checksums**: `checksums.txt` (SHA-256)
- **Keyless Cosign signature bundle**: `checksums.txt.bundle` (Sigstore OIDC from `.github/workflows/release-cli.yaml`)
- **SPDX SBOMs**: `kubeclaw_<os>_<arch>.tar.gz.spdx.json` (generated via `syft`)
- **Compatibility manifest**: `deploy/dependencies/compatibility-manifest.yaml` (all image/chart references pinned by `@sha256:` digest; zero `:latest` tags)
- **Container images**: signed by immutable `@sha256:` digest via Cosign keyless signing + GitHub build provenance attestation (no `:latest` tag)

## Independent Verification

```bash
./release/verify.sh \
  --archive kubeclaw_darwin_arm64.tar.gz \
  --checksums checksums.txt \
  --bundle checksums.txt.bundle \
  --sbom kubeclaw_darwin_arm64.tar.gz.spdx.json
```
