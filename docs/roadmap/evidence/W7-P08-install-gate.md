# W7-P08 Fresh-Cluster Install Acceptance Gate Evidence

Date: `2026-11-28`
Branch: `platform-runtime-overhaul`
Verdict: **PASS**

## Command & Results

```bash
go test -race -count=1 -v ./test/e2e/install/...
```

- `TestWebBootstrapperVerifiedAndFailClosed` — **PASS** (`14.99s`)
  - Built real `kubeclaw` CLI binary from `./cmd/kubeclaw`, packaged `kubeclaw_<os>_<arch>.tar.gz` + `checksums.txt`.
  - Executed `scripts/web-install.sh --version v0.1.0-gate` against local `file://` mirror; verified installed binary executes `kubeclaw version`, `kubeclaw upgrade --manifest deploy/dependencies/compatibility-manifest.yaml --dry-run`, and `kubeclaw uninstall --dry-run`.
  - Tampered with archive and verified `scripts/web-install.sh` fails closed with `checksum mismatch` and leaves no binary installed.
- `TestFreshClusterInstallPreflightSecretsUpgradeUninstallGate` — **PASS** (`0.02s`)
  - Read-only `preflight.Checker` passed on supported cluster fixture (`v1.37.0`, `arm64`, `kindnetd`, `gvisor`, `certificates.k8s.io/v1beta1`, default `StorageClass`, allowed RBAC) and failed closed (`ErrPreflightBlocked`) when `gvisor` `RuntimeClass` was removed.
  - Pinned `dependencies.Installer` installed all 5 components from `deploy/dependencies/compatibility-manifest.yaml` and converged idempotently on repeat (`0` applies, `5` unchanged).
  - `secrets.Bootstrapper` provisioned stdin + generated secrets into Kubernetes Secrets with zero canary leakage in logs or persisted `BootstrapResult` refs.
  - `upgrade.Orchestrator` upgraded `openclaw` (`2026.6.10` -> `2026.6.11`) with state checkpoint/resume and rolled back cleanly to `2026.6.10`.
  - `uninstall.Uninstaller` refused unconfirmed `--delete-data` (`ErrConfirmationRequired`), removed all 5 KubeClaw-owned components in reverse order with `0` orphans remaining, and preserved durable data by default.

## Notes

- Executed against fake Kubernetes API server + local `file://` release mirror (offline deterministic gate). Live `kind-substrate` / GKE cluster bootstrap is covered separately by Wave 4 (`W4-P10`) and Wave 8.
