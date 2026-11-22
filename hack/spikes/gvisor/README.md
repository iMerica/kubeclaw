# W0-P05 gVisor Compatibility Spike

Reproducible `kind` + `runsc` (`release-20261102.0`, `systrap`) setup and executable compatibility suite for OpenClaw and Chromium under Kubernetes `RuntimeClass: gvisor`.

## Files

- `setup-kind-gvisor.sh`: Creates an isolated `kind` cluster (`w0-p05-gvisor`), downloads and SHA512/SHA256-verifies pinned gVisor `20261102.0`, installs `runsc`, `containerd-shim-runsc-v1`, and `gvisor-bin/` into the node, configures containerd with `platform = "systrap"`, and applies `RuntimeClass: gvisor`.
- `runtimeclass-gvisor.yaml`: Kubernetes `RuntimeClass` (`name: gvisor`, `handler: runsc`).
- `test-workloads.yaml`: OpenClaw Stateful-style Pod + PVC + Service and multi-container Chromium 159 + CDP probe Pod under `runtimeClassName: gvisor`.
- `run-gvisor-spike.sh`: Executes the preflight, Sentry kernel, OpenClaw health, filesystem/PVC/inotify/git, DNS/HTTP/WebSocket, Chromium internal-sandbox + CDP, and fail-closed `RuntimeClass` tests.

## Usage

```bash
./hack/spikes/gvisor/setup-kind-gvisor.sh
./hack/spikes/gvisor/run-gvisor-spike.sh
kind delete cluster --name w0-p05-gvisor
```
