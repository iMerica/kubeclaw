# W0-P04 Agent Substrate OpenClaw Spike

Internal spike artifacts for running OpenClaw (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`) on Agent Substrate `v1.0.1` (gVisor `WorkerPool`).

> [!NOTE]
> `WorkerPool` and `ActorTemplate` are internal Agent Substrate resources used only to validate production runtime behavior. They are not part of KubeClaw's public API.

## Files

- `workerpool.yaml`: `kubeclaw-spike` namespace and `openclaw-pool` `ate.dev/v1` `WorkerPool` (`replicas: 2`, `gvisor`, `3Gi` memory limit / `3008Mi` capacity).
- `actor-template.yaml`: `ateapi.ActorTemplate` (`openclaw`) running upstream OpenClaw with `durableDir` at `/home/node/.openclaw`, `wakeupProbe` on `:18789/healthz`, and `SNAPSHOT_FIDELITY_MEMORY`.
- `ws-probe.mjs`: Minimal Node 24 WebSocket client verifying OpenClaw protocol v4 handshake (`connect.challenge` -> `connect` -> `health` RPC) over `kubectl ate proxy actor`.
- `spike.sh`: End-to-end lifecycle verification script (apply pool, create template, activate, HTTP/WS probe, suspend, local resume, revert, delete).

## Running

```bash
chmod +x hack/spikes/substrate/spike.sh
KUBECTL_ATE=/tmp/kubectl-ate KUBE_CONTEXT=kind-substrate ./hack/spikes/substrate/spike.sh
```
