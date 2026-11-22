---
id: "W0-P05"
wave: 0
title: "gVisor compatibility spike"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "sandbox-spike-agent"
parallel_group: "runtime-spikes"
ownership:
  read:
    - "hack/spikes/gvisor/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/gvisor/**"
    - "docs/roadmap/evidence/W0-P05-gvisor.md"
acceptance:
  - "Representative workload executes under gVisor."
  - "Required RuntimeClass/node setup is documented."
  - "Incompatibilities are reproducible."
verification:
  - "kubectl get runtimeclass"
  - "kubectl get nodes -o wide"
deliverables:
  - "hack/spikes/gvisor/**"
  - "docs/roadmap/evidence/W0-P05-gvisor.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P05 gVisor compatibility spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

gVisor compatibility spike.

## Tasks

1. Install or use a cluster with gVisor RuntimeClass.
2. Run representative OpenClaw and Agent Substrate workloads under gVisor where supported.
3. Test filesystem, networking, browser/tool prerequisites and required syscalls.
4. Record managed-cluster prerequisites and unsupported local-cluster cases.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Representative workload executes under gVisor.
- [x] Required RuntimeClass/node setup is documented.
- [x] Incompatibilities are reproducible.

## Verification

```bash
kubectl get runtimeclass
```
```bash
kubectl get nodes -o wide
```

## Handoff

- **changed files**:
  - `hack/spikes/gvisor/README.md`
  - `hack/spikes/gvisor/setup-kind-gvisor.sh`
  - `hack/spikes/gvisor/runtimeclass-gvisor.yaml`
  - `hack/spikes/gvisor/test-workloads.yaml`
  - `hack/spikes/gvisor/run-gvisor-spike.sh`
  - `docs/roadmap/evidence/W0-P05-gvisor.md`
  - `docs/roadmap/wave-00/W0-P05-gvisor-compatibility-spike.md`
- **exact upstream versions/commits used**:
  - Baseline repo commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
  - gVisor: `runsc version release-20261102.0` (`spec: 1.2.1`, `platform = "systrap"`, `aarch64/gvisor.tar.bz2` SHA512 `574b5775b4417618f63c8506e6bb237e370df85722832a5d0c3831382155e55e59d4cfa993a1e9bbe1b1cf04346ffd48b20aaa879c6ed9a52c680f762fd19980`, SHA256 `909c95f245a46000d3bb0d5285f07dde23597056e7c3a4aab758b218e95bdab0`)
  - kind: `v0.33.0`, node image `kindest/node:v1.35.0@sha256:cf1d8a817f85226f8b256fca15fb0eebcb82ebc8598f496b9f9290f6cffb4688` (`containerd://2.2.0`)
  - OpenClaw: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (`node v24.16.0`)
  - Chromium: `docker.io/chromedp/headless-shell:latest` (`Chrome/159.0.8154.13`, `sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`) and `docker.io/zenika/alpine-chrome:124` (`sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6`)
  - Agent Substrate source inspected at `/tmp/agent-substrate` (`sandboxconfig-gvisor.yaml` pinning `20261102.0`)
- **commands run and results**:
  - `kubectl --context kind-w0-p05-gvisor get runtimeclass` -> `gvisor   runsc`
  - `kubectl --context kind-w0-p05-gvisor get nodes -o wide` -> `w0-p05-gvisor-control-plane   Ready   v1.35.0   7.0.14-linuxkit   containerd://2.2.0`
  - `./hack/spikes/gvisor/run-gvisor-spike.sh` -> exit `0` (verified Sentry `4.19.0-gvisor`, OpenClaw `health`, `readOnlyRootFilesystem`, PVC persistence, `fs.watch` inotify, `git`, ClusterIP DNS + HTTP 200 + WS 101, Chromium 159 internal sandbox + live CDP `Runtime.evaluate`, and fail-closed missing `RuntimeClass`)
  - `shellcheck -S warning -x hack/spikes/gvisor/*.sh` -> exit `0`
  - `kind delete cluster --name w0-p05-gvisor` -> deleted (`docker ps -a --filter name=w0-p05-gvisor` empty)
  - `go test -count=1 ./...` -> `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (`internal/*` `[no test files]`)
- **decisions made**:
  - OpenClaw and Chromium 159/124 run cleanly under gVisor `20261102.0` (`systrap`); W0-P08's open question is resolved in favor of keeping Chromium's internal sandbox enabled (no `--no-sandbox`) even under `runtimeClassName: gvisor`.
  - Production preflight must fail closed if `RuntimeClass: gvisor` (or Agent Substrate `SandboxConfig` `gvisor` resolution) is absent; never fall back to `runc`.
  - Do not rely on `kubectl port-forward` for reaching `runtimeClassName: gvisor` pods (`127.0.0.1` lives inside Sentry's userspace netstack, not the CNI netns); use Services, Pod IPs, Gateway, or same-pod sidecars (CDP Broker).
- **unresolved risks**:
  - Live GKE Sandbox (`gvisor` node pool) and live Agent Substrate `ateworker-gvisor` `MEMORY` checkpoint/restore of a running OpenClaw pod were not executed on this macOS `kind` cluster (covered for Agent Substrate lifecycle/snapshots in `W0-P04` and `W0-P07`).
  - `git` at `uid 0`/`fsGroup 1000` volume roots fails `safe.directory` unless workspace repos reside in `uid 1000`-owned subdirectories.
- **follow-up phase IDs**:
  - `W0-P04`, `W0-P07`, `W0-P12`, `W4-P01`..`W4-P06`, `W5-P06`, `W7-P01`
