---
id: "W0-P04"
wave: 0
title: "Agent Substrate OpenClaw spike"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "runtime-spike-agent"
parallel_group: "runtime-spikes"
ownership:
  read:
    - "hack/spikes/substrate/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/substrate/**"
    - "docs/roadmap/evidence/W0-P04-substrate-openclaw.md"
acceptance:
  - "OpenClaw runs through Agent Substrate or the phase records a reproducible blocker."
  - "Exact tested Substrate commit/version is recorded."
  - "Lifecycle mapping risks are explicit."
verification:
  - "kubectl get pods -A"
  - "kubectl get runtimeclass"
  - "go test ./..."
deliverables:
  - "hack/spikes/substrate/**"
  - "docs/roadmap/evidence/W0-P04-substrate-openclaw.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P04 Agent Substrate OpenClaw spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Agent Substrate OpenClaw spike.

## Tasks

1. Package and run OpenClaw through Agent Substrate using exact current APIs.
2. Prove activation, idle behavior, suspension/resume, restart and actor deletion.
3. Record Actor/ActorTemplate/WorkerPool objects required internally.
4. Measure startup/resume behavior and failure cases.
5. Do not expose these objects as proposed public KubeClaw API.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] OpenClaw runs through Agent Substrate or the phase records a reproducible blocker.
- [x] Exact tested Substrate commit/version is recorded.
- [x] Lifecycle mapping risks are explicit.

## Verification

```bash
kubectl get pods -A
```
```bash
kubectl get runtimeclass
```
```bash
go test ./...
```

## Handoff

Before requesting review, append:

- changed files
- exact upstream versions/commits used
- commands run and results
- decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.

### Handoff Report

- **Changed files**:
  - `hack/spikes/substrate/README.md`
  - `hack/spikes/substrate/workerpool.yaml`
  - `hack/spikes/substrate/actor-template.yaml`
  - `hack/spikes/substrate/ws-probe.mjs`
  - `hack/spikes/substrate/spike.sh`
  - `docs/roadmap/evidence/W0-P04-substrate-openclaw.md`
  - `docs/roadmap/wave-00/W0-P04-agent-substrate-openclaw-spike.md`
- **Exact upstream versions/commits used**:
  - `agent-substrate/substrate`: tag `v1.0.1` (commit `20778a6dbb01f13024642851bb592bf67c9fec05`; `origin/main` at clone time `6a57479a7c6e9efb757da92419356edacaafe132`), Apache-2.0
  - `openclaw`: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
  - `ateworker-gvisor`: `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - `gVisor`: `release-20261102.0` (`gvisor-default` `v7`, `systrap`, `aarch64` SHA-256 `f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a`)
  - `kind`: `v0.33.0`, `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` (`linux/arm64`)
- **Commands run and results**:
  - `KIND_CLUSTER_NAME=substrate DOCKER_DEFAULT_PLATFORM=linux/arm64 ./hack/create-kind-cluster.sh` (after diagnosing Rosetta `amd64` systemd `255/EXCEPTION`) -> exit 0, kube context `kind-substrate` created and kept running.
  - `/tmp/ate-setup deploy ate-system --context kind-substrate --sandbox-classes=gvisor --credential-provider='{"name":"k8s.io"}' --ingress-allowed-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/atenet-client --image-repo ghcr.io/agent-substrate/substrate --image-tag v1.0.1 --e2e-tuning --rollout-timeout=3m0s` -> exit 0.
  - `KUBECTL_ATE=/tmp/kubectl-ate KUBE_CONTEXT=kind-substrate ./hack/spikes/substrate/spike.sh` -> exit 0 (WorkerPool rollout, golden snapshot, actor activation `0.24s`, HTTP `/healthz` `200`, WS protocol v4 `CONNECT_OK` + `HEALTH_OK`, suspend `0.50s`, local resume `0.25s`, revert, delete).
  - Detached S3 on-demand wakeup via `kubectl ate proxy actor` (after >30s detach clearing `locality`) -> `3.073s` end-to-end (`Atelet/Restore` `683.5ms` incl. `451.9ms` S3 download), cross-worker teleport proved.
  - `shellcheck -x hack/spikes/substrate/spike.sh` -> exit 0.
  - `kubectl --context kind-substrate get pods -A` -> all system & worker pods Running (`rustfs-bucket-init` Completed).
  - `kubectl --context kind-substrate get runtimeclass` -> `No resources found` (expected: Substrate uses `SandboxConfig` + `ateworker-gvisor`, not K8s `RuntimeClass`).
  - `go test ./...` -> `ok github.com/iMerica/kubeclaw/cmd/kubeclaw`.
- **Decisions made**:
  - Used isolated `kind-substrate` cluster because `docker-desktop` (`v1.34.3`) lacks `ClusterTrustBundle` and `PodCertificateRequest` APIs required by Substrate `v1.0.1`.
  - Kept `WorkerPool`/`ActorTemplate`/`SandboxConfig` strictly inside `hack/spikes/substrate/` and `docs/roadmap/evidence/W0-P04-substrate-openclaw.md`; none proposed for KubeClaw public API.
- **Unresolved risks**:
  - OpenClaw singleton WS & persistent provider connections are severed on `SuspendActor`; always-on chat providers require `minReady: 1` or an external wake-up bridge.
  - Agent Substrate has no automatic idle-suspend timer; KubeClaw controller must manage suspend triggers.
  - Memory snapshots (`SNAPSHOT_FIDELITY_MEMORY`) capture container `env`/RAM (`42M–45M`), requiring strict credential mediation (`atenet-egress` / Model Gateway) and separate durable workspace storage (`W0-P07`).
  - Kubernetes `PodCertificateRequest` + `ClusterTrustBundle` (`v1.35+`) and privileged `ateworker-gvisor` (`runAsUser: 0`, `Unconfined` seccomp/AppArmor, 9 caps) impose strict cluster preflight requirements.
- **Follow-up phase IDs**:
  - `W0-P06`, `W0-P07`, `W0-P10`, `W0-P12` (can inspect/reuse running `kind-substrate` cluster).
