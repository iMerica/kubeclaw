---
id: "W0-P07"
wave: 0
title: "Persistence and snapshot semantics spike"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P02"
  - "W0-P04"
agent:
  tier: "reasoning"
  role: "state-architecture-agent"
parallel_group: "state-spikes"
ownership:
  read:
    - "hack/spikes/persistence/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/persistence/**"
    - "docs/roadmap/evidence/W0-P07-persistence.md"
acceptance:
  - "Authoritative persistence model is written."
  - "Snapshots are not the sole durable source of user state."
  - "Secret leakage into snapshots is tested."
verification:
  - "go test ./..."
deliverables:
  - "hack/spikes/persistence/**"
  - "docs/roadmap/evidence/W0-P07-persistence.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P07 Persistence and snapshot semantics spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Persistence and snapshot semantics spike.

## Tasks

1. Separate durable user/workspace state from runtime snapshots.
2. Test Docker Sandbox persistence semantics.
3. Test Agent Substrate snapshot behavior with OpenClaw state.
4. Test failure and restore after process/node interruption.
5. Define what may be cached in snapshots and what must live in durable storage.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Authoritative persistence model is written.
- [x] Snapshots are not the sole durable source of user state.
- [x] Secret leakage into snapshots is tested.

## Verification

```bash
go test ./...
```

## Handoff

- **Changed files**:
  - `hack/spikes/persistence/substrate-persistence.sh` (fixed YAML comment-doc splitting, `workerPod` JSON extraction, `ATESPRSE+zstd` S3 snapshot decompression & canary verification, crash/upgrade assertions, and full `w0-p07-persistence` cleanup)
  - `docs/roadmap/evidence/W0-P07-persistence.md`
  - `docs/roadmap/wave-00/W0-P07-persistence-and-snapshot-semantics-spike.md`
- **Exact upstream versions/commits used**:
  - `sbx` CLI / `sandboxd`: `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`)
  - `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`)
  - `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - `gvisor` asset: `gs://gvisor/releases/release/20261102.0/aarch64/gvisor.tar.zstd` (`sha256:f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a`)
  - `kubectl-ate`: `v1.0.1+dirty` (`20778a6dbb01f13024642851bb592bf67c9fec05-dirty`, `darwin/arm64`)
- **Commands run and results**:
  - `./hack/spikes/persistence/sbx-persistence.sh`: exit `0` (verified `virtiofs` mounts, `kill -9` + `sbx stop/start`, 100 atomic `fsync+rename` writes vs 200 concurrent host reads with 0 torn JSON reads, survival across `sbx rm --force` with `<STATE_DIR>:/home/node/.openclaw`, clean teardown)
  - `./hack/spikes/persistence/substrate-persistence.sh`: exit `0` (verified `ATESPRSE+zstd` decompressed `rustfs` snapshots across `MEMORY`, `ROOTFS`, and mediated templates; verified `delete pod --force` -> `ACTOR_STATE_CRASHED` -> `revert` -> `resume` discards post-checkpoint writes; verified `update actor --template openclaw-v2` preserves `durableDir` while wiping `/tmp` and memory; cleaned up `w0-p07-persistence` namespace/atespace)
  - `shellcheck -x hack/spikes/persistence/*.sh`: exit `0`
  - `go test ./...`: exit `0` (`ok github.com/iMerica/kubeclaw/cmd/kubeclaw`)
  - `sbx ls` & `sbx policy ls`: empty sandbox list; `default-deny-all` + `local-policy` unchanged
- **Decisions made**:
  - Codified the 4-tier persistence model (Tier 1 durable user workspace, Tier 2 OpenClaw `/home/node/.openclaw`, Tier 3 ephemeral process RAM/`/tmp`/overlay, Tier 4 runtime snapshots for activation optimization only).
  - Established that any secret in `env`, heap, `/tmp`, or `/home/node/.openclaw` leaks into `rustfs` `MEMORY` snapshots (and `/home/node/.openclaw` leaks into `ROOTFS` snapshots too), requiring credential mediation (`atenet-egress` / `k8s-credential-provider` / model gateway).
  - Established that Substrate `durableDir` loses uncheckpointed writes on worker crash and rewinds on `RevertActor`, whereas `external` CSI (`CSIDriverConfig`, preview `--preview=ExternalVolumes`) is crash-safe and excluded from snapshots/reverts.
- **Unresolved risks**:
  - `ExternalVolumes` is a preview feature disabled in default `ate-system` (`--preview=`) and requires a `CSIDriverConfig`-compatible CSI driver with direct network controller gRPC + SPIFFE mTLS (`usePodIdentity: true`) rather than standard Kubernetes `PV`/`PVC` objects.
  - Before `ExternalVolumes` is validated on target production clusters (GKE), `durableDir`-backed Tier 1/2 state has a crash-loss window between periodic sync checkpoints / `SIGTERM` eviction suspends.
- **Follow-up phase IDs**:
  - `W0-P12` (Architecture decision gate)
  - `W1-P07` (Persistence and tools schema)
  - `W4-P04` (Production storage and snapshot integration)
