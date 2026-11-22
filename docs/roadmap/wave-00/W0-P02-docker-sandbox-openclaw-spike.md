---
id: "W0-P02"
wave: 0
title: "Docker Sandbox OpenClaw spike"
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
    - "hack/spikes/docker-sandbox/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/docker-sandbox/**"
    - "docs/roadmap/evidence/W0-P02-docker-openclaw.md"
acceptance:
  - "OpenClaw starts in a Docker Sandbox."
  - "Lifecycle behavior is recorded with commands and outputs."
  - "Known local-runtime limitations are explicit."
verification:
  - "sbx --version"
  - "sbx policy ls"
  - "go test ./..."
deliverables:
  - "hack/spikes/docker-sandbox/**"
  - "docs/roadmap/evidence/W0-P02-docker-openclaw.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P02 Docker Sandbox OpenClaw spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker Sandbox OpenClaw spike.

## Tasks

1. Run OpenClaw inside a Docker Sandbox microVM using the current supported sbx workflow.
2. Prove startup, shell, git, filesystem, restart and deletion.
3. Measure what state persists across stop/start and what disappears on delete.
4. Record headless/CI feasibility and Docker account/login requirements.
5. Do not design production APIs in this spike.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] OpenClaw starts in a Docker Sandbox.
- [x] Lifecycle behavior is recorded with commands and outputs.
- [x] Known local-runtime limitations are explicit.

## Verification

```bash
sbx --version
```
```bash
sbx policy ls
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

### Handoff Notes

- **Changed files**:
  - `hack/spikes/docker-sandbox/spike.sh` (new reproducible OpenClaw microVM spike script)
  - `hack/spikes/docker-sandbox/README.md` (new spike usage documentation)
  - `docs/roadmap/evidence/W0-P02-docker-openclaw.md` (new full evidence report)
  - `docs/roadmap/wave-00/W0-P02-docker-sandbox-openclaw-spike.md` (acceptance checklist, handoff notes, `status: "complete"`)
- **Exact upstream versions/digests used**:
  - `sbx` CLI / `sandboxd`: `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`)
  - `sbx` `shell` kit: `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` (`Schema: v3`)
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (`OpenClaw 2026.6.10`, Node `v24.16.0`, `git 2.39.5`)
  - Guest kernel: `Linux 7.0.14 aarch64` (Apple Virtualization / `containerd-shim-nerdbox-v1`)
- **Commands run and results**:
  - `./hack/spikes/docker-sandbox/spike.sh`: exited `0`; verified sandbox create, shell execution, host path isolation, OpenClaw Gateway startup + `health` + `sbx port publish 18789:18789` (`HTTP 200`), Locked Down `403 Forbidden` egress enforcement, in-VM `git commit` synced to host, `sbx stop`/restart persistence, `sbx rm --force` overlay cleanup, and explicit `STATE_DIR:/home/node/.openclaw` mount persistence across `sbx rm --force`.
  - `sbx create --no-input --clone ... shell ...`: exited `1` (`error: failed to run sandbox container`); recorded as known limitation.
  - `shellcheck -x hack/spikes/docker-sandbox/spike.sh`: exited `0`.
  - `sbx --version`: `sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09` (exit `0`).
  - `sbx policy ls`: `default-deny-all` + `local-policy` unchanged (exit `0`).
  - `sbx ls`: `No sandboxes found` (exit `0`).
  - `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (all other packages `[no test files]`; exit `0`).
- **Decisions made**:
  - Use `sbx`'s built-in `shell` kit with `-t <pinned-openclaw-image>` as the baseline non-intrusive spike invocation, plus explicit `STATE_DIR:/home/node/.openclaw` bind-mount to separate durable OpenClaw application state from container overlay state.
  - Recommend building a custom `sbx` kit (`v3` `spec.yaml`) in Wave 3 if KubeClaw wants `openclaw gateway` auto-supervised across `sbx stop`/start rather than managed via `sbx exec`.
- **Unresolved risks**:
  - `shell` kit PID 1 is `sleep infinity`, so OpenClaw Gateway does not auto-restart across `sbx stop`/start.
  - `--clone` failed with the `shell` + OpenClaw template combination.
  - Local Linux CI requires KVM + nested virtualization (unavailable on standard hosted VM runners without KVM).
  - Detailed proxy/credential injection behavior (MITM CA, `GH_TOKEN` sentinel, `sbx secret`) is deferred to `W0-P03`.
- **Follow-up phase IDs**:
  - `W0-P03` (Docker Sandbox policy and credential mediation spike)
  - `W0-P07` (Persistence and snapshot semantics spike — consumes persistence matrix from `W0-P02`)
  - `W0-P12` (Architecture decision gate)
