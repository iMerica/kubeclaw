---
id: "W6-P01"
wave: 6
title: "Reshape CLI command surface"
status: "complete"
priority: "critical"
dependencies:
  - "W5-P07"
agent:
  tier: "reasoning"
  role: "cli-architecture-agent"
parallel_group: "ux-core"
ownership:
  read:
    - "cmd/kubeclaw/**"
    - "internal/cli/**"
  write:
    - "cmd/kubeclaw/main.go"
    - "internal/cli/**"
acceptance:
  - "CLI help teaches KubeClaw concepts."
  - "Normal commands do not expose backend nouns."
verification:
  - "go test ./cmd/kubeclaw/..."
deliverables:
  - "cmd/kubeclaw/main.go"
  - "internal/cli/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P01 Reshape CLI command surface

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Reshape CLI command surface.

## Tasks

1. Replace Helm-manager framing with KubeClaw platform framing.
2. Define command hierarchy for dev, deploy, policy, model, credential, status and doctor.
3. Mark obsolete commands for deletion.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] CLI help teaches KubeClaw concepts.
- [ ] Normal commands do not expose backend nouns.

## Verification

```bash
go test ./cmd/kubeclaw/...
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

### Implementation handoff (2026-11-28)

Drift from roadmap baseline `3a6e417`: CLI was still Helm-first (root "Helm chart installations", root flags `--namespace/--release/--kubeconfig`; install/update/destroy/status/doctor/logs/shell/skillstack all Helm/kube). Only allow/deny/policy (W5, `internal/cli/policy`) were KubeClaw-native. No dev/deploy/model/credential commands existed.

- Changed files: `cmd/kubeclaw/main.go`, `cmd/kubeclaw/main_test.go` (test of the owned file; outside listed ownership, required to replace Helm-era assertions), `internal/cli/copy/copy.go` (new), `internal/cli/surface/surface.go` (new).
- Upstream versions: none used.
- Hierarchy: Run OpenClaw (`dev`, `deploy --dry-run`), Policy/models/credentials (`policy list|check`, `allow`, `deny`, `model`, `credential`), Health (`status`, `doctor`), `version`. `dev`/`deploy`/`model`/`credential` are fail-closed stubs (no mutation, exit 1, `surface.ErrNotAvailable`) carrying final help copy; W6-P02/P03/P04 replace them. Help for status/doctor/version overridden from main.go (bodies owned by W6-P05/P07).
- Marked for deletion (hidden + Deprecated notice; W6-P07 deletes): `install`, `update`, `destroy`, `logs`, `shell`, `skillstack` (+ hidden `skillstack:add|remove|list`), Helm bodies of `status`/`doctor` (W6-P05 rewrites). Root flags `--namespace/--release/--kubeconfig` hidden.
- Commands: `go vet ./cmd/kubeclaw/... ./internal/cli/...` ok; `go test ./cmd/kubeclaw/... ./internal/cli/...` ok; `make test-cli` ok.
- Tests added: `TestNormalHelpHasNoBackendNouns` (walks every visible command's help; fails on sbx, Substrate, Actor, atespace, EgressPolicy, Helm, release, WorkerPool, RuntimeClass, gVisor, kubectl, StatefulSet, pod), `TestBackendNounDetector`, `TestUnimplementedCommandsFailClosed`, `TestRootCommandSurface`.
- Unresolved risks: `kubeclaw version` still prints a `chart:` line (version.go, W6-P07). Obsolete commands still run when invoked explicitly (deprecation warning only) until W6-P07. Stub `-f` flags are per-command (no root `--file`) to avoid shorthand clashes with policy commands.
- Follow-ups: W6-P02, W6-P03, W6-P04, W6-P05, W6-P07.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review of a751e09: PASS. Both acceptance items met. Carry-items (non-blocking): deploy help promises exit 2 while stub exits 1 (W6-P03 must implement exit 2); obsolete commands still runnable and `version` prints `chart:` (W6-P07); no package tests in `internal/cli/surface` (W6-P02..P04 replace stubs).
