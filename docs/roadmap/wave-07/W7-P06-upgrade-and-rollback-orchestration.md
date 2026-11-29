---
id: "W7-P06"
wave: 7
title: "Upgrade and rollback orchestration"
status: "complete"
priority: "critical"
dependencies:
  - "W7-P03"
  - "W7-P05"
agent:
  tier: "reasoning"
  role: "upgrade-agent"
parallel_group: "lifecycle"
ownership:
  read:
    - "internal/upgrade/**"
    - "cmd/kubeclaw/upgrade.go"
  write:
    - "internal/upgrade/**"
    - "cmd/kubeclaw/upgrade.go"
acceptance:
  - "Upgrade path is tested from previous release fixture."
  - "Failed upgrade does not silently corrupt state."
verification:
  - "go test ./internal/upgrade/..."
deliverables:
  - "internal/upgrade/**"
  - "cmd/kubeclaw/upgrade.go"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P06 Upgrade and rollback orchestration

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Upgrade and rollback orchestration.

## Tasks

1. Define dependency upgrade ordering and compatibility checks.
2. Protect persistent state.
3. Support rollback to previous compatible release where feasible.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Upgrade path is tested from previous release fixture.
- [x] Failed upgrade does not silently corrupt state.

## Verification

```bash
go test ./internal/upgrade/...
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

### Handoff (2026-11-28)

- **Changed files**:
  - `internal/upgrade/orchestrator.go`
  - `internal/upgrade/upgrade_test.go`
  - `cmd/kubeclaw/upgrade.go`
- **Repository drift recorded**:
  - `internal/upgrade/` and `cmd/kubeclaw/upgrade.go` were greenfield. Wired `upgradeCmd` via `init()` in `cmd/kubeclaw/upgrade.go` to keep `cmd/kubeclaw/main.go` untouched.
- **Exact upstream versions/commits used**:
  - Consumes `internal/install/dependencies` and `deploy/dependencies/compatibility-manifest.yaml` (no new dependencies).
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/upgrade/...` -> PASS (3/3).
  - `go test -count=1 ./cmd/kubeclaw/...` -> PASS (including `TestNormalHelpHasNoBackendNouns`).
  - `make test-cli` -> PASS.
- **Decisions made**:
  - Ordered upgrade follows `dependencies.Manifest.Components()` (`agent-substrate` -> `gvisor` -> `agentgateway` -> `chromium` -> `openclaw`).
  - Persistent state protected via `StateProtector.CheckpointAndSuspend` before any apply and `Resume` afterward.
  - Mid-upgrade failure automatically rolls back all previously mutated components in reverse order and leaves the ownership ledger unmodified (no silent state corruption).
  - `KubeHistoryStore` persists previous compatible manifest for explicit `Rollback(ctx)`.
- **Unresolved risks**:
  - `cmd/kubeclaw/upgrade.go` currently supports manifest validation / `--dry-run`; live cluster applier wiring lands in `W7-P08`.
- **Follow-up phase IDs**: `W7-P07`, `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 2 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - If `store.Save` or `history.SaveCurrent` fails after apply, `protector.Resume` is skipped (leaving workloads suspended).
  - `ErrIncompatibleUpgrade` sentinel is declared but unused.
- **Status**: marked `complete`.
