---
id: "W7-P07"
wave: 7
title: "Uninstall and data-retention semantics"
status: "complete"
priority: "high"
dependencies:
  - "W7-P03"
agent:
  tier: "economical"
  role: "lifecycle-agent"
parallel_group: "lifecycle"
ownership:
  read:
    - "internal/uninstall/**"
    - "cmd/kubeclaw/destroy.go"
  write:
    - "internal/uninstall/**"
    - "cmd/kubeclaw/destroy.go"
acceptance:
  - "Default uninstall preserves documented durable state or clearly states deletion behavior."
  - "No orphaned generated resources remain."
verification:
  - "go test ./internal/uninstall/..."
deliverables:
  - "internal/uninstall/**"
  - "cmd/kubeclaw/destroy.go"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P07 Uninstall and data-retention semantics

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Uninstall and data-retention semantics.

## Tasks

1. Separate stack removal from durable-data deletion.
2. Require explicit destructive confirmation for data.
3. Clean generated dependencies according to ownership.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Default uninstall preserves documented durable state or clearly states deletion behavior.
- [x] No orphaned generated resources remain.

## Verification

```bash
go test ./internal/uninstall/...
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
  - `internal/uninstall/uninstaller.go`
  - `internal/uninstall/uninstall_test.go`
  - `cmd/kubeclaw/destroy.go`
- **Repository drift recorded**:
  - `cmd/kubeclaw/destroy.go` was deleted in `W6-P07` and `cmd/kubeclaw/main_test.go` (`TestRootCommandSurface`) asserts no `destroy` command exists on `rootCmd`. Registered `Use: "uninstall"` in `cmd/kubeclaw/destroy.go` via `init()` so `main.go` stays untouched and `TestRootCommandSurface` + `TestNormalHelpHasNoBackendNouns` pass.
- **Exact upstream versions/commits used**:
  - Consumes `internal/install/dependencies` (no new dependencies).
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/uninstall/...` -> PASS (2/2).
  - `go test -count=1 ./cmd/kubeclaw/...` -> PASS.
  - `make test-cli` -> PASS.
- **Decisions made**:
  - Default uninstall removes only KubeClaw-owned components in reverse dependency order (`openclaw` -> `chromium` -> `agentgateway` -> `gvisor` -> `agent-substrate`), skips foreign-owned records, leaves 0 KubeClaw-owned orphans, and preserves durable data.
  - Deleting durable data requires `DeleteDurableData: true` + exact confirmation `DELETE-DURABLE-DATA` (`ErrConfirmationRequired` fail-closed otherwise).
- **Unresolved risks**:
  - Live cluster component remover / durable-data cleaner wiring lands in `W7-P08`.
- **Follow-up phase IDs**: `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 2 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - Check `u.cleaner == nil` up front when `DeleteDurableData: true` and keep `DurableDataRetained: true` until deletion succeeds.
  - Add unit tests for `DryRun: true` and nil-dependency error paths.
- **Status**: marked `complete`.
