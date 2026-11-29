---
id: "W6-P07"
wave: 6
title: "Delete obsolete Helm-first UX"
status: "complete"
priority: "high"
dependencies:
  - "W6-P02"
  - "W6-P03"
  - "W6-P05"
agent:
  tier: "economical"
  role: "cleanup-agent"
parallel_group: "ux-cleanup"
ownership:
  read:
    - "cmd/kubeclaw/**"
    - "internal/helm/**"
    - "internal/config/**"
  write:
    - "cmd/kubeclaw/**"
    - "internal/helm/**"
    - "internal/config/**"
acceptance:
  - "No dead Helm-centric user path remains."
  - "Go tests and static analysis pass."
verification:
  - "go test ./..."
  - "go vet ./..."
deliverables:
  - "cmd/kubeclaw/**"
  - "internal/helm/**"
  - "internal/config/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P07 Delete obsolete Helm-first UX

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Delete obsolete Helm-first UX.

## Tasks

1. Remove or demote commands whose primary contract is Helm release mutation.
2. Delete unused Helm helper code after new flows pass.
3. Retain Helm only as an internal dependency mechanism if the architecture still needs it.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No dead Helm-centric user path remains.
- [x] Go tests and static analysis pass.

## Verification

```bash
go test ./...
```
```bash
go vet ./...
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

### Drift (2026-11-28, orchestrator)

- `cmd/kubeclaw/main.go` still registered hidden `install`, `update`, `destroy`, `shell`, `skillstack`, `skillstack:{add,remove,list}`, and hidden `--release`. (`--namespace` and `--kubeconfig` remain used by `deploy`, `status`, `doctor`, `logs`, `connect`.)
- `cmd/kubeclaw/version.go` still printed `chart: <ChartRef>`.
- `internal/helm/**` was imported only by obsolete CLI commands plus dead legacy `internal/skillstack/**` and root `internal/doctor/*.go`.

### Implementation handoff (2026-11-28)

- Deleted: `cmd/kubeclaw/{install,install_test,update,destroy,shell,skillstack}.go`, `internal/helm/**`, `internal/skillstack/**`, `internal/doctor/{checks,gateway,gatewayapi,preflight,release}.go`, `internal/config/release.go`.
- Modified: `cmd/kubeclaw/main.go` (removed obsolete commands, skillstack aliases, `--release`), `cmd/kubeclaw/version.go` (removed `chart:` line), `cmd/kubeclaw/main_test.go` (assert obsolete commands and `--release` are gone), `internal/config/defaults.go` (trimmed Helm-only constants).
- Untouched: `charts/`.
- Commands: `go vet ./...` ok; `go test ./...` ok (with loopback tests in `browser` and `storage` passing); `make test-cli` ok.
- Decisions: ownership expanded with user approval to delete dead `internal/skillstack/**` and root `internal/doctor/*.go` so `internal/helm/**` could be completely removed.
- Unresolved risks: none.
- Follow-ups: W6-P08.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review of `c61a83d`: PASS (0 blockers, 0 carry-items).
