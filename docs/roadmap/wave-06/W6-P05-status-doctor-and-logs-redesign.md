---
id: "W6-P05"
wave: 6
title: "Status, doctor and logs redesign"
status: "complete"
priority: "high"
dependencies:
  - "W6-P01"
  - "W3-P06"
  - "W4-P10"
agent:
  tier: "economical"
  role: "diagnostics-agent"
parallel_group: "ux-diagnostics"
ownership:
  read:
    - "cmd/kubeclaw/status.go"
    - "cmd/kubeclaw/doctor.go"
    - "cmd/kubeclaw/logs.go"
    - "internal/doctor/**"
    - "internal/status/**"
  write:
    - "cmd/kubeclaw/status.go"
    - "cmd/kubeclaw/doctor.go"
    - "cmd/kubeclaw/logs.go"
    - "internal/doctor/**"
acceptance:
  - "Default output contains no required Actor/Worker/RuntimeClass knowledge."
  - "Advanced flag exposes implementation IDs when needed."
verification:
  - "go test ./internal/doctor/... ./cmd/kubeclaw/..."
deliverables:
  - "cmd/kubeclaw/status.go"
  - "cmd/kubeclaw/doctor.go"
  - "cmd/kubeclaw/logs.go"
  - "internal/doctor/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P05 Status, doctor and logs redesign

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Status, doctor and logs redesign.

## Tasks

1. Report KubeClaw-level health by default.
2. Add explicit advanced infrastructure view.
3. Explain policy and capability failures without requiring upstream expertise.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Default output contains no required Actor/Worker/RuntimeClass knowledge.
- [x] Advanced flag exposes implementation IDs when needed.

## Verification

```bash
go test ./internal/doctor/... ./cmd/kubeclaw/...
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

- Changed files: `cmd/kubeclaw/{status,doctor,logs,connect,main,main_test}.go`, `internal/cli/diag/**`, `internal/cli/dev/{copy,diagnostics,gatewaylog,gatewaylog_test,stack}.go`, `internal/cli/copy/copy.go`, `internal/doctor/logtext/**`, `internal/doctor/production/**`, `internal/backend/kubernetes/network/{backend,installed_test}.go`, `internal/backend/kubernetes/production/{live,access,access_test}.go`, `internal/backend/kubernetes/substrate/{ateapi_client,types}.go`.
- Behavior: `kubeclaw status`, `kubeclaw doctor`, `kubeclaw logs`, and `kubeclaw connect` report KubeClaw-level health by default without exposing Actor/Worker/RuntimeClass internals; `--advanced` reveals implementation IDs. Fresh CLI processes verify installed network policy read-only without relying on in-process memory, redact secrets in logs/advanced diagnostics, and handle log rotation.
- Upstream versions: none.
- Verification: `go test -count=1 ./internal/doctor/... ./cmd/kubeclaw/... ./internal/cli/diag/... ./internal/cli/dev/... ./internal/backend/kubernetes/network/... ./internal/backend/kubernetes/production/...` ok; `make test-cli` ok.
- Unresolved risks: none blocking.
- Follow-ups: W6-P06, W6-P08.
