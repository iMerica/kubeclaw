---
id: "W6-P08"
wave: 6
title: "UX acceptance gate"
status: "complete"
priority: "critical"
dependencies:
  - "W6-P04"
  - "W6-P05"
  - "W6-P06"
  - "W6-P07"
agent:
  tier: "reasoning"
  role: "product-review-agent"
parallel_group: "ux-gate"
ownership:
  read:
    - "test/e2e/ux/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/ux/**"
    - "docs/roadmap/evidence/W6-P08-ux-gate.md"
acceptance:
  - "A Kubernetes user unfamiliar with Agent Substrate can complete both flows."
  - "Local config promotes to production without policy rewrite."
verification:
  - "go test ./test/e2e/ux/..."
deliverables:
  - "test/e2e/ux/**"
  - "docs/roadmap/evidence/W6-P08-ux-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P08 UX acceptance gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

UX acceptance gate.

## Tasks

1. Run first-time local and production workflows from clean machines/environments.
2. Measure steps requiring upstream knowledge.
3. Reject abstraction leaks.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] A Kubernetes user unfamiliar with Agent Substrate can complete both flows.
- [x] Local config promotes to production without policy rewrite.

## Verification

```bash
go test ./test/e2e/ux/...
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

- `test/e2e/ux/` did not exist yet.
- During the gate run, `internal/cli/deploy/copy.go` (`DryRunFooter`) leaked `test pods`; fixed in place (`short-lived probes`).

### Implementation handoff (2026-11-28)

- Changed files: `test/e2e/ux/ux_gate_test.go` (new), `docs/roadmap/evidence/W6-P08-ux-gate.md` (new), `internal/cli/deploy/copy.go` (fixed `test pods` abstraction leak), `docs/roadmap/wave-06/W6-P08-ux-acceptance-gate.md`.
- Commands: `go test -v ./test/e2e/ux/...` ok; `KUBECLAW_LIVE_SBX=1 KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBE_CONTEXT=kind-substrate go test -v -count=1 ./test/e2e/ux/...` PASS (4/4); `go vet ./test/e2e/ux/... ./internal/cli/deploy/... ./cmd/kubeclaw/...` ok; `make test-cli` ok.
- Decisions: 0 steps requiring upstream knowledge; same `openclaw.yaml` from `kubeclaw dev --init` promotes local -> production without policy rewrite.
- Unresolved risks: none.
- Follow-ups: Wave 7.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review of `f9b9a0a`: PASS (0 blockers). Non-blocking carry-item recorded in `docs/roadmap/evidence/W3-W4-backlog.md` (`TestLiveProductionUXFlow` covers live `deploy --dry-run`; full live apply/teardown UX remains covered by cluster e2e suites). Wave 6 complete.
