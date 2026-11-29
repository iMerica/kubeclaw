---
id: "W6-P06"
wave: 6
title: "Local-to-production dry-run and diff"
status: "complete"
priority: "critical"
dependencies:
  - "W6-P02"
  - "W6-P03"
agent:
  tier: "reasoning"
  role: "promotion-agent"
parallel_group: "ux-promotion"
ownership:
  read:
    - "internal/promotion/**"
    - "cmd/kubeclaw/deploy.go"
  write:
    - "internal/promotion/**"
acceptance:
  - "Dry-run identifies semantic differences before deployment."
  - "No backend-specific config translation is required from user."
verification:
  - "go test ./internal/promotion/..."
deliverables:
  - "internal/promotion/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P06 Local-to-production dry-run and diff

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local-to-production dry-run and diff.

## Tasks

1. Implement deploy dry-run comparing requested intent and backend capabilities.
2. Show environment mappings such as local volume to production storage without requiring config rewrite.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Dry-run identifies semantic differences before deployment.
- [x] No backend-specific config translation is required from user.

## Verification

```bash
go test ./internal/promotion/...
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

- `internal/promotion/` did not exist.
- `kubeclaw deploy --dry-run` (`internal/cli/deploy/{deploy,copy}.go`) already loaded the local config and placed it on Kubernetes in memory, connecting for `Plan` (`Exists` + `Prep`), without semantic local-to-production diffing.

### Implementation handoff (2026-11-28)

- Changed files: `internal/promotion/{copy,promotion,promotion_test}.go` (new), `internal/cli/deploy/{copy,deploy,deploy_test}.go` (ownership expanded with user approval), `docs/roadmap/wave-06/W6-P06-local-to-production-dry-run-and-diff.md`.
- Upstream versions: unchanged.
- Commands: `go vet ./internal/promotion/... ./internal/cli/deploy/... ./cmd/kubeclaw/...` ok; `go test ./internal/promotion/... ./internal/cli/deploy/... ./cmd/kubeclaw/...` ok; `make test-cli` ok.
- Decisions: `promotion.Compare` compares normalized intent for local vs production (runtime/isolation, persistence, model route, egress, credentials, tools, scale) and surfaces blocking capability gaps (`expose: env`, local-only network extensions, C-02 direct provider egress). `tools.browser: true` is shown as a semantic diff (`browser not yet active in production`, per ADR-019) rather than a hard blocker so `examples/openclaw.local.yaml` promotes cleanly. No backend nouns in `internal/promotion/copy.go`.
- Unresolved risks: none blocking.
- Follow-ups: W6-P07, W6-P08.

### Orchestrator acceptance (2026-11-28)

Independent blocking-only review: PASS (0 blockers). Non-blocking carry-items recorded in `docs/roadmap/evidence/W3-W4-backlog.md` (`load()` validates against `TargetKubernetes` before `promotion.Compare`, so local-only fields rejected by `configfile.Validate` exit 2 without rendering the gap report; add a direct `!rep.Portable()` dry-run test).
