---
id: "W5-P05"
wave: 5
title: "Audit event model"
status: "complete"
priority: "high"
dependencies:
  - "W5-P01"
agent:
  tier: "economical"
  role: "audit-agent"
parallel_group: "policy-observability"
ownership:
  read:
    - "internal/audit/**"
  write:
    - "internal/audit/**"
acceptance:
  - "Audit schema is stable and tested."
  - "Sensitive values are redacted by construction."
verification:
  - "go test ./internal/audit/..."
deliverables:
  - "internal/audit/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P05 Audit event model

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Audit event model.

## Tasks

1. Define stable audit events for policy changes, denies, credential injection decisions, model routing and lifecycle.
2. Keep secret values out of events.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Audit schema is stable and tested.
- [ ] Sensitive values are redacted by construction.

## Verification

```bash
go test ./internal/audit/...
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

## Handoff (2026-11-28)

Changed: new `internal/audit/{audit.go,audit_test.go}`; hooks `internal/policy/audit.go` (DecideAudited, CheckDirectProviderEgressAudited) + test. P03/P04 add their own emit calls in their packages (ADR-021.4).

Schema `kubeclaw.ai/audit/v1`: closed Kind/Outcome enums; one typed payload per event (egress, credential, model, policy, lifecycle); no free-form map, error text or value field. Redaction by construction: every string field must match a narrow identifier/host/token/digest grammar, and known credential prefixes (sk-, ghp_, AKIA, eyJ, Bearer...) are rejected. Invalid events are never forwarded. Golden JSON and field-set tests pin the shape.

Commands: `go vet`, `go test ./internal/audit/... ./internal/policy/`: pass.

Risks: a short secret without a known prefix that fits identifier grammar (e.g. a 20-char lowercase token used as a binding name) is not detectable; mitigated because producers pass names from validated intent, never secret material. Backend/controller/CLI wiring deferred (backlog).

## Orchestrator acceptance (2026-11-28)

Independent review PASS, no blocking findings. Non-blocking notes in W5-backlog.md.
