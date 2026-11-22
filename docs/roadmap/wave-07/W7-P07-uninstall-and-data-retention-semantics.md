---
id: "W7-P07"
wave: 7
title: "Uninstall and data-retention semantics"
status: "pending"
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

- [ ] Default uninstall preserves documented durable state or clearly states deletion behavior.
- [ ] No orphaned generated resources remain.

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
