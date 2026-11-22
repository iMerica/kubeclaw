---
id: "W7-P04"
wave: 7
title: "Secure secret/bootstrap flow"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P02"
  - "W1-P05"
agent:
  tier: "reasoning"
  role: "secret-bootstrap-agent"
parallel_group: "installer-security"
ownership:
  read:
    - "internal/install/secrets/**"
    - "cmd/kubeclaw/install.go"
  write:
    - "internal/install/secrets/**"
acceptance:
  - "Process inspection test does not reveal secrets."
  - "Logs do not contain secrets."
  - "Secret references, not values, persist in KubeClaw config."
verification:
  - "go test ./internal/install/secrets/..."
deliverables:
  - "internal/install/secrets/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P04 Secure secret/bootstrap flow

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Secure secret/bootstrap flow.

## Tasks

1. Replace secrets-via-Helm-`--set` behavior.
2. Use secure prompt/stdin/secret-store mechanisms.
3. Never print generated secrets or place them in process args when avoidable.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Process inspection test does not reveal secrets.
- [ ] Logs do not contain secrets.
- [ ] Secret references, not values, persist in KubeClaw config.

## Verification

```bash
go test ./internal/install/secrets/...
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
