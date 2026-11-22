---
id: "W4-P07"
wave: 4
title: "Production credential backend"
status: "pending"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P10"
  - "W1-P05"
agent:
  tier: "reasoning"
  role: "credential-backend-agent"
parallel_group: "prod-policy"
ownership:
  read:
    - "internal/backend/kubernetes/credential/**"
  write:
    - "internal/backend/kubernetes/credential/**"
acceptance:
  - "Credential conformance tests pass."
  - "Injected credential failures fail closed."
  - "Secret-provider RBAC is reviewed."
verification:
  - "go test ./internal/backend/kubernetes/credential/..."
deliverables:
  - "internal/backend/kubernetes/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P07 Production credential backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production credential backend.

## Tasks

1. Use approved Substrate credential provider/gateway mechanism.
2. Keep credentials outside actor environment/filesystem/snapshot where supported.
3. Apply least-privilege secret-provider authorization.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Credential conformance tests pass.
- [ ] Injected credential failures fail closed.
- [ ] Secret-provider RBAC is reviewed.

## Verification

```bash
go test ./internal/backend/kubernetes/credential/...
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
