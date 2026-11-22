---
id: "W2-P02"
wave: 2
title: "Backend interfaces and registry"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P01"
  - "W1-P02"
agent:
  tier: "reasoning"
  role: "backend-architecture-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/backend/**"
  write:
    - "internal/backend/interfaces.go"
    - "internal/backend/registry.go"
    - "internal/backend/capabilities.go"
acceptance:
  - "Docker and production backends can implement the interfaces without public API changes."
  - "Capability model supports fail-closed validation."
verification:
  - "go test ./internal/backend/..."
deliverables:
  - "internal/backend/interfaces.go"
  - "internal/backend/registry.go"
  - "internal/backend/capabilities.go"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P02 Backend interfaces and registry

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Backend interfaces and registry.

## Tasks

1. Define Runtime, NetworkPolicy, Credential, ModelGateway, Storage and Telemetry backend contracts.
2. Define lifecycle and error taxonomy.
3. Avoid interfaces that mirror one upstream API.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Docker and production backends can implement the interfaces without public API changes.
- [ ] Capability model supports fail-closed validation.

## Verification

```bash
go test ./internal/backend/...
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
