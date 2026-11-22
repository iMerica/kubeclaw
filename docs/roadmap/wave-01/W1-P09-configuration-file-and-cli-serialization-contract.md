---
id: "W1-P09"
wave: 1
title: "Configuration file and CLI serialization contract"
status: "pending"
priority: "high"
dependencies:
  - "W1-P03"
  - "W1-P04"
  - "W1-P05"
  - "W1-P06"
  - "W1-P07"
agent:
  tier: "economical"
  role: "serialization-agent"
parallel_group: "api-integration"
ownership:
  read:
    - "internal/configfile/**"
    - "examples/**"
  write:
    - "internal/configfile/**"
    - "examples/openclaw.local.yaml"
    - "examples/openclaw.production.yaml"
acceptance:
  - "Local and production examples differ only where environment placement requires it."
  - "Round-trip tests pass."
verification:
  - "go test ./internal/configfile/..."
deliverables:
  - "internal/configfile/**"
  - "examples/openclaw.local.yaml"
  - "examples/openclaw.production.yaml"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P09 Configuration file and CLI serialization contract

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Configuration file and CLI serialization contract.

## Tasks

1. Define canonical YAML loading, validation and round-trip behavior.
2. Prove one config can switch target without policy rewrite.
3. Add representative invalid fixtures.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Local and production examples differ only where environment placement requires it.
- [ ] Round-trip tests pass.

## Verification

```bash
go test ./internal/configfile/...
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
