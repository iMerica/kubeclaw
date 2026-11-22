---
id: "W8-P04"
wave: 8
title: "Failure injection suite"
status: "pending"
priority: "critical"
dependencies:
  - "W8-P01"
agent:
  tier: "reasoning"
  role: "chaos-agent"
parallel_group: "resilience"
ownership:
  read:
    - "test/failure/**"
  write:
    - "test/failure/**"
acceptance:
  - "Failure outcomes match security and durability promises."
  - "Recovery is automated where promised."
verification:
  - "go test ./test/failure/..."
deliverables:
  - "test/failure/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P04 Failure injection suite

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Failure injection suite.

## Tasks

1. Kill controller, runtime workers, nodes, egress component, credential provider and model gateway in controlled tests.
2. Verify documented fail-closed versus retry behavior.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Failure outcomes match security and durability promises.
- [ ] Recovery is automated where promised.

## Verification

```bash
go test ./test/failure/...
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
