---
id: "W2-P07"
wave: 2
title: "Shared backend conformance harness"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P02"
  - "W2-P04"
agent:
  tier: "economical"
  role: "test-harness-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/conformance/**"
    - "test/conformance/**"
  write:
    - "internal/conformance/**"
    - "test/conformance/**"
acceptance:
  - "A fake backend passes the harness."
  - "Required portable semantics are encoded once."
verification:
  - "go test ./internal/conformance/..."
  - "go test ./test/conformance/..."
deliverables:
  - "internal/conformance/**"
  - "test/conformance/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P07 Shared backend conformance harness

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Shared backend conformance harness.

## Tasks

1. Define lifecycle, policy, credential, storage and status conformance cases every backend must implement.
2. Separate portable requirements from target-specific tests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] A fake backend passes the harness.
- [ ] Required portable semantics are encoded once.

## Verification

```bash
go test ./internal/conformance/...
```
```bash
go test ./test/conformance/...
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
