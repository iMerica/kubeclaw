---
id: "W5-P07"
wave: 5
title: "Policy parity gate"
status: "complete"
priority: "critical"
dependencies:
  - "W5-P06"
agent:
  tier: "reasoning"
  role: "security-review-agent"
parallel_group: "policy-gate"
ownership:
  read:
    - "docs/roadmap/evidence/**"
    - "docs/roadmap/COMPATIBILITY.md"
  write:
    - "docs/roadmap/evidence/W5-P07-policy-parity.md"
    - "docs/roadmap/COMPATIBILITY.md"
acceptance:
  - "Portable policy semantics are demonstrably equivalent."
  - "No required invariant depends on undocumented backend behavior."
verification:
  - "go test ./test/security/... ./test/conformance/..."
deliverables:
  - "docs/roadmap/evidence/W5-P07-policy-parity.md"
  - "docs/roadmap/COMPATIBILITY.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P07 Policy parity gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Policy parity gate.

## Tasks

1. Compare semantic results across both backends.
2. Restrict portable contract if a semantic cannot be matched safely.
3. Commission independent security review.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Portable policy semantics are demonstrably equivalent.
- [x] No required invariant depends on undocumented backend behavior.

## Verification

```bash
go test ./test/security/... ./test/conformance/...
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
