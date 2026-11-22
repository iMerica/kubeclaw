---
id: "W8-P02"
wave: 8
title: "Session scale benchmark"
status: "pending"
priority: "high"
dependencies:
  - "W8-P01"
agent:
  tier: "reasoning"
  role: "performance-agent"
parallel_group: "scale"
ownership:
  read:
    - "test/perf/**"
    - "docs/benchmarks/**"
  write:
    - "test/perf/sessions/**"
    - "docs/benchmarks/sessions.md"
acceptance:
  - "Benchmark is reproducible."
  - "Claims include cluster shape and exact versions."
verification:
  - "go test ./test/perf/..."
deliverables:
  - "test/perf/sessions/**"
  - "docs/benchmarks/sessions.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P02 Session scale benchmark

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Session scale benchmark.

## Tasks

1. Measure 1, 100 and target 1,000 sessions where infrastructure permits.
2. Record active/idle resource usage, startup/resume latency and errors.
3. Do not tune public API around WorkerPool internals.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Benchmark is reproducible.
- [ ] Claims include cluster shape and exact versions.

## Verification

```bash
go test ./test/perf/...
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
