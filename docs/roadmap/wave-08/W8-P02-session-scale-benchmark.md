---
id: "W8-P02"
wave: 8
title: "Session scale benchmark"
status: "complete"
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

- [x] Benchmark is reproducible.
- [x] Claims include cluster shape and exact versions.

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

### Handoff (2026-11-28)

- **Repository drift recorded**:
  - `test/perf/` and `docs/benchmarks/` did not exist yet; created cleanly within W8-P02 ownership.
- **Changed files**:
  - `test/perf/sessions/harness.go`
  - `test/perf/sessions/benchmark_test.go`
  - `docs/benchmarks/sessions.md`
  - `docs/roadmap/wave-08/W8-P02-session-scale-benchmark.md`
- **Exact upstream versions/commits used**:
  - Recorded from `docs/roadmap/COMPATIBILITY.md`: OpenClaw `2026.6.10`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0`.
- **Commands run and results**:
  - `go test -race -count=1 -v ./test/perf/...` -> PASS (`single`, `team-100`, `target-1000`, `TestLiveDriver_FailsClosedWithoutPrerequisites`; 1.217s)
  - `git diff --check` -> PASS
- **Decisions made**:
  - Kept `SessionDriver` strictly intent-level (`Start`, `Suspend`, `Resume`, `Delete`, `ResourceSnapshot`); no `WorkerPool` internals exposed.
  - Separated deterministic in-process harness measurements from live reference-cluster measurements (`pending-infra`) so no live scale numbers are fabricated.
  - Made `NewLiveDriver()` fail closed when `KUBECLAW_PERF_LIVE=1` or `KUBECLAW_KUBE_CONTEXT` is missing.
- **Unresolved risks**:
  - Live 1/100/1000-session measurements require a provisioned GKE/reference cluster with Agent Substrate + gVisor; tracked as `pending-infra` in `docs/benchmarks/sessions.md` and gated before publication in `W8-P08`.
- **Follow-up phase IDs**: `W8-P03`, `W8-P08`.

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`): wire `KUBECLAW_PERF_LIVE=1` driver selection in `TestSessionScaleProfiles_Reproducible` when live driver lands; short-circuit `runBounded` on `ctx.Done()`.
- **Status**: `complete`.
