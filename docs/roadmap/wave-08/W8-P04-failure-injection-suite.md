---
id: "W8-P04"
wave: 8
title: "Failure injection suite"
status: "complete"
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

- [x] Failure outcomes match security and durability promises.
- [x] Recovery is automated where promised.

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

### Handoff (2026-11-28)

- **Repository drift recorded**:
  - `test/failure/` did not exist yet; created cleanly within W8-P04 ownership.
- **Changed files**:
  - `test/failure/injector.go`
  - `test/failure/failure_test.go`
  - `docs/roadmap/wave-08/W8-P04-failure-injection-suite.md`
- **Exact upstream versions/commits used**:
  - None added (standard Go library only; Go `1.27.3`).
- **Commands run and results**:
  - `git diff --check` -> PASS
  - `go test -race -count=1 -v ./test/failure/...` -> PASS (all 6 component fault-injection cases, 1.072s)
- **Decisions made**:
  - Enforced fail-closed semantics for security planes (`egress-enforcer`, `credential-provider`, `model-gateway`) and automated recovery with durable-state preservation for control/compute planes (`controller`, `runtime-worker`, `node`).
- **Unresolved risks**:
  - Live pod/node kill chaos execution against a real Agent Substrate + gVisor cluster requires a provisioned reference cluster (`W8-P08`).
- **Follow-up phase IDs**: `W8-P05`, `W8-P08`.

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`): execute live chaos fault injection when reference cluster is provisioned (`W8-P08`).
- **Status**: `complete`.
