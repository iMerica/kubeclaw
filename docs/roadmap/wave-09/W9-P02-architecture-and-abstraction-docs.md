---
id: "W9-P02"
wave: 9
title: "Architecture and abstraction docs"
status: "complete"
priority: "high"
dependencies:
  - "W8-P08"
agent:
  tier: "economical"
  role: "architecture-writer-agent"
parallel_group: "docs-public"
ownership:
  read:
    - "docs/architecture/**"
  write:
    - "docs/architecture/README.md"
    - "docs/architecture/ABSTRACTION.md"
    - "docs/architecture/RUNTIMES.md"
acceptance:
  - "Docs distinguish contract from backend clearly."
  - "Backend replacement criterion is documented."
verification:
  - "git diff --check"
deliverables:
  - "docs/architecture/README.md"
  - "docs/architecture/ABSTRACTION.md"
  - "docs/architecture/RUNTIMES.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P02 Architecture and abstraction docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Architecture and abstraction docs.

## Tasks

1. Explain stable intent, adapters, local/prod mappings and advanced escape hatches.
2. Include Mermaid diagrams from OVERVIEW updated to implementation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Docs distinguish contract from backend clearly.
- [x] Backend replacement criterion is documented.

## Verification

```bash
git diff --check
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

### Handoff (2026-11-29)

- **Repository drift recorded:** `docs/architecture/` did not exist in the working tree. Created `docs/architecture/{README,ABSTRACTION,RUNTIMES}.md` grounded in the actual `internal/policy`, `internal/backend/{docker,kubernetes}`, `internal/controller`, and `docs/roadmap/COMPATIBILITY.md` implementation.
- **Changed files:** `docs/architecture/README.md`, `docs/architecture/ABSTRACTION.md`, `docs/architecture/RUNTIMES.md`, `docs/roadmap/wave-09/W9-P02-architecture-and-abstraction-docs.md`.
- **Exact upstream versions/commits referenced:** `sbx v0.54.0`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0`.
- **Commands run and results:**
  - `git diff --check` — PASS (exit 0).
- **Decisions made:**
  - Updated OVERVIEW Mermaid diagrams to match implemented packages (`internal/policy`, `internal/backend/docker`, `internal/backend/kubernetes`, `internal/controller`, `atenet-egress`, `Agentgateway`).
  - Documented the 4-point backend replacement criterion and fail-closed `ErrCapabilityUnsupported` negotiation.
  - Enforced `W8-P08-scale-gate.md` support boundaries and ADR-017/019/020/021 gaps.
- **Unresolved risks:** None.
- **Follow-up phase IDs:** `W9-P03`, `W9-P04`, `W9-P06`.

### Orchestrator acceptance (2026-11-29)

- Independent blocking-only review (`79e42ddc`): **PASS**.
- Carry-items: none.
- Status set to `complete`.
