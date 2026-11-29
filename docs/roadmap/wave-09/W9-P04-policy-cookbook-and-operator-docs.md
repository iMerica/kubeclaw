---
id: "W9-P04"
wave: 9
title: "Policy cookbook and operator docs"
status: "complete"
priority: "high"
dependencies:
  - "W5-P07"
  - "W6-P08"
agent:
  tier: "economical"
  role: "technical-writer-agent"
parallel_group: "docs-public"
ownership:
  read:
    - "docs/policy/**"
    - "docs/operators/**"
  write:
    - "docs/policy/README.md"
    - "docs/operators/**"
acceptance:
  - "Examples use only stable KubeClaw concepts."
  - "Advanced backend docs are clearly separated."
verification:
  - "git diff --check"
deliverables:
  - "docs/policy/README.md"
  - "docs/operators/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P04 Policy cookbook and operator docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Policy cookbook and operator docs.

## Tasks

1. Document common allow/deny, model governance, credential and troubleshooting workflows.
2. Show the same config in local and production.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Examples use only stable KubeClaw concepts.
- [x] Advanced backend docs are clearly separated.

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

- **Repository drift recorded:** `docs/policy/` and `docs/operators/` did not exist in the working tree. Created `docs/policy/README.md`, `docs/operators/README.md`, and `docs/operators/ADVANCED.md` grounded in `cmd/kubeclaw/`, `examples/openclaw.{local,production}.yaml`, `COMPATIBILITY.md`, and `W8-P08-scale-gate.md`.
- **Changed files:** `docs/policy/README.md`, `docs/operators/README.md`, `docs/operators/ADVANCED.md`, `docs/roadmap/wave-09/W9-P04-policy-cookbook-and-operator-docs.md`.
- **Exact upstream versions/commits referenced:** `sbx v0.54.0`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0`.
- **Commands run and results:**
  - `git diff --check` — PASS (exit 0).
- **Decisions made:**
  - Kept `docs/policy/README.md` and `docs/operators/README.md` strictly on stable `kubeclaw.ai/v1alpha1` concepts and real CLI commands (`allow`, `deny`, `policy list|check`, `credential list|show|set|remove`, `model`, `model set`, `doctor`, `dev`, `deploy`, `status`, `logs`, `connect`, `upgrade`, `uninstall`).
  - Separated backend-specific details (`WorkerPool`, `ActorTemplate`, `atenet-egress`, `sbx` proxy) into `docs/operators/ADVANCED.md`.
- **Unresolved risks:** None.
- **Follow-up phase IDs:** `W9-P05`, `W9-P06`, `W9-P08`.

### Orchestrator acceptance (2026-11-29)

- Independent blocking-only review (`284d839b`): **PASS**.
- Non-blocking carry-items logged in `docs/roadmap/evidence/W3-W4-backlog.md`: (1) phrase `Agentgateway` generically as "the model gateway" in `docs/policy/README.md` line 103; (2) add `--manifest <path>` (or `--rollback`) to the `kubeclaw upgrade` snippet in `docs/operators/README.md` line 40.
- Status set to `complete`.
