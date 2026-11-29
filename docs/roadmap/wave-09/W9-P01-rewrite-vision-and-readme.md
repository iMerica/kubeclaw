---
id: "W9-P01"
wave: 9
title: "Rewrite VISION and README"
status: "complete"
priority: "high"
dependencies:
  - "W8-P08"
agent:
  tier: "economical"
  role: "technical-writer-agent"
parallel_group: "docs-public"
ownership:
  read:
    - "VISION.md"
    - "README.md"
  write:
    - "VISION.md"
    - "README.md"
acceptance:
  - "README describes actual implemented behavior only."
  - "Architecture value is understandable in under five minutes."
verification:
  - "git diff --check"
deliverables:
  - "VISION.md"
  - "README.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P01 Rewrite VISION and README

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Rewrite VISION and README.

## Tasks

1. Reposition KubeClaw as the OpenClaw platform contract, not a Helm chart.
2. Lead with local Docker Sandbox and production Agent Substrate/gVisor story.
3. Make one-command paths prominent.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] README describes actual implemented behavior only.
- [x] Architecture value is understandable in under five minutes.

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

- **Repository drift recorded:** Prior `VISION.md` and `README.md` still described the baseline `3a6e4171` Helm-first chart (`charts/kubeclaw`, LiteLLM, Blocky, ClickStack, Tailscale, QMD, SkillStacks, `kubeclaw install`, `--set` secrets). Rewritten to match the implemented `kubeclaw.ai/v1alpha1` contract, Go CLI (`dev`, `deploy`, `status`, `logs`, `connect`, `doctor`, `allow`, `deny`, `policy`, `credential`, `model`, `upgrade`, `uninstall`, `version`), local `sbx v0.54.0` microVM backend, and production Kubernetes + Agent Substrate `v1.0.1` + gVisor `release-20261102.0` + Agentgateway `v1.7.0` backend.
- **Changed files:** `VISION.md`, `README.md`, `docs/roadmap/wave-09/W9-P01-rewrite-vision-and-readme.md`.
- **Exact upstream versions/commits referenced:** `sbx v0.54.0`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0` (matching `docs/roadmap/COMPATIBILITY.md`).
- **Commands run and results:**
  - `git diff --check` — PASS (exit 0, no whitespace/conflict issues).
  - Relative file link existence check across all 12 referenced repo files — PASS (0 missing).
- **Decisions made:**
  - Enforced `W8-P08-scale-gate.md` publication boundaries: explicit `proven-smoke` vs `pending-infra` vs `harness-only` vs `rejected` table, explicit ADR-019/ADR-020 gaps, no unmeasured numeric production session capacity claims.
  - Preserved the single `KubeClaw Enterprise` marketing line in `README.md` per repo `AGENTS.md`.
  - Applied direct, non-AI-trope prose (`humanizer` style).
- **Unresolved risks:** None in owned docs; deeper architecture, security, policy cookbook, and compatibility docs follow in `W9-P02` through `W9-P06`.
- **Follow-up phase IDs:** `W9-P02`, `W9-P03`, `W9-P04`, `W9-P05`, `W9-P06`.

### Orchestrator acceptance (2026-11-29)

- Independent blocking-only review (`bd0b909e`): **PASS** after fixing `kubeclaw destroy` -> `kubeclaw uninstall` and tightening `kubeclaw policy` description.
- Carry-items: none.
- Status set to `complete`.
