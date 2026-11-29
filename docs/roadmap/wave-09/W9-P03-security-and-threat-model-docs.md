---
id: "W9-P03"
wave: 9
title: "Security and threat-model docs"
status: "complete"
priority: "critical"
dependencies:
  - "W8-P07"
agent:
  tier: "reasoning"
  role: "security-writer-agent"
parallel_group: "docs-security"
ownership:
  read:
    - "SECURITY.md"
    - "docs/security/**"
  write:
    - "SECURITY.md"
    - "docs/security/THREAT_MODEL.md"
    - "docs/security/POLICY.md"
    - "docs/security/CREDENTIALS.md"
acceptance:
  - "No unsupported security claim remains."
  - "Known limitations are explicit."
verification:
  - "git diff --check"
deliverables:
  - "SECURITY.md"
  - "docs/security/THREAT_MODEL.md"
  - "docs/security/POLICY.md"
  - "docs/security/CREDENTIALS.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P03 Security and threat-model docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Security and threat-model docs.

## Tasks

1. Publish real trust boundaries, defaults, known limitations and failure semantics.
2. Document Docker hostname-policy limitations and production protocol limitations where still relevant.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No unsupported security claim remains.
- [x] Known limitations are explicit.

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

- **Repository drift recorded:** `SECURITY.md` still referenced the legacy Helm chart (`Helm chart templates/defaults`, `Latest chart release`); `docs/security/` did not exist. Updated `SECURITY.md` and created `docs/security/{THREAT_MODEL,POLICY,CREDENTIALS}.md` grounded in `W8-P07-security-review.md`, `W8-P08-scale-gate.md`, and `COMPATIBILITY.md`.
- **Changed files:** `SECURITY.md`, `docs/security/THREAT_MODEL.md`, `docs/security/POLICY.md`, `docs/security/CREDENTIALS.md`, `docs/roadmap/wave-09/W9-P03-security-and-threat-model-docs.md`.
- **Exact upstream versions/commits referenced:** `sbx v0.54.0`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`, Agentgateway `v1.7.0`.
- **Commands run and results:**
  - `git diff --check` — PASS (exit 0).
- **Decisions made:**
  - Published all `W8-P07` accepted/tracked gaps (`SEC-01` through `SEC-10`, ADR-013/015.3/017/019/020/021) explicitly with no unsupported security claims.
  - Documented local `sbx` hostname/DNS-rebinding/SNI limitations alongside Kubernetes protocol/cache-TTL/UDP-probe/browser limitations.
- **Unresolved risks:** None in documentation; underlying gaps remain tracked in `W8-P07` and `W3-W4-backlog.md`.
- **Follow-up phase IDs:** `W9-P04`, `W9-P06`, `W9-P08`.

### Orchestrator acceptance (2026-11-29)

- Independent blocking-only review (`94348250`): **PASS**.
- Non-blocking carry-item logged in `docs/roadmap/evidence/W3-W4-backlog.md`: tighten `docs/security/THREAT_MODEL.md` line 42 wording ("Every known gap" -> "Key accepted and tracked gaps", since Low items `SEC-08`/`SEC-11`/`SEC-10` `verifyExisting` remain in `W8-P07-security-review.md`).
- Status set to `complete`.
