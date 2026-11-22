---
id: "W7-P01"
wave: 7
title: "Minimal verified web bootstrapper"
status: "pending"
priority: "critical"
dependencies:
  - "W6-P08"
agent:
  tier: "reasoning"
  role: "installer-security-agent"
parallel_group: "installer"
ownership:
  read:
    - "scripts/web-install.sh"
    - "scripts/install-cli.sh"
    - "site/install/**"
  write:
    - "scripts/web-install.sh"
    - "scripts/install-cli.sh"
acceptance:
  - "Bootstrapper is small enough for manual audit."
  - "Tampered artifact test fails."
  - "No secret value is accepted by bootstrapper."
verification:
  - "shellcheck scripts/web-install.sh scripts/install-cli.sh"
deliverables:
  - "scripts/web-install.sh"
  - "scripts/install-cli.sh"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P01 Minimal verified web bootstrapper

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Minimal verified web bootstrapper.

## Tasks

1. Replace the current large interactive installer with a small CLI bootstrapper.
2. Download versioned CLI artifact.
3. Verify checksum/signature before execution.
4. Avoid secrets and cluster mutations in the shell bootstrap.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Bootstrapper is small enough for manual audit.
- [ ] Tampered artifact test fails.
- [ ] No secret value is accepted by bootstrapper.

## Verification

```bash
shellcheck scripts/web-install.sh scripts/install-cli.sh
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
