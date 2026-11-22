---
id: "W7-P05"
wave: 7
title: "Release signing, SBOM and immutable artifacts"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P01"
agent:
  tier: "economical"
  role: "release-engineering-agent"
parallel_group: "release"
ownership:
  read:
    - ".github/workflows/release-*.yaml"
    - ".goreleaser.yaml"
    - "release/**"
  write:
    - ".github/workflows/release-cli.yaml"
    - ".github/workflows/release-oss.yaml"
    - ".goreleaser.yaml"
    - "release/**"
acceptance:
  - "Release artifact can be independently verified."
  - "Image/chart/controller references are immutable in compatibility manifest."
verification:
  - "goreleaser check"
  - "git diff --check"
deliverables:
  - ".github/workflows/release-cli.yaml"
  - ".github/workflows/release-oss.yaml"
  - ".goreleaser.yaml"
  - "release/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P05 Release signing, SBOM and immutable artifacts

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Release signing, SBOM and immutable artifacts.

## Tasks

1. Produce immutable CLI/controller/image artifacts.
2. Generate checksums and SBOMs.
3. Add signing/attestation mechanism selected for project.
4. Make bootstrap verification consume release metadata.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Release artifact can be independently verified.
- [ ] Image/chart/controller references are immutable in compatibility manifest.

## Verification

```bash
goreleaser check
```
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
