---
id: "W7-P05"
wave: 7
title: "Release signing, SBOM and immutable artifacts"
status: "complete"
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

- [x] Release artifact can be independently verified.
- [x] Image/chart/controller references are immutable in compatibility manifest.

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

### Handoff (2026-11-28)

- **Changed files**:
  - `.goreleaser.yaml`
  - `.github/workflows/release-cli.yaml`
  - `.github/workflows/release-oss.yaml`
  - `release/verify.sh`
  - `release/README.md`
- **Repository drift recorded**:
  - `release/` did not exist (greenfield).
  - `goreleaser` CLI is not installed on the local host; `.goreleaser.yaml` was validated for YAML syntax and GoReleaser v2 schema structure, and `release-cli.yaml` runs GoReleaser v2 in CI.
- **Exact upstream versions/commits used**:
  - `sigstore/cosign-installer@v3`, `anchore/sbom-action/download-syft@v0`, `actions/attest-build-provenance@v2`, `goreleaser/goreleaser-action@v6` (`~> v2`).
- **Commands run and results**:
  - `shellcheck release/verify.sh` -> PASS (0 warnings).
  - `git diff --check` -> PASS.
  - `go test -count=1 ./internal/install/dependencies/...` -> PASS (compatibility manifest immutability verified).
  - Python `yaml.safe_load` on `.goreleaser.yaml`, `.github/workflows/release-cli.yaml`, `.github/workflows/release-oss.yaml` -> PASS.
  - `goreleaser check` -> NOT RUN (`goreleaser` binary not installed on host).
- **Decisions made**:
  - Added SPDX JSON SBOMs (`syft`) and keyless Cosign bundle signing (`checksums.txt.bundle`) to `.goreleaser.yaml` and `release-cli.yaml`, matching `scripts/install-cli.sh` and `scripts/web-install.sh`.
  - Removed mutable `:latest` image tag from `release-oss.yaml`, added keyless Cosign digest signing and GitHub build provenance attestation (`actions/attest-build-provenance@v2`).
  - Added `release/verify.sh` and `release/README.md` for independent offline/online verification.
- **Unresolved risks**:
  - `goreleaser check` should be run in CI or on a host with `goreleaser` installed.
- **Follow-up phase IDs**: `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 1 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - `release/verify.sh` checks `--sbom` for non-empty presence rather than SPDX JSON schema validation.
  - Run `goreleaser check` in CI (not installed locally).
- **Status**: marked `complete`.
