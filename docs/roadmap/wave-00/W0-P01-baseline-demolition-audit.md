---
id: "W0-P01"
wave: 0
title: "Baseline demolition audit"
status: "complete"
priority: "critical"
dependencies:
  []
agent:
  tier: "economical"
  role: "repo-auditor"
parallel_group: "research-baseline"
ownership:
  read:
    - "README.md"
    - "VISION.md"
    - "charts/kubeclaw/**"
    - "cmd/kubeclaw/**"
    - "internal/**"
    - "scripts/**"
    - ".github/workflows/**"
    - "images/kubeclaw/**"
  write:
    - "docs/roadmap/evidence/W0-P01-current-state.md"
acceptance:
  - "Evidence report includes exact file paths and baseline commit links."
  - "Every current feature has a disposition."
  - "No implementation files changed."
verification:
  - "git status --short"
  - "go test ./..."
deliverables:
  - "docs/roadmap/evidence/W0-P01-current-state.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P01 Baseline demolition audit

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Baseline demolition audit.

## Tasks

1. Inventory every current component and classify KEEP, REPLACE, DELETE or RE-EVALUATE.
2. Map current CLI and installer behavior to concrete files.
3. Record security-sensitive defaults and coupling to Helm.
4. Record working tests/release assets worth preserving.
5. Compare working tree to the pinned baseline commit and record drift.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Evidence report includes exact file paths and baseline commit links.
- [x] Every current feature has a disposition.
- [x] No implementation files changed.

## Verification

```bash
git status --short
```
```bash
go test ./...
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

### Handoff Record (W0-P01)

- **Changed files**:
  - Created `docs/roadmap/evidence/W0-P01-current-state.md`
  - Updated `docs/roadmap/wave-00/W0-P01-baseline-demolition-audit.md` (status `review`, acceptance checklist checked, handoff appended)
- **Exact upstream versions/commits used**:
  - Repository `HEAD` / pinned baseline commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
  - Observed baseline pins in repo: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`, `litellm-helm` `1.81.13` (`main-v1.61.0`), `clickstack` `1.1.1`, `gateway-helm` `v1.3.0`, `spx01/blocky:v0.24`, `zenika/alpine-chrome:124`, `tailscale/tailscale:v1.78.1`, `rclone/rclone:1.68`, `otel/opentelemetry-collector-contrib:0.120.0`, `@tobilu/qmd@2.0.1`, `go 1.26.1`.
- **Commands run and results**:
  - `git rev-parse HEAD`: `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (exit 0)
  - `git diff --exit-code && git diff --cached --exit-code`: exit 0 (no tracked drift)
  - `git status --short`: `?? docs/roadmap/` and `?? roadmap/` (exit 0)
  - `go test ./...` (sandboxed): failed with `operation not permitted` writing to `/Users/michael/go/pkg/mod/cache/download` (exit 1)
  - `go test ./...` (after final edits, sandbox bypassed for module cache): `ok github.com/iMerica/kubeclaw/cmd/kubeclaw 0.369s`; `internal/{config,doctor,helm,kube,skillstack,tui}` `[no test files]` (exit 0)
- **Decisions made**:
  - Classified Go/Cobra CLI scaffold, Lipgloss/Bubbletea TUI primitives, community/Apache-2.0 files, Go CI (`ci-go.yaml`), ShellCheck CI (`ci.yaml`), and GoReleaser/Homebrew distribution as `KEEP` (scaffolding/adapt).
  - Classified `charts/kubeclaw/values.yaml`/schema, Helm-centric CLI subcommands (`install`, `update`, `destroy`, `status`, `logs`, `shell`), `internal/helm/*`, `internal/doctor/*`, `statefulset.yaml`, `networkpolicy.yaml`, `chromium-deployment.yaml` (`--no-sandbox`), `scripts/web-install.sh`, `scripts/install.sh`, `scripts/install-cli.sh`, and raw-env-secret integrations as `REPLACE` or `DELETE`.
  - Classified `litellm`, `clickstack` (versus OTel-only), `gatewayAPI`, `memory` (QMD), `backup`, and `skillStacks` as `RE-EVALUATE` / `DELETE` pending Wave 0 spikes (`W0-P02`–`W0-P12`).
- **Unresolved risks**:
  - All `internal/*` Go packages currently have zero unit tests; existing `cmd/kubeclaw` tests only cover old Helm command registration and `install.go` helpers.
  - Local untracked `kubeclaw-values.yaml` (gitignored) contains a `sk-proj-...` key on disk; ensure it is never staged/committed and rotate if exposed.
  - Duplicate untracked `roadmap/` exists alongside `docs/roadmap/` in the working tree.
  - Production/local runtime capabilities (Docker Sandbox, Agent Substrate, gVisor, kagent, egress enforcement, browser isolation, model gateway, persistence/snapshots) remain unproven until `W0-P02`–`W0-P12` execute.
- **Follow-up phase IDs**:
  - Wave 0 parallel spikes unblocked by `W0-P01`: `W0-P02`, `W0-P03`, `W0-P04`, `W0-P05`, `W0-P06`, `W0-P08`, `W0-P09`, `W0-P10` (followed by `W0-P07`, `W0-P11`, `W0-P12`).
