---
id: "W7-P01"
wave: 7
title: "Minimal verified web bootstrapper"
status: "complete"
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

- [x] Bootstrapper is small enough for manual audit.
- [x] Tampered artifact test fails.
- [x] No secret value is accepted by bootstrapper.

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

### Handoff (2026-11-28)

- **Changed files**:
  - `scripts/install-cli.sh` (139 lines; replaced 88-line unpinned, unverified installer)
  - `scripts/web-install.sh` (149 lines; replaced 1,040-line interactive Helm-first installer)
- **Repository drift recorded**:
  - `site/install/**` (in `ownership.read`) does not exist in this repo.
  - `scripts/install.sh` (221-line legacy Helm-first installer with `changeme`/`sk-changeme` defaults) is outside W7-P01 `ownership.write` and left untouched.
  - `.goreleaser.yaml` currently emits `checksums.txt` without cosign bundles; cosign signing lands in `W7-P05`.
- **Exact upstream versions/commits used**:
  - Local `shellcheck` (`/opt/homebrew/bin/shellcheck`); no new runtime dependencies added.
- **Commands run and results**:
  - `shellcheck scripts/web-install.sh scripts/install-cli.sh` -> PASS (0 warnings).
  - Local `file://` mock release verification suite (6 cases: valid `install-cli.sh`, valid `web-install.sh --preflight`, tampered archive fails closed with `checksum mismatch` and no binary installed, `--version latest` rejected, `--token` secret flag rejected, `--verify-signature` fails closed without bundle/cosign) -> PASS (6/6).
- **Decisions made**:
  - Pinned `DEFAULT_VERSION="v0.1.0"` and rejected `latest` (no `/releases/latest` API resolution).
  - SHA-256 verification against `checksums.txt` is unconditional and fail-closed (`sha256sum` or `shasum -a 256`; macOS bash 3.2 compatible via `tr`).
  - Added `--verify-signature` / `KUBECLAW_VERIFY_SIGNATURE=1` cosign bundle verification hook (default `0` until `W7-P05` ships signed bundles).
  - Zero secrets, zero `changeme` defaults, zero `helm`/`kubectl` calls.
- **Unresolved risks**:
  - Cosign verification defaults to off (`0`) until `W7-P05` enables release signing in `.goreleaser.yaml` and flips the default to `1`.
  - `scripts/install.sh` still contains legacy Helm-first logic and `changeme` defaults; track removal in `W7-P08` or cleanup.
- **Follow-up phase IDs**: `W7-P02`, `W7-P05`, `W7-P08`.

### Orchestrator acceptance (2026-11-28)

- **Review verdict**: PASS (independent blocking-only review, ADR-017; 0 blocking, 2 non-blocking).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`):
  - Tighten `VERSION` regex to reject `.` / `..` path segments.
  - Guard `sudo mkdir -p` when `INSTALL_DIR` does not exist and `sudo` is absent so `~/.local/bin` fallback is reached.
- **Status**: marked `complete`.
