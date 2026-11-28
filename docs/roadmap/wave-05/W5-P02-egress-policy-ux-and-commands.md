---
id: "W5-P02"
wave: 5
title: "Egress policy UX and commands"
status: "complete"
priority: "critical"
dependencies:
  - "W5-P01"
agent:
  tier: "economical"
  role: "cli-policy-agent"
parallel_group: "policy-ux"
ownership:
  read:
    - "cmd/kubeclaw/policy*.go"
    - "cmd/kubeclaw/allow*.go"
    - "cmd/kubeclaw/deny*.go"
    - "internal/cli/policy/**"
  write:
    - "cmd/kubeclaw/policy.go"
    - "cmd/kubeclaw/allow.go"
    - "cmd/kubeclaw/deny.go"
    - "internal/cli/policy/**"
acceptance:
  - "`kubeclaw allow` and `deny` do not mention Docker/Cilium/Substrate."
  - "Policy check explains unsupported capability."
verification:
  - "go test ./cmd/kubeclaw/... ./internal/cli/policy/..."
deliverables:
  - "cmd/kubeclaw/policy.go"
  - "cmd/kubeclaw/allow.go"
  - "cmd/kubeclaw/deny.go"
  - "internal/cli/policy/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P02 Egress policy UX and commands

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Egress policy UX and commands.

## Tasks

1. Implement add/remove/list/check policy operations against KubeClaw config/intent.
2. Make commands backend-neutral.
3. Include dry-run capability validation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] `kubeclaw allow` and `deny` do not mention Docker/Cilium/Substrate.
- [ ] Policy check explains unsupported capability.

## Verification

```bash
go test ./cmd/kubeclaw/... ./internal/cli/policy/...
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

## Handoff (2026-11-28)

Changed files:
- new: `internal/cli/policy/copy.go` (all user-facing copy), `internal/cli/policy/policy.go` (Allow, Deny, List, Check, ExitError, audit Sink), `internal/cli/policy/policy_test.go`.
- new: `cmd/kubeclaw/allow.go`, `deny.go`, `policy.go` (`policy list`, `policy check`), `policy_test.go` (help and copy backend-neutrality scan).
- `cmd/kubeclaw/main.go`: registration line plus exit-code passthrough (`ExitCode()` errors exit with their code, so capability failures exit 2).

Upstream versions: none changed.

Commands: `go build ./...`, `go vet ./...`, `make test-cli`, `go test ./internal/cli/policy/...`: all pass. Manual: `kubeclaw allow example.com -f examples/openclaw.local.yaml --dry-run` and `kubeclaw policy check api.github.com -f examples/openclaw.production.yaml` (read only, files unchanged).

Decisions:
- Pipeline: `configfile.LoadFile` -> mutate spec -> `configfile.Validate` + `intent.Normalize` for the file's target. Capability errors (intent, schema or v1alpha1) exit 2 with field + remediation; other failures exit 1. Nothing is written unless validation passes.
- Portability: `schema.ValidateAndNormalize(TargetPortable)` plus `intent.Normalize` on copies retargeted to local and kubernetes. Reported, not gating (a local-only file may still be edited).
- Capability negotiation against backend capability sets (`capability.ValidatePlanCapabilities`) is not run: it needs a compiled plan and backend capability declarations, which would pull backend packages into the CLI. Network capability gating is fully covered by normalization today.
- `deny` removes matching allow rules (host exact, `--port`/`--protocol` narrow); never writes `extensions.deny` (ADR-021.2). Removing a host still referenced by credentials fails validation and is not written.
- `check` uses `policy.Decide` on the normalized intent; an explicit-deny verdict prints a portability note.
- Audit: `policy.change` with operation add/remove, host and sha256 before/after digests of the encoded file, to a package `Sink` (Memory).

Unresolved risks:
- Write-back uses `configfile.Encode`: YAML comments and key order are not preserved.
- Default file is `./openclaw.yaml`; no discovery.

Follow-ups: W5-P05 backlog (durable audit sink for CLI), W5-P07 (parity gate may reuse `portability`).

## Orchestrator acceptance (2026-11-28)

Independent review PASS, no blocking findings. Non-blocking notes in W5-backlog.md.
