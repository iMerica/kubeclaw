---
id: "W5-P01"
wave: 5
title: "Portable policy engine"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P07"
  - "W4-P10"
agent:
  tier: "reasoning"
  role: "policy-engine-agent"
parallel_group: "policy-core"
ownership:
  read:
    - "internal/policy/**"
  write:
    - "internal/policy/**"
acceptance:
  - "Policy engine unit tests cover precedence and normalization."
  - "Both backends consume the same normalized policy."
verification:
  - "go test ./internal/policy/..."
deliverables:
  - "internal/policy/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P01 Portable policy engine

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Portable policy engine.

## Tasks

1. Centralize normalization, conflict resolution and validation for allow/deny rules.
2. Define deny precedence and deterministic matching.
3. Keep backend compilers thin.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Policy engine unit tests cover precedence and normalization.
- [ ] Both backends consume the same normalized policy.

## Verification

```bash
go test ./internal/policy/...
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
- moved: `internal/model` -> `internal/policy/model`, `internal/credentials` -> `internal/policy/credential` (package `credential`), `internal/capability` -> `internal/policy/capability` (ADR-021.1); importers updated.
- new: `internal/policy/policy.go` (Decide, CheckDirectProviderEgress, GatewayMediated, ActiveUpstreams), `internal/policy/match/match.go` (single host matcher), tests `policy_test.go`, `match/match_test.go`.
- `internal/policy/model/model.go`: exported single provider upstream table (`Upstream`, `UpstreamFor`).
- `internal/policy/schema/network.go`: matching delegates to `match.Rule`.
- thin backends: `internal/backend/docker/network/validate.go` and `internal/backend/kubernetes/network/compiler.go` call `policy.CheckDirectProviderEgress`; their duplicated C-02 copies were deleted.

Upstream versions: none changed.

Commands: `go build ./...`, `go vet ./internal/...`, `go test ./internal/... ./test/conformance/... ./cmd/...`: all pass.

Decisions:
- Precedence: explicit deny (local-only extension) > allow (host+port+protocol) > default deny; invalid targets deny. Order-independent.
- `match.Rule` (grant semantics: exact or one-label wildcard) vs `match.Covers` (reject-only, deliberately wide) are separate on purpose.
- `internal/compiler` stays: it is the plan compiler (storage, runtime, telemetry), not policy. `internal/intent` calls the policy subpackages to build the normalized intent; intent cannot import the root engine (cycle), so the root engine works on the normalized intent.
- Behavior change (stricter): local C-02 now also covers providers named by gateway-exposed credentials, matching production. Before, only production did this.

Unresolved risks: backend error messages for C-02 changed text (codes and causes unchanged).

Follow-ups: W5-P02 (CLI check uses `policy.Decide`), W5-P03 (model allowlist, bypass), W5-P04, W5-P06.

## Orchestrator acceptance (2026-11-28)

Independent review PASS, no blocking findings. Prescribed fixes applied: nil-safe errors.As in both backends; docker C-02 keeps its policy-violation error chain. Non-blocking notes in W5-backlog.md.
