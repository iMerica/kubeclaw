---
id: "W5-P03"
wave: 5
title: "Model governance policy"
status: "complete"
priority: "high"
dependencies:
  - "W5-P01"
  - "W4-P08"
agent:
  tier: "economical"
  role: "model-policy-agent"
parallel_group: "policy-core"
ownership:
  read:
    - "internal/policy/model/**"
  write:
    - "internal/policy/model/**"
acceptance:
  - "Model policy tests pass."
  - "Bypass test exists."
verification:
  - "go test ./internal/policy/model/..."
deliverables:
  - "internal/policy/model/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P03 Model governance policy

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Model governance policy.

## Tasks

1. Implement allowed providers/models and gateway-required semantics.
2. Detect and block direct provider path when required.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Model policy tests pass.
- [ ] Bypass test exists.

## Verification

```bash
go test ./internal/policy/model/...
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

Changed files:
- internal/policy/model/authorize.go (new)
- internal/policy/model/authorize_test.go (new)
- internal/policy/model/model.go (C-02 strengthened)

Upstream versions: none (pure Go, no new deps).

Exported API: `Route` (`RouteGateway`, `RouteDirect`), `Reason` tokens (`allowed`, `unsafe-direct-egress`, `invalid-request`, `provider-not-allowed`, `model-not-allowed`, `direct-provider-bypass`, `unknown-route`), `Decision{Allowed, Reason, Warn}`, `Authorize(NormalizedModel, provider, model string, Route) Decision`, `AuthorizeAudited(audit.Sink, audit.Workload, target string, NormalizedModel, provider, model string, Route) (Decision, error)`, `NormalizedModel.GatewayMediated()`, `NormalizedModel.AllowedProviders()`.

Commands:
- `go vet ./...`: clean.
- `go test ./internal/... ./test/conformance/...`: all ok.

Decisions:
- Allowed providers = primary + fallbacks + providers named by gateway-exposed credentials (no API field for an explicit provider list; API frozen).
- Allowed models = `allowedModels` when set; otherwise only configured primary/fallback (provider, model) pairs. No implicit "any model"; "*" is literal.
- Direct route while gateway-mediated denies with `direct-provider-bypass` on every backend (ADR-021.3). The unsafe hatch allows with `Warn=true`; `AuthorizeAudited` emits a `policy.escape_hatch` warn event. The hatch never widens provider/model allowlists.
- Strengthened `ValidateModel` C-02: providers named by gateway-exposed credentials are now included in active upstreams (parity with `policy.ActiveUpstreams`). Bypass tests cover exact, wildcard, uppercase/trailing dot, fallback, Vertex, custom baseURL and gateway-credential providers.

Risks: `AuthorizeAudited` returns an audit error for model names outside the audit `tokenRe` grammar; the verdict is unaffected.

Follow-ups: W5-P06 (negative suite should call `model.Authorize`), W5-P07 (parity), runtime wiring in the model gateway/CLI (not owned here).

## Orchestrator acceptance (2026-11-28)

Independent review PASS, no blocking findings. Non-blocking notes in W5-backlog.md.
