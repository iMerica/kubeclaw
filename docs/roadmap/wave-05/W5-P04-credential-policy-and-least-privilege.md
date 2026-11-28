---
id: "W5-P04"
wave: 5
title: "Credential policy and least privilege"
status: "complete"
priority: "critical"
dependencies:
  - "W5-P01"
  - "W3-P04"
  - "W4-P07"
agent:
  tier: "reasoning"
  role: "credential-policy-agent"
parallel_group: "policy-core"
ownership:
  read:
    - "internal/policy/credential/**"
  write:
    - "internal/policy/credential/**"
acceptance:
  - "Credential authorization is default deny."
  - "Cross-destination credential misuse is tested."
verification:
  - "go test ./internal/policy/credential/..."
deliverables:
  - "internal/policy/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P04 Credential policy and least privilege

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Credential policy and least privilege.

## Tasks

1. Define which credential may be used for which destination/provider.
2. Ensure mediation scope is no broader than egress scope.
3. Reject references that cannot be enforced safely.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Credential authorization is default deny.
- [ ] Cross-destination credential misuse is tested.

## Verification

```bash
go test ./internal/policy/credential/...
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
- internal/policy/credential/authorize.go (new)
- internal/policy/credential/authorize_test.go (new)
- internal/policy/credential/validate.go (`ruleHostCovers` now delegates to `match.Rule`)

Upstream versions: none.

Exported API: `Reason` tokens (`allowed`, `invalid-target`, `unknown-binding`, `not-mediated`, `host-not-bound`, `protocol-not-http`, `outside-egress-scope`, `model-gateway-only`), `Decision{Allowed, Reason, Rule}`, `GatewayDestination` (= "model-gateway"), `Authorize(creds []NormalizedCredential, allow []v1alpha1.NetworkAllowRule, binding, host string, port int32, protocol string) Decision`, `AuthorizeAudited(audit.Sink, audit.Workload, target string, creds, allow, binding, host, port, protocol) (Decision, error)`.

Commands:
- `go vet ./...`: clean.
- `go test ./internal/... ./test/conformance/...`: all ok.

Decisions:
- Signature takes the allow rules as an extra argument so the egress-scope check is enforced at decision time too (defense in depth against a tampered normalized credential), on exact host/port/protocol with defaults https/443, http/80.
- Default deny. Allow only: mediated + http/https + host matched by a declared credential host (`match.Rule`) + covered by an allow rule; or gateway-exposed + `GatewayDestination`. env-exposed always denies.
- Validation already rejected tls-only coverage, non-header injection (query/body -> CapabilityError), bare/multi-label/TLD wildcards, IP/CIDR, env without `unsafeAllowEnv`, env under strict, and credential hosts not covered by an http/https allow rule. The duplicated host matcher was replaced by the shared `match.Rule` (identical semantics; a wildcard credential host is covered only by an identical rule). Added test asserting credential hosts broader than allow are rejected.
- `AuthorizeAudited` skips events for invalid targets and unknown bindings (unvalidated identifiers); never records values.

Risks: no runtime caller yet; mediation proxies must call `Authorize` per request to get the guarantee.

Follow-ups: W5-P06, W5-P07, backend mediation wiring.

## Orchestrator acceptance (2026-11-28)

Independent review PASS, no blocking findings. Non-blocking notes in W5-backlog.md.
