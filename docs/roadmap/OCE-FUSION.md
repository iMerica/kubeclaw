# OCE fusion continuation

## Status

Waves 0-9 are treated as implemented baseline. This continuation starts at wave 10 and must be reconciled against the actual local branch and ADRs before edits. It does not reconstruct the implementation from the old public repository.

## Product decision

OpenClaw Enterprise (OCE) is the universal supported control plane for KubeClaw. There is no supported product fork between OCE and vanilla OpenClaw.

The only intentional execution fork remains:

- local development: Docker Sandbox
- production: Kubernetes + Agent Substrate, retaining the proven production isolation and policy stack

Local mode exists to develop, test and promote KubeClaw workloads. It is not a separate consumer product and should not accumulate a second control plane.

## Ownership principle

OCE owns enterprise/control-plane semantics when its pinned contracts provide them, including identity, authorization, namespaces, agents, immutable revisions and control-plane lifecycle semantics.

KubeClaw owns its differentiated execution/runtime contract, including backend-neutral runtime intent, policy compilation, secure credential mediation, runtime networking, sandbox/isolation requirements, persistent-state semantics, local-to-production conformance, operational verification and the Agent Substrate/Docker Sandbox execution integrations.

The exact boundary is evidence-driven. OCE also has compute and sandbox driver contracts, so do not assume KubeClaw owns all infrastructure merely because it is below the application layer.


## Known collision candidate

The existing `kubeclaw.ai/v1alpha1` `OpenClaw` CRD is the first resource W10-P04 must inspect. It may overlap OCE's agent/revision ownership. Do not delete or preserve it by assumption. Decide from the implemented schema and controller behavior whether it should remain a thin KubeClaw runtime-policy resource, become an internal translation layer or be retired. The unacceptable outcome is dual reconciliation of the same desired state.

## OCE facts that shape this roadmap

At the pinned OCE revision selected by W10-P02, verify these contracts from source before implementation:

- OCE selects installation-level drivers; individual agents do not choose their own driver stack.
- ComputeDriver owns namespace infrastructure and revision execution lifecycle hooks.
- SandboxDriver confines harness network/filesystem/process behavior and is composed with supported compute implementations according to OCE constraints.
- OCE includes native identity, authorization, namespace, agent and revision concepts.

Do not copy API signatures from this roadmap. Pin source and use the actual exported contracts.

## Non-negotiable architecture rules

1. One source of truth per semantic responsibility.
2. No double reconciliation of lifecycle or desired state.
3. No user-facing OCE versus vanilla OpenClaw mode.
4. Docker Sandbox stays local developer execution unless an accepted ADR replaces it.
5. Agent Substrate stays production execution unless an accepted ADR replaces it.
6. Preserve fail-closed policy, default-deny egress, mediated credentials, durable-state/snapshot separation and negative security tests.
7. OCE identity must reach runtime policy through a non-spoofable trust path.
8. Prefer OCE extension points and upstream contributions over a permanent fork.
9. Do not add OpenShell or any other dependency solely because OCE supports it. Add only for a concrete unfilled requirement.
10. Completed waves 0-9 are not rerun wholesale. Only targeted regression work is allowed for interfaces changed by OCE fusion.

## Wave sequence

- Wave 10: reconcile implementation and freeze the OCE/KubeClaw boundary
- Wave 11: fuse OCE into the common control-plane path
- Wave 12: bind OCE to production Agent Substrate execution
- Wave 13: bind OCE to local Docker Sandbox development
- Wave 14: remove duplicate control-plane logic and prove security/reliability
- Wave 15: package and release KubeClaw as the secure execution platform for OCE

## Commercial constraint

This roadmap is an architecture/product simplification, not a feature-expansion license. Do not build billing, CRM, generic enterprise IAM, custom org management or speculative SaaS administration. The near-term product is a supportable secure runtime and private deployment for OCE.
