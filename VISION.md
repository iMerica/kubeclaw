# KubeClaw Vision

KubeClaw is an opinionated platform contract for running [OpenClaw](https://openclaw.ai) on a laptop and in Kubernetes.

KubeClaw owns the user-facing configuration and policy contract (`kubeclaw.ai/v1alpha1`). Upstream projects own the sandbox runtime, scheduling, egress enforcement, and model routing.

## The Core Invariant

```text
Local:       Docker Sandbox microVM
Production:  Kubernetes + Agent Substrate + gVisor

Same OpenClaw config.
Same policy model.
Same mental model.
```

You should not have to learn Docker Sandbox internals, Agent Substrate `WorkerPool` or `ActorTemplate` objects, Kubernetes `RuntimeClass` resources, CNI policy CRDs, or Gateway API manifests just to run OpenClaw safely.

If swapping the underlying runtime forces you to rewrite your `OpenClaw` manifest, the abstraction failed.

## Why We Replaced the Helm Chart

KubeClaw started as a Helm chart that bundled OpenClaw with LiteLLM, Blocky, Chromium (`--no-sandbox`), ClickStack, Envoy Gateway, Tailscale, and QMD behind a large `values.yaml`.

That approach made sense when agent runtimes were immature, but it coupled users to implementation details and carried security debt (secrets passed via `--set`, DNS-only egress filtering, unsandboxed browser processes).

The platform overhaul replaces that chart with a small Go control plane, a backend-neutral policy compiler, and adapters over purpose-built upstream runtimes:

- **Local isolation:** Docker Sandboxes (`sbx`) microVMs with host-side policy and credential mediation.
- **Production isolation:** Agent Substrate with gVisor (`runsc`), L4/L7 default-deny egress, Kubernetes `NetworkPolicy` defense in depth, and Agentgateway for model governance.
- **Telemetry:** OpenTelemetry (`OTLP` and `gen_ai.*` conventions) instead of a bundled observability stack.

Backward compatibility with the old Helm values and CLI commands is intentionally not preserved.

## Principles

1. **Intent over plumbing.** Public API fields and CLI commands describe what you want (`runtime.target`, `network.allow`, `credentials.*.expose`), not how a backend implements it.
2. **Fail closed.** If a backend cannot enforce your requested isolation, egress policy, or model gateway requirement, KubeClaw returns a capability error and refuses to run. It never silently downgrades policy.
3. **Mediated credentials.** Durable API keys and tokens stay out of the agent filesystem, environment, and runtime snapshots whenever a mediation path exists.
4. **Use upstream, do not fork it.** Prefer thin adapters, pinned versions/digests, conformance tests, and upstream contributions over custom sandboxes or schedulers.
5. **Prove claims before publishing them.** Security invariants require negative tests. Support levels and scale numbers stay bounded to measured evidence in `docs/roadmap/COMPATIBILITY.md`.

## Non-Goals

- Building a competing microVM runtime, container sandbox, or Kubernetes scheduler.
- Exposing every knob of Docker Sandboxes, Agent Substrate, or Agentgateway in the stable API.
- Claiming generic Kubernetes support on clusters that lack required sandboxing or networking primitives.
- Preserving legacy chart add-ons (LiteLLM, Blocky, ClickStack, Tailscale SSH, QMD, SkillStacks) in core.

## OSS Boundary

This repository is the Apache-2.0 open source platform contract, CLI, controller, and reference adapters. Commercial multi-tenant and enterprise features live outside this repository.
