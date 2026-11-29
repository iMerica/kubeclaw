# Advanced Backend Operations

> **Note:** Normal KubeClaw users do not need this document. Everything here is below the stable `kubeclaw.ai/v1alpha1` contract and may change when upstream runtimes evolve.

## Local Backend (`internal/backend/docker`)

- **Runtime:** Docker Sandboxes (`sbx v0.54.0` + `sandboxd`) using the `sbx/shell` kit (Schema `v3`).
- **Egress & credentials:** Enforced by the `sbx` host proxy. DNS resolution is checked pre-apply (ADR-015.3); forward-bypass does not verify inner HTTP `Host` against TLS SNI (C-09).
- **Escape hatch:** Direct local model-provider calls without a model gateway require the explicit unsafe direct-egress hatch, which emits an audit record via `internal/policy/audit.go`.

## Production Backend (`internal/backend/kubernetes`)

- **Compute & isolation:** KubeClaw's controller (`internal/controller`) reconciles Agent Substrate `v1.0.1` resources (`WorkerPool`, `ActorTemplate`, `Actor`) running inside `ateworker-gvisor` (`runsc` `release-20261102.0`, `systrap`, kernel `4.19.0-gvisor`).
- **Egress enforcement:** Compiled into Agent Substrate `EgressPolicy` (`atenet-egress`, Envoy + `ext-proc`, 10s policy cache TTL) plus mandatory Kubernetes `NetworkPolicy` for defense in depth.
- **Credential mediation:** `k8s-credential-provider` resolves scoped credentials at `atenet-egress` without placing raw secrets in `ActorTemplate` env or on disk.
- **Model gateway:** Agentgateway `v1.7.0` handles model routing and emits OpenTelemetry `gen_ai.*` traces/metrics over OTLP (`4317`/`4318`).
- **`kind` bootstrap notes:** On `kind-substrate` (`v1.37.0`), the bootstrap module sets `atenet-egress` `dns_lookup_family: V4_ONLY` and node `proxy_arp=1` (ADR-016.3).

## Support Matrix Reference

See [`docs/roadmap/COMPATIBILITY.md`](../roadmap/COMPATIBILITY.md) for exact pinned digests and [`docs/roadmap/evidence/W8-P08-scale-gate.md`](../roadmap/evidence/W8-P08-scale-gate.md) for current `proven-smoke` vs `pending-infra` vs `rejected` boundaries.
