# Runtime Mappings

KubeClaw currently implements two backends behind `internal/backend`: `local` (`internal/backend/docker`) and `kubernetes` (`internal/backend/kubernetes`).

## Local Backend (`target: local`)

**Stack:** Docker Sandboxes (`sbx v0.54.0` + `sandboxd`) running the `sbx/shell` kit (Schema `v3`) inside a microVM.

```mermaid
sequenceDiagram
    participant Dev
    participant KC as kubeclaw CLI
    participant DS as Docker Sandbox (sbx)
    participant Proxy as sbx Host Policy/Cred Proxy
    participant OC as OpenClaw
    participant API as External API

    Dev->>KC: kubeclaw dev
    KC->>DS: create isolated microVM
    KC->>Proxy: apply compiled network & credential rules
    KC->>DS: launch OpenClaw
    OC->>Proxy: outbound HTTPS request (placeholder credential)
    Proxy->>Proxy: verify destination against allowlist
    Proxy->>Proxy: inject host-held secret for allowed host
    Proxy->>API: authorized request
```

- **Isolation:** MicroVM boundary via `sbx`.
- **Egress:** Default-deny enforced by the `sbx` host proxy. Raw IP, DoH, metadata endpoints, UDP, and raw TCP/22 are blocked.
- **Credentials:** `expose: mediated` injects host-held credentials at the `sbx` proxy only for authorized hosts.
- **Model routing:** No local model gateway; `expose: gateway` blocks direct provider egress. Direct local provider calls require an explicit, audited unsafe escape hatch (ADR-021).
- **Support level (`W8-P08`):** `proven-smoke` on macOS Apple Silicon (`darwin/arm64`). Linux headless CI requires `/dev/kvm` (`pending`).

## Production Backend (`target: kubernetes`)

**Stack:** Agent Substrate `v1.0.1` + gVisor `release-20261102.0` (`systrap`) + `atenet-egress` (Envoy + `ext-proc`) + Kubernetes `NetworkPolicy` + `k8s-credential-provider` + Agentgateway `v1.7.0`.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant CTRL as KubeClaw Controller
    participant AS as Agent Substrate
    participant GV as gVisor Sandbox
    participant EG as atenet-egress + NetworkPolicy
    participant CP as k8s-credential-provider
    participant OC as OpenClaw
    participant API as External API

    Op->>CTRL: apply OpenClaw (target: kubernetes)
    CTRL->>AS: reconcile WorkerPool / ActorTemplate / Actor
    AS->>GV: start or resume OpenClaw under runsc
    OC->>EG: outbound request
    EG->>EG: enforce compiled EgressPolicy
    EG->>CP: resolve scoped credential
    CP-->>EG: credential value
    EG->>API: authorized request
```

- **Isolation:** Agent Substrate `Actor` running inside `ateworker-gvisor` (`4.19.0-gvisor`, `runsc` `systrap`).
- **Egress:** `atenet-egress` enforces L4/L7 host allowlists (including inner-host SNI/Host checks), backed by CNI `NetworkPolicy` as defense in depth.
- **Credentials:** `k8s-credential-provider` mediates credentials at the egress PEP without exposing raw secret values to the workload.
- **Model governance:** Agentgateway `v1.7.0` routes model calls and emits OpenTelemetry `gen_ai.*` traces/metrics; direct provider egress from the workload is blocked.
- **Rejected upstream candidates:** `kagent` (ADR-007), LiteLLM, Bifrost, bare Envoy Gateway as model gateway (ADR-010), Blocky DNS filter (ADR-008), and baseline `--no-sandbox` Chromium (ADR-012) are not part of the production stack.

## Support Levels and Known Gaps

Bounded strictly to measured evidence in [`docs/roadmap/evidence/W8-P08-scale-gate.md`](../roadmap/evidence/W8-P08-scale-gate.md) and [`docs/roadmap/COMPATIBILITY.md`](../roadmap/COMPATIBILITY.md):

| Environment | Status | Known Gaps / Notes |
|---|---|---|
| Local (`sbx v0.54.0`, macOS Apple Silicon) | `proven-smoke` | No local model gateway; inner-host SNI/Host check on forward-bypass unavailable (C-09). |
| `kind` + Agent Substrate `v1.0.1` + gVisor | `proven-smoke` | Production browser not yet gated (ADR-019); per-boot random Gateway and model gateway tokens mean live client auth and model calls wait on token delivery (ADR-020); config sits on snapshotted state mount without secrets (ADR-017.1). |
| GKE Standard / Autopilot + GKE Sandbox + Dataplane V2 | `pending-infra` | Planned reference cluster; not yet validated live. |
| Docker Desktop Kubernetes | `rejected` | Fails closed in preflight (lacks `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc`). |
