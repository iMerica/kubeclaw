<div align="center">
<pre>
██╗  ██╗██╗   ██╗██████╗ ███████╗ ██████╗██╗      █████╗ ██╗    ██╗
██║ ██╔╝██║   ██║██╔══██╗██╔════╝██╔════╝██║     ██╔══██╗██║    ██║
█████╔╝ ██║   ██║██████╔╝█████╗  ██║     ██║     ███████║██║ █╗ ██║
██╔═██╗ ██║   ██║██╔══██╗██╔══╝  ██║     ██║     ██╔══██║██║███╗██║
██║  ██╗╚██████╔╝██████╔╝███████╗╚██████╗███████╗██║  ██║╚███╔███╔╝
╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝ ╚═════╝╚══════╝╚═╝  ╚═╝ ╚══╝╚══╝
</pre>
</div>

<p align="center">
The <a href="https://openclaw.ai">OpenClaw</a> platform contract: Docker Sandbox microVMs locally, Agent Substrate + gVisor on Kubernetes.
</p>

<p align="center">
<a href="https://github.com/iMerica/kubeclaw/actions/workflows/ci-go.yaml"><img src="https://github.com/iMerica/kubeclaw/actions/workflows/ci-go.yaml/badge.svg" alt="Go CI"></a>
<a href="https://github.com/iMerica/kubeclaw/actions/workflows/ci.yaml"><img src="https://github.com/iMerica/kubeclaw/actions/workflows/ci.yaml/badge.svg" alt="Conformance CI"></a>
<a href="https://github.com/iMerica/kubeclaw/blob/master/LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>
<a href="https://github.com/iMerica/kubeclaw/releases"><img src="https://img.shields.io/badge/status-alpha-orange" alt="Alpha"></a>
</p>

---

KubeClaw gives you one declarative manifest (`kubeclaw.ai/v1alpha1`, `kind: KubeClawWorkload`) and one CLI to run OpenClaw with default-deny egress, mediated credentials, and sandbox isolation from your laptop to Kubernetes.

- **Local:** runs inside a Docker Sandbox (`sbx`) microVM.
- **Production:** runs on Kubernetes via Agent Substrate and gVisor (`runsc`), with Agentgateway for model routing.
- **Same contract:** moving from local to production changes `spec.runtime.target` from `local` to `kubernetes`.

## Quick Start

### 1. Install the CLI

```bash
curl -fsSL https://kubeclaw.ai/install.sh | bash
```

The bootstrap script downloads a release binary and verifies its checksum before installing `kubeclaw`.

### 2. Run locally in a Docker Sandbox microVM

```bash
kubeclaw dev --init
export OPENAI_API_KEY="sk-..."
kubeclaw dev
```

### 3. Deploy the same config to Kubernetes

```bash
kubeclaw deploy
```

## The Stable Contract

The CLI looks for `kubeclaw.yaml` first and falls back to `openclaw.yaml`. Use `-f` to select a specific file. Existing `kind: OpenClaw` manifests are supported.

Start from [`examples/kubeclaw.local.yaml`](examples/kubeclaw.local.yaml):

```yaml
apiVersion: kubeclaw.ai/v1alpha1
kind: KubeClawWorkload
metadata:
  name: personal
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  isolation:
    level: sandboxed
  persistence:
    enabled: true
    size: 20Gi
    retention: retain
  network:
    default: deny
    allow:
      - host: api.github.com
        port: 443
        protocol: https
      - host: '*.slack.com'
        port: 443
        protocol: https
  credentials:
    anthropic:
      source:
        secretRef:
          name: anthropic-api-key
          key: api-key
      expose: gateway
    github:
      source:
        secretRef:
          name: github-token
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: header
        header: Authorization
        prefix: 'Bearer '
  tools:
    shell: true
    browser: true
    git: true
  scale:
    minReady: 1
    maxSessions: 100
    idleSuspend: false
```

To target Kubernetes ([`examples/kubeclaw.production.yaml`](examples/kubeclaw.production.yaml)), change one field:

```yaml
spec:
  runtime:
    target: kubernetes
```

Backend-specific concepts (`WorkerPool`, `ActorTemplate`, `RuntimeClass`, `EgressPolicy`, Docker sandbox flags) stay out of this manifest. If a backend cannot enforce a requested policy or isolation setting, KubeClaw fails closed with a capability error instead of downgrading it.

## CLI Commands

| Command | Purpose |
|---|---|
| `kubeclaw dev` | Run OpenClaw locally in a Docker Sandbox microVM |
| `kubeclaw deploy` | Deploy an `OpenClaw` manifest to Kubernetes |
| `kubeclaw status` | Inspect workload, backend, and policy status |
| `kubeclaw logs` | Stream workload logs |
| `kubeclaw connect` | Attach to a running OpenClaw instance |
| `kubeclaw doctor` | Run preflight and capability checks |
| `kubeclaw allow` / `kubeclaw deny` | Add or remove allowed egress hosts in intent |
| `kubeclaw policy` | List and check egress policy |
| `kubeclaw credential` | Manage mediated credential bindings |
| `kubeclaw model` | Inspect and configure model routing policy |
| `kubeclaw upgrade` | Run pinned upgrades with rollback support |
| `kubeclaw uninstall` | Tear down local or cluster resources (retaining state by default) |
| `kubeclaw version` | Print CLI version and build metadata |

## Architecture

```mermaid
flowchart TB
    U[Developer / Operator] --> CLI[kubeclaw CLI & OpenClaw API]
    CLI --> COMP[Intent & Policy Compiler]

    COMP -->|target: local| LOCAL[Docker Sandbox microVM<br/>sbx + host egress/credential proxy]
    COMP -->|target: kubernetes| PROD[KubeClaw Controller]

    PROD --> SUB[Agent Substrate + gVisor]
    PROD --> EG[atenet-egress + NetworkPolicy]
    PROD --> MG[Agentgateway]

    LOCAL --> OCL[OpenClaw]
    SUB --> OCP[OpenClaw]
```

- **Default-deny egress:** outbound traffic is denied unless explicitly listed in `spec.network.allow`.
- **Credential mediation:** `expose: mediated` injects host- or provider-held credentials at the proxy boundary so the agent never sees the raw secret.
- **Model governance:** `expose: gateway` routes model traffic through Agentgateway on Kubernetes and blocks direct provider egress. On local, direct provider calls require an explicit audited unsafe escape hatch.

## Current Support Matrix

Support levels reflect actual measured test runs in [`docs/roadmap/COMPATIBILITY.md`](docs/roadmap/COMPATIBILITY.md) and [`docs/roadmap/evidence/W8-P08-scale-gate.md`](docs/roadmap/evidence/W8-P08-scale-gate.md):

| Target | Status | Notes |
|---|---|---|
| Local (`sbx v0.54.0` on macOS Apple Silicon) | `proven-smoke` | Verified local workflow with default-deny egress and mediated credentials. |
| Kubernetes (`kind` + Agent Substrate `v1.0.1` + gVisor `release-20261102.0`) | `proven-smoke` | Verified smoke path. Known gaps: production browser is not yet gated (ADR-019); Gateway and model gateway tokens are currently per-boot random (ADR-020), so live client auth and model calls wait on token delivery. |
| GKE Standard / Autopilot + GKE Sandbox + Dataplane V2 | `pending-infra` | Planned production reference cluster; not yet validated live. |
| Concurrent session scale | `harness-only` (`pending-infra` live) | In-process harness passes ([`docs/benchmarks/sessions.md`](docs/benchmarks/sessions.md)); live cluster capacity is not yet measured. |
| Docker Desktop Kubernetes | `rejected` | Fails closed (lacks `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc`). |

## Documentation & Community

| | |
|---|---|
| [Vision](VISION.md) | Platform direction, principles, and non-goals |
| [Architecture Overview](docs/roadmap/OVERVIEW.md) | Full system design and security invariants |
| [Compatibility Matrix](docs/roadmap/COMPATIBILITY.md) | Pinned component versions, digests, and policy parity |
| [Session Harness Notes](docs/benchmarks/sessions.md) | Reproducible in-process session harness methodology |
| [Contributing](CONTRIBUTING.md) | How to propose and ship changes |
| [Security Policy](SECURITY.md) | Private vulnerability reporting |
| [Support](SUPPORT.md) | Where to ask for help |

## KubeClaw Enterprise

Need multi-tenancy, enterprise egress controls, SSO, policy-as-code, CSI-backed secrets, backup hooks, or signed OCI distribution? See [kubeclaw.ai](https://kubeclaw.ai).

## License

[Apache 2.0](LICENSE)
