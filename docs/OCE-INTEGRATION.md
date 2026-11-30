# KubeClaw + OpenClaw Enterprise (OCE) Integration & Boundary

**OpenClaw Enterprise (OCE)** is KubeClaw's canonical control plane (pinned commit `139c81c2b30a4f5aa157afec986947cc7e58ec85`, MIT License). **KubeClaw** is the secure execution, policy, credential-mediation, and portable runtime platform beneath OCE.

There is no OCE-versus-vanilla OpenClaw product fork. The only intentional fork is the execution target:
- **Local (`runtime.target: local`)**: Minimal local OCE (`minimal-single-dev`) + Docker Sandbox (`sbx v0.54.0`) microVM.
- **Production (`runtime.target: kubernetes`)**: Production OCE + Agent Substrate (`v1.0.1`) + gVisor (`release-20261102.0`) + Agentgateway (`v1.7.0`).

## Architecture & Trust Boundary

```mermaid
flowchart TB
    U[Developer / Operator] --> CLI[kubeclaw CLI]
    CLI --> OCE[OpenClaw Enterprise Control Plane<br/>IAM · Namespaces · Agents · Revisions · SecretDriver]
    OCE -->|ComputeDriver| BRIDGE[KubeClaw OCE Bridge<br/>internal/oce]
    BRIDGE --> POL[KubeClaw Policy & Capability Compiler<br/>internal/policy · fail-closed]
    POL -->|target: local| LOCAL[Docker Sandbox sbx microVM<br/>host egress proxy · sbx secret set-custom]
    POL -->|target: kubernetes| PROD[Agent Substrate + gVisor + Agentgateway<br/>atunnel/atenet-egress · CNI NetworkPolicy · k8s-credential-provider]
```

## Ownership Boundary (ADR-022, ADR-023)

| Responsibility | Canonical Owner |
|---|---|
| Identity, IAM, RBAC, Orgs, Namespaces, Agents, Immutable Revisions | **OCE** (`IAMDriver`, `packages/occ`) |
| Secret Storage & Namespace Scoping | **OCE** (`SecretDriver`) |
| Runtime Egress Policy, Capability Negotiation (`ErrCapability`), Default-Deny | **KubeClaw** (`internal/policy`, `NetworkPolicyBackend`) |
| Runtime Credential Mediation & Zero-Secret Snapshots | **KubeClaw** (`CredentialBackend`, `ModelGatewayBackend`) |
| Kernel Sandbox Isolation (microVM / gVisor) & 4-Tier Persistence | **KubeClaw** (`RuntimeBackend`, `StorageBackend`) |
| Audit & Telemetry | **Shared** — correlated by immutable `oce:<inst>/<ns>/<agent>@<rev>` |

## What KubeClaw Explicitly Does Not Build

KubeClaw does **not** build duplicate IAM, RBAC, org management, billing, CRM, revision databases, or enterprise admin UIs. OCE owns enterprise control-plane semantics; KubeClaw owns hardened, portable agent execution.
