# KubeClaw Architecture

KubeClaw separates the user-facing OpenClaw intent contract (`kubeclaw.ai/v1alpha1`) from the runtime machinery that executes it.

Users declare what an OpenClaw instance needs: placement (`local` or `kubernetes`), model provider, isolation level, persistence, default-deny egress allowlist, and credential mediation. KubeClaw normalizes and validates that intent in `internal/policy`, checks backend capabilities, and compiles it into either the local Docker Sandbox adapter (`internal/backend/docker`) or the production Kubernetes controller (`internal/controller` + `internal/backend/kubernetes`).

## System Context

```mermaid
flowchart TB
    U[Developer or Operator]

    subgraph KC[KubeClaw Stable Contract]
      CLI[kubeclaw CLI]
      API[OpenClaw API<br/>kubeclaw.ai/v1alpha1]
      POL[Policy Engine<br/>internal/policy]
      CAP[Capability Negotiation<br/>fail closed]
      STAT[Status & Diagnostics]
    end

    subgraph B[Backend Interfaces - internal/backend]
      RT[Runtime]
      NET[NetworkPolicy]
      CRED[Credentials]
      MOD[ModelGateway]
      STORE[Storage]
      OBS[Telemetry]
    end

    subgraph LOCAL[Local Backend - internal/backend/docker]
      DS[Docker Sandbox microVM<br/>sbx v0.54.0]
      DP[sbx Host Egress Proxy]
      DC[sbx Credential Mediation]
    end

    subgraph PROD[Production Backend - internal/backend/kubernetes]
      CTRL[KubeClaw Controller]
      AS[Agent Substrate v1.0.1]
      GV[gVisor runsc]
      EG[atenet-egress + NetworkPolicy]
      MG[Agentgateway v1.7.0]
      KST[Kubernetes Storage]
      OT[OpenTelemetry OTLP]
    end

    OL[OpenClaw local]
    OP[OpenClaw production]

    U --> CLI
    U --> API
    CLI --> POL
    API --> POL
    POL --> CAP

    CAP --> RT
    CAP --> NET
    CAP --> CRED
    CAP --> MOD
    CAP --> STORE
    CAP --> OBS
    CAP --> STAT

    RT --> DS
    NET --> DP
    CRED --> DC
    DS --> OL

    RT --> CTRL
    CTRL --> AS
    AS --> GV
    NET --> EG
    MOD --> MG
    STORE --> KST
    OBS --> OT
    AS --> OP
```

## Control Plane and Data Plane

```mermaid
flowchart LR
    CFG[OpenClaw YAML] --> NORM[Normalize & Validate<br/>internal/policy]
    NORM --> CHECK[Check Capabilities<br/>internal/policy/capability]
    CHECK -->|unsupported| FAIL[Reject: ErrCapability]
    CHECK -->|target: local| LC[Docker Adapter<br/>internal/backend/docker]
    CHECK -->|target: kubernetes| PC[KubeClaw Controller<br/>internal/controller]

    LC --> DS[Docker Sandbox microVM]
    PC --> SUB[Agent Substrate<br/>WorkerPool / ActorTemplate / Actor]
    PC --> POL[atenet-egress + NetworkPolicy]
    PC --> GATE[Agentgateway]

    DS --> OCL[OpenClaw]
    SUB --> OCP[OpenClaw]
```

## Policy Compilation

`internal/policy` is the single source of truth for normalization, validation, capability negotiation, credential policy, and model policy. Backend compilers consume only the normalized policy output.

```mermaid
flowchart TB
    P[OpenClaw Spec] --> V[Backend-Neutral Validator<br/>internal/policy]
    V --> C{Backend Capabilities}
    C -->|local| D[Docker Policy Compiler]
    C -->|kubernetes| K[Kubernetes Policy Compiler]

    D --> DP[sbx Network Rules]
    D --> DC[sbx Credential Proxy Mapping]

    K --> SE[Substrate EgressPolicy<br/>atenet-egress]
    K --> CN[Kubernetes NetworkPolicy]
    K --> GW[Agentgateway Routing]
    K --> CR[k8s-credential-provider]

    C -->|cannot enforce| FAIL[Fail Closed: ErrCapability]
```

## Further Reading

- [Abstraction Boundary](ABSTRACTION.md): what belongs in the public contract, how capability negotiation works, and when a backend can be swapped.
- [Runtime Mappings](RUNTIMES.md): how local and Kubernetes backends map lifecycle, networking, credentials, storage, and known ADR gaps.
- [Compatibility Matrix](../roadmap/COMPATIBILITY.md): exact pinned versions, digests, and policy parity results.
