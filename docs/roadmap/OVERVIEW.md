# KubeClaw overhaul overview

Status: planning
Baseline repository commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`

## Vision

KubeClaw becomes the canonical, opinionated OpenClaw platform built from modern
cloud-native agent infrastructure.

KubeClaw owns the stable user contract. Upstream projects own the machinery.

The primary product invariant is:

```text
Local:
Docker Sandbox microVM

Production:
Kubernetes + Agent Substrate + gVisor

Same KubeClaw configuration.
Same KubeClaw policy model.
Same user mental model.
```

A normal user must not need to understand Docker Sandbox internals, Agent Substrate
Actors, Workers, WorkerPools, kagent Harnesses, Kubernetes RuntimeClasses, CNI-specific
policy resources or Gateway API objects.

## Why this overhaul exists

The current repository is a Helm-first OpenClaw distribution. It directly composes
OpenClaw, LiteLLM, Blocky, Chromium, ClickStack, Envoy Gateway, Tailscale, QMD and
other features through a large values surface.

That was reasonable when the runtime layer was immature. It is no longer the target.

This overhaul optimizes for:

1. A stable OpenClaw intent API.
2. Strong local isolation through Docker Sandboxes.
3. Strong production isolation through Agent Substrate plus gVisor.
4. Default-deny egress with human-friendly policy.
5. Credential mediation so agents hold as few durable secrets as possible.
6. Production model governance.
7. Portable configuration from laptop to Kubernetes.
8. Low maintenance for a solo maintainer.
9. High architectural and career signal.
10. Upstream leverage instead of reimplementing upstream systems.

Backward compatibility is explicitly not a goal.

## Non-goals

- Preserve current Helm values.
- Preserve current CLI command behavior.
- Preserve current chart topology.
- Preserve LiteLLM, Blocky, ClickStack, Tailscale, QMD or SkillStacks merely because they exist.
- Build a competing sandbox runtime.
- Build a competing scheduler.
- Expose every upstream feature.
- Support arbitrary Kubernetes distributions before the reference architecture is correct.
- Claim production security or scale without executable proof.
- Maximize CNCF logo count.

## Stable user contract

Target configuration:

```yaml
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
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

  network:
    default: deny
    allow:
      - host: api.github.com
      - host: "*.slack.com"

  credentials:
    github:
      source: github-token
      expose: mediated
    anthropic:
      source: anthropic-api-key
      expose: gateway

  tools:
    shell: true
    browser: true
    git: true

  scale:
    minReady: 1
    maxSessions: 100
```

Production changes only placement:

```yaml
spec:
  runtime:
    target: kubernetes
```

No Actor, WorkerPool, RuntimeClass or Docker-specific field belongs in the stable API.

## System context

```mermaid
flowchart TB
    U[Developer or Operator]

    subgraph KC[KubeClaw stable contract]
      CLI[kubeclaw CLI]
      API[OpenClaw API]
      POL[Policy API]
      CREDS[Credential intent]
      COMP[Intent compiler]
      STAT[Status and diagnostics]
    end

    subgraph B[Backend interfaces]
      RT[RuntimeBackend]
      NET[NetworkPolicyBackend]
      CRED[CredentialBackend]
      MOD[ModelGatewayBackend]
      STORE[StorageBackend]
      OBS[TelemetryBackend]
    end

    subgraph LOCAL[Local backend]
      DS[Docker Sandbox microVM]
      DP[Docker policy]
      DC[Docker host credential proxy]
    end

    subgraph PROD[Production backend]
      AS[Agent Substrate]
      GV[gVisor]
      EG[Production egress enforcement]
      MG[Model gateway]
      KST[Kubernetes storage]
      OT[OpenTelemetry]
    end

    OL[OpenClaw local]
    OP[OpenClaw production]

    U --> CLI
    U --> API
    U --> POL
    CLI --> COMP
    API --> COMP
    POL --> COMP
    CREDS --> COMP

    COMP --> RT
    COMP --> NET
    COMP --> CRED
    COMP --> MOD
    COMP --> STORE
    COMP --> OBS
    COMP --> STAT

    RT --> DS
    NET --> DP
    CRED --> DC
    DS --> OL

    RT --> AS
    AS --> GV
    NET --> EG
    MOD --> MG
    STORE --> KST
    OBS --> OT
    AS --> OP
```

## Control plane and data plane

```mermaid
flowchart LR
    CFG[KubeClaw config] --> NORMALIZE[Normalize intent]
    NORMALIZE --> VALIDATE[Validate capabilities]
    VALIDATE --> SELECT[Select backend]

    SELECT -->|local| LC[Local compiler]
    SELECT -->|kubernetes| PC[Production compiler]

    LC --> DS[Docker Sandbox]
    PC --> CTRL[KubeClaw controller]
    CTRL --> SUB[Agent Substrate resources]
    CTRL --> POL[Production policy resources]
    CTRL --> GATE[Model gateway resources]

    DS --> OCL[OpenClaw]
    SUB --> OCP[OpenClaw]
```

## Local data path

```mermaid
sequenceDiagram
    participant Dev
    participant KC as kubeclaw
    participant DS as Docker Sandbox
    participant Proxy as Docker policy/credential proxy
    participant OC as OpenClaw
    participant API as External API

    Dev->>KC: kubeclaw dev
    KC->>DS: create isolated sandbox
    KC->>Proxy: compile KubeClaw policy
    KC->>DS: launch OpenClaw
    OC->>Proxy: outbound request with placeholder credential
    Proxy->>Proxy: authorize destination
    Proxy->>Proxy: inject host-held credential when supported
    Proxy->>API: authorized request
```

## Production data path

```mermaid
sequenceDiagram
    participant User
    participant KC as KubeClaw controller
    participant AS as Agent Substrate
    participant GV as gVisor sandbox
    participant EG as Egress enforcement
    participant CP as Credential provider
    participant OC as OpenClaw
    participant API as External API

    User->>KC: apply OpenClaw intent
    KC->>AS: reconcile runtime resources
    AS->>GV: activate isolated workload
    GV->>OC: start or resume OpenClaw
    OC->>EG: outbound request
    EG->>EG: enforce KubeClaw-compiled policy
    EG->>CP: fetch credential if required
    CP-->>EG: scoped credential
    EG->>API: authorized request
```

## Policy compilation

```mermaid
flowchart TB
    P[KubeClaw policy]
    P --> V[Backend-neutral validator]
    V --> C{Capabilities}
    C -->|local| D[Docker policy compiler]
    C -->|production| K[Production policy compiler]

    D --> DP[Docker sandbox network rules]
    D --> DC[Docker credential mapping]

    K --> SE[Substrate EgressPolicy if selected]
    K --> CN[CNI policy if selected]
    K --> GW[Gateway policy if selected]
    K --> CR[Credential provider rules]

    C -->|cannot enforce| FAIL[Reject configuration]
```

The compiler must never silently weaken intent. Unsupported policy is a hard error.

## Bootstrap flow

```mermaid
flowchart TB
    CURL[curl -fsSL kubeclaw.ai/install.sh | bash]
    CURL --> VERIFY[Download and verify signed CLI release]
    VERIFY --> PREFLIGHT[Cluster capability preflight]
    PREFLIGHT --> DECIDE{Required security capabilities available?}
    DECIDE -->|no| STOP[Fail closed with remediation]
    DECIDE -->|yes| DEPS[Install pinned dependencies]
    DEPS --> KC[Install KubeClaw CRDs and controller]
    KC --> CHECK[Run conformance smoke tests]
    CHECK --> READY[Ready for kubeclaw deploy]
```

The web installer should become a small, auditable bootstrapper. It must not carry the
entire product installation logic.

## Dependency DAG

```mermaid
flowchart LR
    W0[Wave 0: executable proofs] --> W1[Wave 1: public contract]
    W1 --> W2[Wave 2: shared core]
    W2 --> W3[Wave 3: local Docker backend]
    W2 --> W4[Wave 4: production backend]
    W3 --> W5[Wave 5: policy parity]
    W4 --> W5
    W5 --> W6[Wave 6: UX and promotion]
    W4 --> W7[Wave 7: installer and release]
    W6 --> W7
    W7 --> W8[Wave 8: scale and resilience]
    W8 --> W9[Wave 9: docs, demo, release candidate]
```

## Current repository baseline and demolition guidance

Baseline: `https://github.com/iMerica/kubeclaw/tree/3a6e417106b83ae4861f093bfdab6f9acd1203b7`.

### Preserve as scaffolding, not as architecture

- Go module and general release machinery where still useful.
- Cobra CLI foundation.
- TUI primitives if they remain useful.
- Existing image build experience where it can be simplified.
- Useful linting and security CI concepts.
- Apache-2.0 licensing and project community files.

### Replace or delete unless Wave 0 justifies retention

- `charts/kubeclaw/values.yaml`: current user contract is too coupled to implementation.
- `charts/kubeclaw/templates/statefulset.yaml`: direct Gateway StatefulSet is not the new production lifecycle.
- `charts/kubeclaw/templates/networkpolicy.yaml`: current policy ultimately permits arbitrary HTTPS egress and does not express the new intent model.
- `charts/kubeclaw/templates/egress-filter-*`: Blocky DNS filtering is not sufficient as the primary egress enforcement boundary.
- `charts/kubeclaw/templates/chromium-deployment.yaml`: current Chromium path includes `--no-sandbox`; browser isolation must be re-proven.
- `charts/kubeclaw/templates/litellm-*`: model gateway is reopened by Wave 0.
- `cmd/kubeclaw/install.go`: currently Helm-centric and passes secrets through Helm values.
- `cmd/kubeclaw/update.go`: currently mutates Helm values rather than stable KubeClaw intent.
- `internal/helm/**`: should not remain the core product abstraction.
- `scripts/install.sh` and `scripts/web-install.sh`: should become verified CLI bootstrap only.
- current ClickStack, Tailscale, QMD, SkillStacks and backup integration: keep only if independently justified.

### Security debt to remove

Observed in the baseline:

1. Install flows pass durable secrets via Helm `--set`.
2. The current Gateway NetworkPolicy includes generic TCP/443 egress.
3. DNS filtering is used as a security control but cannot by itself prevent every direct-IP or alternate-path bypass.
4. Chromium is launched with `--no-sandbox`.
5. The current OpenClaw config sets `dangerouslyDisableDeviceAuth: true` and wildcard allowed origins.
6. The shell installer has insecure-looking development defaults such as `changeme` values.

Do not carry these behaviors into the new architecture by default.

## Architecture decisions

### Accepted direction

- Stable KubeClaw intent API.
- Docker Sandbox local backend.
- Kubernetes production backend.
- Agent Substrate plus gVisor is the preferred production runtime hypothesis.
- KubeClaw policy is portable across local and production.
- Credentials should be mediated where practical.
- Backend capability negotiation must fail closed.
- OpenTelemetry is the telemetry contract.
- Upstream projects are implementation details behind adapters.

### Not yet accepted

Wave 0 must decide:

- Whether kagent remains in the production stack.
- Whether OpenClaw cleanly maps to kagent BYO A2A semantics.
- Whether Agent Substrate snapshot semantics are safe for OpenClaw state.
- Whether Agent Substrate alone is sufficient for production egress or whether Cilium or another enforcement layer is required.
- Which model gateway is default.
- How browser execution is isolated.
- Which storage model is authoritative.
- Which secret store/provider is default.
- Whether a separate ingress gateway is necessary for the reference architecture.

## kagent decision rule

kagent is not automatically required.

Current kagent BYO agents must expose its A2A gRPC contract and readiness endpoint, and
kagent 1.0 runs sessions on Agent Substrate. That can provide useful lifecycle and API
composition, but it can also duplicate KubeClaw's own control plane.

Adopt kagent only if the executable spike proves a clear benefit greater than the
adapter and maintenance cost.

Allowed outcomes:

```text
ADOPT_DEFAULT
ADOPT_OPTIONAL
REJECT
```

## Agent Substrate decision rule

Agent Substrate is the preferred production runtime but must prove:

- OpenClaw lifecycle compatibility.
- correct state persistence.
- safe suspend/resume.
- gVisor compatibility.
- browser/tool compatibility.
- default-deny egress.
- credential mediation.
- failure recovery.
- acceptable operational footprint.

If it fails, Wave 0 must name and prove a fallback instead of weakening KubeClaw's
security invariants.

## Security invariants

1. Production fails closed if required sandboxing is unavailable.
2. Production fails closed if requested egress policy cannot be enforced.
3. Unspecified egress is denied.
4. Direct model-provider access is denied when the model gateway is required.
5. Durable provider credentials should not be present in the agent filesystem,
   environment or snapshot when a mediation path exists.
6. The installer never prints secrets.
7. Secret values are not passed on command lines when a safer mechanism is available.
8. Generated resources are least-privilege by default.
9. Browser automation is treated as untrusted execution.
10. Policy and credential failures deny the operation rather than bypass controls.
11. Every release uses immutable or verifiable artifacts.
12. Security claims require automated negative tests.

## Threat model

Assume the OpenClaw workload, tools, browser content and code it executes can be hostile.

Protect:

- host machine in local mode.
- Kubernetes nodes in production.
- neighboring tenants and sessions.
- cluster control plane.
- credentials.
- model provider keys.
- user workspace.
- policy configuration.
- audit trail.

Out of scope for the first release:

- malicious cluster administrator.
- compromised hypervisor or Kubernetes control plane.
- nation-state compromise of upstream build systems beyond normal supply-chain controls.
- perfect data loss prevention for data the user explicitly authorizes OpenClaw to read.

## Persistence model

Wave 0 must separate:

1. durable user/workspace state,
2. OpenClaw durable application state,
3. ephemeral process memory,
4. runtime snapshots used only for activation optimization.

Runtime snapshots must never become the sole durable source of user data.

## Scalability assumptions

The reference architecture should support:

- one user on a laptop.
- small team production.
- many concurrent sessions with idle suspension.
- a path to 1,000 sessions if executable tests validate it.

Do not advertise a number until Wave 8 publishes measured results.

Users configure intent such as `maxSessions`. They do not tune WorkerPools unless they
enter an explicit advanced escape hatch.

## Test strategy

Four layers:

1. Unit tests for intent normalization and policy compilation.
2. Backend conformance tests shared by Docker and Kubernetes implementations.
3. Security-negative tests for forbidden actions.
4. End-to-end tests on supported local and production matrices.

Every backend implements the same conformance contract where semantics are declared
portable.

## Platform matrix

Initial planning target:

| Target | Purpose | Requirement |
|---|---|---|
| Docker Sandbox local | primary local dev | required |
| Linux CI host with Docker Sandbox support | local CI | required if upstream supports headless use |
| kind or k3d | controller tests | required |
| GKE with gVisor | production reference | preferred first real cluster |
| another managed Kubernetes | portability proof | after reference path works |

Do not claim generic Kubernetes support if gVisor or networking prerequisites are not
validated.

## Version and compatibility policy

Wave 0 records exact versions and digests for:

- Docker Sandbox / sbx.
- Agent Substrate.
- gVisor.
- kagent if selected.
- selected network enforcement.
- selected model gateway.
- OpenTelemetry components.
- OpenClaw image.

Store the tested matrix in `docs/roadmap/COMPATIBILITY.md`.

The installer consumes a released compatibility manifest. It does not resolve arbitrary
latest versions at runtime.

## Long-term maintenance rule

Prefer:

- upstream APIs,
- small adapters,
- conformance tests,
- generated manifests,
- version pins,
- upstream contributions.

Avoid:

- forks,
- custom schedulers,
- duplicated gateway logic,
- custom sandbox implementations,
- undocumented patches.

## Final definition of done

A developer can:

```bash
kubeclaw dev
```

and run OpenClaw in a Docker Sandbox microVM with KubeClaw policy and mediated
credentials.

The same config can then be deployed with:

```bash
kubeclaw deploy
```

to the production Kubernetes backend.

A fresh supported Kubernetes cluster can be bootstrapped with:

```bash
curl -fsSL https://kubeclaw.ai/install.sh | bash
```

The bootstrap installs a verified KubeClaw CLI and the production stack, then passes a
smoke/conformance test.

The production implementation provides, as proven by tests:

- sandbox isolation,
- default-deny egress,
- human-friendly policy,
- mediated credentials,
- model governance,
- durable state,
- audit,
- telemetry,
- failure recovery,
- deterministic upgrade,
- clean uninstall.

A normal user never manually creates or needs to understand Actor, ActorTemplate,
Worker, WorkerPool, Harness, RuntimeClass, EgressPolicy or Gateway API resources.

If changing the production runtime forces users to rewrite their KubeClaw resource, the
abstraction has failed.
