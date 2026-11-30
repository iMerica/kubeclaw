# Decision log

Wave 0 owns this file.

Use one section per decision:

```text
## ADR-XXX Title

Status:
Date:
Phase:

Context:
Decision:
Evidence:
Alternatives rejected:
Security impact:
Maintenance impact:
Fallback:
Revisit trigger:
```

## ADR-001 Stable KubeClaw intent API

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
The baseline repository (`3a6e417106b83ae4861f093bfdab6f9acd1203b7`) exposes a 981-line Helm `values.yaml` surface coupled directly to StatefulSets, LiteLLM, Blocky, Chromium, ClickStack, Envoy Gateway, Tailscale, QMD, and SkillStacks. Wave 0 spikes evaluated Docker Sandboxes (`sbx`), Agent Substrate, gVisor, `kagent`, Agentgateway, Agent Router, and browser isolation; each upstream project has distinct, fast-moving internal objects (`Actor`, `ActorTemplate`, `WorkerPool`, `SandboxConfig`, `CSIDriverConfig`, `EgressPolicy`, `Harness`, `AgentgatewayBackend`, `sbx` kits).

Decision:
Adopt `kubeclaw.ai/v1alpha1` (`kind: OpenClaw` and normalized internal intent types) as KubeClaw's sole stable user contract. Public fields express workload, model, isolation, persistence, network egress, credential mediation, tools, and scale intent only. Upstream backend resources (`Actor`, `ActorTemplate`, `WorkerPool`, `SandboxConfig`, `CSIDriverConfig`, `RuntimeClass`, `EgressPolicy`, `NetworkPolicy`, `Gateway`, `AgentgatewayBackend`, Docker/sbx primitives) are strictly internal behind Go backend adapter interfaces (`RuntimeBackend`, `NetworkPolicyBackend`, `CredentialBackend`, `ModelGatewayBackend`, `StorageBackend`, `TelemetryBackend`). No backward compatibility with legacy Helm `values.yaml` or Helm CLI flags is preserved.

Evidence:
- `docs/roadmap/evidence/W0-P01-current-state.md`: documented baseline Helm coupling and security debt.
- `docs/roadmap/evidence/W0-P02-docker-openclaw.md`, `W0-P04-substrate-openclaw.md`, `W0-P07-persistence.md`, `W0-P08-browser.md`, `W0-P09-model-gateway.md`, `W0-P10-production-egress.md`, `W0-P11-policy-parity.md`: proved that every selected backend compiles cleanly from backend-neutral intent (`W0-P11` compiled one `kubeclaw.ai/v1alpha1` document to both `sbx` CLI commands and `ateapi/v1` `EgressPolicy` with 14/14 live assertions passing).

Alternatives rejected:
- Retaining and evolving Helm `charts/kubeclaw/values.yaml` (leaks implementation details, mixes secrets into Helm `--set`, prevents local/prod parity).
- Adopting `kagent` `api.kagent.dev/v1alpha3` (`Harness`/`AgentTemplate`/`Agent`) as the public contract (leaks `WorkerPool`, `snapshotPolicy`, and `kagent`'s private A2A contract; see ADR-007).
- Exposing Agent Substrate `ate.dev/v1` / `ateapi/v1` directly to users (impossible to share with local Docker Sandboxes and breaks portability if the production runtime changes).

Security impact:
Positive. Keeps security invariants (default-deny egress, mediated credentials, mandatory sandboxing, zero literal secrets in manifests) enforceable centrally at normalization and admission time rather than scattered across Helm templates.

Maintenance impact:
Low-to-medium upfront schema design in Wave 1 (`W1-P01`..`W1-P10`), dramatically lower long-term solo-maintainer burden because upstream churn is isolated to small backend adapters instead of breaking user configs.

Fallback:
None required for the contract boundary itself; individual backend adapters remain swappable without altering `kubeclaw.ai/v1alpha1`.

Revisit trigger:
Any Wave 1–5 requirement that cannot be expressed cleanly without leaking a backend-specific primitive (must reopen `W1-P10` abstraction review before mutating the public API).

## ADR-002 Local Docker Sandbox backend direction

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`OVERVIEW.md` established Docker Sandbox microVMs as the target local runtime hypothesis to give developers strong host isolation, default-deny egress, and host-held credential mediation on laptops without requiring a local Kubernetes cluster. Executable proof was required before Wave 1.

Decision:
Accept Docker Sandboxes (`sbx`) microVMs as the primary local backend for `spec.runtime.target: local`, implemented behind the shared `RuntimeBackend`, `NetworkPolicyBackend`, `CredentialBackend`, and `StorageBackend` interfaces (detailed in ADR-005).

Evidence:
- `docs/roadmap/evidence/W0-P02-docker-openclaw.md`: proved OpenClaw `2026.6.10` boots, passes health checks, exposes port `18789` on `127.0.0.1`, executes git operations, and isolates the host filesystem inside an `sbx v0.54.0` microVM (`Linux 7.0.14 aarch64` via Apple Virtualization).
- `docs/roadmap/evidence/W0-P03-docker-policy.md`: proved Locked Down `default-deny-all` blocks unlisted FQDNs, raw IPs, DoH, and raw TCP/UDP, while `sbx secret set-custom` mediates headers outside the microVM.
- `docs/roadmap/evidence/W0-P07-persistence.md`: proved tear-free atomic `fsync+rename` on `virtiofs` and durable survival across `kill -9`, `sbx stop`, and `sbx rm --force` with explicit `<STATE_DIR>:/home/node/.openclaw`.
- `docs/roadmap/evidence/W0-P11-policy-parity.md`: proved 14/14 parity assertions between `sbx v0.54.0` and production Agent Substrate `v1.0.1`.

Alternatives rejected:
- Raw Docker containers (`runc`) without microVM isolation (shared host kernel; weaker boundary against hostile generated code and browser workloads).
- Requiring a local `kind` + Agent Substrate Kubernetes cluster for `kubeclaw dev` (heavy resource footprint, requires `v1.37` feature gates + PostgreSQL + `rustfs`, poor developer ergonomics).

Security impact:
Positive. MicroVM kernel boundary (`Apple Virtualization` on macOS arm64, `KVM` on Linux) plus host-side egress proxy and host-held credentials protect the developer workstation from hostile OpenClaw tool execution.

Maintenance impact:
Low. Leverages upstream `sbx` CLI and `sandboxd` instead of maintaining a bespoke local VM hypervisor/proxy stack.

Fallback:
See ADR-005 fallback (Lima/Colima microVM with `runsc` or explicit reduced-isolation container mode gated behind an explicit non-default capability warning if `sbx` becomes unavailable).

Revisit trigger:
Upstream `sbx` licensing/account restrictions breaking headless automation, critical regressions in `sbx policy`/`sbx secret set-custom`, or unavailability of KVM-enabled Linux CI runners blocking Wave 3/8 conformance.

## ADR-003 Production Agent Substrate plus gVisor direction

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`OVERVIEW.md` designated Kubernetes + Agent Substrate + gVisor as the preferred production runtime hypothesis, gated on executable Wave 0 proofs covering OpenClaw lifecycle, persistence, suspend/resume, gVisor compatibility, browser isolation, default-deny egress, credential mediation, failure recovery, and operational footprint.

Decision:
Accept Kubernetes + Agent Substrate (`v1.0.1`) + gVisor (`release-20261102.0`, `systrap`) as the production runtime architecture for `spec.runtime.target: kubernetes`, invoked directly by the KubeClaw controller without `kagent` (detailed in ADR-006, ADR-007, ADR-008, ADR-009, ADR-011).

Evidence:
- `docs/roadmap/evidence/W0-P04-substrate-openclaw.md`: proved unmodified OpenClaw `2026.6.10` runs on Agent Substrate `v1.0.1` (`kind-substrate`), achieves `~15s` golden snapshot build, `0.16s–0.68s` local/warm resume, `3.07s` detached S3 cross-worker wakeup, `3ms` Envoy ingress latency, and WebSocket `protocol: 4` reachability.
- `docs/roadmap/evidence/W0-P05-gvisor.md`: proved OpenClaw, PVC/emptyDir/inotify/git, pod-to-pod WS, and Chromium 159/124 **without `--no-sandbox`** all run cleanly under gVisor `release-20261102.0` (`systrap`).
- `docs/roadmap/evidence/W0-P07-persistence.md`: characterized `durableDir` vs `external` CSI (`CSIDriverConfig`), crash recovery (`revert` + `resume`), suspended `UpdateActor` template upgrades, and zero-secret snapshot mediation.
- `docs/roadmap/evidence/W0-P10-production-egress.md` & `W0-P11-policy-parity.md`: proved `atunnel` + `atenet-egress` + `k8s-credential-provider` default-deny egress, credential injection, direct model-provider denial, and 14/14 cross-backend parity.

Alternatives rejected:
- Retaining the baseline direct Kubernetes `StatefulSet` without gVisor or Substrate lifecycle (no mandatory kernel sandbox, no snapshot/resume, no built-in L7 egress/credential mediation).
- Interposing `kagent v1.0.1` between KubeClaw and Agent Substrate (rejected in ADR-007).
- Immediate fallback to bare Kubernetes Pods + `RuntimeClass: gvisor` + Cilium + custom egress proxy (retained as fallback in ADR-006; higher solo-maintainer burden because KubeClaw would have to build its own credential-mediating egress proxy and actor router).

Security impact:
Positive with mandatory compensating controls: actor workloads execute inside gVisor Sentry with default-deny `atunnel`/`atenet-egress` and mediated credentials. Compensating CNI `NetworkPolicy` controls (ADR-008) are mandatory because `ateworker-gvisor` pods run as `uid 0` with `NET_ADMIN`/`SYS_ADMIN` and `ate-controller` generates ingress-only policies.

Maintenance impact:
Medium. Agent Substrate requires PostgreSQL, S3/`rustfs`, `podcertificate-controller`, and Kubernetes `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`), but KubeClaw leverages upstream `ate-setup`/`ateapi` rather than building a sandbox scheduler, snapshotter, and MITM credential proxy from scratch.

Fallback:
Native Kubernetes Pods/StatefulSets with mandatory `node.k8s.io/v1` `RuntimeClass: gvisor` (proven in `W0-P05`) + Cilium `CiliumNetworkPolicy` (`toFQDNs`) + standalone Envoy credential-mediating egress proxy (preserves every security invariant at the cost of sub-second checkpoint/resume).

Revisit trigger:
Managed Kubernetes platforms (starting with GKE reference cluster in Wave 4/8) failing to support `certificates.k8s.io/v1beta1` (`PodCertificateRequest`/`ClusterTrustBundle`), `ExternalVolumes` preview instability blocking crash-safe Tier 1/2 durability, or unsustainable operational footprint in Wave 8 resilience/scale testing.

## ADR-004 Same policy and configuration model across local and production

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
A developer must be able to author one `kubeclaw.ai/v1alpha1` configuration for `runtime.target: local` and promote it to `runtime.target: kubernetes` by changing only placement (`runtime.target`), without silently weakening egress or credential enforcement. Wave 0 discovered concrete semantic differences between `sbx v0.54.0` and Agent Substrate `v1.0.1`.

Decision:
Accept a single portable configuration and policy model across local and production backends, exposing ONLY the proven cross-backend portable intersection by default and failing closed (`ErrCapability`) whenever a requested rule cannot be enforced by the target backend (detailed in ADR-013). Backend-specific features require explicit advanced escape hatches and may never silently downgrade on promotion.

Evidence:
- `docs/roadmap/evidence/W0-P03-docker-policy.md`, `W0-P10-production-egress.md`, `W0-P11-policy-parity.md`: proved identical default-deny, exact FQDN + explicit port, single-label `*.domain` wildcard, `http`/`https`/`tls` protocol semantics, and mediated HTTP header injection across both backends, plus 9/9 fail-closed capability rejections (`exit 2`).

Alternatives rejected:
- Best-effort translation that drops unsupported fields (`deny`, `**.domain`, HTTP `method`/`path`, CIDR, `query` credential injection) when promoting to Kubernetes (violates `OVERVIEW.md` non-negotiable fail-closed rule).
- Separate local and production policy schemas (destroys the primary product invariant and forces users to rewrite configs across environments).

Security impact:
Strongly positive. Eliminates silent policy widening (`sbx` bare host all-port widening, unallowed credential host widening, unsupported `deny` rule omission, or `default: allow` drift).

Maintenance impact:
Low. Centralizes normalization and capability checks in a single Go compiler package (`internal/compiler` / `internal/policy`, prototyped in `hack/spikes/policy-parity/compiler.go`) verified by shared conformance tests (Wave 2/5).

Fallback:
None; semantic parity with fail-closed capability negotiation is a non-negotiable product invariant.

Revisit trigger:
Upstream Agent Substrate adding explicit `deny`, HTTP L7 method/path, or `**.domain` support, or `sbx` adding mandatory inner-`Host` enforcement without breaking transparent clients (would safely expand the portable intersection without breaking existing configs).

## ADR-005 Local runtime backend: Docker Sandboxes (`sbx v0.54.0`)

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`W0-P02`, `W0-P03`, and `W0-P07` evaluated `sbx v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`) with digest-pinned `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`. Key empirical findings: (1) `sbx` has no built-in `openclaw` agent kit (`claude, codex, copilot, cursor, devin, docker-agent, droid, kiro, opencode, shell` only); (2) the built-in `shell` kit (`docker.io/sbx/shell@sha256:6c00b021...`, Schema `v3`) runs OpenClaw unmodified as `uid 1000(node)`, but PID 1 is `sleep infinity`, so backgrounded OpenClaw Gateway does not auto-restart after `sbx stop` -> start; (3) `--clone` fails at boot (`error: failed to run sandbox container`) with the OpenClaw custom template; (4) `/home/node/.openclaw` defaults to rootfs overlay upperdir (wiped on `sbx rm --force`), whereas explicit `<STATE_DIR>:/home/node/.openclaw` `virtiofs` bind-mount survives `sbx rm --force` and passes 200 concurrent atomic `fsync+rename` reads with zero corruption; (5) `/tmp` resides on the rootfs overlay (persists across `sbx stop` until `sbx rm`); (6) `sbx` requires Docker sign-in (headless PAT via `--password-stdin` in CI) and hardware virtualization (`Apple Virtualization` on Apple Silicon macOS; `/dev/kvm` nested virtualization on 64-bit Linux CI).

Decision:
Adopt Docker Sandboxes (`sbx v0.54.0`) microVMs as the local `RuntimeBackend` with the following mandatory implementation rules:
1. Run digest-pinned OpenClaw images (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052...`) on the pinned `docker.io/sbx/shell@sha256:6c00b021...` kit for initial Wave 3 scaffolding, and graduate to a thin KubeClaw-authored `sbx` `v3` kit (`sbx kit pack`) in Wave 3 (`W3-P01`/`W3-P05`) whose entrypoint supervises `node /app/dist/index.js gateway` across `sbx stop`/`start`.
2. Always mount both the user workspace (`<WS_DIR>`) and an explicit persistent host state directory (`<STATE_DIR>:/home/node/.openclaw`) via `virtiofs`; never store Tier 2 OpenClaw state on the ephemeral microVM rootfs overlay.
3. Preserve global Locked Down (`default-deny-all`) baseline policy; attach all KubeClaw rules scoped via `--sandbox <name>` so user global `sbx` state is never mutated.
4. Always invoke automation flags `--no-input` (create) and `--force` (rm), bind published OpenClaw ports strictly to `127.0.0.1`, and never use `--clone` with OpenClaw templates.
5. Preflight checks (`kubeclaw doctor`) must verify `sbx` version compatibility, virtualization support (`kern.hv_support=1` or `/dev/kvm`), authentication status, and active `default-deny-all` fallback before launching.

Evidence:
- `docs/roadmap/evidence/W0-P02-docker-openclaw.md` (§1–§4: lifecycle, port publish `127.0.0.1:18789`, git commit visibility, restart process-supervision gap, `--clone` failure, CI KVM/PAT requirements).
- `docs/roadmap/evidence/W0-P03-docker-policy.md` (§2–§5: Locked Down verification, policy scoping, `sbx secret set-custom`).
- `docs/roadmap/evidence/W0-P07-persistence.md` (§3: `kill -9` + `sbx stop`, 100 atomic writes / 200 concurrent host reads on `virtiofs`, survival across `sbx rm --force`).

Alternatives rejected:
- Storing `/home/node/.openclaw` inside the microVM rootfs overlay (loses all OpenClaw memory and session state on sandbox recreation or image upgrade).
- Relying on `sbx --clone` for workspace isolation (empirically fails at boot with OpenClaw template).
- Plain Docker `runc` containers for `kubeclaw dev` (no microVM kernel boundary, no integrated host egress/credential proxy).

Security impact:
Positive. Host files outside explicitly mounted `<WS_DIR>` and `<STATE_DIR>` are unreachable from inside the microVM (`W0-P02` verified `/Users` and sibling host sentinel unreachable). Note: `local-policy` filesystem rule inside the microVM is `allow **` and non-editable via CLI, making minimal explicit host bind mounts the primary host-filesystem boundary.

Maintenance impact:
Low. Thin Go wrapper around pinned `sbx` CLI commands plus one small `v3` kit manifest in Wave 3. Linux CI requires self-hosted KVM or macOS Apple Silicon runners because standard GitHub-hosted `ubuntu-latest` VMs lack nested `/dev/kvm`.

Fallback:
Lima/Colima Linux microVM running `containerd` + `runsc` (`gVisor`) + local Envoy egress proxy, behind the same `RuntimeBackend` interface.

Revisit trigger:
`sbx` upstream shipping a native `openclaw` kit or breaking `v3` kit / `--sandbox` policy CLI flags; or inability to procure KVM/Apple Silicon runners for Wave 8 CI conformance.

## ADR-006 Production runtime and sandboxing: Agent Substrate (`v1.0.1`) direct `runsc` (`gVisor 20261102.0`)

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`W0-P04` and `W0-P05` tested Agent Substrate `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`) and gVisor `release-20261102.0` (`systrap`). Three major architectural facts emerged that differ from initial assumptions:
1. Agent Substrate does **not** use Kubernetes `RuntimeClass: gvisor` (`containerd-shim-runsc-v1`). Instead, `atelet` caches pinned `gvisor.tar.zstd` (`20261102.0`) via cluster-scoped `SandboxConfig` (`gvisor-default`), and `ateworker-gvisor` pods execute `runsc` directly inside the pod with delegated cgroups (`runAsUser: 0`, `SeccompProfile: Unconfined`, `AppArmorProfile: Unconfined`, 9 Linux caps including `NET_ADMIN`, `SYS_ADMIN`).
2. Agent Substrate strictly requires Kubernetes `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`, `ClusterTrustBundleProjection`) and node sysctl `net.ipv4.conf.all.proxy_arp=1` (standard Docker Desktop Kubernetes `v1.34.3` fails immediately).
3. Agent Substrate does **not** auto-suspend idle actors, `WorkerPool` pods reserve `64 MiB` memory overhead (`AssignWorker` deadlocks if worker limit equals actor limit), OpenClaw `2026.6.10` requires WebSocket `protocol: 4` and Ed25519 device identity (never `dangerouslyDisableDeviceAuth: true`), and `SuspendActor` severs active WebSocket and outbound messaging-provider connections.

Decision:
Adopt **Agent Substrate `v1.0.1`** running **gVisor `release-20261102.0` (`systrap`) directly via `SandboxConfig` (`gvisor-default`)** as the production `RuntimeBackend`, driven directly by the KubeClaw controller (no `kagent`, per ADR-007), with these mandatory requirements:
1. **Fail-closed cluster capability preflight**: Before deploying or reconciling, KubeClaw preflight MUST verify: (a) `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`, `ClusterTrustBundleProjection`) and Substrate trust bundles (`egress-mitm.ate.dev`, `system-roots.ate.dev`); (b) `ate-api-server`, `ate-controller`, `atelet` DaemonSet, `atenet-egress`, and `gvisor` `SandboxConfig` resolved on `WorkerPool.status.sandboxClasses`; (c) node `net.ipv4.conf.all.proxy_arp=1`; (d) active CNI `NetworkPolicy` enforcement (ADR-008); and (e) `node.k8s.io/v1` `RuntimeClass: gvisor` if any non-Substrate gVisor pods are scheduled. Missing capabilities MUST fail closed with actionable remediation—never fall back to `runc`.
2. **Digest-pinned workloads & memory headroom**: Every `ActorTemplate` MUST pin container images by `@sha256:` digest (`ateapi` enforces this). The compiler MUST pad `WorkerPool` pod memory limits by at least `+256 MiB` (covering Substrate's `64 MiB` reservation plus runtime margin) above actor `resources.limits.memoryBytes`.
3. **Explicit lifecycle & idle-suspension semantics**: Because OpenClaw holds singleton WS and messaging-channel sessions and Substrate has no auto-suspend timer, KubeClaw's controller owns idle/active scheduling mapped from `spec.scale.minReady` (keeping always-on instances running when `minReady >= 1`, and performing explicit `DURABILITY_MODE_SYNCHRONOUS` suspend only when idle-suspend policy permits).
4. **Hardened OpenClaw defaults**: Remove legacy `dangerouslyDisableDeviceAuth: true` and `allowedOrigins: ["*"]`; configure OpenClaw `gateway.mode=local`, `gateway.bind=lan`, `protocol: 4`, and paired device/token auth.
5. **Compensating isolation for outer WorkerPool pods**: Because `ateworker-gvisor` pods cannot run under K8s `PodSecurityAdmission: restricted`, place WorkerPools in dedicated KubeClaw-managed namespaces with mandatory egress `NetworkPolicy` (ADR-008) and minimal RBAC.

Evidence:
- `docs/roadmap/evidence/W0-P04-substrate-openclaw.md` (§1–§7: `v1.0.1` deployment on `kindest/node:v1.37.0`, `15s` golden snapshot, `0.16s–0.68s` warm resume, `3.07s` detached S3 wakeup, `3ms` Envoy ingress, WS `protocol: 4`, `64 MiB` `AssignWorker` trap, `docker-desktop` `v1.34.3` failure).
- `docs/roadmap/evidence/W0-P05-gvisor.md` (§1–§6: direct `runsc` vs `RuntimeClass: gvisor`, `20261102.0` `systrap` verification, PSA `restricted` distinction, fail-closed missing `RuntimeClass`/`handler` rejection).

Alternatives rejected:
- Routing production workloads through `kagent v1.0.1` (rejected in ADR-007).
- Unsandboxed `runc` Kubernetes Pods / legacy StatefulSet (violates `OVERVIEW.md` Invariant #1).
- Kata Containers / Firecracker microVM `SandboxClass` as Wave 0 default (requires nested `/dev/kvm` unavailable on many managed cloud node pools and macOS Kind; gVisor `systrap` runs without `/dev/kvm`).

Security impact:
Strongly positive for guest workloads: every OpenClaw Actor runs inside gVisor Sentry (`4.19.0-gvisor`) with `capabilities.drop: [ALL]`, isolated from the host kernel. Tradeoff: outer `ateworker-gvisor` pods require elevated Linux capabilities (`NET_ADMIN`, `SYS_ADMIN`, `runAsUser: 0`, `Unconfined` seccomp/AppArmor); mitigated by mandatory CNI egress `NetworkPolicy` (ADR-008) restricting worker pods strictly to DNS and `ate-system`.

Maintenance impact:
Medium. KubeClaw manages a Go client against `ate.dev/v1` CRDs and `substrate.ateapi.v1.Control` gRPC, plus pinned `ate-setup`/manifest installation (PostgreSQL, S3/`rustfs`, `podcertificate-controller`) in Wave 4/7. Eliminates building custom checkpoint/restore or actor scheduling.

Fallback:
Native Kubernetes Pods/StatefulSets with mandatory `node.k8s.io/v1` `RuntimeClass: gvisor` (`handler: runsc`, `20261102.0` `systrap`, proven in `W0-P05`) + Cilium `CiliumNetworkPolicy` (`toFQDNs`) + standalone Envoy credential proxy. Note `kubectl port-forward` fails on `RuntimeClass: gvisor` loopback (`W0-P05`), so traffic must enter via `ClusterIP` Service / Ingress.

Revisit trigger:
Target managed cluster (GKE reference cluster in Wave 4/8) unable to enable `certificates.k8s.io/v1beta1` (`PodCertificateRequest`/`ClusterTrustBundle`) or `atelet` DaemonSet; upstream Agent Substrate breaking `ateapi/v1` compatibility; or Wave 8 resilience/scale gates failing on PostgreSQL/`rustfs`/worker stability.

## ADR-007 Orchestration (`kagent v1.0.1`): REJECT

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`OVERVIEW.md` explicitly left `kagent` undecided (`ADOPT_DEFAULT`, `ADOPT_OPTIONAL`, or `REJECT`), stipulating adoption only if executable proofs show clear benefit exceeding adapter and maintenance cost. `W0-P06` inspected `kagent v1.0.1` (`558e3d761d8ed2b0d23bfef1867a9d1915210121`, `api.kagent.dev/v1alpha3`), installed `kagent-crds:1.0.1` into `kind-w0-p06-kagent`, tested live CRD admission, and built an executable Go BYO A2A gRPC adapter (`hack/spikes/kagent/`, `a2a-go/v2 v2.7.0`, passing 5/5 `-race` tests).

Decision:
**`REJECT`** `kagent` from KubeClaw's core production architecture. The KubeClaw controller will compile `kubeclaw.ai/v1alpha1` directly to Agent Substrate (`ate.dev/v1` + `ateapi/v1`) without `kagent` CRDs, `kagent-controller`, `kagent-ui`, `kagent-tools`, or `kagent`'s PostgreSQL database. Roadmap phase `W4-P03` ("kagent adapter if selected") is closed as not applicable.

Evidence:
- `docs/roadmap/evidence/W0-P06-kagent.md` (§1–§5):
  1. `kagent v1.0.1` delegates 100% of sandboxing, snapshots, and egress to Agent Substrate (`ate.dev/v1`), providing zero incremental runtime or security capability over direct KubeClaw -> Agent Substrate integration.
  2. `kagent` forces a second control plane (`kagent-controller`, `kagent-ui`, `kagent-tools` shipping `ClusterRole/kagent-tools-cluster-admin-role`) and a second mandatory PostgreSQL database + `TaskStore` schema migrations.
  3. `BYOHarness` hardcodes `lf.a2a.v1.A2AService` over gRPC (`h2c`) on `127.0.0.1:80` (privileged port), `GET /readyz` on `:8081`, and `SNAPSHOT_FIDELITY_VOLUMES`, requiring a permanent protocol-translation bridge inside every OpenClaw image that strips OpenClaw's native Canvas (`/__openclaw__/canvas/`), A2UI, and persistent messaging-provider sessions.
  4. On `byo` Harnesses, `kagent` rejects `OutputSchema`, disables `spec.kagent.memory` and `compaction`, and ignores `AgentTemplate` fields unless OpenClaw implements `kagent.runtime.v1.BootstrapService`.
  5. `kagent` `1.0.0` broke all `0.x` installs with no upgrade path and documents `BYOHarness` as `"kagent's private A2A contract"`.

Alternatives rejected:
- `ADOPT_DEFAULT`: unacceptable solo-maintainer burden, duplicated control plane, mandatory second PostgreSQL, `cluster-admin` tools RBAC, and feature loss for OpenClaw.
- `ADOPT_OPTIONAL`: still requires maintaining `v1alpha3` CRD translation, `BootstrapService`/`TaskStore` compatibility, and BYO sidecar packaging for branding value only.

Security impact:
Positive. Eliminates an unnecessary `ClusterRole` (`kagent-tools-cluster-admin-role`), removes a privileged `:80` binding requirement inside actor containers, and shrinks the production control-plane attack surface.

Maintenance impact:
Strongly positive. Removes an entire upstream CRD suite (`7` CRDs), Helm chart, PostgreSQL instance, and permanent WS-to-A2A gRPC shim from solo-maintainer scope.

Fallback:
If external A2A protocol interoperability is ever needed (Wave 9+), expose an optional, standalone lightweight A2A HTTP/gRPC adapter in front of OpenClaw Gateway (reusing the proven `hack/spikes/kagent/` translation pattern) without adopting `kagent`'s controller, CRDs, or PostgreSQL.

Revisit trigger:
`kagent` upstream supporting native non-A2A WebSocket workloads without `TaskStore` DB coupling, eliminating `kagent-tools` cluster-admin RBAC, and providing compelling multi-agent fleet orchestration that KubeClaw users demonstrably require.

## ADR-008 Production egress enforcement and CNI

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
The baseline chart combined a bypassable Blocky DNS filter (`spx01/blocky`) with a `NetworkPolicy` that unconditionally allowed outbound `TCP/443` to any IP. `W0-P10` and `W0-P11` executed live probes on `kind-substrate` (`Agent Substrate v1.0.1` + `kindnetd:v20260820-69b56db7`) and exposed three critical architectural facts:
1. Agent Substrate's `atunnel` (`nftables` + DNS relay at `169.254.17.1`) -> `atenet-egress` (`Envoy` + `ext-proc`, `failure_mode_allow: false`) enforces default-deny egress, exact/single-wildcard FQDN + port rules, MITM inner-`Host` verification, credential injection, and blocks raw IPs, DoH, raw UDP, and link-local `169.254.169.254` metadata SSRF.
2. However, `ate-controller` generates an **ingress-only** `NetworkPolicy` for `WorkerPool` pods (`policyTypes: [Ingress]`), leaving privileged `ateworker-gvisor` pod egress unrestricted, AND `atenet-egress`'s `resolved_address_filter` intentionally permits RFC 1918 / ClusterIP ranges (creating a lateral-movement vector if an allowlist or DNS resolves to internal services).
3. Upstream `atenet-egress.yaml` sets `dns_lookup_family: ALL` in `egress_dns_cache`, causing `503 UF` (`Network is unreachable`) on IPv4-only clusters when reaching dual-stack domains (`example.com`).

Decision:
Adopt a **two-layer production egress architecture**:
1. **Primary L4/L7 + Credential-Mediating PEP**: Agent Substrate `atunnel` (`--dns-egress-policy=enforce-in-atunnel`) -> `atenet-egress` (`v1.0.1` Envoy + `ext-proc`, `failure_mode_allow: false`) -> `k8s-credential-provider` (`k8s.io`), configured from KubeClaw-compiled `ateapi/v1` `EgressPolicy` resources with projected `systemInfo` trust bundles (`egress-mitm.ate.dev`, `system-roots.ate.dev`).
2. **Mandatory Defense-in-Depth CNI Layer**: Standard Kubernetes `networking.k8s.io/v1` `NetworkPolicy` **actively enforced by the cluster CNI** (verified via live negative probe during preflight, never assumed from API presence; e.g., `kindnetd` `nftables-sync`, GKE Dataplane V2, Cilium, or Calico):
   - **`WorkerPool` egress `NetworkPolicy`**: KubeClaw MUST emit a `policyTypes: [Egress]` `NetworkPolicy` restricting `WorkerPool` pods strictly to `kube-system` DNS (`53/UDP,TCP`) and required `ate-system` endpoints (`atenet-egress`, `ate-api-server`, `atelet`/`rustfs` as needed), closing `ate-controller`'s ingress-only gap.
   - **`atenet-egress` egress `NetworkPolicy`**: Restrict `atenet-egress` outbound RFC 1918 / ClusterIP dialing strictly to `kube-system` DNS and explicitly authorized in-cluster services (such as KubeClaw's Model Gateway), denying lateral movement to `kube-system`, Kubernetes API server, and unrelated tenant namespaces while permitting public internet egress (`0.0.0.0/0` except private CIDRs).
   - **Non-Substrate pod `NetworkPolicy`**: Apply default-deny ingress/egress `NetworkPolicy` to Model Gateway (`agentgateway`), OTel collector, and any standalone pods.
3. **Cilium (`CiliumNetworkPolicy` `toFQDNs`) is OPTIONAL**: Not a mandatory cluster dependency provided both OpenClaw and Browser Sandboxes (ADR-012) run as Agent Substrate Actors (or route through `atenet-egress`). If any future topology schedules a non-Substrate pod outside `atenet-egress` requiring FQDN allowlists, cluster preflight MUST require Cilium and fail closed if absent.
4. **IPv4-only cluster DNS setting**: KubeClaw bootstrap/controller MUST configure `dns_lookup_family: V4_ONLY` in `atenet-egress` `egress_dns_cache` on IPv4-only clusters (only enabling `ALL` / `AUTO` when dual-stack IPv6 egress is verified by preflight).

Evidence:
- `docs/roadmap/evidence/W0-P10-production-egress.md` (§2–§5: live default-deny matrix, SNI/inner-`Host` spoof blocked `403` under `https` MITM, `tlsPassthrough` shared-IP caveat, direct model-provider denial, `ate-controller` ingress-only `NetworkPolicy` gap, `atenet-egress` RFC 1918 filter behavior, `kindnetd` `cni-probe` negative test).
- `docs/roadmap/evidence/W0-P11-policy-parity.md` (§4–§5: `dns_lookup_family: ALL` IPv6 `503 UF` failure on IPv4-only Kind).

Alternatives rejected:
- Retaining Blocky DNS filter (`spx01/blocky`) + generic `TCP/443` `NetworkPolicy` (trivially bypassed via direct IP, DoH, or hardcoded resolvers; fails `OVERVIEW.md` Invariants #2–#4).
- Making Cilium (`CiliumNetworkPolicy` `toFQDNs`) mandatory on every cluster (unnecessary operational dependency when `atenet-egress` already provides superior L7 MITM + inner-`Host` + `SO_ORIGINAL_DST` + credential injection, and `toFQDNs` alone cannot perform credential mediation).
- Relying on Agent Substrate `atunnel`/`atenet-egress` alone without CNI `NetworkPolicy` (leaves privileged `ateworker-gvisor` pods with unrestricted egress and leaves `atenet-egress` able to dial arbitrary cluster RFC 1918 services).

Security impact:
Strongly positive. Enforces defense-in-depth default-deny egress across both gVisor actors (`atunnel` + `atenet-egress`) and outer Kubernetes pods (CNI `NetworkPolicy`), blocks direct model-provider bypass (`api.anthropic.com`, `api.openai.com`), blocks link-local metadata SSRF (`169.254.169.254`), and fails closed (`failure_mode_allow: false`) on `ext-proc` / `ateapi` failure. Residual caveat: `protocol: tls` (`tlsPassthrough`) inspects SNI only and cannot verify inner encrypted HTTP `Host` headers on shared-IP CDNs.

Maintenance impact:
Low. Reuses Agent Substrate's native `atenet-egress` and standard `networking.k8s.io/v1` `NetworkPolicy` manifests without maintaining a custom eBPF/CNI installation.

Fallback:
Cilium `CiliumNetworkPolicy` (`toFQDNs`) + standalone Envoy MITM egress proxy if Agent Substrate is replaced by the ADR-006 fallback.

Revisit trigger:
Upstream Agent Substrate adding built-in `WorkerPool` egress `NetworkPolicy` and configurable RFC 1918 deny lists in `atenet-egress`, or KubeClaw needing a non-Substrate workload with FQDN allowlists.

## ADR-009 Credential mediation and secret store

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
The baseline chart injected raw durable API keys and integration PATs directly into the OpenClaw pod via Kubernetes `Secret` `envFrom` and passed secret values on Helm `--set` CLI flags. `W0-P07` additionally proved that any secret placed in container `env`, process heap, `/tmp`, or `durableDir` leaks directly into Agent Substrate S3 snapshots (`checkpoint.img.zstd`, `pages.img.zstd`, `fs/pages.img.zstd`). `W0-P03`, `W0-P10`, and `W0-P11` proved end-to-end header-based credential mediation on both local (`sbx`) and production (`atenet-egress` + `k8s-credential-provider`) backends.

Decision:
Adopt **mediated HTTP header credential injection** as the default (`expose: mediated`) and **Model Gateway mediation** (`expose: gateway`) for all LLM provider keys, backed by standard secret references rather than a mandatory proprietary secret vault:
1. **Public contract (`spec.credentials`)**: Accepts abstract secret references (`source.secretRef.{name,key}`) ONLY—never inline plaintext values. Requires explicit `expose` (`mediated` default, `gateway` for model providers), `env` (placeholder variable name), `hosts` (must be an explicit subset of `http`/`https` rules in `spec.network.allow`—never implicitly widens egress and never allowed on `protocol: tls`), and `inject: { location: "header", header, prefix }`.
2. **Local backend (`sbx v0.54.0`)**: Compiles `expose: mediated` to `sbx secret set-custom --sandbox <name> --host <host> --env <VAR> --placeholder 'kc-ph-{rand}' --value-stdin` (supporting `--value-stdin`, `--command`, and `--ref` such as `op://` / AWS Secrets Manager without ever placing secrets in CLI argv). Built-in `sbx secret set` is NOT relied upon for `shell` + OpenClaw (proved not to inject `ANTHROPIC_API_KEY` in `W0-P03`).
3. **Production backend (Agent Substrate `v1.0.1`)**: Compiles `expose: mediated` to `ateapi/v1` `HttpRuleEffects.replaceHeaders` referencing `ate-secret://k8s.io/default/<namespace>/<secret>/<key>` resolved by **`k8s-credential-provider` (`k8s.io`)** from standard Kubernetes `Secret` objects. Operators may populate those Kubernetes `Secret` objects via External Secrets Operator, Vault CSI, SealedSecrets, or `kubectl create secret`—KubeClaw does not force a single external vault vendor.
4. **Default-deny secret namespace policy**: `k8s-credential-provider-namespace-policy` remains default-deny (`policies: []`); the KubeClaw controller grants least-privilege per-atespace -> owning-namespace access only for declared `SecretRef`s. Unauthorized namespaces or missing keys fail closed (`403 PermissionDenied` / `403 NotFound`) without forwarding the request.
5. **Model-provider keys (`expose: gateway`)**: Mounted solely in the Model Gateway (ADR-010); never exposed to OpenClaw sandboxes or `k8s-credential-provider` agent policies.
6. **Fail-closed unsupported paths**: Query-parameter or request-body injection (`location: query|body`), non-HTTP TCP/UDP mediation, and `protocol: tls` (`tlsPassthrough`) mediation MUST fail closed with `ErrCapability`. Raw `expose: env` is disabled by default, requires explicit unsafe opt-in, and is forbidden alongside `SNAPSHOT_FIDELITY_MEMORY`.

Evidence:
- `docs/roadmap/evidence/W0-P03-docker-policy.md` (§5: `sbx secret set-custom` positive HTTP/HTTPS header substitution, non-matching host zero-leak, transparent/query/body non-substitution, `shell` kit `anthropic` gap).
- `docs/roadmap/evidence/W0-P07-persistence.md` (§4: `ATESPRSE+zstd` canary scan proving zero secret leakage for mediated template vs full leakage for `env`/heap/`/tmp`/`durableDir` secrets).
- `docs/roadmap/evidence/W0-P10-production-egress.md` (§3.4: default-deny namespace policy `403`, positive HTTP/HTTPS injection, no unsolicited header injection, non-matching host zero-leak, missing key `403`).
- `docs/roadmap/evidence/W0-P11-policy-parity.md` (§3–§4: cross-backend parity tests #11–#14 and negative query/unallowed-host compiler rejections).

Alternatives rejected:
- Mounting durable credentials directly into OpenClaw pods via `Secret` `envFrom` (exposes all secrets to hostile code/prompt injection and leaks them into runtime snapshots).
- Bundling HashiCorp Vault or External Secrets Operator as a mandatory KubeClaw dependency (excessive operational weight for a solo maintainer; standard K8s `Secret` objects already interoperate with ESO/Vault when operators want them).
- Passing secrets via CLI arguments or Helm `--set` flags (violates `OVERVIEW.md` Invariants #6 and #7).

Security impact:
Strongly positive. Real credentials remain outside the microVM/gVisor sandbox memory, filesystem, environment, and S3 snapshots; scoped per destination host; fail closed on policy or lookup errors.

Maintenance impact:
Low. Leverages upstream `sbx secret set-custom` locally and Agent Substrate's `k8s-credential-provider` (`k8s.io`) in production.

Fallback:
If `k8s-credential-provider` or `sbx secret set-custom` is unavailable for a specific secret store, Agent Substrate's pluggable gRPC credential-provider interface allows adding an external provider adapter without changing `kubeclaw.ai/v1alpha1`.

Revisit trigger:
`sbx secret set-custom` graduating from Experimental with flag changes, upstream `ateapi` adding non-header mediation, or demand for direct SPIFFE/OIDC short-lived token exchange (e.g., GitHub App installation tokens).

## ADR-010 Model gateway: Agentgateway (`v1.7.0`) default, Agent Router (`v1.3.0`) fallback

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
The baseline chart bundled `litellm-helm:1.81.13` (`main-v1.61.0`) without digest pinning, alongside Redis and an unauthenticated `/litellm` route. `W0-P09` conducted an executable bake-off across Agentgateway `v1.7.0`, Agent Router (Envoy AI Gateway) `v1.3.0`, bare Envoy Gateway `v1.10.0`, Bifrost `v2.6.0`, and LiteLLM `v1.110.2` measuring footprint, cold start, DB requirements, auth fail-closed behavior, model allowlisting, OpenAI/Anthropic JSON & SSE `tool_calls` streaming, RPM/TPM rate limiting, and OpenTelemetry OTLP emission.

Decision:
1. **Default `ModelGatewayBackend`**: **Agentgateway `v1.7.0`** (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`, Apache-2.0, Rust single binary). Runs identically in local Docker (`agentgateway -f config.yaml`) and Kubernetes (stateless `agentgateway-standalone` pattern: 0 CRDs, 0 cluster RBAC, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`; optional upgrade to `agentgateway` controller `v1.7.0` with JWKS/`substrateEgressActorResolution` if per-actor JWT verification is needed in Wave 4).
2. **Mandatory Agentgateway configuration guardrails** (derived from live `W0-P09` gotchas):
   - ALWAYS hardcode `apiKey.mode: strict` (upstream defaults to `optional`, which fails OPEN with `200` and leaks upstream provider access on unauthenticated calls!). Enforce with an automated `401` negative security test.
   - Emit CEL `location.expression` extracting both `x-api-key` and `Authorization: Bearer` so native Anthropic and OpenAI SDK clients both authenticate cleanly.
   - Use DB-free `localRateLimit` (`type: requests` and `type: tokens`) for default RPM/TPM enforcement (never emit `apiKey.keys[].budgets` without an explicit database; optional Redis `remoteRateLimit` only for multi-replica scale-out).
   - Append `/v1` to custom Anthropic `baseUrl` entries so requests hit `/v1/messages` rather than `/messages`.
   - Set `SESSION_KEY` (Secret-backed) or `config.session.key: disabled` (when MCP sessions are unused) for `readOnlyRootFilesystem: true`.
   - Enforce direct model-provider egress denial (`api.anthropic.com`, `api.openai.com`) from agent sandboxes via ADR-008/ADR-005 whenever `expose: gateway` is active.
3. **Fallback `ModelGatewayBackend`**: **Agent Router `v1.3.0`** (`envoyproxy/ai-gateway-controller:v1.3.0` + `ai-gateway-extproc:v1.3.0` + Envoy Gateway `v1.10.0` + Envoy `distroless-v1.40.2`, Apache-2.0), hidden behind KubeClaw's `ModelGatewayBackend` adapter interface.

Evidence:
- `docs/roadmap/evidence/W0-P09-model-gateway.md` (§2–§6):
  - Agentgateway `v1.7.0`: `149 MB` image, `417 ms` cold start, `29.3–39.6 MiB` RSS, `0` mandatory DB/Redis, verified `401` (`mode: strict`), `403` (`model_not_allowed`), `429` (RPM & TPM `type: tokens` DB-free), `503` fail-closed upstream, OpenAI + Anthropic JSON/SSE `tool_calls` + cross-protocol translation, and native OTLP traces + `agentgateway_gen_ai_client_token_usage_*` metrics.
  - Agent Router `v1.3.0`: Apache-2.0, proven upstream `examples/agent-substrate`, full Envoy/Gateway API ecosystem, but `~810 MB` across 4 images + 2 CRD sets + Redis/`ratelimit` for token budgets.

Alternatives rejected:
- **LiteLLM (`1.81.13` baseline / `v1.110.2` tested)**: `1.9 GB` image, `15.1 s` startup, `777.6 MiB` RSS, Postgres+Redis required for virtual keys/budgets, AND **two severe 2026 supply-chain compromises** (March 2026 `1.82.7`/`1.82.8` TeamPCP `.pth` credential stealer; October 21, 2026 `v1.107.0` stolen GitHub CLI OAuth token RAT). Unacceptable security risk.
- **Bifrost (`v2.6.0`)**: mandatory SQLite/Postgres `config_store` for governance (`failed to initialize governance handler: config store is required`), `368 MiB` RSS, bundled Next.js UI monolith, commercial Enterprise gating on RBAC/OIDC/Vault, and inconclusive RPM enforcement during testing.
- **Bare Envoy Gateway (`v1.10.0`)**: lacks JSON body `model` inspection/allowlisting, LLM schema translation, and token metering without Agent Router `ext_proc`.

Security impact:
Strongly positive. Eliminates LiteLLM's supply-chain risk and massive Python attack surface, keeps real LLM provider keys completely outside agent sandboxes, enforces `401`/`403`/`429`/`503` fail-closed governance, and pairs with egress default-deny to block direct provider bypass. Critical guardrail: `apiKey.mode: strict` MUST be statically asserted and negatively tested to prevent fail-open regressions.

Maintenance impact:
Very low. Single 149 MB Rust image shared identically across local Docker and Kubernetes, zero databases, zero Redis, and zero cluster RBAC in standalone mode.

Fallback:
Agent Router `v1.3.0` (`AIGatewayRoute` + `AIServiceBackend` + `BackendSecurityPolicy` + `QuotaPolicy`) behind `ModelGatewayBackend`; swap touches only `internal/backend/kubernetes/model/**` with zero public API changes.

Revisit trigger:
Multi-replica production deployments requiring shared cluster-wide dollar budgets (triggers optional DB/Redis config for Agentgateway or switching adapter to Agent Router `v1.3.0`), or upstream regressions in Agentgateway provider/streaming fidelity.

## ADR-011 Persistence and snapshot semantics: authoritative 4-tier model

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
OpenClaw stores all durable application state as plain Markdown and JSON files under `/home/node/.openclaw` (`openclaw.json`, `MEMORY.md`, `agents/*/sessions/sessions.json`). `W0-P02`, `W0-P04`, and `W0-P07` tested crash durability, concurrent `virtiofs` atomic writes, Agent Substrate `durableDir` vs preview `ExternalVolumes` (`CSIDriverConfig`), `UpdateActor` template upgrades, and `ATESPRSE+zstd` snapshot contents. Critical findings:
1. Under `SNAPSHOT_FIDELITY_MEMORY`, every secret in `env`, heap, `/tmp`, and `durableDir` is serialized into `rustfs` S3 objects (`checkpoint.img.zstd`, `pages.img.zstd`, `fs/pages.img.zstd`); under `SNAPSHOT_FIDELITY_ROOTFS`, `durableDir` (`fs/pages.img.zstd`) is still uploaded to S3.
2. Under `durableDir`, all writes since the last synchronous `SuspendActor --mode=sync` are **lost** on worker pod crash (`RevertActor` rewinds `durableDir` to that checkpoint).
3. `ExternalVolumes` (`CSIDriverConfig`) is crash-safe and excluded from snapshots/reverts (`ExternalVolumeNotReverted`), **but** is preview-gated (`--preview=ExternalVolumes`, off by default in Agent Substrate `v1.0.1`) and creates zero Kubernetes `PV`/`PVC` objects (calling CSI Controller gRPC + `atelet` node socket directly).
4. `UpdateActor` requires `ACTOR_STATE_SUSPENDED` and identical `volumes`/`volumeMounts` names and mount paths across versions.

Decision:
Adopt the **authoritative 4-tier persistence model** across both backends:
1. **Tier 1 — Durable User / Workspace**:
   - Local (`sbx`): host workspace bind-mounted via `virtiofs` (`rw`); outlives `sbx rm --force`.
   - Production: **`external` CSI volume** (`CSIDriverConfig` + `StorageClass`, excluded from snapshots, never rewound on `RevertActor`, crash-safe) once `ExternalVolumes` is validated on the target cluster, or external repo/object synchronization. Never rely solely on `durableDir` / snapshots for Tier 1 durability.
2. **Tier 2 — OpenClaw Durable App State (`/home/node/.openclaw`)**:
   - Local (`sbx`): **mandatory** explicit host mount `<STATE_DIR>:/home/node/.openclaw` (`virtiofs`); never left on rootfs overlay.
   - Production: **`external` CSI volume** target for crash-safe durability; if `durableDir` is used prior to `ExternalVolumes` GA/validation on a cluster, KubeClaw MUST enforce `DURABILITY_MODE_SYNCHRONOUS` (`--mode=sync`) on suspend/eviction, perform periodic checkpoints, and surface explicit crash-window durability status (never silently claim zero-RPO crash safety).
3. **Tier 3 — Ephemeral Process Memory & Scratch**:
   - Process heap, `env`, `/tmp`, `/dev/shm`, `/var/tmp`, and container rootfs overlay are explicitly ephemeral on both backends (no durability guarantee across crashes, reverts, or upgrades).
4. **Tier 4 — Runtime Snapshots (`rustfs` / S3)**:
   - Activation optimization **only** (`SNAPSHOT_FIDELITY_MEMORY` / `ROOTFS` / `VOLUMES`). Never the sole durable source of Tier 1 data; invalid for memory restore across OpenClaw image digest or `gvisor` version upgrades.
5. **Mandatory invariants**:
   - **Zero secrets in snapshots**: Provider/integration secrets MUST be mediated (ADR-009/ADR-010) so snapshots contain only non-secret placeholders; enforce with an automated `ATESPRSE+zstd` canary decompression negative test in Waves 4–5.
   - **Canonical volume names across upgrades**: Keep logical volume names (`workspace`, `openclaw-state`) and mount paths immutable across OpenClaw versions, and always `SuspendActor --mode=sync` before `UpdateActor`.
   - **Git ownership on K8s volumes (`W0-P05`)**: Mount/initialize git workspaces inside a `uid 1000`-owned subdirectory so `git 2.39.5` does not fail with dubious ownership on `uid 0`/`fsGroup 1000` volume roots.
   - **Public API abstraction**: `spec.persistence` exposes outcome-oriented fields (`enabled`, `size`, optional `retention`) only—never `durableDir`, `CSIDriverConfig`, `StorageClass`, `SnapshotFidelity`, or `PVC`.

Evidence:
- `docs/roadmap/evidence/W0-P07-persistence.md` (§2–§6: 4-tier matrix, `sbx` 100 atomic writes / 200 host reads, `ATESPRSE+zstd` canary leakage table, worker crash loss + `revert` proof, `openclaw-v1 -> openclaw-v2` suspended upgrade proof, `ExternalVolumes` preview inspection).
- `docs/roadmap/evidence/W0-P02-docker-openclaw.md` (§2.5) and `W0-P05-gvisor.md` (§3: git dubious ownership finding).

Alternatives rejected:
- Treating Agent Substrate `durableDir` + S3 snapshots as the sole durable layer for user workspaces (loses uncheckpointed data on worker crash and rewinds workspace on `RevertActor`).
- Leaving `/home/node/.openclaw` on local `sbx` rootfs overlay (wipes OpenClaw state on `sbx rm`).
- Exposing `CSIDriverConfig` / `durableDir` / `SnapshotFidelity` knobs in `kubeclaw.ai/v1alpha1` (abstraction leak).

Security impact:
Strongly positive. Prevents silent credential exfiltration into S3 snapshot buckets (`rustfs`/GCS/S3) and ensures snapshot deletion/upgrade never compromises user workspace integrity.

Maintenance impact:
Low-to-medium. Requires careful `UpdateActor` volume-stability invariants and Wave 4 validation of `ExternalVolumes` (`CSIDriverConfig` + SPIFFE mTLS) on the GKE reference cluster.

Fallback:
If `ExternalVolumes` preview cannot be enabled on a target cluster, operate Tier 2 on `durableDir` with mandatory `DURABILITY_MODE_SYNCHRONOUS` + bounded checkpoint interval + explicit degraded-durability status condition, and require external git/object sync for Tier 1 workspaces (or fall back to K8s PVC + `RuntimeClass: gvisor` per ADR-006 fallback).

Revisit trigger:
Agent Substrate graduating `ExternalVolumes` from preview to GA, or Wave 4/8 GKE CSI testing uncovering `CSIDriverConfig` attach/detach or SPIFFE mTLS issues.

## ADR-012 Browser isolation: separate brokered browser sandbox

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
The baseline chart ran outdated `zenika/alpine-chrome:124` with `--no-sandbox`, `--remote-debugging-address=0.0.0.0`, no ingress `NetworkPolicy` on port `9222`, and no mandatory gVisor boundary. `W0-P08` empirically proved unauthenticated CDP takeover (`PUT /json/new`), Pod-IP `Host`-header bypass, `file:///etc/passwd` local file exfiltration, `127.0.0.1:9222` / metadata SSRF, and cross-tab cookie theft—and proved that a minimal seccomp profile (`seccomp-chromium.json`) runs Chromium 124 and 159 **without `--no-sandbox`** and without `CAP_SYS_ADMIN`. Subsequently, `W0-P05` resolved the open gVisor question by proving executably that Chromium 159 (`chromedp/headless-shell@sha256:381353d...`) and Chromium 124 both run **without `--no-sandbox`** inside gVisor `release-20261102.0` (`systrap`, `RuntimeDefault` seccomp, `cap-drop: [ALL]`, `readOnlyRootFilesystem: true`, `/dev/shm: 512Mi`), initializing zygote `CLONE_NEWUSER` and renderer `Seccomp: 2` cleanly.

Decision:
Adopt a **Separate Brokered Browser Sandbox** architecture behind `spec.tools.browser: true`, treating all browser execution as untrusted:
1. **Strict separation from OpenClaw Agent**: Chromium runs in a dedicated, ephemeral, credential-less, workspace-less sandbox with **zero** `/workspace` mounts, **zero** `/home/node/.openclaw` mounts, **zero** Secret/`envFrom` mounts, `readOnlyRootFilesystem: true`, `runAsNonRoot: true` (`1000:1000`), `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`, ephemeral `/tmp` (`256Mi`), and `/dev/shm` (`512Mi` `Memory` `emptyDir`).
2. **Zero `--no-sandbox` as a security boundary**:
   - **Local (`sbx` microVM)**: Run Chromium in a separate container inside the microVM's private `dockerd` with `seccomp-chromium.json`, `--cap-drop=ALL`, `--security-opt no-new-privileges`, `--read-only`, `--shm-size=512m`, **no `--no-sandbox`**, inheriting the microVM's host-side `sbx` default-deny egress proxy.
   - **Production (Kubernetes)**: **Preferred topology** — run the Browser Sandbox as a separate **Agent Substrate Actor** (`runsc` `20261102.0` `systrap`, **no `--no-sandbox`**), so it automatically shares `atunnel` + `atenet-egress` `EgressPolicy` FQDN enforcement without adding a Cilium dependency (ADR-008). **Alternative topology** — standalone ephemeral Pod with mandatory `runtimeClassName: gvisor` (`node.k8s.io/v1`, **no `--no-sandbox`**) plus either `atenet-egress` routing or mandatory Cilium `toFQDNs`. Cluster preflight MUST fail closed if gVisor is unavailable—never fall back to `runc` or `runc` + `--no-sandbox`.
3. **Mandatory CDP Broker (`:9443` -> `127.0.0.1:9222`)**:
   - Invoke modern digest-pinned Chromium 159+ directly (`/headless-shell/headless-shell`, NOT `/headless-shell/run.sh` which hardcodes `--no-sandbox` + `socat`), binding CDP strictly to `127.0.0.1:9222` (or `--remote-debugging-pipe`); raw `:9222` never leaves the pod/container network namespace.
   - A minimal KubeClaw-owned in-sandbox **CDP Broker** (`:9443`) authenticates only the owning OpenClaw session (per-session SPIFFE mTLS or short-lived bearer token), validates `Host`/`Origin` headers, blocks dangerous URL schemes (`file://`, `chrome://`, `devtools://`, `view-source:`, `javascript:`), blocks loopback/metadata/RFC 1918 IP literals (`127.0.0.0/8`, `169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fe80::/10`, `fc00::/7`), and enforces isolated ephemeral `BrowserContext` / `--user-data-dir` per session.
4. **Identical egress & ingress isolation**: Browser outbound traffic obeys the exact same compiled `spec.network` default-deny policy, explicitly denying cloud metadata (`169.254.169.254`), cluster CIDRs, Kubernetes API, Model Gateway, and credential provider ports; ingress is allowed solely from the owning OpenClaw session to `:9443`.

Evidence:
- `docs/roadmap/evidence/W0-P08-browser.md` (§1–§7: 8-case Docker seccomp matrix, `seccomp-chromium.json`, live CDP threat proofs in `test-cdp-threats.py`, `k8s-reference-browser-sandbox.yaml`, 10 required negative security tests).
- `docs/roadmap/evidence/W0-P05-gvisor.md` (§1, §3: executable proof of Chromium 159 + 124 internal sandbox working inside gVisor `20261102.0` `systrap` without `--no-sandbox`, live same-pod CDP `Page.navigate` + `Runtime.evaluate`).
- `docs/roadmap/evidence/W0-P10-production-egress.md` (§2, §4.3: running Browser Sandbox as an Agent Substrate Actor eliminates mandatory Cilium dependency for browser FQDN egress).

Alternatives rejected:
- Running Chromium inside the OpenClaw Agent sandbox (shares workspace/state filesystem and sockets with untrusted web renderer; bloats OpenClaw snapshots by 500 MB–1 GB and risks IPC corruption across suspend/resume).
- Retaining baseline `zenika/alpine-chrome:124` + `--no-sandbox` + `--remote-debugging-address=0.0.0.0` (outdated browser, disables renderer sandbox, exposes unauthenticated CDP cluster-wide).
- Granting `CAP_SYS_ADMIN` + `CAP_SYS_CHROOT` or `seccomp=unconfined` (unnecessary privilege escalation proven avoidable by `seccomp-chromium.json` and gVisor `20261102.0`).

Security impact:
Strongly positive. Achieves defense-in-depth (outer microVM or gVisor kernel + inner Chromium userns/seccomp renderer sandbox + zero workspace/credentials + authenticated filtering CDP Broker + default-deny egress) and directly resolves baseline security debt #4.

Maintenance impact:
Low-to-medium. Requires maintaining one small Go CDP Broker binary (`cmd/kubeclaw-cdp-broker` or internal binary in Waves 3–4) and pinning Chromium image digests; avoids custom Chromium forks.

Fallback:
If a future `runsc` regression breaks Chromium's nested `CLONE_NEWUSER` on a specific managed cluster, `--no-sandbox` may ONLY be permitted inside a dedicated, credential-less, workspace-less `gvisor` Browser Sandbox (never shared with OpenClaw, never on `runc`) with explicit preflight detection and audit logging; or disable `tools.browser` fail-closed.

Revisit trigger:
`runsc` or Chromium updates changing zygote `CLONE_NEWUSER`/`chroot` compatibility, or Agent Substrate adding native multi-container/ephemeral sidecar-actor patterns for browser pooling.

## ADR-013 Cross-backend portable policy intersection and fail-closed capability negotiation

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`W0-P03` (`sbx v0.54.0`), `W0-P10` (`Agent Substrate v1.0.1`), and `W0-P11` (executable prototype `hack/spikes/policy-parity/`) mapped the exact enforcement semantics of both backends and uncovered concrete divergences: `ateapi/v1` `EgressPolicy` is allow-only (rejecting `deny`, `**.domain`, IP/CIDR literals, HTTP method/path/query, and `wss://` under `https` MITM), while `sbx` disables UDP by default, widens bare hostnames to all TCP ports, uses `forward-bypass` (no inner `Host` check) on plain `https` rules without L7/secrets, and replaces placeholders rather than whole named headers.

Decision:
Freeze the **default portable policy intersection** for `kubeclaw.ai/v1alpha1` (`W1-P04`, `W1-P05`, `W2-P04`) and enforce **fail-closed capability negotiation (`ErrCapability`, CLI exit code `2`)** with zero silent downgrades:
1. **Portable intersection (guaranteed identical semantics on both `sbx` and Agent Substrate)**:
   - Mandatory default-deny egress (`spec.network.default: deny`; omitted defaults to `deny`; any other value fails closed).
   - Exact lowercase RFC 1123 DNS hostnames + explicit port (`protocol: https` defaults `443`, `http` defaults `80`; compiler ALWAYS emits `<host>:<port>` to `sbx` and `ports.numbers` to `ateapi`).
   - Leftmost single-label wildcards (`*.example.com`, matching exactly one subdomain label; excludes apex and nested subdomains).
   - Cleartext HTTP (`protocol: http`), HTTP-over-TLS (`protocol: https`), and opaque TLS passthrough (`protocol: tls`, explicit port required, no credentials—used for `wss://` or non-HTTP TLS).
   - Mediated HTTP header credential injection (`expose: mediated`, `inject.location: header`, explicit `header`, `prefix`, `env`, and `hosts` covered by `http`/`https` `spec.network.allow` rules).
2. **Hard `ErrCapability` rejections (zero silent downgrades or widening)**:
   - Rejected on `kubernetes` (`substrate`) and `portable` validation targets: multi-label `**.domain` wildcards, explicit `network.deny` rules, HTTP L7 `method`/`path`/`query` filters, IP/CIDR literals, and `websocket: true` on `http`/`https` MITM rules.
   - Rejected on **all** targets (`local`, `kubernetes`, `portable`): `network.default != deny`, `protocol: udp` or raw `tcp`, `inject.location: query|body`, credential `hosts` absent from `spec.network.allow` (refusing implicit egress widening), and mediated credentials on `protocol: tls`.
3. **Explicit semantic parity reconciliations for Waves 2–5**:
   - **Inner `Host` inspection parity on `sbx`**: Evaluate attaching `--method ANY --path '/**'` on `sbx` `https` rules (or documenting/gating `forward-bypass` shared-IP behavior) in Wave 3/5, balancing transparent `--noproxy '*'` compatibility against strict inner-`Host` parity with `atenet-egress`.
   - **Propagation wait in conformance/CLI**: Account for `atenet-egress` `10s` `DefaultPolicyCacheTTL` and `atunnel` `~5s` DNS cache when reporting policy convergence in status/tests.
   - **Escape hatches**: Backend-only extensions (such as local L7 HTTP path filters or explicit `deny`) may exist only under an explicit non-portable extension block and MUST fail closed if promoted to a backend that cannot enforce them.

Evidence:
- `docs/roadmap/evidence/W0-P11-policy-parity.md` (§2–§6: Go compiler prototype `hack/spikes/policy-parity/compiler.go`, 9/9 negative fail-closed `rc=2` cases, 14/14 live parity assertions across `sbx` and `kind-substrate`).
- `docs/roadmap/evidence/W0-P03-docker-policy.md` (§3–§4, §7) and `docs/roadmap/evidence/W0-P10-production-egress.md` (§3, §5).

Alternatives rejected:
- Silently ignoring `deny` or L7 `path` rules when compiling for Agent Substrate (catastrophic security downgrade).
- Silently widening `**.example.com` to `*` on Agent Substrate (catastrophic egress widening).
- Emitting bare hostnames to `sbx` (silently allows TCP/22, TCP/80, TCP/8443 on an `https` intent).

Security impact:
Strongly positive. Guarantees users never get weaker network or credential security in production than they tested locally, and blocks accidental port/host widening at compile and admission time.

Maintenance impact:
Low. Single deterministic Go compiler + capability registry (`W2-P04`) tested by shared conformance and negative security suites (Wave 5).

Fallback:
None; fail-closed capability negotiation is a core architectural invariant (`OVERVIEW.md`, `AGENTS.md`).

Revisit trigger:
Upstream capability additions in `sbx` (e.g., GA UDP egress, default inner-`Host` inspection without breaking transparent clients) or Agent Substrate (`ateapi/v1` adding `deny`, `**.domain`, or L7 HTTP rules).

## ADR-014 Ingress gateway and legacy baseline components disposition

Status: accepted
Date: 2026-11-21
Phase: W0-P12

Context:
`OVERVIEW.md` deferred to Wave 0 whether a separate ingress gateway is needed in the reference architecture and instructed that legacy Helm chart components (ClickStack, Blocky, Tailscale, QMD, SkillStacks, Obsidian PVC, S3 backup, diagnostics CronJob, Helm CLI, shell installers) be replaced or deleted unless Wave 0 independently justifies retention. `W0-P01` audited every baseline component and its security debt.

Decision:
Adopt the following explicit dispositions across the ingress gateway and every legacy baseline component:
1. **Separate Ingress Gateway (Envoy Gateway / K8s Gateway API)**: **OPTIONAL / NOT mandatory in core reference architecture**. Agent Substrate's `atenet-router` already terminates and routes authenticated HTTP/WebSocket traffic (`3ms` Envoy overhead, SPIFFE mTLS `ingress-allowed-spiffe-ids`) to Actors (`W0-P04`), and `kubeclaw` CLI / authenticated port-proxy serves operator workflows without exposing unauthenticated port-80 wildcard listeners or management UIs (`/litellm`, `/o11y`, `/filtering`, `/obsidian`). External HTTPS exposure (Control UI or chat webhooks) is an optional, explicitly enabled BYO Gateway API (`gateway.networking.k8s.io/v1`) integration requiring TLS, an explicit hostname, and OpenClaw Ed25519 device auth—never `dangerouslyDisableDeviceAuth: true`, never `allowedOrigins: ["*"]`, and never `bitnami/kubectl:latest` CRD-install Jobs.
2. **Telemetry — OpenTelemetry contract vs. ClickStack (`1.1.1`)**: **KEEP OpenTelemetry OTLP (`4317`/`4318`, `gen_ai.*` semantic conventions) as KubeClaw's telemetry contract (`W4-P09`); DELETE bundled ClickStack subchart and privileged root `otel-node` DaemonSet** (`hostPath` `/var/log/pods` + `/var/lib/docker/containers`, `insecure_skip_verify: true`, `tls.insecure: true`). KubeClaw components (Agentgateway, Agent Substrate, controller) emit OTLP to any operator-configured collector/backend (including external ClickStack/Grafana/Datadog).
3. **Blocky DNS Egress Filter (`spx01/blocky`)**: **DELETE** (bypassable DNS-only filter; replaced by ADR-005 and ADR-008).
4. **Tailscale (`expose` + root `ssh` sidecar)**: **DELETE from core default** (root `uid 0` sidecar conflicts with sandbox isolation; mandatory `TS_AUTHKEY` blocks default installs; remote private access belongs outside the agent sandbox as an external ingress/VPN layer).
5. **Memory QMD (`qmd-update` / `qmd-embed` CronJobs)**: **DELETE / DEFER from core default** (`qmd-embed` downloads a ~0.6 GB GGUF model at runtime—incompatible with default-deny egress—and runs with `readOnlyRootFilesystem: false` on a shared R/W Gateway PVC; re-evaluate post-v1 only with pre-baked verifiable model artifacts).
6. **SkillStacks (`charts/kubeclaw/skillstacks/**`, `kubeclaw skillstack`)**: **DELETE from core contract** (5 of 6 domains contain only `.gitkeep`; skills belong in user workspaces / OpenClaw config, not Helm `--reuse-values`).
7. **Obsidian Vault PVC**: **DELETE from core default** (personal integration coupled to legacy StatefulSet PVC and unauthenticated `/obsidian` route).
8. **S3 Backup & Pre-Delete Hook (`rclone` CronJob / Job)**: **REPLACE / REDESIGN** in `W4-P04` and `W7-P07` against the 4-tier persistence model (ADR-011), eliminating StatefulSet PVC naming coupling, root `fix-permissions` initContainers, and `secret.data` S3 keys.
9. **Diagnostics CronJob (`cronjob-diagnostics.yaml`)**: **DELETE** (root `fix-permissions` on shared PVC; replaced by `kubeclaw doctor` and CRD status conditions in `W1-P08`/`W3-P06`/`W6-P05`).
10. **Helm-first CLI, Chart (`values.yaml`, `StatefulSet`, `internal/helm/**`), & Shell Installers (`web-install.sh`, `install.sh`, `install-cli.sh`)**: **REPLACE / DELETE** in Waves 6–7, removing `--set` CLI secret leakage, `changeme` defaults, tokenized URL stdout printing, and unverified downloads; replace with intent-driven CLI + tiny verified signed CLI bootstrapper.
11. **Preserved scaffolding**: Keep Go module (`go.mod`), Cobra CLI scaffold, `internal/tui` primitives, Apache-2.0 community files, Go/ShellCheck/GoReleaser CI workflows, and manifest security-scanning patterns (`kubeconform`, `kube-linter`, `trivy`, `checkov`) adapted to generated manifests and signed releases.

Evidence:
- `docs/roadmap/evidence/W0-P01-current-state.md` (§2–§5: full baseline inventory, 11 observed security-debt items, preserved CI/scaffolding assets).
- `docs/roadmap/evidence/W0-P04-substrate-openclaw.md` (§4, §6: `atenet-router` Envoy ingress + native `otel-system` proof).
- `docs/roadmap/evidence/W0-P09-model-gateway.md` (§3.2: Agentgateway native OTLP trace + `gen_ai.*` metrics emission verified).

Alternatives rejected:
- Bundling Envoy Gateway + ClickStack + Tailscale + Blocky + QMD + Obsidian into the new production stack by default (violates solo-maintainer low-burden goal, reintroduces root DaemonSets/sidecars, breaks default-deny egress, and leaks implementation surfaces).
- Exposing an unauthenticated shared HTTP gateway listener by default (reintroduces baseline security debt #4 and #10).

Security impact:
Strongly positive. Removes every root `fix-permissions` initContainer, root Tailscale SSH sidecar, privileged `hostPath` `otel-node` DaemonSet, `bitnami/kubectl:latest` CRD Job, runtime unpinned model download, unauthenticated management HTTPRoutes, and Helm `--set` secret leakage.

Maintenance impact:
Strongly positive. Eliminates 3 bundled Helm subcharts (`litellm`, `clickstack`, `envoy-gateway`), 1,040-line `web-install.sh`, and 6 bespoke CronJobs/integrations from solo-maintainer maintenance.

Fallback:
Operators who specifically need external HTTPS ingress or ClickStack observability can attach standard BYO K8s Gateway API (`gateway.networking.k8s.io/v1`, e.g. Envoy Gateway `v1.10.0` digest-pinned in `COMPATIBILITY.md`) in front of `atenet-router` and point KubeClaw's OTLP exporter at an external ClickStack deployment.

Revisit trigger:
Wave 4/6 user workflows proving external webhook ingress (e.g., Slack/Telegram webhooks waking suspended Actors) requires an opinionated optional TLS Gateway API module, or Wave 9 user demand justifying an opt-in pre-baked QMD memory package.

## ADR-015 Local browser placement, broker authentication and DNS-rebinding posture (amends ADR-012 local topology)

Status: accepted
Date: 2026-11-27
Phase: W3-P07 (live gate findings B3, B4, F-DNS)

Context:
W3-P07 live gate on sbx v0.54 found: (B3) OpenClaw 2026.6.10's `browser` config is strict (`cdpUrl`, `profiles.<name>.cdpUrl` only), so OpenClaw cannot send an `Authorization` header to the broker; (B4) the OpenClaw microVM has no `dockerd` and no `/opt/kubeclaw` mount, so ADR-012's local placement (Chromium container inside the microVM) cannot run; (F-DNS) the sbx proxy connects allowed names that resolve to host loopback.

Decision (user, 2026-11-27):
1. Broker authentication: capability URL. The rendered `cdpUrl` carries a per-workload capability (sbx placeholder) in its path; the broker validates it in constant time. If sbx does not substitute placeholders in URLs, the broker validates the placeholder value itself, keyed per workload. No header-based auth is required from OpenClaw. The capability is never logged and is redacted by doctor.
2. Local browser placement: Chromium and the CDP broker run in a second, dedicated sbx sandbox per workload (no credentials, no workspace, own default-deny policy). OpenClaw reaches it only through the single broker allow rule. ADR-012 hardening (no `--no-sandbox`, pinned image, CDP on pipe/loopback only, scheme and IP-literal blocking) still applies inside that sandbox.
3. DNS rebinding: at policy apply and in doctor, resolve every allowed name on the host and refuse any that resolve to loopback, link-local, private, or host-gateway ranges. Report "DNS rebinding after apply is not enforced by the local runtime" in capability output and COMPATIBILITY.md; track upstream with sbx.

Security impact: preserves session authentication and browser isolation; the capability URL is a bearer secret in a URL (mitigated by per-workload scope, rotation on broker restart, redaction). Rebinding after apply remains a documented local gap.

Implementation contract (orchestrator, 2026-11-27): `internal/backend/docker/tools` exposes `(*Manager).BrowserCDPURL(ref) (string, error)` returning `http://host.docker.internal:<port>/s/<capability>/`; the launcher renders `browser.cdpUrl` from `Config.BrowserCDPURLFunc`. The network broker rule is unchanged (`localhost:<port>`).

## ADR-016 Production C-03 env credentials, browser topology and kind environment (amends ADR-011, ADR-012)

Status: accepted
Date: 2026-11-27
Phase: W4-P10 (live gate findings F7, F8, B3, E1, E2)

Context:
ateapi v1.0.1 has no `SNAPSHOT_FIDELITY_NONE` (server rejects it), no `runAsUser` in ActorTemplate `SecurityContext`, and no Memory `emptyDir` volumes. kind-substrate had `dns_lookup_family: ALL` on `atenet-egress` and lost `proxy_arp` after node restart.

Decision (user, 2026-11-27):
1. C-03 in production: `expose: env` credentials are a capability error on the Kubernetes target (production always snapshots). Only mediated or file credentials are allowed. Local behaviour is unchanged.
2. Production browser: use ADR-012's alternative topology. Standalone gVisor pod (`runtimeClassName: gvisor`, preflight-checked), `runAsUser`/`runAsGroup` 1000, Memory `emptyDir` for `/dev/shm` and the FIFO directory, egress routed via `atenet-egress` plus CNI NetworkPolicy default deny. The Actor topology is a follow-up once upstream supports these fields.
3. Environment: the W4-P10 gate may set `atenet-egress` `dns_lookup_family: V4_ONLY` and node `net.ipv4.conf.all.proxy_arp=1` on kind-substrate, recorded in evidence. The bootstrap module (W4-P01) should own both.
4. Config and auth-ID delivery (user, 2026-11-27): ateapi v1.0.1 Actors have no Secret/ConfigMap volumes and env is snapshotted. The OpenClaw Actor fetches `openclaw.json` and its auth ID into memory (tmpfs) at start and after every resume/restore from a KubeClaw delivery endpoint, routed via `atenet-egress` and authenticated by the actor's SPIFFE identity (system_info). Never on durable disk, never in snapshots. Source of truth is the credential backend's per-workload delivery Secret (W4-P07 Revision 8).
5. kind-substrate object store (user, 2026-11-27): the W4-P10 gate TLS-terminates rustfs with a cluster-issued certificate; storage stays HTTPS-only and trusts that CA. Recorded in evidence.

## ADR-017 Waves 3-4 scope reduction

Status: accepted
Date: 2026-11-27
Phase: W3-P07, W4-P10 (orchestrator, user decision)

Context: review and live-gate loops were growing faster than progress.

Decision (user, 2026-11-27):
1. Config delivery deferred. ADR-016 item 4 (SPIFFE-authenticated config fetch endpoint plus in-image agent) moves to a later wave. In Waves 3-4 production renders openclaw.json to the state mount with no secrets: the gateway token and model gateway key stay mediated references. Known gap: when the production browser is enabled, its capability URL is in openclaw.json on the snapshotted state mount (per-workload scope, rotated on broker restart). Recorded in COMPATIBILITY.md by W4-P10.
2. Live gates are smoke gates. W3-P07 and W4-P10 each pass on one path: start the workload, default deny holds, one allow rule works, one mediated credential works without the workload seeing the real value, restart with persistence, delete cleans up. W4-P10 also runs the workload under gVisor and updates COMPATIBILITY.md. Attack matrices, DNS-rebinding, snapshot scanning, browser attacks and telemetry stay as unit or opt-in live tests; their results are recorded but do not gate completion.
3. Reviews are blocking-only. One independent review per phase revision. Only blocking findings trigger a revision; non-blocking findings go to `docs/roadmap/evidence/W3-W4-backlog.md`.

Unchanged: the production browser (W4-P05) stays in scope; security semantics are not weakened (fail closed, capability errors for anything unsupported).

## ADR-018 MVP is local only

Status: accepted
Date: 2026-11-27 (user)

Decision: the first milestone ("hello world") is the local backend only. OpenClaw runs in an sbx sandbox, the gateway is healthy with token auth, default deny holds, one allowed model call goes through a mediated credential, and restart and delete work (the W3-P07 smoke gate, ADR-017). All W4 production work pauses until the MVP passes. The production browser (W4-P05) is deferred past the MVP. W4 phases currently in `review` stay in `review`; their work is kept but not reviewed until W4 resumes.

## ADR-019 Production browser out of the W4-P10 gate

Status: accepted
Date: 2026-11-27 (user)

Decision: W4-P05 (production browser) stays at `review` and is excluded from the W4-P10 smoke gate and from the W4 review pass. ADR-017's smoke list does not include the browser. W4-P10 runs with the browser disabled; COMPATIBILITY.md records the production browser as not yet gated.

## ADR-020 Per-boot random Gateway and model gateway tokens on Kubernetes (Waves 3-4)

Status: accepted
Date: 2026-11-27 (user)

Context: with ADR-016.4 delivery deferred (ADR-017.1) and C-04 forbidding tokens in snapshotted ActorTemplate env, nothing supplies `OPENCLAW_GATEWAY_TOKEN` or `KUBECLAW_MODEL_GATEWAY_TOKEN` to the OpenClaw Actor, and the Gateway refuses to start.

Decision: the Actor entrypoint generates both tokens at boot (32 random bytes, hex) in the process only: never in template env, on disk or known to KubeClaw. The Gateway starts and answers health under gVisor; no client can authenticate and model calls are refused by the model gateway's client auth (fail closed). Known gaps, recorded in COMPATIBILITY.md: operators cannot connect to a production Gateway, and model calls do not work, until token delivery lands (backlog N1). MEMORY snapshots capture the per-boot tokens in process memory.

## ADR-021 Wave 5 policy scope decisions

Status: accepted
Date: 2026-11-28 (user)

Decision:
1. W5-P01 is a full move: policy normalization, validation, capability negotiation, model and credential policy move into `internal/policy/**`; the old packages (`internal/compiler`, `internal/capability`, `internal/model`, `internal/credentials`, policy parts of `internal/intent`) are deleted or reduced to callers. Backend compilers consume only the normalized policy. No semantic change.
2. `kubeclaw deny <host>` removes the matching allow from intent. Default deny is the only portable deny. Explicit deny rules stay a local-only extension and fail with ErrCapability (exit 2) on kubernetes/portable (ADR-013).
3. Model gateway-required fails closed on every backend. Local has no Model Gateway, so a local direct provider call requires the explicit unsafe direct-egress escape hatch, which is audited. No backend exemption.
4. W5-P05 delivers the audit schema and redaction plus emit hooks in the P01-P04 packages; backend, controller and CLI wiring goes to the W5 backlog.

## ADR-022 OpenClaw Enterprise (OCE) Control-Plane Fusion and Ownership Boundary (amends ADR-001)

Status: accepted
Date: 2026-11-29
Phase: W10-P06

Context:
Waves 0-9 proved KubeClaw's backend-neutral runtime policy (`internal/policy`), local Docker Sandbox (`sbx v0.54.0`) execution, production Agent Substrate (`v1.0.1`) + gVisor (`20261102.0`) + Agentgateway (`v1.7.0`) execution, 4-tier persistence, and fail-closed capability negotiation. OpenClaw Enterprise (`openclaw/openclaw-enterprise`, pinned at `139c81c2b30a4f5aa157afec986947cc7e58ec85`, MIT License) provides canonical enterprise control-plane semantics (`IAMDriver`, `Namespace`, `Agent`, immutable `AgentRevision`, `SecretDriver`, `InstalledDriver`, `ComputeDriver`, `SandboxDriver`). Running a standalone KubeClaw Kubernetes lifecycle controller alongside OCE would create a dual control plane and double reconciliation of desired state.

Decision:
1. **Universal Control Plane**: Adopt OpenClaw Enterprise (`139c81c2b30a4f5aa157afec986947cc7e58ec85`) as the sole, universal control plane for KubeClaw across both local and production environments. There is no user-facing OCE-versus-vanilla OpenClaw mode.
2. **Single-Owner Boundary**:
   - **OCE owns**: Identity (`IAMDriver`), authorization, `Namespace`, `Agent`, immutable `AgentRevision`, control-plane audit, `SecretDriver` storage/scoping, and installation-level driver selection (`InstalledDriver`).
   - **KubeClaw owns**: Backend-neutral runtime policy compilation (`internal/policy`), fail-closed capability negotiation (`ErrCapability`), default-deny egress (`NetworkPolicyBackend`), runtime credential mediation (`CredentialBackend`), model governance (`ModelGatewayBackend` / Agentgateway `v1.7.0`), 4-tier persistence (`StorageBackend`), isolated browser sandboxes, and the local (`sbx`) and production (Agent Substrate + gVisor) execution adapters.
   - **No Dual Reconciliation**: `kubeclaw.ai/v1alpha1` `OpenClaw` is retained as KubeClaw's portable runtime-policy and CLI intent schema (`openclaw.yaml`), admitted into OCE revisions. The standalone `kubeclaw-controller` K8s lifecycle reconciliation loop (`cmd/controller`) is deprecated and scheduled for removal in Wave 14 once OCE's `ComputeDriver` / worker drives revision lifecycle directly.
3. **Preserved Security & Parity Invariants**: All Waves 0-9 security invariants (ADR-004 through ADR-021) remain mandatory—including fail-closed `ErrCapability`, default-deny egress, zero raw `expose: env` credentials in production (`ADR-016.1`), zero secrets in snapshots (`ADR-011`), and non-spoofable OCE identity propagation into runtime policy.

Evidence:
- `docs/roadmap/evidence/W10-P01-handoff.md` (implemented branch inventory)
- `docs/roadmap/evidence/W10-P02-handoff.md` (pinned OCE `139c81c2b30a4f5aa157afec986947cc7e58ec85`, MIT license, source-verified driver contracts)
- `docs/roadmap/evidence/W10-P03-handoff.md` (18-row capability & ownership map)
- `docs/roadmap/evidence/W10-P04-handoff.md` (7-item CRD/API/reconciliation collision dispositions)
- `docs/roadmap/evidence/W10-P05-handoff.md` (universal OCE product contract)
- `docs/roadmap/evidence/W10-P06-handoff.md` (architecture gate review)

Alternatives rejected:
- Maintaining an OCE-versus-vanilla product fork (doubles control-plane maintenance and fractures UX).
- Keeping `kubeclaw-controller` reconciling `OpenClaw` CRs in parallel with OCE `ComputeDriver` (causes dual desired-state reconciliation and split-brain lifecycle).
- Reimplementing IAM, RBAC, namespaces, or revision history inside KubeClaw (duplicates OCE).

Security impact:
Positive. Eliminates split-brain desired state, replaces ADR-020 per-boot random tokens with OCE-authorized runtime credential delivery over a non-spoofable trust path (Waves 11-12), and preserves every fail-closed runtime boundary.

Maintenance impact:
Positive. Shrinks KubeClaw's control-plane surface to a narrow, testable OCE-to-KubeClaw execution bridge while reusing OCE's enterprise control plane.

Fallback:
If an OCE driver contract (`ComputeDriver` / `SandboxDriver`) lacks a required hook at `139c81c2b30a`, prefer an upstreamable minimal patch over a permanent fork.

Revisit trigger:
Any Wave 11-12 implementation finding where OCE's `ComputeDriver` or `SandboxDriver` contract cannot carry KubeClaw's fail-closed policy or non-spoofable identity without an upstream contract extension.

## ADR-023 OCE Production Integration Seam: Custom `ComputeDriver` (`kubeclaw-agent-substrate`) Without Redundant `SandboxDriver`

Status: accepted
Date: 2026-11-29
Phase: W12-P01

Context:
OCE (`139c81c2b30a4f5aa157afec986947cc7e58ec85`) provides `ComputeDriver` (namespace infrastructure + revision lifecycle) and optional `SandboxDriver` (secondary harness containment, e.g., OpenShell). KubeClaw's production backend (ADR-006, ADR-008, ADR-009, ADR-010, ADR-011) already runs OpenClaw Actors inside Agent Substrate `v1.0.1` + gVisor `20261102.0` (`runsc`) with `atunnel`/`atenet-egress` + CNI `NetworkPolicy` + `k8s-credential-provider` + Agentgateway `v1.7.0`.

Decision:
Select a **single custom OCE `ComputeDriver` (`kubeclaw-agent-substrate`)** as the production integration seam, driving KubeClaw's `internal/oce` + `internal/backend/kubernetes/production` stack directly. Do **not** stack OCE's bundled Kubernetes `ComputeDriver` or a redundant `SandboxDriver` (e.g., OpenShell) on top of Agent Substrate. Any unsupported driver combination (such as pairing `kubeclaw-agent-substrate` with an incompatible external `SandboxDriver`) MUST fail closed at installation admission.

Evidence:
- `docs/roadmap/evidence/W10-P02-handoff.md` (`ComputeDriver` required methods in `packages/occ/src/driver-contract.ts`, `InstalledDriver` registration).
- `docs/roadmap/evidence/W12-P01-handoff.md`.

Alternatives rejected:
- OCE bundled Kubernetes `ComputeDriver` + KubeClaw as a `SandboxDriver` (forces OCE's raw Pod/Service topology, conflicts with Agent Substrate `Actor`/`WorkerPool` lifecycle and `atenet-router`).
- Stacking OpenShell `SandboxDriver` alongside Agent Substrate (redundant containment boundary, dual lifecycle ownership, unnecessary dependency violating `OCE-FUSION.md` rule #9).

Security impact:
Positive. Preserves single-owner confinement (gVisor Sentry + `atunnel`/`atenet-egress` + CNI `NetworkPolicy`) with zero silent fallback to `runc`.

Maintenance impact:
Low. Zero OCE fork required; implements OCE's stable `ComputeDriver` contract.

Fallback:
If a future OCE revision requires a `SandboxDriver` view for policy inspection, expose a thin read-only `SandboxDriver` facade from the same `InstalledDriver` registration without introducing a second runtime.

Revisit trigger:
Upstream OCE changing `ComputeDriver` required methods or requiring `SandboxDriver` for a mandatory control-plane feature.
