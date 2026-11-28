# Compatibility matrix

Status: `proven-spike` (Wave 0 executable spikes complete; no combination becomes `supported` until its Wave 2–8 conformance suite passes).

Baseline repository commit: `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (`v2026.6.10`)
Wave 0 branch checkpoint: `b1848cc87cec59ec4c47054597a95bb93f455e79` (`platform-runtime-overhaul`)
Last verified: `2026-11-28` (W4-P10 smoke gate PASSED on `kind-substrate`; W5-P07 policy parity gate PASSED on local `sbx` and `kind-substrate`; see `evidence/W5-P07-policy-parity.md`)

## Core & candidate component matrix

| Component | Role | Decision / Candidate | Exact tested version | Exact image / chart / binary digest or commit | Evidence | Status |
|---|---|---|---|---|---|---|
| **OpenClaw** | Primary agent workload | **Adopted (required)** | `2026.6.10` (Node `v24.16.0`, `git 2.39.5`, WS `protocol: 4`) | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | `W0-P02`, `W0-P04`, `W0-P05`, `W0-P07`, `W0-P10`, `W0-P11` | `proven-spike` |
| **Docker Sandboxes (`sbx` + `sandboxd`)** | Local runtime, egress proxy & credential mediation | **Adopted (local default, ADR-005)** | `v0.54.0` | Commit `4bec4a5ce093466e54b034146965b143d065dc09` | `W0-P02`, `W0-P03`, `W0-P07`, `W0-P08`, `W0-P11` | `proven-spike` |
| **Docker Sandboxes `shell` kit** | Local base sandbox kit (Schema `v3`) | **Adopted (initial Wave 3 base, ADR-005)** | Schema `v3` (`sbx/shell`) | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` | `W0-P02`, `W0-P03`, `W0-P07`, `W0-P11` | `proven-spike` |
| **Agent Substrate (control plane & CLI)** | Production runtime & actor lifecycle | **Adopted (prod default, ADR-006)** | `v1.0.1` (`ate-setup`, `kubectl-ate`, `ate-api-server`, `ate-idp-server`, `atelet`, `atenet-router`, `podcertificate-controller`) | Tag commit `20778a6dbb01f13024642851bb592bf67c9fec05` (`ghcr.io/agent-substrate/substrate/<component>:v1.0.1`). Observed live digests (W4-P10): `ateapi@sha256:5d9f6da2e1446766a48908764891cc3c66cc6ff657279415c0d3839d5e9476ee`, `ate-idp-server@sha256:5d9302255998a3f376cbea8d8860488d20b6c030417c0c3ea7fba53a67f2c9f7`, `atelet@sha256:f6707957b470d8a8529e65a4ec3eb1ad5182a607b313b6b1628c7fe6c0e5a9e6` | `W0-P04`, `W0-P07`, `W0-P10`, `W0-P11`, `W4-P10` | `proven-spike` |
| **Agent Substrate `ateworker-gvisor`** | Production gVisor worker pod | **Adopted (prod default, ADR-006)** | `v1.0.1` | `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a` | `W0-P04`, `W0-P07`, `W0-P10`, `W0-P11` | `proven-spike` |
| **Agent Substrate `atecontroller`** | `WorkerPool` Kubernetes controller | **Adopted (prod default, ADR-006)** | `v1.0.1` | `ghcr.io/agent-substrate/substrate/atecontroller:v1.0.1@sha256:b63519a821f4c702a689caf5b1ff549a8d6134ac3da94def30c71f914a70d614` | `W0-P04`, `W0-P10` | `proven-spike` |
| **Agent Substrate `atenet-egress` (`envoy` + `ext-proc`)** | Production L4/L7 default-deny egress & MITM PEP | **Adopted (prod default, ADR-008)** | `v1.0.1` | Envoy: `ghcr.io/agent-substrate/substrate/envoy-dataplane:v1.0.1@sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191`<br>`ext-proc`: `ghcr.io/agent-substrate/substrate/atenet:v1.0.1@sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7` | `W0-P10`, `W0-P11` | `proven-spike` |
| **Agent Substrate `k8s-credential-provider`** | Production credential mediation (`k8s.io` provider) | **Adopted (prod default, ADR-009)** | `v1.0.1` | `ghcr.io/agent-substrate/substrate/kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5` | `W0-P10`, `W0-P11` | `proven-spike` |
| **gVisor (`runsc`)** | Production kernel sandbox (`systrap`, `4.19.0-gvisor`) | **Adopted (prod default, ADR-006 / ADR-012)** | `release-20261102.0` (`spec: 1.2.1`, `platform=systrap`) | Substrate bundle (`aarch64`, `gvisor.tar.zstd`): `sha256:f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a`<br>Standalone tarball (`aarch64`, `gvisor.tar.bz2`): `sha256:909c95f245a46000d3bb0d5285f07dde23597056e7c3a4aab758b218e95bdab0` (`sha512:574b5775b4417618f63c8506e6bb237e370df85722832a5d0c3831382155e55e59d4cfa993a1e9bbe1b1cf04346ffd48b20aaa879c6ed9a52c680f762fd19980`) | `W0-P04`, `W0-P05`, `W0-P07` | `proven-spike` |
| **CNI `NetworkPolicy` enforcement** | Defense-in-depth pod egress/ingress boundary | **Adopted (mandatory alongside Substrate, ADR-008)** | `kindnetd` `v20260820-69b56db7` (`nftables-sync`) | `docker.io/kindest/kindnetd:v20260820-69b56db7` (production clusters: GKE Dataplane V2, Cilium, or Calico with verified enforcement) | `W0-P10` | `proven-spike` |
| **Cilium (`CiliumNetworkPolicy` `toFQDNs`)** | Conditional FQDN egress for non-Substrate pods | **Optional (ADR-008)** | Not yet required when Browser runs inside Substrate | TBD if non-Substrate FQDN topology is introduced | `W0-P10` | `optional-untested` |
| **Agentgateway** | Model gateway (local + production) | **Adopted (default, ADR-010)** | `v1.7.0` (Apache-2.0, Rust) | Data plane: `cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`<br>Controller: `cr.agentgateway.dev/controller:v1.7.0@sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8`<br>Charts: `agentgateway-standalone:v1.7.0@sha256:f8e74f989c6705e3e1aaaaabacf554d594e2a24867eb4097b216e019a88c14a6`, `agentgateway:v1.7.0@sha256:40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15`, `agentgateway-crds:v1.7.0@sha256:946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064` | `W0-P09` | `proven-spike` |
| **Agent Router** *(formerly Envoy AI Gateway)* | Model gateway fallback | **Fallback (ADR-010)** | `v1.3.0` + Envoy Gateway `v1.10.0` + Envoy `distroless-v1.40.2` (Apache-2.0) | Controller: `docker.io/envoyproxy/ai-gateway-controller:v1.3.0@sha256:10849676ab2b9015d456a30ec4c56e3b974f601116714adf63a5a45fe80564a0`<br>ExtProc: `docker.io/envoyproxy/ai-gateway-extproc:v1.3.0@sha256:6df5c4eb99ede8a6e6f774bb2af543bf18dd7f557c222c1c0001f2d3cf30d8fe`<br>EG: `docker.io/envoyproxy/gateway:v1.10.0@sha256:c2243d43518bed91d3ed8c2db849a4b7a14ac9b96eb019f2ab104bb1ca8572b1`<br>Envoy: `docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`<br>Charts: `ai-gateway-helm:v1.3.0@sha256:a78d01521215b0a3fe9fe2ab3eaa35991e6b571fe00969765a0abce3ca3b9dde`, `ai-gateway-crds-helm:v1.3.0@sha256:03a81d91fc93a2b47b03779f71b7e2b2180dccfdf6561d2fbccafc598125aa80` | `W0-P09` | `fallback-proven` |
| **Browser Runtime (Chromium headless-shell)** | Isolated brokered browser workload (no `--no-sandbox`) | **Adopted (ADR-012)** | `Chromium 159.0.8154.13` (`chromedp/headless-shell`, invoked directly as `1000:1000`) | `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` + `hack/spikes/browser/seccomp-chromium.json` (local) / gVisor `20261102.0` (prod) | `W0-P05`, `W0-P08` | `proven-spike` |
| **OpenTelemetry (OTLP + `gen_ai.*`)** | Telemetry contract | **Adopted (contract, ADR-014)** | OTLP/HTTP (`4318`) + OTLP/gRPC (`4317`), `gen_ai.*` metrics/traces | Verified end-to-end emission from Agentgateway `v1.7.0` (`POST /v1/traces`, `agentgateway_gen_ai_client_token_usage_*`) and Agent Substrate `otel-system`; collector image pin in `W4-P09` | `W0-P04`, `W0-P09` | `proven-spike` |
| **Ingress Gateway (Envoy Gateway)** | Optional external HTTPS ingress | **Optional / external BYO (ADR-014)** | `v1.10.0` (baseline chart used `v1.3.0`) | `docker.io/envoyproxy/gateway:v1.10.0@sha256:c2243d43518bed91d3ed8c2db849a4b7a14ac9b96eb019f2ab104bb1ca8572b1`; charts `gateway-helm:v1.10.0@sha256:dcb82a14c04b426615a71d97222c7edf9f5ff58b800d241e71ac5784ae6dc7b7`, `gateway-crds-helm:v1.10.0@sha256:475c39aad3a05e3974a29fb80cfefe882b743e45e2ec0f751790ff0cb83bfa5d` | `W0-P01`, `W0-P09` | `optional-untested` |
| **`kagent`** | Agent orchestration layer | **REJECTED (ADR-007)** | `v1.0.1` (`a2a-go/v2 v2.7.0`) | Commit `558e3d761d8ed2b0d23bfef1867a9d1915210121`<br>Charts: `oci://ghcr.io/kagent-dev/kagent/helm/kagent:1.0.1@sha256:1c491dde742b91acd8056786177279d3ba8d61fc2c314f6dce66d00ea4bfe9c1`, `kagent-crds:1.0.1@sha256:6fda1c3d10ebc67b7e38dc8361700aebbe5ee73fcc205c5fd2cc2de9e1b85eeb` | `W0-P06` | `rejected` |
| **Bare Envoy Gateway** *(as Model Gateway)* | Model governance without `ext_proc` | **REJECTED (ADR-010)** | `v1.10.0` / Envoy `distroless-v1.40.2` | `docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded` | `W0-P09` | `rejected` |
| **Bifrost** | Model gateway candidate | **REJECTED (ADR-010)** | `v2.6.0` | `maximhq/bifrost@sha256:5968d007ba4f74ee01bc4ceb071decb9927a0b7bb43dbb9072208f75e2d522e3` | `W0-P09` | `rejected` |
| **LiteLLM Proxy** | Baseline model gateway | **REJECTED / REPLACED (ADR-010)** | Baseline `1.81.13` / `main-v1.61.0`; tested `v1.110.2` | `ghcr.io/berriai/litellm:v1.110.2@sha256:ef798594ca3db8d81bad2e1439f536f49b71fe095ee9f20416f5e149b4e22035`; chart `litellm-helm:1.110.2@sha256:e6a3cf521e6bf82df3ff65c9f1ce1899dab161c18ae5dc9094fa9f8907b2d6b9` | `W0-P01`, `W0-P09` | `rejected` |
| **Baseline Chromium (`alpine-chrome:124`)** | Baseline browser (`--no-sandbox`) | **REJECTED / REPLACED (ADR-012)** | `124.0.6367.78` (Alpine) | `zenika/alpine-chrome:124@sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6` | `W0-P01`, `W0-P05`, `W0-P08` | `rejected` |
| **Blocky DNS filter** | Baseline DNS egress filter | **REJECTED / DELETED (ADR-008, ADR-014)** | Baseline `spx01/blocky` (`charts/kubeclaw` `v2026.6.10`) | Baseline commit `3a6e417106b83ae4861f093bfdab6f9acd1203b7` | `W0-P01`, `W0-P10` | `rejected` |
| **ClickStack, Tailscale SSH sidecar, QMD CronJobs, SkillStacks, Obsidian PVC** | Legacy Helm chart add-ons | **REJECTED / DELETED from core (ADR-014)** | `clickstack:1.1.1` and chart `v2026.6.10` templates | Baseline commit `3a6e417106b83ae4861f093bfdab6f9acd1203b7` | `W0-P01` | `rejected` |

## API versions used by generated & consumed resources

| API group / version | Kinds / Services | Owner / Scope | Status |
|---|---|---|---|
| `kubeclaw.ai/v1alpha1` | `OpenClaw` (public stable user contract; prototype `EgressPolicyIntent` in `W0-P11`) | KubeClaw public API (frozen in Wave 1) | `proven-spike` |
| `ate.dev/v1` | `WorkerPool` (Namespaced), `SandboxConfig` (Cluster), `CSIDriverConfig` (Cluster, preview-gated) | Agent Substrate `v1.0.1` K8s CRDs (internal backend) | `proven-spike` |
| `substrate.ateapi.v1` (`ateapi/v1`) | `Control` gRPC (`Atespace`, `ActorTemplate`, `Actor`, `Worker`, `Tag`, `EgressPolicy`) | Agent Substrate `v1.0.1` control plane (internal backend) | `proven-spike` |
| `install.ate.dev/v1alpha1` | `ate-setup` installation config | Agent Substrate `v1.0.1` bootstrap (internal) | `proven-spike` |
| `certificates.k8s.io/v1beta1` | `PodCertificateRequest`, `ClusterTrustBundle` (+ `ClusterTrustBundleProjection` feature gate) | Required Kubernetes cluster prerequisite for Agent Substrate | `proven-spike` |
| `networking.k8s.io/v1` | `NetworkPolicy` | Mandatory defense-in-depth CNI boundary (`WorkerPool`, `atenet-egress`, Model Gateway, Browser) | `proven-spike` |
| `node.k8s.io/v1` | `RuntimeClass` (`gvisor` -> `handler: runsc`) | Required for any standalone non-Substrate gVisor pods / ADR-006 fallback | `proven-spike` |
| `gateway.networking.k8s.io/v1` | `Gateway`, `HTTPRoute` | Optional external BYO HTTPS ingress only (not core default) | `optional-untested` |
| `api.kagent.dev/v1alpha3` & `lf.a2a.v1` | `Harness`, `AgentTemplate`, `Agent`, `A2AService` | `kagent v1.0.1` (evaluated in `W0-P06`) | `rejected` |

## Tested operating systems, clusters, and toolchains

| Environment | Exact tested version / image digest | Kernel / Runtime | Purpose & Result | Status |
|---|---|---|---|---|
| **macOS Apple Silicon (host)** | `darwin/arm64`, `kern.hv_support=1`, Docker Desktop `4.100.0`, Docker Engine `29.9.3`, `runc v1.5.3` | Host `darwin/arm64`; Linux VM kernel `7.0.14-linuxkit` (`linux/aarch64`) | Local `sbx v0.54.0` microVMs (`Linux 7.0.14 aarch64`, `containerd-shim-nerdbox-v1`), browser seccomp matrix, model gateway bake-off | `proven-spike` |
| **`kind` + Agent Substrate (`kind-substrate`)** | `kind v0.33.0` (cluster creation; CLI not installed on the W4-P10 host), `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` (Kubernetes `v1.37.0`, `go1.26.6`), `kindnetd:v20260820-69b56db7` | Debian 13 (trixie) `linux/arm64`, `containerd v2.3.4`, `certificates.k8s.io/v1beta1` + `PodCertificateRequest` + `ClusterTrustBundle` enabled (v1beta1 CTB deprecated in 1.37), gVisor SandboxConfig `gvisor-default` v7 `release-20261102.0`, Actor kernel `4.19.0-gvisor` | `W0-P04`, `W0-P07`, `W0-P10`, `W0-P11`. `W4-P10` (2026-11-28, smoke gate PASSED): real OpenClaw `2026.6.10` Actor started by the composed production stack under gVisor (`release-20261102.0`), Gateway health, sync suspend/resume, delete; default deny + one allow rule; mediated credential via `k8s-credential-provider` without the workload seeing the value. Environment: `atenet-egress` `dns_lookup_family: V4_ONLY` and node `proxy_arp=1` applied by the bootstrap module (ADR-016.3). Known gaps: no Gateway token or model key delivery (ADR-020: per-boot random tokens, so no client can authenticate and model calls are refused); config in snapshotted env/state mount (ADR-017.1); production browser not gated (ADR-019); storage live client untested (needs HTTPS object store, ADR-016.5); DNS rebinding after apply not enforced locally (ADR-015.3)| `proven-smoke` |
| **`kind` + standalone gVisor (`w0-p05-gvisor`)** | `kind v0.33.0`, `kindest/node:v1.35.0@sha256:cf1d8a817f85226f8b256fca15fb0eebcb82ebc8598f496b9f9290f6cffb4688` | Debian 12 (bookworm) `linux/arm64`, `7.0.14-linuxkit`, `containerd://2.2.0`, `runsc release-20261102.0` (`systrap`) | `W0-P05` OpenClaw + Chromium 159/124 internal sandbox without `--no-sandbox` under `RuntimeClass: gvisor` | `proven-spike` |
| **Docker Desktop Kubernetes (`docker-desktop`)** | Kubernetes `v1.34.3` (`desktop-control-plane`) | Missing `PodCertificateRequest`, `ClusterTrustBundle`, and `runsc` | Tested as negative preflight case in `W0-P04`/`W0-P05`; MUST fail closed | `rejected` |
| **GKE Standard / Autopilot (GKE Sandbox)** | Target production reference cluster (requires `certificates.k8s.io/v1beta1` + GKE Sandbox `gvisor` + Dataplane V2) | Container-Optimized OS + `containerd` | Planned reference production validation in Wave 4 (`W4-P10`) & Wave 8 | `pending` |
| **Linux CI host (headless `sbx`)** | 64-bit Linux (Ubuntu 24.04+ with `/dev/kvm` nested virtualization) | KVM | Required for headless `sbx` local-backend CI (standard GitHub-hosted Ubuntu VMs lack `/dev/kvm`) | `pending` |
| **Build & verification toolchain** | Go `1.26.1`, `k8s.io/{api,apimachinery,client-go} v0.35.3`, `zstd v1.5.7`, `Python 3.11.7` | `darwin/arm64` | `go test -count=1 ./...`, `shellcheck -x`, `ATESPRSE+zstd` snapshot scanner | `proven-spike` |
| **W4-P10 gate toolchain** | Go `1.27.3` (host), `k8s.io/{api,apimachinery,client-go} v0.35.3`, `google.golang.org/grpc v1.78.0`, `kubectl-ate` built from `go.ate.dev/substrate@v1.0.1`, `aws-cli/2.39.6`, `zstd` (Homebrew), busybox `1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec` (PodCNIProbe, `nc` probes) | `darwin/arm64` | `go test ./test/e2e/production/...` (offline PASS; live `KUBECLAW_LIVE_KIND=1` smoke gate PASS 2026-11-28) | `proven-smoke` |

## Policy parity (W5-P07)

Evidence: `evidence/W5-P07-policy-parity.md`. Status `proven-smoke` for `local` (`sbx v0.54.0`) and `kubernetes` (Agent Substrate `v1.0.1`).

| Capability | Local | Kubernetes | Result |
|---|---|---|---|
| Default deny + host allow, raw IP, DoH, metadata | enforced (live) | enforced (live) | parity |
| Raw TCP/22 to a name | enforced (live, sbx proxy) | enforced at filtered DNS (live); raw TCP by IP via raw-ip + W4-P10 | parity |
| Direct provider egress under gateway mediation | blocked (live) | blocked (live) | parity |
| Credential to forbidden host | blocked (live) | blocked (live) | parity |
| CIDR egress, explicit deny | capability error | capability error | parity (refused) |
| UDP egress | blocked (live) | CNI exclusion; no live probe (gap) | gap recorded |
| Inner-host (SNI vs Host) check on forward-bypass | not available (C-09) | enforced | capability gap |
| Model Gateway allowlist | not available; fail closed, audited unsafe hatch | available; live call pending (ADR-020) | capability gap |
| Browser egress | enforced (live) | not gated (ADR-019) | gap recorded |
| Snapshot secret scan | n/a | recorded, non-gating (ADR-017.2) | recorded |

## Rules

- Never write `latest` into a released compatibility manifest.
- Record exact API versions used by generated resources.
- Record the cluster versions and operating systems used in tests.
- A combination becomes `supported` only after its conformance suite passes.
- Installer dependencies come from a released compatibility manifest.
