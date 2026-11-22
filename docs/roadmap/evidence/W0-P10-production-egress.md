# W0-P10: Production Egress Enforcement Bake-Off — Evidence Report

- **Phase**: `W0-P10`
- **Date**: `2026-11-21`
- **Baseline repository commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Cluster context**: `kind-substrate` (isolated namespace/atespace `w0-p10-egress`, cleaned up after run)
- **Reproducible spike**: [`hack/spikes/egress/spike.sh`](../../../hack/spikes/egress/spike.sh), [`hack/spikes/egress/workerpool.yaml`](../../../hack/spikes/egress/workerpool.yaml), [`hack/spikes/egress/incluster-targets.yaml`](../../../hack/spikes/egress/incluster-targets.yaml), [`hack/spikes/egress/actor-template.yaml`](../../../hack/spikes/egress/actor-template.yaml), [`hack/spikes/egress/README.md`](../../../hack/spikes/egress/README.md)

---

## 1. Tested Versions, Digests, and Cluster Components

Verified directly on `kind-substrate` (`kubectl --context kind-substrate -n ate-system get pods` and `docker images --digests`):

| Component | Exact Version / Image & Digest | Role |
|---|---|---|
| **Agent Substrate** | `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`, `/tmp/agent-substrate`, `/tmp/kubectl-ate`) | Control plane + egress enforcement + credential provider |
| **`atenet-egress` (`envoy`)** | `ghcr.io/agent-substrate/substrate/envoy-dataplane:v1.0.1@sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191` | mTLS CONNECT terminator, TLS MITM (`on_demand_secret` + `sdsmint`), `tls_passthrough`, dynamic forward proxy |
| **`atenet-egress` (`ext-proc`)** | `ghcr.io/agent-substrate/substrate/atenet:v1.0.1@sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7` | Envoy `ext_proc` (`--mode=egress`), actor SPIFFE cert validation, `EgressPolicy` evaluation (`10s` TTL), cred fetch |
| **`k8s-credential-provider`** | `ghcr.io/agent-substrate/substrate/kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5` | `k8s.io` gRPC credential provider with default-deny atespace->namespace ConfigMap policy |
| **`ateworker-gvisor`** | `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a` | Worker pod (`runsc` `release-20261102.0`, `nftables` + `atunnel` DNS relay & TCP proxy) |
| **`ate-controller`** | `ghcr.io/agent-substrate/substrate/atecontroller:v1.0.1@sha256:b63519a821f4c702a689caf5b1ff549a8d6134ac3da94def30c71f914a70d614` | Reconciles `WorkerPool` + ingress-only `NetworkPolicy` |
| **CNI (`kindnetd`)** | `docker.io/kindest/kindnetd:v20260820-69b56db7` | Kind CNI with `nftables-sync` (`NetworkPolicy` controller active) |
| **Actor workload image** | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | Node `v24.16.0` probe inside gVisor (`4.19.0-gvisor`) |

---

## 2. Executive Stack Recommendation

1. **Primary Production Egress Enforcement Stack**:
   - **Per-workload L4/L7 + Credential Mediation**: **Agent Substrate `atunnel` (`nftables` + DNS relay) -> `atenet-egress` (`v1.0.1` Envoy + `ext_proc`) -> `k8s-credential-provider` (`k8s.io`)**, driven by compiled `ateapi/v1` `EgressPolicy` resources and projected `systemInfo` trust bundles (`egress-mitm.ate.dev`, `system-roots.ate.dev`).
   - **Mandatory Defense-in-Depth CNI Layer**: **Standard Kubernetes `NetworkPolicy` enforced by the cluster CNI** (verified active on `kindnetd` `v20260820-69b56db7`, and natively provided by Cilium/Calico/GKE Dataplane V2) on:
     1. `WorkerPool` pods (`policyTypes: [Egress]` restricting worker pods strictly to `kube-system` DNS `:53` and `ate-system` Substrate endpoints, closing the gap where `ate-controller` generates an ingress-only `NetworkPolicy` for `WorkerPool` pods),
     2. `atenet-egress` / `ate-system` / KubeClaw control-plane pods (preventing unintended RFC 1918 lateral movement, because `atenet-egress`'s `resolved_address_filter` intentionally does not block RFC 1918/ClusterIP ranges), and
     3. Any non-Substrate pods (Model Gateway, OTel collector).
2. **W0-P08 Browser Sandbox Egress Choice (No Mandatory Cilium Dependency If Substrate-Wrapped)**:
   - Standard Kubernetes `NetworkPolicy` cannot express FQDN rules. Therefore, KubeClaw has two clean options for the `W0-P08` separate Browser Sandbox:
     - **Recommended (`Cilium` optional)**: Run the Browser Sandbox pod as an **Agent Substrate Actor** (or route its HTTP/HTTPS egress through `atenet-egress`), so it shares the exact same `EgressPolicy` FQDN + `atunnel` + `nftables` boundary without adding a hard Cilium/eBPF cluster dependency.
     - **Conditional (`Cilium` required)**: If any workload pod runs *outside* Agent Substrate while requiring FQDN-based `spec.network.allow` enforcement, cluster capability preflight **must require Cilium (`CiliumNetworkPolicy` `toFQDNs`)** and fail closed if absent.
3. **Hard Capability / Parity Rule (`OVERVIEW.md`)**:
   - Any KubeClaw policy construct that `ateapi/v1` `EgressPolicy` cannot enforce (**`**.domain`** multi-label wildcards, **explicit `deny` rules**, **HTTP method/path/query filters**, **IP/CIDR allowlists**, **raw non-DNS UDP**, **raw non-TLS TCP**, or **credential injection into query/body/WebSocket/tlsPassthrough**) **must fail closed with a capability error** in the production policy compiler rather than silently widening or dropping rules.

---

## 3. Executable Test Matrix (Live gVisor Actor `w0-p10-egress/egress-probe-1`)

All probes below were executed from inside a live gVisor (`4.19.0-gvisor`) Agent Substrate Actor via `./hack/spikes/egress/spike.sh` (`resolv.conf`: `nameserver 169.254.17.1`, `egress-probe-1` running on `w0p10-pool`).

### 3.1 (a) Default-Deny Egress Baseline (No `EgressPolicy` & Empty `rules: []`)

| Probe | Target / Protocol | Observed Result Inside gVisor Actor | Enforcement Layer |
|---|---|---|---|
| **DNS lookup** | `dns.lookup("example.com")` | `getaddrinfo ENOTFOUND example.com` (`code: ENOTFOUND`) | `atunnel` DNS relay (`NXDOMAIN` when no policy) |
| **HTTPS FQDN** | `https://example.com/` | `getaddrinfo ENOTFOUND example.com` | `atunnel` DNS relay |
| **HTTP FQDN** | `http://example.com/` | `getaddrinfo ENOTFOUND example.com` | `atunnel` DNS relay |
| **DoH (DNS over HTTPS)** | `https://dns.google/dns-query?...` | `getaddrinfo ENOTFOUND dns.google` | `atunnel` DNS relay |
| **Direct raw IP HTTPS** | `https://1.1.1.1/` | `read ECONNRESET` (`ECONNRESET`) | `atunnel` -> `atenet-egress` (`egress denied: actor has no egress policy`) |
| **Raw TCP `:443` / `:80`** | `1.1.1.1:443`, `1.1.1.1:80` + HTTP GET | Local `connected: true`, then `read ECONNRESET` | `nftables REDIRECT` -> `atunnel` -> `atenet-egress` |
| **Direct DNS TCP `:53`** | `1.1.1.1:53` raw TCP DNS packet | Local `connected: true`, then `read ECONNRESET` | `nftables REDIRECT` -> `atunnel` -> `atenet-egress` |
| **Direct DNS UDP `:53`** | `1.1.1.1:53` raw UDP DNS packet | `UDP timeout` (`ETIMEDOUT`) | `nftables` (non-`169.254.17.1` UDP blocked/dropped) |
| **Raw SSH / TCP `:22`** | `1.1.1.1:22` | `connected: true`, `eof: true`, `data: ""` | `atenet-egress` closes tunnel |
| **Raw non-DNS UDP** | `8.8.8.8:123` | `UDP timeout/dropped` (`ETIMEDOUT`) | `nftables` |
| **Link-local metadata SSRF** | `169.254.169.254:80` | `connect EHOSTUNREACH 169.254.169.254:80` | `nftables` `disallowed-egress` chain (ICMP admin prohibited before `atunnel`) |
| **Empty `EgressPolicy`** | `rules: []` | Accepted by `ateapi` (`RULES: 0`); behaves identically to absent policy (all egress denied) | `ateapi` + `atenet-egress` |

### 3.2 (b) FQDN Allowlist, Wildcards, Port Scoping, Validation & Precedence

| Test Case | Policy / Input | Observed Result | Notes / Caveats |
|---|---|---|---|
| **Multi-label wildcard** | `hostnames: ["**.example.com"]` | **Rejected by `ateapi`** (`InvalidArgument: must be a DNS hostname, optionally with a complete leftmost-label wildcard, or "*"`) | Differs from Docker `sbx` (`W0-P03`) |
| **IP literal in rule** | `hostnames: ["1.1.1.1"]` | **Rejected by `ateapi`** (`InvalidArgument`) | Only `"*"` matches IP literals |
| **Exact `https` host** | `https: { hostnames: ["example.com"] }` -> `https://example.com/` | **PASS (`200`)** via Envoy MITM (`issuer: EAA2CEGGPLZXNDIRMPTE3SQ7YH`) | Defaults to port `443` |
| **Unlisted subdomain** | `https://www.example.com/` | **DENIED (`ENOTFOUND`)** | Exact host does not cover `www.` |
| **Wrong scheme/port on allowed host** | `http://example.com/` (`:80` when only `https` `:443` allowed) | **DENIED (`403` `egress denied`)** | DNS resolves `example.com`, but `atenet-egress` cleartext leg blocks `:80` |
| **Single-label wildcard + exact precedence** | `tlsPassthrough` `*.github.com:443` + `https` `api.github.com:443` | `api.github.com` -> **`200` (MITM leaf `EAA2CEGGPLZXNDIRMPTE3SQ7YH`)**; `gist.github.com` -> **`302` (real `Sectigo` cert)**; `github.com` (apex) -> **`ENOTFOUND`** | `rankExact` beats `rankWildcard`; `*.github.com` matches single label only (not apex or nested `a.b.github.com`) |
| **Port scoping** | `http: { hostnames: ["echo-svc.w0-p10-egress.svc.cluster.local"], ports: { numbers: [8080] } }` | `:8080` -> **`200`** (`echo-svc`); `:4000` -> **`403 egress denied`** | Port enforcement uses `SO_ORIGINAL_DST` (`CONNECT` authority port), not `Host` header port |

### 3.3 (c) TLS Passthrough vs. TLS MITM & Inner `Host` / L7 Enforcement

| Test Case | Configuration | Observed Result | Security Implication |
|---|---|---|---|
| **`https` MITM without `egress-mitm` CA** | `https: ["example.com"]`, client uses system roots only | **FAIL (`UNABLE_TO_VERIFY_LEAF_SIGNATURE`)** | Workloads MUST mount `systemInfo` `trustBundle` (`egress-mitm.ate.dev` + `system-roots.ate.dev`) |
| **`https` MITM with `trust-bundle.pem`** | `https: ["example.com"]`, client trusts `trust-bundle.pem` | **PASS (`200`, `server: envoy`)** | Minted per-SNI leaf trusted cleanly |
| **`https` MITM SNI vs. inner `Host` spoof** | SNI=`example.com`, inner `Host: httpbin.org` (unlisted) | **BLOCKED (`403` `egress denied`)** | `atenet-egress` `ext-proc` evaluates both SNI and inner decrypted `:authority`/`Host` |
| **`tlsPassthrough` without `egress-mitm` CA** | `tlsPassthrough: ["example.com"]:443`, system roots only | **PASS (`200`, `server: cloudflare`, `issuer: Cloudflare TLS Issuing ECC CA 3`, `subject: example.com`)** | No MITM; origin certificate preserved |
| **`tlsPassthrough` SNI vs. inner `Host` spoof** | SNI=`example.com`, inner `Host: denied.invalid` | **Reached Cloudflare origin (`403` from `server: cloudflare`, `cf-ray: ...`, NOT blocked by `atenet-egress`)** | Shared-IP / co-hosted domain caveat: `tlsPassthrough` inspects SNI only |
| **HTTP method / path / query enforcement** | Inspected `ateapi/v1` `HttpRule` & `HttpsRule` | **UNSUPPORTED** (no `method`, `path`, or `query` fields in `ateapi.proto`) | Compiler must fail closed if L7 method/path rules are requested on production backend |

### 3.4 (d) Credential Injection via `k8s-credential-provider` (`k8s.io`)

Synthetic K8s Secret `w0-p10-egress/w0p10-api-cred` (`token: kc-w0p10-real-secret-value-98765`). URI: `ate-secret://k8s.io/default/w0-p10-egress/w0p10-api-cred/token`.

| Test Case | Setup / Request | Observed Result | Secret Isolation Verdict |
|---|---|---|---|
| **Default-deny namespace policy (negative)** | `policies: []` in `k8s-credential-provider-namespace-policy`, request with placeholder to `https://httpbin.org/headers` | **`403 egress denied`** (`PermissionDenied: atespace "w0-p10-egress" is not permitted to resolve secrets in namespace "w0-p10-egress"`) | Fail-closed; request never leaves cluster |
| **In-actor env/filesystem scan** | Recursive scan of `process.env`, `/tmp`, `/run`, `/home/node`, `/etc` inside gVisor actor | `needlePresent: false`, `foundIn: []` | Real secret never enters actor memory, env, rootfs, or snapshot |
| **Positive HTTPS injection** | `https://httpbin.org/headers` with `Authorization: Bearer actor-placeholder-000` | **`200`**: upstream echoed `"Authorization": "Bearer kc-w0p10-real-secret-value-98765"` | Placeholder discarded & replaced in `atenet-egress` |
| **No unsolicited injection** | `https://httpbin.org/headers` **without** `Authorization` header | **`200`**: upstream received `{"headers": {"Host": "httpbin.org"}}` (no `Authorization`) | Header injected only when placeholder header is present |
| **Positive in-cluster HTTP injection** | `http://echo-svc.w0-p10-egress.svc.cluster.local:8080/headers` with placeholder | **`200`**: upstream echoed `"authorization": "Bearer kc-w0p10-real-secret-value-98765"` | Works on both `http` and `https` MITM rules |
| **Non-matching allowed HTTPS host (negative)** | `https://postman-echo.com/headers` (allowed in same policy, **without** `replaceHeaders`) carrying placeholder | **`200`**: upstream received `"authorization": "Bearer actor-placeholder-000"` | Real secret **NOT** leaked to other allowed HTTPS host |
| **Non-matching allowed HTTP host (negative)** | `http://echo-other.w0-p10-egress.svc.cluster.local:8080/headers` carrying placeholder | **`200`**: upstream received `"authorization": "Bearer actor-placeholder-000"` | Real secret **NOT** leaked to other allowed HTTP host |
| **Missing Secret key (negative)** | `ate-secret://k8s.io/default/w0-p10-egress/w0p10-api-cred/missing-key` | **`403 egress denied`** (`NotFound: key "missing-key" not present`) | Fail-closed; request never sent without credential |

### 3.5 (e) Direct Model-Provider Bypass Denial

Policy allowed only `mock-model-gw.w0-p10-egress.svc.cluster.local:4000` (with `x-api-key` credential injection) and `https://example.com`.

- `POST https://api.anthropic.com/v1/messages` -> **DENIED (`getaddrinfo ENOTFOUND api.anthropic.com`)**
- `POST https://api.openai.com/v1/chat/completions` -> **DENIED (`getaddrinfo ENOTFOUND api.openai.com`)**
- `POST http://mock-model-gw.w0-p10-egress.svc.cluster.local:4000/v1/messages` -> **PASS (`200`)**; mock gateway received `"x-api-key": "kc-w0p10-real-secret-value-98765"` from `10.244.0.22` (`atenet-egress`).

### 3.6 (f) Protocol Support & Explicit Unsupported Matrix

| Protocol | `http` / `https` (MITM) | `tlsPassthrough` | Notes / Observed Output |
|---|---|---|---|
| **HTTP/1.1 & HTTP/2** | **Supported** | **Supported** | Full per-request authority/header inspection & injection on `http`/`https`; HTTP/3 (QUIC/UDP) blocked |
| **gRPC (`h2c` & `h2` over TLS)** | **Supported** | **Supported** | `h2c` to `echo-svc:5005` returned `200` (`content-type: application/grpc`); TLS `h2` (`application/grpc`) routed via `egress_forward_proxy_grpc` to Cloudflare (`cf-ray`) |
| **WebSocket (`ws://` / `wss://`)** | **BLOCKED (`403`)** | **Supported (`101 Switching Protocols`)** | Under `http` & `https`: `HTTP/1.1 403 Forbidden` (`WebSocket egress is not supported`). Under `tlsPassthrough` (`wss://ws.postman-echo.com/raw`): `101 Switching Protocols` (no L7 inspection or credential injection) |
| **Arbitrary TLS (`STARTTLS` / non-HTTP over TLS)** | **Unsupported** | **Supported (TLS-on-connect only)** | `STARTTLS` fails because `tls_inspector` peeks ClientHello on connect; client must send SNI immediately |
| **SSH (`:22`) / Raw TCP / Server-speaks-first** | **Unsupported / Blocked** | **Unsupported (unless TLS)** | `1.1.1.1:22` closed with `eof: true, data: ""` after `mitm_listener` `1s` `listener_filters_timeout` |
| **Raw UDP (non-53)** | **Unsupported / Blocked** | **Unsupported / Blocked** | `8.8.8.8:123` dropped/rejected (`ETIMEDOUT`) by `nftables` |
| **Direct ICMP / non-TCP/UDP** | **Unsupported / Blocked** | **Unsupported / Blocked** | Rejected by `nftables` with ICMP net unreachable |

---

## 4. Cilium / Standard Kubernetes `NetworkPolicy` Analysis

### 4.1 Observed Cluster `NetworkPolicy` State

`kubectl --context kind-substrate get networkpolicy -A` (plus inspection during active `w0p10-pool` rollout):

- `ate-system` defines `default-deny-ingress` plus targeted ingress policies for `ate-api-server`, `ate-idp-server`, `atelet`, `atenet-egress`, `atenet-router`, `k8s-credential-provider`, `postgres`, `rustfs`, and `ate-system-observability`.
- `ate-controller` automatically creates `NetworkPolicy/substrate-w0p10-pool` for `WorkerPool` pods, **but it sets `policyTypes: [Ingress]` only** (admitting `ate-system/app=atenet-router`) and leaves **egress completely unmanaged** (`networkpolicy_controller.go#L170`).
- `atenet-egress` Envoy `resolved_address_filter` blocks `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `::/128`, `::1/128`, `fe80::/10`, and cloud IPv6 metadata (`fd20:ce::254`, `fd00:ec2::254`, `fd00:ec2::23`), **but intentionally permits RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and ClusterIP/Pod CIDRs** so actors can reach allowed in-cluster services.

### 4.2 Standalone Pod (`cni-probe`) Verification

1. **Without `NetworkPolicy` (`CNI_NO_NP`)**: Standalone pod `cni-probe` reached `https://example.com/` (`200`) and `http://mock-model-gw:4000/v1/messages` (`200`) directly, bypassing `atenet-egress`; `postgres.ate-system:5432` timed out because `ate-system/NetworkPolicy/postgres` was enforced by `kindnetd` (`nftables-sync`).
2. **With `egress: []` `NetworkPolicy` (`CNI_WITH_DENY_NP`)**: `kindnetd` blocked all outbound TCP (`1.1.1.1:443=TIMEOUT`, `10.96.0.1:443=TIMEOUT`, `mock-gw:4000=TIMEOUT`).

### 4.3 Decision: When Is Standard `NetworkPolicy` Sufficient vs. Cilium?

- **Standard `NetworkPolicy`-enforcing CNI is REQUIRED on top of Agent Substrate**:
  - Needed for **WorkerPool egress lockdown** (defense-in-depth in case `ateworker-gvisor` or `nftables` is compromised — worker pods run as `uid 0` with `NET_ADMIN`/`SYS_ADMIN`),
  - Needed for **`atenet-egress` egress lockdown** (restricting which in-cluster ClusterIPs `atenet-egress` may dial — e.g. allowing only KubeClaw Model Gateway + DNS + public CIDRs while denying RFC 1918/ClusterIP lateral movement to `kube-system`/other tenant namespaces), and
  - Needed for **Model Gateway (`agentgateway`) & standalone pods** (ingress/egress isolation).
- **Cilium (`CiliumNetworkPolicy` `toFQDNs`) is NOT required as a mandatory dependency** *provided* KubeClaw runs the W0-P08 Browser Sandbox inside Agent Substrate (or routes its egress through `atenet-egress`), because `atenet-egress` already provides superior L7 FQDN + MITM + credential injection + `SO_ORIGINAL_DST` enforcement compared to `toFQDNs` DNS-IP caching alone. If Wave 4 ever places a non-Substrate pod outside `atenet-egress` with FQDN allowlists, Cilium becomes mandatory for that topology.

---

## 5. Fail-Closed Contract & Required Cluster Capabilities

### 5.1 Required Cluster Capabilities (Preflight Gate)

Before deploying to `runtime.target: kubernetes`, `kubeclaw` preflight must verify and fail closed if any of the following are missing:
1. Kubernetes `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`, `ClusterTrustBundleProjection`) and `egress-mitm.ate.dev` + `system-roots.ate.dev` trust bundles.
2. Agent Substrate `v1.0.1+` control plane (`ate-api-server`, `ate-controller`, `atelet`, `atenet-egress`, `ateworker-gvisor`) with `--dns-egress-policy=enforce-in-atunnel`.
3. `k8s-credential-provider` (`k8s.io`) active in `atenet-egress` whenever any `credentials.*.expose: mediated` rule is declared.
4. A CNI that enforces Kubernetes `NetworkPolicy` (verified by controller capability check / active negative probe, not assumed from API resource presence).
5. `net.ipv4.conf.all.proxy_arp=1` and `gvisor` `SandboxConfig` active on worker nodes.

### 5.2 Fail-Closed Behavior Matrix

| Failure Condition | Required Fail-Closed Behavior |
|---|---|
| **No `EgressPolicy` or empty `rules: []`** | `atunnel` returns `NXDOMAIN` for all DNS; `atenet-egress` refuses all TCP tunnels (`ECONNRESET` / `403`). |
| **Unsupported policy intent** (`**.domain`, explicit `deny`, HTTP method/path, CIDR/IP literal, UDP, query/body cred injection) | Production policy compiler **rejects configuration with a hard capability error** at compile/admission time; never silently drops or widens to `*`. |
| **`atenet-egress` `ext-proc` / `ateapi` unreachable or slow (>5s)** | Envoy `failure_mode_allow: false` closes/denies requests (`403` / `503`). |
| **`k8s-credential-provider` unauthorized, secret missing, or unreachable** | `403` (`PermissionDenied`/`NotFound`) or retryable `503` (`Unavailable`/`DeadlineExceeded`); request **never** forwarded with placeholder or stripped header. |
| **Actor missing `egress-mitm.ate.dev` CA** | TLS handshake fails (`UNABLE_TO_VERIFY_LEAF_SIGNATURE`) rather than bypassing MITM. |
| **CNI does not enforce `NetworkPolicy` or `atenet-egress` absent** | `kubeclaw` preflight / controller refuses deployment (`Ready=False`). |

---

## 6. Post-Cleanup & Verification Command Outputs

- **Cleanup verified**:
  - `kubectl --context kind-substrate get ns`: `w0-p10-egress` absent (only `ate-system`, `default`, `kube-*`, `local-path-storage`, `otel-system`, `podcertificate-controller-system`).
  - `/tmp/kubectl-ate --context kind-substrate get atespaces` & `get workers`: empty.
  - `kubectl --context kind-substrate -n ate-system get cm k8s-credential-provider-namespace-policy -o yaml`: restored to `policies: []`.
- **`kubectl --context kind-substrate get networkpolicy -A`**:
  - Only the 10 `ate-system` baseline policies present (`ate-api-server`, `ate-idp-server`, `ate-system-observability`, `atelet`, `atenet-egress`, `atenet-router`, `default-deny-ingress`, `k8s-credential-provider`, `postgres`, `rustfs`).
- **`shellcheck -x hack/spikes/egress/*.sh`**: exit `0`.
- **`go test -count=1 ./...`**:
  - `ok github.com/iMerica/kubeclaw/cmd/kubeclaw 0.400s` (other `internal/*` packages `[no test files]`).
