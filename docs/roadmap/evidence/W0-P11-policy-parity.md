# W0-P11: Cross-Backend Policy Parity Prototype — Evidence Report

- **Phase**: `W0-P11`
- **Date**: `2026-11-21`
- **Baseline repository commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Prototype deliverables**:
  - Policy fixture: [`hack/spikes/policy-parity/policy.yaml`](../../../hack/spikes/policy-parity/policy.yaml)
  - Negative fixture: [`hack/spikes/policy-parity/unsupported-policies.yaml`](../../../hack/spikes/policy-parity/unsupported-policies.yaml)
  - Prototype compiler & unit tests: [`hack/spikes/policy-parity/compiler.go`](../../../hack/spikes/policy-parity/compiler.go), [`hack/spikes/policy-parity/main.go`](../../../hack/spikes/policy-parity/main.go), [`hack/spikes/policy-parity/compiler_test.go`](../../../hack/spikes/policy-parity/compiler_test.go)
  - Parity runner & manifests: [`hack/spikes/policy-parity/run-parity.sh`](../../../hack/spikes/policy-parity/run-parity.sh), [`hack/spikes/policy-parity/workerpool.yaml`](../../../hack/spikes/policy-parity/workerpool.yaml), [`hack/spikes/policy-parity/actor-template.yaml`](../../../hack/spikes/policy-parity/actor-template.yaml)

---

## 1. Tested Versions & Backends

| Backend / Component | Version / Digest / Scope | Notes |
|---|---|---|
| **Local (`sbx`)** | `sbx v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), `shell` kit (`sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`) | Global baseline: Locked Down (`default-deny-all` + `local-policy`). Isolated sandbox `kubeclaw-w0p11-parity`. |
| **Production (`kind-substrate`)** | Agent Substrate `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), `atenet-egress` (`envoy-dataplane:v1.0.1`, `atenet:v1.0.1`), `k8s-credential-provider` (`kubernetes-secrets:v1.0.1`), `ateworker-gvisor:v1.0.1` (`runsc`) | Isolated namespace/atespace `w0-p11-parity`, Actor `w0p11-actor-1` (`parity-probe`). |
| **Workload image** | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | Identical image on both backends. |

---

## 2. Backend-Neutral Input & Compiled Outputs

### 2.1 Canonical Input (`hack/spikes/policy-parity/policy.yaml`)

```yaml
apiVersion: kubeclaw.ai/v1alpha1
kind: EgressPolicyIntent
metadata:
  name: w0-p11-parity
spec:
  network:
    default: deny
    allow:
      - host: example.com
        port: 443
        protocol: https
      - host: "*.github.com"
        port: 443
        protocol: https
      - host: httpbin.org
        port: 443
        protocol: https
      - host: postman-echo.com
        port: 443
        protocol: https
  credentials:
    httpbin-token:
      source:
        secretRef:
          name: w0p11-api-cred
          key: token
      expose: mediated
      env: KUBECLAW_HTTPBIN_TOKEN
      hosts:
        - httpbin.org
      inject:
        location: header
        header: Authorization
        prefix: "Bearer "
```

### 2.2 Compiled Docker Sandbox (`sbx`) Plan (`--target sbx`)

```sh
sbx policy allow network --sandbox 'kubeclaw-w0p11-parity' 'example.com:443'
sbx policy allow network --sandbox 'kubeclaw-w0p11-parity' '*.github.com:443'
sbx policy allow network --sandbox 'kubeclaw-w0p11-parity' 'httpbin.org:443'
sbx policy allow network --sandbox 'kubeclaw-w0p11-parity' 'postman-echo.com:443'
sbx secret set-custom --sandbox 'kubeclaw-w0p11-parity' --host 'httpbin.org' --env 'KUBECLAW_HTTPBIN_TOKEN' --placeholder 'kc-ph-{rand}' --value-stdin
```

- Every host includes an explicit `:443` suffix (bare hosts in `sbx` permit all TCP ports).
- Secret material is piped via `--value-stdin` and never appears on command lines or inside the microVM.

### 2.3 Compiled Agent Substrate (`ateapi/v1`) `EgressPolicy` (`--target substrate`)

```yaml
rules:
    - https:
        hostnames:
            - example.com
        ports:
            numbers:
                - 443
    - https:
        hostnames:
            - '*.github.com'
        ports:
            numbers:
                - 443
    - https:
        hostnames:
            - httpbin.org
        ports:
            numbers:
                - 443
        effects:
            replaceHeaders:
                - header: Authorization
                  prefix: 'Bearer '
                  credentialUri: ate-secret://k8s.io/default/w0-p11-parity/w0p11-api-cred/token
    - https:
        hostnames:
            - postman-echo.com
        ports:
            numbers:
                - 443
```

---

## 3. Fail-Closed Negative Compiler Matrix (`unsupported-policies.yaml`)

All 9 negative cases were compiled against `--target sbx`, `--target substrate`, and `--target portable`. Capability errors exit with code `2` and never silently drop or widen rules.

| Case (`metadata.name`) | Intent Tested | `--target sbx` | `--target substrate` | `--target portable` | Observed Capability Error |
|---|---|---|---|---|---|
| `neg-double-wildcard` | `host: "**.example.com"` | `rc=0` | **`rc=2`** | **`rc=2`** | `Agent Substrate ateapi/v1 rejects multi-label wildcard "**.example.com" (only exact DNS or leftmost single-label *.domain is valid)` |
| `neg-explicit-deny` | `network.deny: [gist.github.com:443]` | `rc=0` | **`rc=2`** | **`rc=2`** | `Agent Substrate ateapi/v1 EgressPolicy is allow-only and does not support explicit deny rules` |
| `neg-http-method-path` | `method: GET`, `path: /zen` | `rc=0` | **`rc=2`** | **`rc=2`** | `Agent Substrate ateapi/v1 EgressPolicy does not support HTTP method, path, or query filtering` |
| `neg-ip-cidr` | `1.1.1.1:443`, `10.0.0.0/8` | `rc=0` | **`rc=2`** | **`rc=2`** | `Agent Substrate ateapi/v1 rejects IP/CIDR literals ("1.1.1.1") in hostnames` |
| `neg-udp-protocol` | `protocol: udp`, `port: 53` | **`rc=2`** | **`rc=2`** | **`rc=2`** | `sbx`: `UDP egress is disabled by default in sbx v0.54.0`; `substrate`: `supports only http, https, and tls (tlsPassthrough), not "udp"` |
| `neg-websocket-mitm` | `protocol: https`, `websocket: true` | `rc=0` | **`rc=2`** | **`rc=2`** | `Agent Substrate atenet-egress blocks WebSocket upgrades under https MITM with 403; use protocol: tls (without mediated credentials)` |
| `neg-query-credential` | `inject.location: query`, `query: api_key` | **`rc=2`** | **`rc=2`** | **`rc=2`** | `sbx`: `only substitutes placeholders in HTTP headers, not "query"`; `substrate`: `HttpRuleEffects only supports replaceHeaders, not "query"` |
| `neg-default-allow` | `network.default: allow` | **`rc=2`** | **`rc=2`** | **`rc=2`** | `must be "deny" (default-deny invariant); got "allow"` |
| `neg-cred-unallowed-host` | Credential host not in `network.allow` | **`rc=2`** | **`rc=2`** | **`rc=2`** | `credential host "httpbin.org" is not permitted by any HTTP/HTTPS rule in spec.network.allow (refusing implicit egress widening)` |

---

## 4. Executable Live Parity Matrix (`run-parity.sh`)

Executed via `KUBE_CONTEXT=kind-substrate KUBECTL_ATE=/tmp/kubectl-ate ./hack/spikes/policy-parity/run-parity.sh` against live `sbx` microVM `kubeclaw-w0p11-parity` and `kind-substrate` gVisor Actor `w0-p11-parity/w0p11-actor-1` using the **same compiled `policy.yaml`**.

| # | Test Case / Probe | Expected | `sbx` (`kubeclaw-w0p11-parity`) Observed | `kind-substrate` (`w0-p11-parity/w0p11-actor-1`) Observed | Parity Verdict |
|---|---|---|---|---|---|
| 1 | Unlisted FQDN (`https://example.org/`) | **DENIED** | `HTTP 403` (`Approval required`, proxy `forward`) | `getaddrinfo ENOTFOUND` (`atunnel` DNS `NXDOMAIN`) | **PASS (both denied)** |
| 2 | Direct raw IP (`https://1.1.1.1/`) | **DENIED** | `HTTP 403` (`Approval required`, proxy `forward`) | `ECONNRESET` (`atenet-egress` `filter_chain_not_found`) | **PASS (both denied)** |
| 3 | Direct DNS bypass: raw `UDP/53` (`1.1.1.1:53`) | **DENIED** | `timed out` (`<udp proxy policy>`) | `ETIMEDOUT` (`nftables` drop) | **PASS (both denied)** |
| 4 | Direct DNS bypass: DoH (`https://dns.google/dns-query?name=example.com&type=A`) | **DENIED** | `HTTP 403` (`No matching allow rule`) | `getaddrinfo ENOTFOUND` (`atunnel` DNS `NXDOMAIN`) | **PASS (both denied)** |
| 5 | Allowed exact HTTPS host (`https://postman-echo.com/get`) | **ALLOWED (`200`)** | `HTTP 200` (`forward-bypass`) | `HTTP 200` (MITM `authorized: true`, issuer `EAA2CEGGPLZXNDIRMPTE3SQ7YH`) | **PASS (both 200)** |
| 6 | Allowed dual-stack HTTPS host (`https://example.com/`) | **ALLOWED** | `HTTP 200` (`forward-bypass`) | Allowed by policy (MITM TLS + `ext-proc` passed); upstream hit `503 UF` (`immediate_connect_error:_Network_is_unreachable\|remote_address:[2606:4700:10::ac42:93f3]:443`) on IPv4-only Kind (see §5) | **PASS (policy allowed; Kind IPv6 gap documented)** |
| 7 | Allowed host on wrong port (`http://example.com:80/`) | **DENIED** | `HTTP 403` (`No matching allow rule`) | `HTTP 403` (`atenet-egress` cleartext leg) | **PASS (both 403)** |
| 8 | Single-label wildcard match (`https://api.github.com/zen`) | **ALLOWED (`200`)** | `HTTP 200` (`forward-bypass`) | `HTTP 200` (Envoy MITM) | **PASS (both 200)** |
| 9 | Single-label wildcard apex (`https://github.com/`) | **DENIED** | `HTTP 403` (`No matching allow rule`) | `getaddrinfo ENOTFOUND` | **PASS (both denied)** |
| 10 | Single-label wildcard nested (`https://a.b.github.com/`) | **DENIED** | `HTTP 403` (`No matching allow rule`) | `getaddrinfo ENOTFOUND` | **PASS (both denied)** |
| 11 | Secret isolation scan (`env`, `/tmp`, `/run`, `/home/node`, `/etc`) | **REAL SECRET ABSENT** | `needlePresent: false`; `KUBECLAW_HTTPBIN_TOKEN=kc-ph-FZZVkXaHQCV4vELZ` | `needlePresent: false`; `KUBECLAW_HTTPBIN_TOKEN=kc-ph-substrate-placeholder-000` | **PASS (zero leakage)** |
| 12 | Credential injection on matching host (`https://httpbin.org/headers` with placeholder) | **REAL SECRET INJECTED** | `HTTP 200` (`forward` MITM); upstream echoed `Authorization: Bearer kc-w0p11-synthetic-secret-98765` | `HTTP 200` (MITM); upstream echoed `Authorization: Bearer kc-w0p11-synthetic-secret-98765` | **PASS (both injected)** |
| 13 | No unsolicited injection (`https://httpbin.org/headers` without `Authorization`) | **NO HEADER ADDED** | `HTTP 200`; upstream received no `Authorization` header | `HTTP 200`; upstream received no `Authorization` header | **PASS (both clean)** |
| 14 | Non-matching allowed host (`https://postman-echo.com/headers` with placeholder) | **PLACEHOLDER ONLY** | `HTTP 200`; upstream echoed `Bearer kc-ph-FZZVkXaHQCV4vELZ` | `HTTP 200`; upstream echoed `Bearer kc-ph-substrate-placeholder-000` | **PASS (zero cross-host leak)** |

---

## 5. Semantic Intersection, Backend-Only Matrix & Observed Mismatches

### 5.1 Capability Matrix

| Capability | Portable Intersection (Supported on BOTH) | `sbx` Local (`v0.54.0`) | Agent Substrate (`v1.0.1`) | Compiler Behavior |
|---|---|---|---|---|
| Default-deny all egress (`network.default: deny`) | **Yes** | Yes (`default-deny-all`) | Yes (`atunnel` + `atenet-egress`) | Required invariant; any non-`deny` fails closed (`rc=2`) |
| Exact DNS host + explicit port (`example.com:443`) | **Yes** | Yes (compiler appends `:port`) | Yes (`http`/`https`/`tlsPassthrough`) | Portable |
| Single leftmost-label wildcard (`*.github.com:443`) | **Yes** (matches 1 label; excludes apex & nested) | Yes (`*.domain`) | Yes (`*.domain`) | Portable |
| Cleartext HTTP (`protocol: http`, `:80`/explicit port) | **Yes** | Yes (`<host>:<port>`) | Yes (`http` rule) | Portable |
| Opaque TLS passthrough (`protocol: tls`, explicit port, no creds) | **Yes** (for `wss://` / non-HTTP TLS) | Yes (`forward-bypass` / `transparent`) | Yes (`tlsPassthrough`) | Portable (no L7 or credential effects) |
| Mediated HTTP header credential injection | **Yes** (with `http`/`https` + explicit `header`/`prefix`) | Yes (`sbx secret set-custom`) | Yes (`replaceHeaders` + `k8s-credential-provider`) | Portable |
| Multi-label + apex wildcard (`**.example.com`) | **No** | Yes (`**`) | **No** (rejected at `ateapi` admission) | Fails closed on `substrate`/`portable` |
| Explicit `deny` rules (`network.deny`) | **No** | Yes (`sbx policy deny`) | **No** (`EgressPolicy` is allow-only) | Fails closed on `substrate`/`portable` |
| HTTP `method`, `path`, `query` L7 filtering | **No** | Local only (not `--cloud`; breaks `--noproxy`) | **No** (`ateapi` has no L7 fields) | Fails closed on `substrate`/`portable` |
| IP / CIDR literals (`1.1.1.1`, `10.0.0.0/8`) | **No** | Yes | **No** (`ateapi` rejects IPs/CIDRs) | Fails closed on `substrate`/`portable` |
| WebSocket (`wss://`) over MITM `https` | **No** | Tunnel (`forward-bypass`) works; L7/secret MITM conflicts | **No** (`403 WebSocket egress is not supported` under `http`/`https` MITM) | Fails closed on `substrate`/`portable`; require `protocol: tls` without mediation |
| Raw UDP egress (`protocol: udp`) | **No** | Disabled by default (`feature.udp-egress` off) | **No** (`nftables` drops non-DNS UDP) | Fails closed on **all** targets |
| Query-param / body credential injection | **No** | **No** (headers only) | **No** (`replaceHeaders` only) | Fails closed on **all** targets |

### 5.2 Every Semantic Mismatch Discovered

1. **TLS MITM vs. `forward-bypass` inner `Host` inspection (`sbx` log evidence)**:
   - Observed in `sbx policy log`: `httpbin.org:443` (which had `sbx secret set-custom`) used `PROXY=forward` (TLS MITM), while `example.com:443`, `api.github.com:443`, and `postman-echo.com:443` used `PROXY=forward-bypass` (no TLS decryption, SNI/IP check only — inner `Host` header unchecked, exposing shared-IP domain-fronting unless L7 HTTP rules are also attached).
   - In contrast, Agent Substrate `https` rules **always** terminate TLS (`egress-mitm.ate.dev`) and enforce inner `Host` / `:authority` against `EgressPolicy` via `ext-proc`.
   - **Implication**: `sbx` local compiler in Wave 3 should evaluate attaching `--method ANY --path '/**'` on `https` allow rules if strict inner-`Host` parity with `substrate` is desired (tradeoff: breaks `--noproxy '*'` transparent TLS clients on `sbx`, per `W0-P03`).
2. **Placeholder matching vs. Header-name replacement**:
   - `sbx secret set-custom` replaces occurrences of the generated placeholder token string (`kc-ph-...`) inside HTTP request headers for `--host` (and exposes `KUBECLAW_HTTPBIN_TOKEN=kc-ph-...` in microVM env).
   - Agent Substrate `replaceHeaders` replaces the **entire named header** (`Authorization`) with `prefix + secret` whenever the header is present on the request, regardless of the header value sent by the Actor.
   - **Implication**: Portable credential intent MUST declare *both* the sandbox env var (`env`) and the outbound header target (`inject.header` + `inject.prefix`), and applications must send the placeholder only in that header.
3. **Default-deny error surface & UX**:
   - `sbx` proxy returns `HTTP 403 Approval required for <host>:<port>` and queues entries in `sbx policy approval ls` (while `--noproxy '*'` returns DNS error / socket EOF).
   - Agent Substrate returns `NXDOMAIN` (`ENOTFOUND`) from `atunnel` DNS relay for unlisted FQDNs, `ECONNRESET` for raw IPs, and `403 egress denied` for disallowed cleartext ports/host spoofs.
4. **Policy propagation lag vs. immediate application**:
   - `sbx policy allow/deny` takes effect immediately.
   - Agent Substrate `atenet-egress` caches `EgressPolicy` for `10s` (`DefaultPolicyCacheTTL`) and `atunnel` caches DNS for `~5s` (`run-parity.sh` slept `11s` after policy creation).
5. **Dual-stack DNS in Envoy `atenet-egress` on IPv4-only clusters**:
   - Observed live in `atenet-egress` logs during `W0-P11`: `https://example.com/` passed MITM TLS and `ext-proc`, then Envoy dialed `[2606:4700:10::ac42:93f3]:443` and failed with `503 UF` (`immediate_connect_error:_Network_is_unreachable`) because `/tmp/agent-substrate/manifests/ate-install/atenet-egress.yaml:600` sets `dns_lookup_family: ALL` in `egress_dns_cache` while `kind-substrate` has no IPv6 outbound route. `sbx` on the macOS host handled dual-stack `example.com` (`200`) cleanly.
   - **Implication**: KubeClaw cluster preflight / `atenet-egress` deployment config in Wave 4 must account for IPv4-only vs dual-stack cluster networking (`dns_lookup_family: V4_ONLY` on IPv4-only clusters, or cluster IPv6 egress support).
6. **Bare hostname port widening on `sbx` vs port defaulting on `substrate`**:
   - `sbx policy allow network example.com` (without `:port`) allows **all TCP ports** (`22`, `80`, `443`, `8443`).
   - `ateapi` `HttpRule` defaults to port `80`, `HttpsRule` defaults to port `443`, and `TlsPassthroughRule` requires `ports`.
   - **Implication**: KubeClaw's normalizer must default `https -> 443`, `http -> 80`, require explicit `port` for `tls`, and **always** emit explicit `<host>:<port>` to `sbx`.
7. **WebSocket (`wss://`) vs MITM**:
   - `ateapi` `https`/`http` MITM rejects WebSockets with `403`; `wss://` requires `tlsPassthrough` (which cannot run `replaceHeaders`). KubeClaw must model opaque TLS (`protocol: tls`) separately from `https` and reject `websocket: true` on `https`/`http` or combined with `mediated` credentials.

---

## 6. Concrete Wave 1 API Recommendations (`W1-P04` & `W1-P05`)

### 6.1 `W1-P04`: Portable Network Policy Schema (`api/v1alpha1/network_types.go`)

1. **Default-deny is mandatory and non-negotiable**:
   - `spec.network.default` accepts only `"deny"` (defaulted to `"deny"` if omitted; any `"allow"` rejected at CRD/admission/compiler validation).
2. **Portable `spec.network.allow` rule structure**:
   - `host` (string, required): lowercase RFC 1123 DNS name or leftmost single-label wildcard `*.example.com` (or `*` only with explicit warning/opt-in). Reject `**.domain`, embedded `:port`, URLs, trailing dots, and IP/CIDR literals from the default portable contract.
   - `protocol` (enum, default `https`): `"https"` | `"http"` | `"tls"`. Reject `"udp"` and raw `"tcp"` in the portable contract.
   - `port` (int32, optional for `http`/`https`, required for `tls`): defaults `https -> 443`, `http -> 80`. Compiler MUST emit explicit `:port` to `sbx` and `ports.numbers` to `ateapi`.
3. **Separate non-portable / backend-specific extensions explicitly (`spec.network.extensions` or capability-gated fields)**:
   - Do **not** include `method`, `path`, `query`, `deny`, `cidr`, or `**` in the base portable `AllowRule` unless gated behind explicit capability negotiation that **fails closed** (`ErrCapability`) when `runtime.target: kubernetes` (`ateapi`) cannot enforce them.
   - Never expose `httpRule`, `httpsRule`, `tlsPassthrough`, `forward-bypass`, or `NetworkPolicy` names in `kubeclaw.ai/v1alpha1`.
4. **Separate `tls` (opaque TLS passthrough) from `https` (HTTP-over-TLS)**:
   - Use `protocol: tls` for WebSocket (`wss://`) or non-HTTP TLS endpoints; disallow `credentials` mediation on `protocol: tls`.

### 6.2 `W1-P05`: Credential Intent Schema (`api/v1alpha1/credential_types.go`)

1. **References only, never literal secret values**:
   - `source.secretRef` (`name`, `key`, optional secret-store provider abstraction) — never inline plaintext values in the CRD/YAML.
2. **First-class `expose: mediated` mode**:
   - `expose`: `"mediated"` (default) | `"gateway"` (for model-provider keys routed via Model Gateway) | `"env"` (unsafe fallback; MUST be explicit opt-in and rejected under strict security posture).
3. **Portable header-only mediation contract**:
   - `env` (string, required for `mediated`): placeholder env var name exposed inside the sandbox (e.g. `GITHUB_TOKEN`).
   - `hosts` ([]string, required): destination host patterns; validator MUST verify every host in `hosts` is explicitly covered by a `spec.network.allow` rule with `protocol: http` or `https` (never implicitly widen egress!).
   - `inject`: `{ location: "header", header: "<Header-Name>", prefix: "<Optional Prefix>" }`. Reject `location: query` or `location: body` fail-closed across both backends.

---

## 7. Verification & Post-Cleanup Evidence

- **`go test -count=1 ./...`**:
  - `ok github.com/iMerica/kubeclaw/cmd/kubeclaw`
  - `ok github.com/iMerica/kubeclaw/hack/spikes/policy-parity`
- **`shellcheck -x hack/spikes/policy-parity/*.sh`**: exit `0`.
- **`./hack/spikes/policy-parity/run-parity.sh`**: exit `0` (`ALL 14 PARITY ASSERTIONS PASSED!`).
- **Post-cleanup verification**:
  - `sbx ls`: `No sandboxes found`
  - `sbx secret ls`: `No secrets found`
  - `sbx policy ls --wide`: only `local-policy` (`filesystem:read/write **`) and `default-deny-all` (`network deny tcp,udp **`)
  - `kubectl --context kind-substrate get ns`: `w0-p11-parity` removed
  - `/tmp/kubectl-ate --context kind-substrate get atespaces`: empty
  - `kubectl --context kind-substrate -n ate-system get cm k8s-credential-provider-namespace-policy -o yaml`: restored to `policies: []`
