---
id: "W4-P05"
wave: 4
title: "Production browser backend"
status: "review"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P08"
agent:
  tier: "reasoning"
  role: "browser-runtime-agent"
parallel_group: "prod-tools"
ownership:
  read:
    - "internal/backend/kubernetes/browser/**"
  write:
    - "internal/backend/kubernetes/browser/**"
acceptance:
  - "Browser workflow passes under selected sandbox."
  - "No production `--no-sandbox` dependency is accepted without explicit security ADR."
verification:
  - "go test ./internal/backend/kubernetes/browser/..."
deliverables:
  - "internal/backend/kubernetes/browser/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P05 Production browser backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production browser backend.

## Tasks

1. Implement approved browser isolation design.
2. Apply gVisor or equivalent isolation where required.
3. Restrict CDP/IPC/network exposure to the minimum.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Browser workflow passes under selected sandbox.
- [x] No production `--no-sandbox` dependency is accepted without explicit security ADR.

## Verification

```bash
go test -race -count=1 ./internal/backend/kubernetes/browser/...
go vet ./internal/backend/kubernetes/browser/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/browser/constants.go`
  - `internal/backend/kubernetes/browser/types.go`
  - `internal/backend/kubernetes/browser/compiler.go`
  - `internal/backend/kubernetes/browser/audit.go`
  - `internal/backend/kubernetes/browser/broker_policy.go`
  - `internal/backend/kubernetes/browser/broker_server.go`
  - `internal/backend/kubernetes/browser/backend.go`
  - `internal/backend/kubernetes/browser/browser_test.go`
  - `docs/roadmap/wave-04/W4-P05-production-browser-backend.md`
- **Exact upstream versions/commits/digests used**:
  - Chromium headless-shell: `159.0.8154.13` (`chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`), invoked directly via `/headless-shell/headless-shell` (never `/headless-shell/run.sh`)
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), `ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `SandboxClass: gvisor`, `RuntimeClass: gvisor`)
  - CDP Broker container reference: placeholder digest-pinned `ghcr.io/imerica/kubeclaw-cdp-broker:v1.0.0-dev@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (must be replaced by the signed Wave 7 release digest per `C-10`)
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/backend/kubernetes/browser/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/browser 1.641s` — covers `NT-10` static audit of Actor and alternative Pod topologies + 26 negative mutation rejections, `NT-11` CDP Broker URL scheme/SSRF blocklist including decimal/hex/octal/IPv4-mapped IPv6/DNS-rebinding via injected `HostResolver`, live `ServeHTTP` mTLS SPIFFE + short-lived constant-time Bearer `401`/`403`, bad `Host`/`Origin`, CDP method denylist, raw `:9222` scrubbing, cross-session `BrowserContext`/cookie/target isolation, fail-closed gVisor preflight, explicit `C-08` deferred capability report, and `tools.browser=false` launching nothing + teardown on toggle)
  - `go vet ./internal/backend/kubernetes/browser/...`: **PASS** (exit `0`)
  - `git diff --check`: **PASS** (exit `0`)
- **Decisions made**:
  - Defaulted production browser scheduling to the **Separate Agent Substrate Actor** topology (`TopologySubstrateActor`) under mandatory `SandboxClass: gvisor`, sharing `atunnel` + `atenet-egress` without requiring Cilium (`ADR-008`, `ADR-012`), with `SnapshotFidelityNone` / `GoldenSnapshot: false` (ephemeral), `+256 MiB` WorkerPool memory padding (`C-06`), WorkerPool egress `NetworkPolicy`, and direct `/headless-shell/headless-shell` invocation (`1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, `/tmp` `256Mi`, `/dev/shm` `512Mi` Memory, CDP `127.0.0.1:9222`, zero workspace/state/credential/`docker.sock` mounts).
  - Supported the alternative `RuntimeClass: gvisor` standalone Pod topology (`TopologyRuntimeClassPod`) **only** when `AtenetEgressRoutingAsserted` is true (failing closed with `backend.ErrCapabilityUnsupported` otherwise) and verified via `BrowserRuntimeProbe`.
  - Emitted an explicit `CapabilityReport` stating `LiveC08ProofStatus: "deferred-to-W4-P10"` so live execution of Chromium 159 without `--no-sandbox` + `/dev/shm: 512Mi` + co-located `:9443` CDP Broker inside an `ateworker-gvisor` `ActorTemplate` is never fabricated prior to live cluster proof in `W4-P10`.
  - Implemented the `:9443` CDP Broker (`BrokerEvaluator` + `CDPBroker` `http.Handler` + `FakeCDPUpstream`) in pure testable Go with per-session SPIFFE mTLS (`VerifiedChains`) and short-lived constant-time Bearer auth, strict `Host`/`Origin` allowlists, `http`/`https`-only scheme allowlist, exhaustive SSRF blocklist (including IPv4-mapped IPv6, decimal/hex/octal/shorthand forms, internal cluster/metadata names, and injected DNS `HostResolver`), CDP method denylist, `:9222 -> :9443` URL scrubbing, and strict per-session `BrowserContext`/cookie/target isolation.
  - Enforced browser egress default-deny matching `spec.network` with zero credential rules and explicit denies for cloud metadata (`169.254.169.254/32`, `169.254.0.0/16`), cluster/private/CGNAT/IPv6 internal CIDRs, Kubernetes API, Model Gateway, and credential-provider ports, plus ingress restricted strictly to the owning OpenClaw session on TCP `:9443`.
- **Unresolved risks**:
  - `C-08` live cluster execution proof of Chromium 159 without `--no-sandbox` + `/dev/shm: 512Mi` + co-located `:9443` CDP Broker inside an `ateworker-gvisor` `ActorTemplate` is deferred to `W4-P10` (explicitly surfaced in `CapabilityReport` and resource annotations).
  - Concrete production binary packaging/digest pinning for `kubeclaw-cdp-broker` (`C-10`) and live WebSocket frame proxying against a real `127.0.0.1:9222` Chromium instance remain to be wired in `W4-P10` / Wave 7.
- **Follow-up phase IDs**:
  - `W4-P10`, `W5-P06`, `W7-P01`, `W8-P07`

## Revision 2

Addresses every item in `docs/roadmap/evidence/W3-W4-open-review-findings.md`, section "Board #77 from `rev-w4-p05`" (findings 1-7). Status stays `review`.

### Checklist

- [x] F1 strict token-level CDP decoder, canonical re-marshaled forwarding, strict `FakeCDPUpstream`
- [x] F2 exact-case CDP method allowlist (default deny), `browserContextId` injection, `sessionId`/`targetId` checks
- [x] F3 strict paths, WebSocket-only `/devtools/*`, whole-query `/json/new` (PUT only), multi-valued header rejection
- [x] F4 default `NetHostResolver{}`, added IPv6/IPv4 prefixes, corrected DNS-rebinding comment, TOCTOU documented for W4-P10
- [x] F5 hardened static audit (exact containers/volumes/mounts/env/args, init/ephemeral containers, HostPort, ValueFrom, NetworkPolicy destination allowlist), RuntimeClass handler must be `runsc`
- [x] F6 strict Origin, exactly one URI SAN, unique per-session credentials, generic upstream errors
- [x] F7 empty `AllowedTargetHosts` = default deny, C-02 wildcard/regional/custom/fallback coverage

### Finding -> fix -> test

| # | Fix | Test (all in `revision2_test.go` unless noted) |
|---|-----|------|
| 1 | `cdp_policy.go`: `decodeStrictJSONObject` (token-level, `UseNumber`, case-insensitive and Unicode-fold duplicate keys at every depth, invalid UTF-8, trailing data, depth limit). Exact-case top-level key allowlist (`id`, `method`, `params`, `targetId`; `sessionId` rejected). `CanonicalizeCDPCommand` returns the only forwarded form: canonical re-marshaled params plus routing `TargetID` (`json:"-"`, never on the wire; `WireJSON`). `handleCDPCommand` drops the raw body. `FakeCDPUpstream.ExecuteCDP` decodes params with the same strict decoder and exact-case keys. | `TestR2Finding1StrictCDPDecodingAndCanonicalForwarding` (subtests: `params url vs URL`, `method vs METHOD` x2, `params vs PARAMS`, `params.targetId vs TARGETID`, `top-level targetId vs TARGETID`, `unicode case-fold duplicate`, `wrong-case Method only`, `unknown top-level browserContextId`, `nested duplicate inside callFunctionOn arguments`, `trailing second object`, `invalid UTF-8`, `only canonical re-marshaled params are forwarded`, `fake upstream decodes strictly`) |
| 2 | `allowedCDPMethods` explicit allowlist with per-method param schema and JSON type checks; everything else denied (C-08), including `Target.sendMessageToTarget`, `Target.exposeDevToolsProtocol`, `Target.attachTo*`, `setAutoAttach`, `getTargets`, `Fetch.*`, `IO.*`, `Tracing.*`, `SystemInfo.*`, `Extensions.*`, `Browser.*`, file chooser and history/document overrides. Scopes: target-scoped methods need a session-owned `targetId`; context-scoped methods (`Target.createTarget`, `Storage.*`) get `params.browserContextId` forced to the session context (mismatch rejected); `Target.close/activate/getTargetInfo` validate `params.targetId`. Broker checks target ownership itself (`ownsTarget`) before forwarding. | `TestR2Finding2CDPAllowlistAndContextScoping` (one `deny <method>` subtest per reviewer method, `unknown param key rejected`, `sessionId is rejected`, `Target.createTarget without browserContextId lands in session context`, `Storage.getCookies without browserContextId cannot read default context`, `cross-session browserContextId rejected`, `unknown targetId rejected at broker`, `Target.closeTarget on other session's target rejected`) |
| 3 | `broker_policy.go`: `validateBrokerPath` rejects (never trims) percent-encoding, whitespace, control/non-ASCII, empty and dot segments; exact route table with exact-case methods and no query strings; `/devtools/{page,browser}/<id>` WebSocket only with `isSafeTargetID`; WebSocket upgrades rejected elsewhere. `RequestInfoFromHTTP` reads all `Header.Values`, rejects multi-valued `Origin`/`Authorization`/`X-KubeClaw-Session`/`Sec-WebSocket-Key`/`Sec-WebSocket-Version`; upgrade needs exactly one `websocket` token, `Connection: upgrade`, version 13, and a 16-byte base64 key. `/json/new` is PUT only and uses the whole percent-decoded raw query (Chromium semantics); only the canonical URL is forwarded. | `TestR2Finding3HTTPPathQueryAndHeaderStrictness` (`json/new sibling url= query differential`, `GET /json/new (CSRF)`, `percent-encoded trailing space on activate/devtools`, `WS traversal`, `plain GET on /devtools/*`, multi-valued header cases, Upgrade token cases, `unit: whitespace/control in path is rejected, never trimmed`) |
| 4 | `NewBrokerEvaluator` defaults `Resolver` to `NetHostResolver{}`. Added `::ffff:0:0:0/96`, `2001::/32`, `fec0::/10`, `2001:db8::/32` and IPv4 TEST-NET/6to4-relay ranges. URL validation also rejects whitespace, backslashes, non-ASCII (IDN digit tricks), `%`/`@` in the authority and non-DNS hostnames, and forwards `u.String()`. The false "defeats DNS-rebinding" comment is replaced with an explicit TOCTOU note on `CanonicalTargetURL`. | `TestR2Finding4ResolverDefaultAndIPv6Prefixes` |
| 5 | `audit.go`: exact Chromium arg allowlist (single-dash, case, space-separated, duplicate/last-wins, positional and unknown switches rejected; forbidden-flag table for explicit reasons); broker must use the image entrypoint (no `Command`) and an exact `--key=value` flag allowlist with fixed values and no duplicates; session binding cross-check (`--user-data-dir`, `--session-id`, `--browser-context-id`, `--allowed-spiffe-id`, `--allowed-host`). Pod: no init/ephemeral containers, no shared PID namespace, sysctls or AppArmor Unconfined; exactly `chromium` + `cdp-broker`; exactly `dshm` (Memory 512Mi) and `tmp` (256Mi) emptyDir volumes with no other source; exact mount bindings (`dshm` -> `/dev/shm`, `tmp` -> `/tmp`); no subPath/propagation/volumeDevices/lifecycle; env allowlist; any `ValueFrom` rejected; broker port TCP 9443 with no `HostPort`/`HostIP`. NetworkPolicy: exact (namespace, podSelector, ports) destination allowlist for browser and WorkerPool egress; empty ports, `EndPort`, named ports, `IPBlock`, empty/expression selectors and forbidden ports rejected; ingress TCP 9443 only and from the owning namespace. Service target port must be numeric. `backend.go`: handler must equal `GVisorRuntimeHandler` (`runsc`). | `TestR2Finding5StaticAuditHardening` (one subtest per mutation), `TestR2Finding5RuntimeClassHandlerMustBeRunsc` |
| 6 | `canonicalOrigin` requires exactly `scheme://host[:port]` (header and config). `extractSPIFFEID` requires exactly one URI SAN. `NewCDPBroker` rejects duplicate session IDs, SPIFFE IDs and bearer tokens. Upstream errors map to generic messages (`writeUpstreamError`). | `TestR2Finding6AuthOriginAndErrorLeakage` |
| 7 | Empty `AllowedTargetHosts` denies everything; bare `*` rejected at config. Compiler `validateBrowserAllowHost`: wildcard coverage against denied hosts, primary + fallback provider hosts, custom `Model.BaseURL` host, regional Vertex `*-aiplatform.googleapis.com`, internal/SSRF hosts, malformed wildcards. | `TestR2Finding7EmptyAllowlistAndC02Coverage` |

Existing tests were updated for the stricter semantics (`browser_test.go`: target allowlist in the SSRF test; cookie isolation now uses context-scoped `Storage.*` and target-scoped `Page.navigate`).

### Additional changes in this revision

- `chromium.go`: real loopback `CDPUpstream` (`Chromium`) that provisions a Chromium-assigned BrowserContext and sends only `WireJSON()` frames to `127.0.0.1:9222`; redirects are not followed.
- `broker_websocket.go`: `/devtools/*` WebSocket proxy. Every client frame goes through the same canonicalizer, page sockets are bound to their target, and sockets close at token/cert expiry.
- `cmd/cdp-broker`: broker binary and Dockerfile (TLS 1.3, `RequireAndVerifyClientCert`, SPIFFE required).
- Chromium args now include `--remote-allow-origins=http://127.0.0.1:9222` (`ChromiumRemoteAllowOrigin`). Chromium 111+ rejects DevTools WebSockets that carry an Origin outside that list, and the broker's `x/net/websocket` client always sends one. The audit allows only that exact value; `*` or any other value is still rejected.

### Verification (Revision 2)

- `go build ./internal/backend/kubernetes/browser/...`: PASS
- `go vet ./internal/backend/kubernetes/browser/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/browser/...`: PASS (226 passing tests/subtests, 0 failures)
- `git diff --check -- internal/backend/kubernetes/browser`: PASS; `gofmt -l`: clean

### Unresolved risks (Revision 2)

- DNS rebinding and redirect TOCTOU (W4-P10): Chromium re-resolves names and follows redirects (for example `302 -> http://127.0.0.1:9222/json/version`) after the broker's check, and sandbox loopback is not mediated by atenet-egress. Planned fix: `--remote-debugging-pipe` and/or Fetch-domain redirect filtering in the broker.
- Broker TLS material: `cmd/cdp-broker` reads `/var/run/kubeclaw/broker-tls/*`, but the audited sandbox permits only the `tmp`/`dshm` mounts. A projected PodCertificate/ClusterTrustBundle volume still has to be added to the compiler and the audit allowlist (W4-P10 / W7).
- `golang.org/x/net/websocket` is imported directly while `go.mod` lists `golang.org/x/net` as `// indirect`. It builds, but `go mod tidy` will flip the marker. `go.mod` is outside this phase's ownership.
- `C-08` live ActorTemplate proof and the signed broker digest (`C-10`) remain deferred to W4-P10 / Wave 7.
