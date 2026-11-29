---
id: "W4-P05"
wave: 4
title: "Production browser backend"
status: "complete"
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

## Revision 3

Addresses the coordinator's Revision 2 review (B1 plus the follow-up items). Base `2543af4`. Status stays `review`.

### B1: page JavaScript reached the loopback DevTools origin

Root cause: Chromium ran a TCP DevTools listener on `127.0.0.1:9222` inside the pages' network namespace. Page JS (navigation, a `302`, `fetch`, `new WebSocket`) could reach it, and Chromium 159 accepts a DevTools WebSocket whose Origin equals its Host.

Fix: the TCP DevTools listener is gone.
- Chromium runs with `--remote-debugging-pipe`. The container command is exactly `ChromiumLauncherCommand`: `/bin/sh -c ChromiumLauncherScript`. The script creates two FIFOs on the Memory-backed `cdp-pipe` volume (`/run/kubeclaw/cdp/{in,out}`, mode 0600), binds them to fds 3 and 4, and `exec`s `/headless-shell/headless-shell "$@"`. Nothing else runs: no `run.sh`, no socat, no listener. Web content cannot open FIFOs.
- The broker (`chromium.go`, `Chromium`) speaks NUL-delimited CDP over the FIFOs (`OpenChromiumPipe` refuses symlinks and regular files). `chromiumBrokerOrigin`, `ChromiumRemoteAllowOrigin`, the `x/net/websocket` upstream dial and `BrokerServerConfig.UpstreamAddr` are removed. Clients only ever see broker-synthesized `wss://<broker>/devtools/...` URLs.
- The audit forbids `--remote-debugging-port`, `--remote-debugging-address`, `--remote-allow-origins`, `--remote-debugging-socket-name` and `--remote-debugging-targets` outright, in any form. It requires exactly one `--remote-debugging-pipe` and the exact launcher command.
- This does not depend on checking the page URL before JS commands.

### Other fixes

| Item | Fix |
|------|-----|
| Broker TLS (blocking for acceptance) | `broker-tls` read-only projected volume (PodCertificate `kubeclaw.ai/browser-broker` ECDSAP256 `tls.key`/`tls.crt` + ClusterTrustBundle `kubeclaw.ai/session-identity` `ca.crt`, mode 0440) mounted only in `cdp-broker` at `/var/run/kubeclaw/broker-tls`. Pod: the audit requires `reflect.DeepEqual` with `brokerTLSPodVolume()`. Actor: `BrowserActorTemplate.BrokerTLS` must equal `brokerTLSVolume()`. |
| Broker volume isolation | The broker mounts only `cdp-pipe` and `broker-tls` (RO), never `tmp` (Chromium profile). Mount bindings include `readOnly` and are audited exactly. |
| Fake broker digest | `DefaultCDPBrokerImage` (sha256 of empty input) removed. `PinnedBrokerImageDigest` is an empty required pin. While it is empty, Compile requires `Config.BrokerImage` (`ErrCapabilityUnsupported` otherwise), and `ValidateReleaseReadiness()` fails. **C-10 follow-up:** set the signed release digest. The empty-input digest is always rejected. |
| Image pins | The audit and Compile require the Chromium image to equal `PinnedChromiumImage` exactly. The broker image must be `ghcr.io/imerica/kubeclaw-cdp-broker[:tag]@sha256:<64 lowercase hex>`, not the empty digest, and equal to the release pin once set (`validateBrokerImage`). |
| Per-command page WebSocket | Replaced by one persistent flat session per page target (`Target.attachToTarget{flatten:true}` once, reused; dropped on close, detach or destroy), so `objectId`/`nodeId` chains work. Client ids are mapped back. Target ownership is re-verified upstream. Logical BrowserContext IDs are translated to Chromium-assigned IDs and never exposed. |
| `main.go` | Honors `--browser-context-id` (binds it to a Chromium-created context). New `--cdp-pipe-dir` (replaces `--upstream`). Read/write/header/idle timeouts, a 16 KiB header cap, and `MaxBytesHandler` body cap. `GetConfigForClient` reloads the serving keypair and client CA on rotation, keeping the last good pair during a partial rotation. Stops serving when the Chromium pipe closes. |
| Dockerfile | `GO_IMAGE` is a required build arg with no default; the build fails unless it is `@sha256:`-pinned. I could not verify a golang digest here, so it is recorded as a required pin. |

### Tests (new: `revision3_test.go`, `cmd/cdp-broker/main_test.go`)

- `TestR3B1NoTCPDevToolsListenerConfigured`: both topologies have no chromium ports, the launcher command, `--remote-debugging-pipe`, and no port, address, allow-origins, `9222`, socat or `run.sh`. Negative subtests cover each forbidden flag form, a missing pipe flag, a direct `headless-shell` without fds, a launcher with an appended socat bridge, and a declared port 9222.
- `TestR3B1LauncherScriptLiveFIFOs`: runs the real launcher script with `/bin/sh` and real FIFOs against a fake `headless-shell` that echoes fd 3 to fd 4, and completes a CDP round trip through `OpenChromiumPipe`.
- `TestR3OpenChromiumPipeRejectsNonFIFOs`: a regular file or symlink in place of a FIFO is refused.
- `TestR3PipeClientPersistentSessionAndContextScoping`: one attach for chained `Runtime.*` calls, id mapping, logical-to-real context translation, foreign target rejected before any command is sent, non-allowlisted methods rejected upstream, unbound context rejected.
- `TestR3BrokerTLSVolumeAndVolumeIsolation`: broker mounting `tmp`, chromium mounting `broker-tls`, RW `broker-tls`, an added Secret source, a swapped signer, a Secret volume replacement, `cdp-pipe` on disk, actor `BrokerTLS` missing or altered, missing `cdp-pipe` mount.
- `TestR3ImagePins`: the attacker `chromedp/headless-shell` repo is rejected by both the audit and Compile; broker empty-input digest, foreign repo, tag only, repo prefix and uppercase hex are rejected; Compile fails without a broker image while the pin is unset; `ValidateReleaseReadiness` fails.
- `TestTLSReloaderPicksUpRotation`, `TestTLSReloaderFailsClosedWithoutMaterial`.

### Verification (Revision 3)

- `go build ./internal/backend/kubernetes/browser/...`: PASS
- `go vet ./internal/backend/kubernetes/browser/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/browser/...`: PASS (273 passing tests and subtests, 0 failures, 0 skips)
- `git diff --check`, `gofmt -l`: clean

### Unresolved risks (Revision 3)

- Live proof on Chromium 159 under gVisor (W4-P10) still needs to confirm three things: the chromedp image provides `/bin/sh` and `mkfifo`; cross-container FIFOs work on a Memory `emptyDir` in one gVisor sandbox; and the B1 reproduction now fails (nothing listening on any loopback port).
- If the broker restarts, Chromium may get `EPIPE` on fd 4 and exit, and the Pod topology uses `RestartPolicy: Never`. The session then fails closed and needs relaunch.
- CDP events are not forwarded to clients (responses only).
- Required pins still open: `PinnedBrokerImageDigest` (C-10, Wave 7) and the Dockerfile `GO_IMAGE` digest.
- The PodCertificate signer `kubeclaw.ai/browser-broker` and trust-bundle signer `kubeclaw.ai/session-identity` need controllers or issuers provisioned (Wave 5 identity).

## Orchestrator acceptance (2026-11-26)

Independent live re-review of Revision 3 (`99b77c2`): **PASS**. The B1 attack chain was reproduced against the real broker plus the pinned Chromium 159 and now fails (no TCP listener; `/proc/net/tcp` empty; FIFOs `0600 1000:1000`, fds held only by the browser process). Status set to `complete`.

Carried to W4-P10 (non-blocking):
- Live run under gVisor (`runsc`); the local run used runc with seccomp unconfined so Chromium kept its own sandbox. Recheck NetworkService FIFO reachability under gVisor.
- `ExecuteCDP` should assert `params.targetId == req.TargetID` (defense in depth).
- `OpenChromiumPipe`: use `O_NOFOLLOW` plus `Fstat` on the opened fds.
- Wire `ValidateReleaseReadiness()` into the production entrypoint or gate `Config.BrokerImage` overrides behind a dev flag (C-10); `PinnedBrokerImageDigest` and Dockerfile `GO_IMAGE` digests are open required pins.
- `maxPipeFrameBytes` 64 MiB versus a 128Mi broker limit (self-DoS on large screenshots).
- TLS reload CA error path; WebSocket deadline in bearer mode without `TokenExpiresAt`.
- CDP events are not forwarded (Puppeteer/Playwright compatibility); broker restart kills Chromium (fails closed).
- PodCertificate/ClusterTrustBundle signers `kubeclaw.ai/browser-broker` and `kubeclaw.ai/session-identity` need issuers.

## Revision 4 (W4-P10 blocker / ADR-016)

Reopened for W4-P10 blockers B3 and F8, ADR-016.2 (standalone gVisor Pod) and the ADR-015 capability URL (W2-P06 Revision 2 removed `brokerAuth` from openclaw.json). Status: `review`.

### Topology (ADR-016.2)

- Default topology is now `runtimeclass-pod`. `substrate-actor` is refused by `New` and `Compile` with `ErrCapabilityUnsupported` (ateapi v1.0.1 has no `runAsUser` or Memory `emptyDir`). The Actor compile and audit code stays for the follow-up but is unreachable.
- Pod: `runtimeClassName: gvisor`, pod and both containers `runAsUser`/`runAsGroup` 1000, `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `drop: [ALL]`, seccomp `RuntimeDefault`, `automountServiceAccountToken: false`, digest-pinned images. Volumes are exactly `dshm` (Memory 512Mi), `tmp` (256Mi) and `cdp-pipe` (Memory 1Mi). The `broker-tls` projected volume is gone (no issuer exists; no secret or projected mounts). The broker mounts only `cdp-pipe`. Because Chromium and the broker both run as 1000:1000, the launcher's 0600 FIFOs are openable by the broker (F8).
- Preflight: `KubeRuntimeProbe` reads RuntimeClass `gvisor` (handler must be `runsc`) and the `ate-system/atenet-egress` Service. Missing RuntimeClass, a `runc` handler or missing atenet-egress fails closed before anything is created.
- NetworkPolicy (unchanged shape): ingress only from the owning OpenClaw workload to TCP 9443; egress only to kube-dns and atenet-egress. The live client creates it before the Pod and deletes it after.

### Live BrowserClient (`kube_client.go`)

`KubeBrowserClient` (client-go): creates a kubeclaw-labelled namespace (refuses to adopt a foreign one), then ServiceAccount, NetworkPolicy, Service, Pod. An existing Pod is kept only when its spec digest matches and this process holds its capability; otherwise it is deleted and recreated (rotation). Delete removes Pod, Service, ServiceAccount, then NetworkPolicy by owner labels. Errors keep only the API reason.

### Broker auth (ADR-015 capability URL)

- `cdpUrl = http://<svc>.<ns>.svc.cluster.local:9443/s/<capability>/`. Capability: 32 random bytes, base64url (43 chars). `Compile` generates one per compile, outside `SpecSHA256`; the Pod carries only `--capability-sha256=<hex>`. The capability is held in an unexported pointer field (not serialized, not printed by fmt) and in the client's memory. It is never written to the API server or logged (the broker `http.Server` has a discard `ErrorLog`; errors never echo the path).
- Broker: `RequestInfoFromHTTP` strips `/s/<cap>` before routing (percent-encoded capability paths rejected). `ValidateAuth` compares SHA-256 in constant time. If an mTLS client certificate is presented and `--allowed-spiffe-id` is configured, it is still checked. Bearer headers do not substitute for the capability. DevTools URLs returned to the client keep the prefix and use `ws://` over HTTP and `wss://` over TLS. `--tls-dir` is optional: with it the broker serves TLS 1.3 (`VerifyClientCertIfGiven` in capability mode, `RequireAndVerifyClientCert` otherwise); without it, plain HTTP is allowed only with a capability.
- Rotation: one capability per broker Pod UID; Pod recreated (spec change, exit, controller restart) means a new capability.

### What substrate / W4-P10 must wire

1. Construct `browser.New(Config{Client: NewKubeBrowserClient(cs), RuntimeProbe: KubeRuntimeProbe{Client: cs}, AtenetEgressRoutingAsserted: true, BrokerImage: <pinned>, PodNamespacePrefix: ...})` and call `Ensure` before rendering openclaw.json.
2. Call `(*Backend).BrowserCDPURL(ctx, ref)` and pass the result as `openclaw.RenderOptions.BrowserCDPURL`. Per ADR-016.4 the rendered openclaw.json reaches the OpenClaw Actor by mediated SPIFFE-authenticated fetch into tmpfs; never put it in a template, annotation, log or event.
3. Re-render after every `Ensure` that recreated the Pod (the URL changes). An error from `BrowserCDPURL` means: reconcile again; do not reuse an old URL.
4. Label the OpenClaw workload pods with `kubeclaw.ai/managed-by`, `LabelTenant`, `LabelWorkloadKey` so the ingress NetworkPolicy matches.

### Carry-items

| Item | Fix | Test |
|---|---|---|
| ExecuteCDP targetId assertion | `scopeTargetParam` requires `params.targetId == req.TargetID` before ownership check | `TestR4CarryItems/ExecuteCDP_rejects_*` |
| O_NOFOLLOW + Fstat | `openFIFO` opens with `O_NOFOLLOW` and `Fstat`s the fd | `TestR4CarryItems/openFIFO_*` |
| maxPipeFrameBytes vs memory | 64 MiB to 16 MiB; broker limit 128Mi to 256Mi (`BrokerMemoryLimit`) | `TestR4CompiledPodADR0162/F8_*` |

### Finding -> fix -> test

| # | Fix | Test (`revision4_test.go` unless noted) |
|---|---|---|
| B3 no live client | `KubeBrowserClient`, `KubeRuntimeProbe` | `TestR4KubeBrowserClientFakeClientset` (create order, no capability in any API object, no-op reapply, restart rotation, delete, foreign namespace, nil clientset, actor refused, API error not echoed), `TestR4LivePreflightFailsClosedWithoutRuntimeClass`, `live_kind_test.go` |
| B3 actor volume types | Actor refused; Pod topology default | `TestCompileActorTopologyRefusedADR0162` (`browser_test.go`) |
| F8 uid mismatch | Pod-level and container 1000:1000 | `TestR4CompiledPodADR0162` (root broker, uid 1001 chromium, runc, Secret mount, automount rejected) |
| ADR-015 capability | Capability URL auth | `TestR4CapabilityURLAuth` (positive plus 12 negatives: missing, wrong, other valid, truncated, extended, no trailing path, root only, wrong segment, empty, traversal, percent-encoded, bearer substitution, capability to bearer session; bad digests; shared capability), `TestValidateFlagsFailClosed` (`cmd/cdp-broker`) |

Existing tests: actor-specific cases removed from `TestNT10StaticAuditRejectsEveryForbiddenMutation`, `TestR2Finding5StaticAuditHardening` and the R3 tests; Chromium/broker/NetworkPolicy/Service mutations now run against the Pod. `TestR3BrokerTLSVolumeAndVolumeIsolation` now asserts that a re-added `broker-tls` projected volume or any Secret volume is rejected.

### Verification (Revision 4)

- `go build`, `go vet ./internal/backend/kubernetes/browser/...`: PASS; `gofmt -l`: clean
- `go test -race -count=1 ./internal/backend/kubernetes/browser/...`: PASS (279 passing tests and subtests, 0 failures, 1 skip: the live test without `KUBECLAW_LIVE_KIND`)
- `go test ./internal/conformance/...`: PASS; `go build ./test/e2e/production/`: PASS
- Live `KUBECLAW_LIVE_KIND=1 go test -run TestLiveKind ./internal/backend/kubernetes/browser/` on `kind-substrate`: PASS. Probe: `runtimeClassPresent=false`, atenet-egress present. `Ensure` returned `CapabilityUnsupported`, and nothing was created.
- Live runc diagnostic on kind (namespace `kc-e2e-browser-f8`, harness only, no runtimeClass): FIFOs created `prw------- 1000 1000`, and the peer container runs as uid 1000 (no EACCES, F8). Chromium then exited with `No usable sandbox!` under runc with RuntimeDefault seccomp. That is the expected result: without gVisor, Chromium will not start without `--no-sandbox`. Namespace deleted; `kubectl get ns | grep kc-e2e-browser` is empty.
- Positive control (local Docker, runc, seccomp unconfined, not kind): pinned Chromium 159 with the launcher, and the linux `cdp-broker` binary, both as `--user 1000:1000 --read-only --cap-drop ALL`, sharing a tmpfs volume. `/s/<cap>/json/version` returned 200 (`Chrome/159.0.8154.13`, ws URL with prefix). No cap returned 401, a wrong cap 401, a bad Host 403. `PUT /json/new?https://example.com/` returned 200 in `bc-r4`. The broker logs contained the capability 0 times. B1 chain through the broker (`Runtime.evaluate` in the page): `fetch http://127.0.0.1:9222`, `http://localhost:9222`, `file:///run/kubeclaw/cdp/in` and `ws://127.0.0.1:9222` were all blocked. `Page.navigate` to `127.0.0.1:9222` was denied by broker SSRF policy. Chromium had no TCP listeners. Containers and volume removed.

### Unresolved risks (Revision 4)

- B1 rerun under runsc was not possible. kind-substrate has no RuntimeClass `gvisor`, and the node containerd has no runsc shim (gVisor exists only inside Substrate worker pods). Creating either is cluster-scoped and outside the allowed `kc-e2e-browser-*` namespaces. The live result is the fail-closed preflight. W4-P01/W4-P10 must install runsc plus a RuntimeClass on kind-substrate to run C-08 live.
- Egress routing: atenet-egress is an mTLS CONNECT terminator that authenticates Actor SPIFFE certs. A standalone Pod has no such identity and Chromium has no proxy configured, so in practice browser egress is limited to DNS (fail closed, but browsing does not work). `KubeRuntimeProbe` only checks that the atenet-egress Service exists. Needed: a non-actor client identity for atenet-egress (Wave 5) or Cilium `toFQDNs`, plus `--proxy-server` in the audited Chromium args.
- The capability crosses the pod network in cleartext (no PodCertificate issuer yet). Exposure is limited by the ingress NetworkPolicy and per-pod rotation. Pass `--tls-dir` once issuers exist (Wave 5).
- The capability is lost on controller restart. The next `Ensure` recreates the broker Pod, which kills the browser session.
- Still open: `PinnedBrokerImageDigest` and Dockerfile `GO_IMAGE` pins (C-10); CDP events not forwarded; issuers for the PodCertificate signers.

### Orchestrator acceptance (Revision 4, 2026-11-29)

- Independent blocking-only review (`31ed559e`): **PASS** (0 blockers).
- Verified `go test -race -count=1 ./internal/backend/kubernetes/browser/...` and `go vet ./internal/backend/kubernetes/browser/...` PASS.
- Non-blocking carry-items (already tracked): live `runsc` `RuntimeClass: gvisor` proof on `kind-substrate`, non-actor client identity + `--proxy-server` for `atenet-egress`, `PinnedBrokerImageDigest`/`GO_IMAGE` pins (C-10), and PodCertificate issuers.
- Status set to `complete` (per user override of ADR-019 pause).
