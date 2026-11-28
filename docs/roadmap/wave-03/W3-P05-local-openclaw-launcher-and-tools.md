---
id: "W3-P05"
wave: 3
title: "Local OpenClaw launcher and tools"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W3-P02"
  - "W3-P03"
  - "W3-P04"
  - "W2-P06"
agent:
  tier: "economical"
  role: "local-openclaw-agent"
parallel_group: "local-integration"
ownership:
  read:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
  write:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
acceptance:
  - "Representative OpenClaw workflow succeeds."
  - "Tool enablement matches intent."
  - "No public config needs Docker-specific fields."
verification:
  - "go test ./internal/backend/docker/..."
deliverables:
  - "internal/backend/docker/openclaw/**"
  - "internal/backend/docker/tools/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P05 Local OpenClaw launcher and tools

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local OpenClaw launcher and tools.

## Tasks

1. Launch OpenClaw with rendered config.
2. Wire shell, git and browser according to approved isolation design.
3. Return structured health/status.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Representative OpenClaw workflow succeeds.
- [x] Tool enablement matches intent.
- [x] No public config needs Docker-specific fields.

## Verification

```bash
go test ./internal/backend/docker/...
```

## Handoff

- **Changed files**:
  - `internal/backend/docker/openclaw/constants.go`
  - `internal/backend/docker/openclaw/kit.go`
  - `internal/backend/docker/openclaw/probe.go`
  - `internal/backend/docker/openclaw/launcher.go`
  - `internal/backend/docker/openclaw/openclaw_test.go`
  - `internal/backend/docker/tools/seccomp-chromium.json`
  - `internal/backend/docker/tools/constants.go`
  - `internal/backend/docker/tools/audit.go`
  - `internal/backend/docker/tools/policy.go`
  - `internal/backend/docker/tools/broker.go`
  - `internal/backend/docker/tools/manager.go`
  - `internal/backend/docker/tools/tools_test.go`
  - `internal/backend/docker/tools/broker_test.go`
  - `docs/roadmap/wave-03/W3-P05-local-openclaw-launcher-and-tools.md`
- **Exact upstream versions / digests used** (per `docs/roadmap/COMPATIBILITY.md`, `ADR-005`, `ADR-012`):
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (WS `protocol: 4`, `device-ed25519`, `node /app/dist/index.js gateway` & `health`)
  - Docker Sandboxes CLI (`sbx`): `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), base `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - Browser runtime image: `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` (`Chromium 159.0.8154.13`), paired with embedded `seccomp-chromium.json` (`W0-P08`)
- **Commands run and results**:
  - `go vet ./internal/backend/docker/...`: **PASS** (exit `0`)
  - `go test -race -count=1 ./internal/backend/docker/...`: **PASS** (`credential` 1.137s, `network` 1.148s, `openclaw` 1.289s, `runtime` 1.173s, `storage` 2.978s, `tools` 1.179s)
- **Decisions made**:
  - `openclaw` package renders `openclaw.json` exclusively via `internal/openclaw.Render` (`protocol: 4`, `device-ed25519`, no `dangerouslyDisableDeviceAuth`, no wildcard origins) and persists it atomically via `dockerstorage.AtomicWriteFile` into the validated `/home/node/.openclaw` host mount (`ADR-011`).
  - Launches and supervises `node /app/dist/index.js gateway` strictly via argv-only `CommandRunner`/`ProcessStarter` commands (zero `sh -c`, `C-01`), supports Schema `v3` supervising kit generation/validation/packing (`sbx kit validate`/`pack`), auto-recovers across `sbx stop`/`start` via `EnsureRunning`, enforces `127.0.0.1:18789`-only bindings, and exposes structured secret-free health via pluggable `HealthProber` (`ExecHealthProber` + `RedactSecrets` + `ScanZeroSecrets`).
  - `tools` package wires `shell`/`git` strictly per `intent.ToolsIntent` (`tools` all disabled => zero commands launched) and isolates `browser` in a separate digest-pinned `chromedp/headless-shell@sha256:...` container invoked via `--entrypoint /headless-shell/headless-shell` (`--user 1000:1000`, `--cap-drop=ALL`, `--security-opt no-new-privileges`, `--security-opt seccomp=seccomp-chromium.json`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, `--shm-size=512m`, zero `--no-sandbox`, zero `/workspace`/`/home/node/.openclaw`/`docker.sock`/secret mounts, raw `:9222` never published), verified before execution by `AuditBrowserCommandSpec` (`NT-10`).
  - Implemented `:9443` `CDPBroker` + pure Go `BrokerEvaluator` (`NT-11`): fail-closed constant-time bearer auth, strict `Host`/`Origin` allowlisting, `http`/`https` scheme allowlist (blocking `file`/`chrome`/`devtools`/`view-source`/`javascript`/`data`/`about`), SSRF IP/CIDR blocklist (loopback, unspecified, metadata/link-local, RFC 1918, CGNAT, ULA, IPv4-mapped IPv6, NAT64, non-canonical numeric host obfuscations, internal hostnames, and pluggable DNS resolution), and a default-deny CDP JSON-RPC method allowlist with per-session BrowserContext scoping (superseded details in Revision 2).
- **Unresolved risks**:
  - Live `sbx` daemon and microVM `dockerd` + headless Chromium integration execution is deferred to `W3-P07` on a host with `sandboxd`, Docker login, and hardware virtualization (sandboxed unit tests use fake command runners and in-memory `net.Pipe` HTTP/WebSocket pairs).
- **Follow-up phase IDs**:
  - `W3-P06`, `W3-P07`

## Revision 2

Addresses every item in `docs/roadmap/evidence/W3-W4-open-review-findings.md`, section "Board #65 from `rev-w3-p05`". The previous worker stopped mid-fix; this revision reconciled the broken state (`MaterializeSupervisingKit` keeps the safer `ensureDir func(string) error` signature, so the test now passes a closure; the half-rewritten `audit.go` is finished as an allowlist).

### Checklist

- [x] Findings 1-7 (blocking) fixed, each with negative tests using the reviewer's payloads.
- [x] Findings 8-10 (non-blocking) fixed with tests.
- [x] `seccomp-chromium.json` unchanged (byte-identical to `W0-P08`).
- [x] `go build`, `go vet`, `go test -race -count=1` pass on `./internal/backend/docker/...`.

### Finding -> fix -> test

| # | Fix | Tests |
|---|-----|-------|
| 1 | WS upgrades accept only `GET /devtools/{browser,page}/<id>` where `<id>` is one `isSafeTargetID` segment (no trimming). Whitespace, control bytes, `..`, `\`, any `%` in the raw path, and any query are rejected. `Sec-WebSocket-Key` must be a 16-byte base64 value. Only the canonical path and validated key are written to the upstream handshake. | `TestRev2Finding1WebSocketCRLFSmugglingLive` (reviewer's `%0d%0a` payload through the live broker; upstream sees zero requests), `TestSecurityReviewRegressionsBroker/ws_*` |
| 2 | WebSocket is detected across all `Upgrade` header values and comma tokens. Plain HTTP to `/devtools/*` and any `Upgrade` header on HTTP routes are rejected. `Director` strips `Authorization`, `Proxy-Authorization`, `Cookie`, `Upgrade`, `Connection`, `Sec-WebSocket-*`. The request body is never forwarded. | `TestRev2Finding2NoReverseProxyTunnelLive` (`Upgrade: foo, websocket` and duplicate `Upgrade` headers land in the filtering relay; Director strip check), `TestSecurityReviewRegressionsBroker` |
| 3 | `/json/new` is PUT only. The raw query is unescaped once with Chromium semantics (`PathUnescape`, no `+` to space), the decoded string is validated as the whole URL, and only a fully percent-encoded copy of that exact string is forwarded. In session-scoped mode `/json/new` is denied outright, because it opens targets in the shared default context. Queries on other routes are rejected. | `TestRev2Finding3JSONNewCanonicalForwarding` (reviewer's `?http://169.254.169.254/...&url=https://example.com` and `?javascript:...&url=...`, double-encoded authority tricks, GET/POST rejection, live upstream request line check) |
| 4 | Token-level decoder rejects case-insensitive duplicate keys at every level (including `\u`-escaped keys), trailing data, non-object payloads, and unknown top-level keys. `id` must be an integer. Inspected methods have exact params key allowlists. Only canonical re-marshaled JSON is forwarded. | `TestRev2Finding4StrictJSONCanonical` (both reviewer payloads), `TestSecurityReviewRegressionsBroker` |
| 5 | Default-deny CDP method allowlist (exact case); `Target.sendMessageToTarget`, `Target.attach*`, `Target.getTargets`, `Target.setAutoAttach`, `Target.*BrowserContext`, file chooser, Fetch/Network interception, Extensions, Browser permissions, IO, SystemInfo, Tracing, cookie dumps are all unlisted. With `ProvisionBrowserContext` (set by `Manager`), the broker creates a dedicated BrowserContext upstream on the first browser connection; `Target.createTarget` gets that `browserContextId` injected when omitted, a foreign or non-string value is rejected, and every context-scoped command fails closed until provisioning succeeds. Targets created via `Target.createTarget` are recorded as owned from the upstream response; foreign `targetId`/`sessionId`, `/json`, `/json/list`, and unowned `/json/{activate,close}/*` and `/devtools/page/*` are rejected. | `TestRev2Finding5AllowlistAndContextIsolation` (live provisioning, injection, ownership), `TestSecurityReviewRegressionsBroker` |
| 6 | `Manager` defaults `Resolver` to `NetHostResolver{}`; DNS failure, empty answers, or any private answer fail closed. Leading-zero octets with `8`/`9`, `::ffff:0:0:0/96`, `2001::/32`, `fec0::/10` are blocked. URLs are not trimmed; whitespace, control, backslash and non-ASCII bytes and `%`/`@` in the raw authority are rejected (closes `net/url` vs GURL host differentials). | `TestRev2Finding6SSRFHardening`, `TestNT11BrokerEvaluatorFailClosedPolicy` |
| 7 | Host binary allowlisted to `docker`/`sbx`; inside `sbx exec` only `docker`, `/usr/bin/docker`, `/usr/local/bin/docker` (agent-writable paths like `/workspace/docker` rejected, also in `Manager.validateBinaries`). Pre-image flags parsed via allowlist with `=`/space forms, duplicates rejected (no last-wins), attached short flags and every unlisted flag rejected; image must be the first positional and digest-pinned. Post-image Chromium args are an allowlist (`--disable-gpu`, `--headless`, `--no-first-run`, exact `--remote-debugging-address=127.0.0.1`, `--remote-debugging-port=9222`, `--user-data-dir=/tmp/...`); positional args, Docker flags after the image, and all sandbox-weakening forms are rejected. `--tmpfs` options allowlisted. | `TestNT10BrowserStaticArgvAuditNegativeCases`, `TestSecurityReviewRegressionsAuditAndManager` (every reviewer bypass form), `TestRev2Finding7StaticAuditExtra` |
| 8 | `parsePortString` parses `[::]:p->p`, `p->p`, `:p->p` (implicit host = `0.0.0.0`) instead of dropping them; unparseable entries fail the whole inspect parse. | `TestRev2Finding8PortParsingFailClosed`, `TestSecurityReviewRegressionsOpenClaw` |
| 9 | All wrapped errors in `launcher.go`, `kit.go`, `probe.go`, `tools/manager.go` go through `RedactSecrets`/`sanitizeError`; bare `kc-cdp-<hex>` tokens are redacted. `SBXBinary` is an allowlist (base name exactly `sbx`, no whitespace/control bytes) in launcher, probe and kit. | `TestRev2Finding9BinaryAllowlistAndRedaction`, `TestSecurityReviewRegressionsOpenClaw`, `TestSecurityReviewRegressionsAuditAndManager` |
| 10 | `Render` uses container port 18789; the spawned gateway handle is stopped on startup timeout; `docker rm -f` runs only when a browser was tracked; `seccomp-chromium.json` is staged under `<BaseDir>/<sandbox>/tools/` (outside agent-writable `/home/node/.openclaw`) and checked with `ValidateHostPath`. | `TestRev2Finding10StartupTimeoutStopsHandle`, `TestSecurityReviewRegressionsOpenClaw`, `TestSecurityReviewRegressionsAuditAndManager` |

### Commands and results

- `go build ./internal/backend/docker/...`: PASS
- `go vet ./internal/backend/docker/...`: PASS
- `go test -race -count=1 ./internal/backend/docker/...`: PASS (`credential`, `network`, `openclaw`, `runtime`, `storage`, `tools`)

### Residual risks (documented, not closed here)

- **DNS rebinding / redirect TOCTOU**: superseded and corrected in Revision 3 (the earlier text understated page-JS reach).
- **Context provisioning is untested against real Chromium**: `Target.createBrowserContext` provisioning, injection and `targetId` ownership tracking are verified against a fake upstream only. If Chromium restarts, the provisioned context id goes stale and context-scoped commands fail (closed) until the broker is recreated.
- **Clients must use the broker path**: superseded by Revision 3; the broker answers `/json/version` itself with `webSocketDebuggerUrl = ws://<broker host>/devtools/browser/kubeclaw`.
- Live `sbx` + microVM `dockerd` + headless Chromium execution remains deferred to `W3-P07`.

## November 26 resumption

The broker now returns its authenticated listener in Chromium's version discovery response. The Docker tools race tests passed. A live offline kit check against sbx v0.54.0 rejected the YAML produced by the W3-P01 renderer. The validator rejected schema, baseKit, image, entrypoint, ports, mounts and policies as top-level fields. A representative browser workflow and authenticated transport between the OpenClaw Gateway and the isolated Chromium container still require live proof. W3-P06 and W3-P07 remain pending.

## Revision 3

Coordinator follow-up after a PASS security review: nine non-blocking items that broke "Representative OpenClaw workflow succeeds" or made status dishonest. Status stays `review`.

### Topology (items 1, 2, 9)

```
OpenClaw (sbx microVM)
  -> HTTP proxy gateway.docker.internal:3128 (sbx; swaps kc-ph-* placeholder for the real token, header only, host.docker.internal only)
  -> host 127.0.0.1:9443 CDP broker (policy filter, Host allowlist includes host.docker.internal:9443)
  -> `sbx exec --no-input <sb> docker exec -i <64-hex container id> socat STDIO UNIX-CONNECT:/tmp/kubeclaw-<nonce>.sock`
  -> in-container socat launcher -> fresh Chromium with `--remote-debugging-pipe` (fds 3/4); no TCP DevTools listener exists
```

The broker no longer dials anything on the host, and there is nothing to dial: Chromium has no TCP DevTools port (see "Addendum: pipe transport" below). `NewCDPBroker` requires a `BrokerUpstream{Dial, VerifyIdentity}` with no default. The tunnel is bound to the container by its immutable ID and to the launch by a 32-hex nonce in the socket name; on every new pipe the broker checks `Browser.getVersion` reports `HeadlessChrome/*` before relaying or provisioning. The Manager also checks `docker run` returned a full container id and that `docker inspect` shows that id running the pinned image.

### Item -> fix -> test

| # | Fix | Tests |
|---|-----|-------|
| 1 | Container-id-bound `docker exec -i <id> socat STDIO UNIX-CONNECT:<nonce socket>` tunnel (`stream.go`, `BuildBrowserTunnelArgs`, `AuditBrowserTunnelSpec` re-run on every dial); `Browser.getVersion` identity check on every pipe before relay/provision; container id and image re-inspected after launch; identity failure removes the container. | `TestRev3Item1ForeignUpstreamRefused` (desktop Chrome, empty and look-alike products get 502 with zero relayed frames and no context; Manager tunnel argv pinned; Manager foreign upstream fails closed; TCP, wrong-socket, wrong-nonce and shell tunnel variants rejected) |
| 2 | Token delivered with `sbx secret set-custom --sandbox <sb> --host host.docker.internal --env KUBECLAW_BROWSER_BROKER_TOKEN --placeholder kc-ph-{rand} --value-stdin`, token on stdin only (C-04 / ADR-009, same path as `credential`). The sandbox and `ToolsStatus` see only the placeholder; the sbx proxy injects the real token into request headers bound for the broker host (W0-P03 §5.1). Rotated per reconcile, previous placeholder removed, removed on disable/Delete. The launcher's default `BrowserBrokerEndpoint` is `http://host.docker.internal:9443`. Not in `openclaw.json`: that file lives on the persisted `/home/node/.openclaw` mount (backups, snapshots, agent-readable), and the placeholder approach means no cleartext token ever enters the VM. | `TestRev3Item2TokenDeliveredViaCredentialProxy`, `TestRev3BrokerEndpointAndNoTokenInConfig` |
| 3 | `BrowserReady`/`BrowserSandboxVerified` set only after launch, inspect, identity verification and token binding. Dry-run reports neither and runs zero commands. | `TestRev3Item3StatusHonesty` |
| 4 | Seccomp path must be absolute, clean, named `seccomp-chromium.json`, outside agent-writable trees; in sbx mode exactly `/opt/kubeclaw/seccomp-chromium.json`. Before launch the Manager runs `sha256sum` in the sandbox (must equal the embedded W0-P08 hash) and `test -w` on file and dir (must fail, since `sbx exec` runs as the agent uid 1000). Relative overrides rejected. | `TestRev3StaticAuditAdditions` (seccomp cases, hash mismatch, writable, relative override) |
| 5 | `--user` requires `uid:gid`, both non-zero numerics. | `TestRev3StaticAuditAdditions` (`1000`, `1000:0`, `node:node`) |
| 6 | Host syntax check: RFC 1123 labels, 253/63 limits, and WHATWG IPv4 semantics (numeric last label must be a canonical dotted quad). | `TestRev3Item6NumericHosts` (resolver returns a public IP so only syntax can reject) |
| 7 | `--pids-limit=512 --memory=1g --memory-swap=1g` added and required exactly by the audit. | `TestRev3StaticAuditAdditions` |
| 8 | Flat sessions supported: `Target.attachToTarget` only with `flatten:true` on an owned target; the returned `sessionId` is registered as owned from the upstream response; `Target.detachFromTarget` only on owned sessions; any other `sessionId` rejected. | `TestRev3Item8FlatSessions` (unit + live create/attach/command/detach) |
| 9 | Browser joins a dedicated per-workload bridge `<sb>-bnet` (ICC disabled) instead of the default bridge; host/container/bridge networks rejected by audit. Chromium is forced through the egress proxy for every request: `--proxy-server=http://gateway.docker.internal:3128`, `--proxy-bypass-list=<-loopback>` (removes the implicit loopback bypass, so page JS to `127.0.0.1:9222` or a bridge/VM address goes to the policy-enforcing proxy instead of directly), `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`. All are required by the audit. | `TestRev3StaticAuditAdditions` (network and proxy cases) |

### Commands and results

- `go build ./internal/backend/docker/...`: PASS
- `go vet ./internal/backend/docker/...`: PASS
- `go test -race -count=1 ./internal/backend/docker/...`: PASS (all 6 packages)

### Residual risks and W3-P07 live checks (corrected)

- **Page JS is attacker-controllable.** `Runtime.evaluate`, `Runtime.callFunctionOn` and `Page.reload{scriptToEvaluateOnLoad}` run arbitrary script, which can navigate or `fetch` anywhere the browser network stack reaches; a 302 does the same. The W4-P05 reviewer proved live on Chromium 159 that this reaches a loopback `127.0.0.1:9222` DevTools listener and yields full browser-wide CDP (`Target.createTarget file:///etc/passwd` returned the file); Chromium accepts a DevTools WS whose Origin equals Host, so `--remote-allow-origins` does not help. That escape is now closed structurally: no TCP DevTools listener exists (pipe transport, addendum below). What remains reachable from page JS is intra-VM addresses such as the bridge gateway (an OpenClaw Gateway on `0.0.0.0:18789`); the forced proxy plus dedicated bridge mitigate that, and it is only as strong as Chromium honoring `<-loopback>` for every request type and the proxy denying loopback and private targets.
- **Not closed in this phase:** the browser container can still route directly to the VM bridge gateway if Chromium bypasses the proxy (a bug or an unproxied protocol); blocking that needs iptables in the VM or an `--internal` network plus an in-network proxy (runtime/network phases).
- **Proxy CA:** forced-proxy HTTPS needs Chromium to trust the Docker Sandboxes Proxy CA; headless-shell with a read-only rootfs and `HOME=/tmp` does not trust it yet. Until W3-P07 provisions it, HTTPS browsing fails closed.
- **DNS rebinding / 3xx TOCTOU** at the broker remains a time-of-check control; connect-time enforcement is the proxy.
- **Seccomp mount:** the Manager fails closed unless `/opt/kubeclaw/seccomp-chromium.json` in the VM matches and is not writable by uid 1000. Providing that read-only mount of `<BaseDir>/<sb>/tools/` is a runtime/storage change (outside ownership); until then a live launch refuses to start the browser.
- **Unverified assumptions for W3-P07:** see the addendum list below; also the sbx proxy forwards WebSocket upgrades to `host.docker.internal:9443` and substitutes the placeholder on them; `gateway.docker.internal` resolves inside the nested container; `sbx exec` passes stdin to `sha256sum`/`test`.
- **Composition (W3-P06):** `credential.Backend.BindCredentials` prunes sandbox-scoped custom secrets not in its plan, which would drop the broker token; tools must reconcile after credentials or the credential backend must preserve `KUBECLAW_BROWSER_BROKER_TOKEN`. A network allow rule for `host.docker.internal:9443` is required. OpenClaw must send `Authorization: Bearer $KUBECLAW_BROWSER_BROKER_TOKEN` on broker requests; `internal/openclaw` (not owned here) has no field for that yet.
- **Client support:** raw CDP clients that use `Target.createTarget` plus flat `Target.attachToTarget` work. `puppeteer.connect` and Playwright `connectOverCDP` are not supported: they need `Target.setDiscoverTargets`, `Target.setAutoAttach` and `Target.getTargets`/`getBrowserContexts`, which enumerate foreign contexts unless upstream events are filtered per context (follow-up).
- **Session lifetime:** every broker WebSocket gets a fresh pipe, and the launcher starts a fresh Chromium for it (`fork,max-children=1`), so context, owned targets and owned sessions reset per connection. Only one CDP client is served at a time (a second gets 409).

### Addendum: pipe transport (mandatory item 9 follow-up)

The coordinator's addendum made "no TCP DevTools listener" mandatory after the W4-P05 reviewer's live proof. I reconsidered and implemented the pipe approach using only the pinned image (my earlier "not feasible" note was wrong: the image's own socat can own Chromium's fds 3/4 without a shell).

- **Launcher:** `--entrypoint socat` (plus `--init`) with exactly two arguments:
  - `UNIX-LISTEN:/tmp/kubeclaw-<nonce>.sock,fork,max-children=1,mode=600,unlink-early`
  - `EXEC:/headless-shell/headless-shell --remote-debugging-pipe --disable-gpu --no-first-run --user-data-dir=/tmp/chrome-session --proxy-server=http\://gateway.docker.internal\:3128 --proxy-bypass-list=<-loopback> --force-webrtc-ip-handling-policy=disable_non_proxied_udp,fdin=3,fdout=4`

  socat `EXEC` uses execvp (no shell). Each connection starts a fresh Chromium wired to the connection through fds 3/4. The socket is `0600`, owned by uid 1000 on the container's private `/tmp` tmpfs, and reachable only through `docker exec -i <id>`.
- **Broker:** speaks Chromium's NUL-delimited pipe framing upstream. It only ever forwards canonical JSON, which escapes NUL, so a client cannot inject frames. No HTTP reaches Chromium at all: the broker answers `/json/version` itself and returns 403 for every other `/json*` route and for `/devtools/page/*` (use flat sessions).
- **Audit:**
  - Forbids `--remote-debugging-port`, `--remote-debugging-address`, `--remote-allow-origins` and `--remote-debugging-socket-name`, in any case or dash form.
  - Requires exactly one `--remote-debugging-pipe` and exactly `--proxy-bypass-list=<-loopback>`.
  - Pins the launcher shape: UNIX-LISTEN only (no TCP-LISTEN), socket mode, `max-children=1`, `EXEC` (not `SYSTEM`), `fdin=3,fdout=4`, and no extra socat options.
  - Accepts only a conservative character set in the EXEC string, with `:`/`,` backslash-escaped.
- **Tests:**
  - `TestRev3PipeNoTCPDevToolsListener`: every TCP DevTools flag form, launcher-shape bypasses, `<-loopback>` dropped or weakened, plus a check that the Manager's real launch argv contains the pipe flag and `<-loopback>` and no `9222`/`TCP`/`remote-debugging-port|address`/`remote-allow-origins`.
  - `TestRev3PipeBrokerBehavior`: no HTTP or page request dials the pipe, a second client gets 409, and NUL injection stays escaped.
  - `TestRev3Item1ForeignUpstreamRefused`: updated for the pipe tunnel.
- **Commands:** `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/...` all PASS (6 packages).

**W3-P07 blocking gate (must pass live before W3-P05 can be marked complete):**
1. **Launcher works:** the pinned headless-shell image's socat accepts the launcher address syntax (backslash-escaped `:`/`,` in `EXEC`, `fdin=3,fdout=4`, `max-children`), and Chromium starts with the pipe under `seccomp-chromium.json`, `--read-only` and uid 1000.
2. **No DevTools or non-DNS TCP listener:** `ss -ltn` / `/proc/net/tcp` inside the browser container show no DevTools listener and no TCP listener other than Docker's embedded DNS on `127.0.0.11` (expected on user-defined networks).
3. **Reviewer's attack reproduced and failing:** through the broker, `Runtime.evaluate` `location.href='http://127.0.0.1:9222/json/version'`, `fetch('http://127.0.0.1:9222/json/version')`, `new WebSocket(<any 127.0.0.1:9222 debugger URL>)` and a 302 to `127.0.0.1:9222` must all fail. A `Target.createTarget` with `file:///etc/passwd` must be denied by the broker.
4. **Proxy denies loopback and intra-VM:** with `<-loopback>`, page `fetch` to `127.0.0.1:<any>`, the bridge gateway and `:18789` are sent to the sbx proxy and denied.
5. **Tunnel works:** `sbx exec -i --no-input <sb> docker exec -i <id> socat STDIO UNIX-CONNECT:<socket>` yields a working CDP pipe session (stdin forwarded; see Revision 4).

## Revision 4

Live security review (pipe design held: no DevTools listener, B1 attack failed, `<-loopback>` worked, NUL injection impossible) left four blocking items. Base `f734e4f`. Status stays `review`.

### Item -> fix -> test

| # | Fix | Tests |
|---|-----|-------|
| 1 | `ExpectBrowserIdentity` pins the exact `Browser.getVersion` of the pinned digest: product `Chrome/159.0.8154.13`, revision `@4d790f9eb4c8abe65b8aaa3feba664e7c734ba56`, protocol `1.3` (`PinnedBrowser*` constants). I captured these values live with the production launcher argv, seccomp profile and hardening flags, over `docker exec -i <id> socat STDIO UNIX-CONNECT:...`; `--version` prints `Chromium 159.0.8154.13`. All fixtures now return the real response shape. | `TestRev4Item1PinnedBrowserIdentity` (live shape accepted; old `HeadlessChrome/` fixture, other build/revision/protocol and desktop Chrome rejected; Manager reconcile ready) |
| 2 | The tunnel is `sbx exec -i --no-input <sb> docker exec -i <id> socat STDIO UNIX-CONNECT:<socket>`. `sbx exec --help` (v0.54) confirms `--no-input` is a global "never prompt" flag and `-i/--interactive` keeps stdin open. The audit requires exactly that form. | `TestRev4Item2TunnelKeepsStdinOpen` (no `-i`, `-it`, `--interactive`, reordered, `-u root`, inner `docker exec` without `-i` rejected) |
| 3 | Header-derived errors no longer echo values (Host, Origin). Every broker error body and CDP error frame passes `CDPBroker.redact` (exact bearer-token replacement plus `RedactToolSecrets`), and `writeBrokerError` always redacts. The broker emits no log lines. | `TestRev4Item3TokenNeverEchoed` (token in Origin, Host, Authorization scheme, Upgrade, Connection, Sec-WebSocket-Key, an arbitrary header, a CDP method name and a navigate URL; asserts it is absent from every status line, header and body) |
| 4 | Manager-owned per-workload `brokerHost` (loopback listener on `BrokerPort`, ephemeral fallback when taken, so a second workload gets its own port). It is never tied to a Reconcile context. The CDPBroker behind it is reused when the container and nonce are unchanged, and swapped atomically (old broker closed, hijacked sessions killed) when the container changes. One bearer token and one placeholder per workload: no rotation on re-reconcile, so the sandbox env never goes stale. `Status` reports not-ready when the listener is gone; an unexpected `Serve` exit flips the tracked status. `StartBrokerServer` was removed (the listener always runs). | `TestRev4Item4BrokerLifetime` (re-reconcile after ctx cancel succeeds with same endpoint and placeholder, container kept, one `set-custom`; listener alive after cancel; second workload on its own port; Status not-ready after the listener stops; recovery reconcile) |

Non-blocking, same round:
- **Session cleanup:** `CDPBroker.Close` force-closes hijacked client and pipe conns and refuses new sessions. Test: `TestRev4BrokerCloseKillsHijackedSessions`.
- **Failure cleanup:** any failure after launch (bad id, inspect mismatch, identity, token bind, listener) runs `failBrowser`, which removes the container, `-bnet` network, broker, listener and token binding and records a not-ready status. A failed `docker run` also removes `-bnet`. Test: `TestRev4FailureCleanup`.
- **Placeholder rotation:** the placeholder is no longer rotated per reconcile. It changes only on disable, Delete or failure cleanup, after which OpenClaw must be restarted to pick up the new env (W3-P07 gate item 6).

### Commands and results

- Live: `docker run --rm --entrypoint /headless-shell/headless-shell <pinned> --version` printed `Chromium 159.0.8154.13`. The production launcher (same argv, seccomp, `--read-only`, uid 1000, caps dropped) started Chromium through the escaped EXEC string. `Browser.getVersion` over the pipe returned the pinned values on two consecutive connections (fork per session works). `/proc/net/tcp` was empty.
- `go build ./internal/backend/docker/...`: PASS
- `go vet ./internal/backend/docker/...`: PASS
- `go test -race -count=1 ./internal/backend/docker/...`: PASS (all 6 packages; tools run 3x race-clean)

### W3-P07 gate additions

6. **Placeholder freshness:** after disable/Delete/failure and re-enable, the broker token placeholder changes; OpenClaw keeps the old env value until its process restarts. Verify the composition restarts the gateway (or re-reads the env) after a re-bind.
7. **Stdin forwarding:** verify `sbx exec -i --no-input` forwards stdin and that the broker's VerifyUpstream succeeds end to end through sbx.

### Residual risks (documented)

- **uid-1000 socket rebind:** the CDP socket lives in the browser container's `/tmp`, owned by uid 1000. Any process running as uid 1000 *inside that container* (for example via `docker exec`) could unlink and rebind it. The agent can do that only with access to the VM's dockerd.
- **Broker policy is advisory against a hostile agent that controls the VM's dockerd.** Such an agent can `docker exec` into the browser container, read the pipe directly, or start its own Chromium. The broker protects the honest CDP path and the token; the enforcement point for egress is the sbx proxy (outside the VM), and the token never enters the VM in cleartext.
- One CDP client at a time per workload (409 for a second). Each session is a fresh Chromium.

## Revision 5

Independent re-review returned REVISE with two blocking items. Base `273775d`. Status stays `review`.

### Ordering contract

Tools reconcile before the launcher. The launcher has no static broker URL any more: `openclaw.Config.BrowserBrokerEndpointFunc` supplies the per-workload in-sandbox URL, wired to `(*tools.Manager).BrowserBrokerSandboxEndpoint` (the same value as `ToolsStatus.BrowserBrokerSandboxEndpoint`). The accessor returns an error unless the browser is ready and its listener is alive. When `tools.browser=true` and the source is missing, errors, or returns anything but `http://host.docker.internal:<port>` (port 1..65535, never 9222, no path, query or userinfo), `RenderConfig`/`Launch` fail closed and no openclaw.json is written.

### Item -> fix -> test

| # | Fix | Tests |
|---|-----|-------|
| B1 | Removed `Config.BrowserBrokerEndpoint` and `DefaultBrowserBrokerSandboxEndpoint` (static `host.docker.internal:9443`). `RenderConfig` resolves the endpoint per workload through `BrowserBrokerEndpointFunc` and validates it strictly. The ephemeral fallback in `startBrokerHost` stays, because the launcher now always renders the port the broker actually bound. A host process squatting 9443 therefore never receives OpenClaw traffic or the substituted token, and a second workload renders its own port. | `tools.TestRev5B1RenderedPortEqualsStatusPort` (preferred port squatted; two workloads; rendered `browser.brokerEndpoint` port == status port, != squatted port, distinct per workload; render fails before reconcile and after Delete), `openclaw.TestRev5B1BrokerEndpointFailsClosed` (nil source, source error, empty, other host, 127.0.0.1, 9222, no port, port 0, userinfo, path, https, leading-zero port, query all rejected) |
| B2 | `trackedTools.policyFP` is a SHA-256 over every input `initBroker` reads: raw `Network.Allow` rules, derived target allowlist, `AllowedBrokerHosts` (or the port-derived defaults), `AllowedBrokerOrigins`, port, session id, sbx/docker binaries and `DirectDocker`. A broker is reused only when container ID, nonce and fingerprint all match; otherwise a new broker is built and `host.swap` closes the old one. | `TestRev5B2PolicyChangeSwapsBroker` (reviewer payload: allow `example.com` then `other.org`; new broker has `AllowedTargetHosts == [other.org]`, old broker closed; unchanged policy still reuses; port, ref, rule, hosts and origins each change the fingerprint) |
| NB1 | Per-key mutex (`Manager.lockKey`) held for all of `Reconcile` (from the read of prev to the final write) and for `Delete`. | `TestRev5ConcurrentReconcileSameKey` (8 concurrent reconciles under `-race`: one endpoint, one `secret set-custom`) |
| NB2 | `AuditBrowserTunnelSpec(spec, sbxBin, dockerBin, containerID, nonce)` matches `spec.Bin` and the inner docker argv exactly against the configured paths (which must themselves have base `sbx`/`docker`, and the inner one must be allowlisted). `tunnelDialer` re-audits with the same configured paths. | `TestRev5TunnelAuditExactBinary` (`/tmp/evil/sbx`, bare `sbx` vs configured absolute, differing inner docker, other direct docker, configured `/bin/sh` all rejected); existing Rev3/Rev4 audit tests updated to the new signature |

### Commands and results

- `gofmt -l internal/backend/docker/openclaw internal/backend/docker/tools`: clean
- `go build ./internal/backend/docker/...`: PASS
- `go vet ./internal/backend/docker/...`: PASS
- `go test -race -count=1 ./internal/backend/docker/...`: PASS (all 6 packages)

### Residual risks

- The sbx proxy substitutes the token per host (`host.docker.internal`), not per port. OpenClaw now only targets the broker's own port, but an agent inside the sandbox can still send the placeholder to any `host.docker.internal:<port>` on purpose and leak the token to a host process on that port. The token grants only broker access, which the agent already has; port-scoped substitution needs sbx support.
- The broker port can change when the listener restarts (for example after it stopped underneath a ready workload). The composition must re-run `Launch` after every tools Reconcile so openclaw.json and the gateway pick up the new port (W3-P07 gate).
- No composer wires the two packages yet; the W3-P07 integration must set `BrowserBrokerEndpointFunc: toolsManager.BrowserBrokerSandboxEndpoint` and keep the tools-then-launcher order.

## Orchestrator acceptance (2026-11-27)

Independent focused re-review of Revision 5 (`d7825ba`): **PASS**. Status set to `complete`.

Carried to W3-P06/W3-P07 (non-blocking):
- The composer must set `BrowserBrokerEndpointFunc: toolsMgr.BrowserBrokerSandboxEndpoint` and re-run `Launch` after every tools Reconcile (stale-port window after listener restart).
- Rotate the broker token when a new `brokerHost` starts.
- The sbx proxy substitutes per host, not per port; track port-scoped substitution as an sbx dependency.
- `keyLocks` never pruned; dry-run status endpoint uses the preferred `BrokerPort`.
- Credential `BindCredentials` prunes unknown sandbox secrets (must keep `KUBECLAW_BROWSER_BROKER_TOKEN`); network allow for the broker port is needed; `internal/openclaw` needs a field for the broker bearer header.
- Live W3-P07 gate items 1-7 listed in Revisions 3-4.

## Orchestrator follow-up (2026-11-27, W3-P07 prerequisite)

W2-P06 Revision 1 renders `browser.brokerAuth` (header/scheme/tokenEnvVar reference). `TestRev3BrokerEndpointAndNoTokenInConfig` forbade "Bearer"/"BROKER_TOKEN" anywhere in openclaw.json; narrowed to forbid token material (`kc-cdp-`, `kc-ph-`) and assert `brokerAuth.tokenEnvVar` is the reference. `go test -race ./internal/backend/docker/openclaw/...`: ok. Carry: launcher does not set `RenderOptions.BrowserBrokerTokenEnvVar` (default matches `tools.BrokerTokenEnv`).

## Revision 6 (W3-P07 blocker)

Reopened for W3-P07 live blockers B5, B8 and B11 (`docs/roadmap/evidence/W3-P07-local-e2e.md`). B3 and B4 are out of scope pending the user ADR decision.

| Finding | Fix | Test |
|---|---|---|
| B11: broker token secret bound with `--host host.docker.internal` is never substituted (401) | `bindBrokerToken` binds with exactly one `--host localhost` (`BrokerTokenSecretHost`). sbx substitutes per host, not per port, so the real token is injected on any `localhost:<port>` the policy admits; the network backend admits only the internal `localhost:<broker port>` rule and rejects every user localhost or alias rule. | `TestW3P07B11BrokerSecretHostIsLocalhostOnly`; updated `TestRev3Item2TokenDeliveredViaCredentialProxy` |
| B5: placeholder env not exported to `sbx exec`; `OPENCLAW_GATEWAY_TOKEN` never provisioned | New `Config.GatewayPlaceholderEnvFunc` (env name to placeholder). The gateway exec gets `-e NAME=<placeholder>` per entry; values must match `^kc-ph-[A-Za-z0-9_-]{4,64}$` (non-secret by design, so host-visible argv carries no secret); names must be upper-case env names and not reserved (`OPENCLAW_*`, `NODE_OPTIONS`, `LD_*`, `DYLD_*`, proxy and CA vars, `PATH`, `HOME`, ...). The gateway is restarted when the placeholder set changes. The gateway token (`kc-gw-<64 hex>`) is generated once into host-only `<BaseDir>/<sandbox>/gateway-secrets/gateway.env` (0600, dir 0700, not mounted) and passed with `--env-file` to the gateway and health execs, never argv. A symlinked, non-0600 or tampered file fails closed. `DeleteGatewaySecrets(ref)` removes it. | `TestW3P07B5PlaceholderEnvAndGatewayToken`, `TestW3P07B5RejectsNonPlaceholderEnv` (15 negative subtests), `TestW3P07B5EnvFileTamperFailsClosed` (5 subtests) |
| B8: `<base>/<sb>/tools` left after delete | `Manager.Delete` removes the managed tools dir after browser cleanup (or with `Force`). `Lstat` on the sandbox dir and the tools dir; symlinks or non-directories are refused, nested symlinks are unlinked without traversal (`os.RemoveAll`). A caller-supplied `SeccompHostPath` is not touched. | `TestW3P07B8DeleteRemovesToolsDir`, `TestW3P07B8DeleteNoSymlinkFollow` (5 subtests) |

Verification: `go build`, `go vet`, `go test -race -count=1` on `./internal/backend/docker/tools/...` and `./internal/backend/docker/openclaw/...` ok; `go test ./internal/conformance/...` ok.

Handoff and carries:
- Composer (`test/e2e/local`, not owned here) must wire `GatewayPlaceholderEnvFunc` from the credential bind result plus `tools.ToolsStatus.BrowserBrokerTokenPlaceholder`, and call `DeleteGatewaySecrets` on `Down`. Host clients read the gateway token from `gateway.env`.
- Not verified live: `sbx exec --env-file` delivery and `-e` on a running sandbox (no sandbox was created). Re-run the W3-P07 live gate.
- Kit-supervised gateways (v3 kit entrypoint) and gateways started by another launcher process are not restarted on a placeholder change; they do not receive `-e` env. Kit mode needs its own env delivery.
- B3 (OpenClaw schema, `gateway.auth.mode: token` reading `OPENCLAW_GATEWAY_TOKEN`, broker auth) and B4 (browser placement) remain open for the ADR.

## Revision 7 (ADR-015 / B3)

Implements part A of ADR-015 in the launcher (B4 placement is out of scope here).

| Finding | Fix | Test |
|---|---|---|
| B3: no browser header auth; capability URL | New `Config.BrowserCDPURLFunc func(WorkloadRef) (string, error)`, wired to `(*tools.Manager).BrowserCDPURL`. `ParseBrowserCDPURL` accepts only `http://host.docker.internal:<port>/s/<capability>/` byte for byte: canonical decimal port 1..65535, never 9222, `<capability>` matching `^kc-ph-[A-Za-z0-9_-]{4,64}$`, plus a `net/url` round-trip check. Nil func, func error, or any deviation fails closed. `BrowserBrokerEndpointFunc` is deprecated and ignored. | `TestRev5B1BrokerEndpointFailsClosed`, `TestB3CDPURLContractNegative` (37 subtests: host variants, ports, scheme, userinfo, query, fragment, extra path, traversal, encoding, cap charset/length, whitespace, legacy endpoint) |
| Capability is a secret | Errors never include the URL, the capability, or the source error text. `RedactSecrets` redacts `/s/<segment>` before the placeholder-preserving patterns. `(*Launcher).DoctorSecrets(ref)` returns the validated capability for doctor `Secrets`. The launcher refuses placeholder env whose value equals the capability, so it never reaches `sbx exec -e` argv. | `TestB3CapabilitySecretHandling`, `TestB3CDPURLContractNegative` (no-echo assertion per subtest) |
| Status | `GatewayStatus.AuthMode` and probe results now report `token` (`RequiredGatewayAuthMode`); protocol stays 4. | `TestLauncherRepresentativeWorkflowAndRestartSupervision` |
| Test race | `TestW3P07B5PlaceholderEnvAndGatewayToken` read the gateway exec before the background starter recorded it (2/40 flakes); now waits for it. | 30x run PASS |

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/docker/openclaw/...` PASS; `go test ./internal/conformance/...` PASS.

Handoff:
- Composer (`test/e2e/local/composer.go`): replace `BrowserBrokerEndpointFunc: s.Tools.BrowserBrokerSandboxEndpoint` on the launcher with `BrowserCDPURLFunc: s.Tools.BrowserCDPURL`; set launcher `ModelGatewayEndpoint` (the in-sandbox Model Gateway URL), because a required gateway without an endpoint now fails closed; drop `KUBECLAW_BROWSER_BROKER_TOKEN` from `GatewayPlaceholderEnvFunc` if the tools manager uses that placeholder as the capability (the launcher refuses it); add `Launcher.DoctorSecrets(ref)` to doctor `Secrets`.
- `internal/backend/docker/tools/revision5_test.go` (`TestRev5B1RenderedPortEqualsStatusPort`) still builds the launcher with `BrowserBrokerEndpointFunc` and now fails; the tools owner must switch it to `BrowserCDPURLFunc` and `Config.Browser.CDPURL`.
- openclaw.json in the state mount now holds the capability (OpenClaw must read it). It is per workload and rotates on broker restart (ADR-015).
- Not verified live: sbx substitution of a placeholder in a URL path; the broker must validate the placeholder itself if it does not (ADR-015 §1).

## Revision 7 (ADR-015 / B4)

Implements ADR-015 part B (browser in a second sbx sandbox, capability-URL broker auth) and W3-P07 blocker B4. Scope: `internal/backend/docker/tools`. Status: review.

### Topology

```
OpenClaw sandbox
  -> sbx proxy (rule localhost:<port>) -> host 127.0.0.1:<port> CDP broker, path /s/<capability>/
  -> sbx exec -i --no-input <sb>-browser docker exec -i <id> socat STDIO UNIX-CONNECT:/tmp/kubeclaw-<nonce>.sock
  -> browser sandbox <sb>-browser (pinned shell kit, own dockerd) -> hardened headless-shell container (pipe CDP)
```

Live findings (sbx v0.54.0, throwaway `kc-adr015-*` sandboxes, all removed, `sbx ls`: `No sandboxes found`):
- `sbx create -t chromedp/headless-shell@...` fails (`write file /home/agent/AGENTS.md failed`: the image has no `agent` user). The pinned shell kit's own template ships `docker`/`dockerd` 29.10, so the browser sandbox uses that template and keeps the ADR-012 container hardening (seccomp profile, `--read-only`, cap-drop ALL, uid 1000, no `--no-sandbox`, pipe CDP) unchanged inside it.
- sbx substitutes custom-secret placeholders in headers only: a placeholder in the URL path and in the query string arrived unchanged at a host listener; `X-C:` and `Authorization:` headers were substituted. So the capability is the broker-side value itself (ADR-015 fallback), and no broker secret is bound anywhere.
- The proxy rewrites `Host` to `localhost:<port>`; `/json/version` therefore advertises `ws://host.docker.internal:<port>/s/<cap>/...` from config, not from `Host`.
- No port is published on the browser sandbox. The broker stays on host 127.0.0.1 and reaches Chromium only via `sbx exec`, so there is nothing to map to host localhost.
- sbx stops a sandbox with no sessions within about 30 s, killing the container. The Manager holds `sbx exec -i --no-input <bsb> docker wait <id>` as a keepalive (verified: running for 90 s+). When it ends, status turns not-ready.
- The browser sandbox's dockerd cannot pull under default deny (403). The image is pulled only when absent, with no container present, through sandbox-scoped allows for `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` and `production.cloudfront.docker.com` on 443. The rules are removed by id right after the pull, and launch is refused if any survives. `RepoDigests` must contain the pinned ref.
- The seccomp profile is staged as root, 0444, at `/opt/kubeclaw/seccomp-chromium.json` (`sbx exec -u root ... tee`, stdin); there are no mounts. Hash and non-writability checks are unchanged.
- `sbx rm` removes sandbox-scoped policy and secrets (verified); Delete also sweeps any rule or secret still scoped to the browser sandbox.

### Item -> fix -> test

| Item | Fix | Test |
|---|---|---|
| Browser sandbox per workload | `ensureBrowserSandbox`: `sbx create --no-input --no-progress --name <sb>-browser --memory 2g --static-mcp none <pinned kit>` (no path, `-p`, `-e`, `--mount`, `-t`). Every reconcile verifies `sbx inspect`: exact name, only the pinned kit, no secrets, no host or runtime mounts, no working dir, no ports, no MCP servers. All docker commands and the tunnel target the browser sandbox. | `TestADR015BrowserSandboxCreateAndIsolation` (create argv + 10 negative subtests: secrets, host/runtime mount, workspace, ports, wrong/extra kit, MCP, other name, non-JSON) |
| Own default-deny policy | Before launch, any allow applying to the browser sandbox on `**`, `*`, `**:<p>`, `0.0.0.0/0`, `::/0`, localhost, `127.*`, `::1`, `*.localhost`, `*.docker.internal` (host and gateway aliases) fails closed. Workload egress comes only from rules the network backend applies (composer). | `TestADR015BrowserSandboxPolicy` (14 forbidden resources, comma-joined string form, invalid JSON, allowed workload rule) |
| Image pull window | As above. | `TestADR015ImagePullWindow` (order allow < pull < run, sandbox-scoped, all rules removed before run, surviving rule fails closed, no window when image present) |
| Tunnel bound to the browser sandbox | `tunnelDialer` refuses an sbx tunnel whose sandbox is not the tracked browser sandbox. | `TestADR015TunnelBoundToBrowserSandbox`; `TestRev3Item1ForeignUpstreamRefused` updated |
| Capability URL | `BrokerPolicy.Capability` (`^kc-ph-[0-9a-f]{64}$`, 32 random bytes, matches the launcher's `kc-ph-` contract); exactly one of bearer or capability. `ServeHTTP` requires `/s/<cap>/` on every request including `/healthz`, compares SHA-256 digests in constant time, strips it before policy evaluation, never echoes it. The Authorization header is not accepted in capability mode. Fresh capability with every new CDPBroker (listener restart, container or policy change). `RedactToolSecrets` redacts 64-hex `kc-ph-` values while keeping short sbx placeholders. `(*Manager).BrowserCDPURL(ref)` returns `http://host.docker.internal:<port>/s/<cap>/` and fails closed when not ready. | `TestADR015CapabilityURLAuth` (valid; 12 rejected paths: missing, healthz, wrong, other workload, truncated, extended, upper-case, empty, no segment, `%2F`, query, short sbx placeholder; bearer header only; A's cap on B's broker; strip then policy; rotation and old cap rejected; not in argv/status), `TestADR015CapabilityPolicyValidation` |
| B11 superseded | No broker token secret is bound (`bindBrokerToken` removed); no localhost-wide substitution. | `TestW3P07B11BrokerSecretHostIsLocalhostOnly` (now: zero `set-custom`), `TestRev3Item2TokenDeliveredViaCredentialProxy` (now: capability auth, no secret) |
| Delete / disable | Delete and browser-disable run `sbx rm --no-input --force <sb>-browser` plus a policy/secret sweep; the OpenClaw sandbox is never touched; B8 tools-dir cleanup unchanged. Launch failures remove only the container and network. | `TestADR015DeleteAndDisableRemoveBrowserSandbox`, `TestW3P07B8*` |
| Keepalive | See above. | `TestADR015KeepaliveEndMarksNotReady`, `TestRev4FailureCleanup` (keepalive failure removes the container) |
| Launcher contract | `TestRev5B1RenderedPortEqualsStatusPort` uses `BrowserCDPURLFunc: m.BrowserCDPURL` and `Browser.CDPURL`. | same |

### Live run (`KUBECLAW_LIVE_ADR015=1 KUBECLAW_LIVE_ADR015_CLIENT=<client sb> go test -run TestLiveADR015 ./internal/backend/docker/tools/`)

PASS (16 s; Reconcile ready in 12 s with the image cached). Browser sandbox `kubeclaw-kc-adr015-live-browser`: pinned kit only, `secrets:null`, no mounts or ports, policy is default deny only. Container `1000:1000 ro=true capdrop=[ALL] secopt=2`, own bridge. TCP listeners in the container: only `127.0.0.11` (Docker DNS); in the browser VM, none on 9222 or the broker port. From a client sandbox through the sbx proxy with only `localhost:<port>`: valid capability 200, missing 401, wrong 401, `/healthz` without capability 401; `/json/version` advertises `ws://host.docker.internal:<port>/s/<cap>/devtools/browser/kubeclaw`.

W3-P05 loopback DevTools attack, through the broker against page JS on Chromium 159 in the browser sandbox (all failed as required):
- `fetch` `127.0.0.1:9222/json/version` and `localhost:9222`: `BLOCKED Failed to fetch`
- `new WebSocket('ws://127.0.0.1:9222/devtools/browser')`: `BLOCKED error`
- `fetch` host broker `localhost:<port>` and `host.docker.internal:<port>` with the valid capability: blocked
- `fetch` `host.docker.internal:18789`, `gateway.docker.internal:3128`, `169.254.169.254`: blocked
- `Page.navigate` to `127.0.0.1:9222`: denied by the broker (127.0.0.0/8)
- `Target.createTarget file:///etc/passwd`: denied by the broker (scheme)

Cleanup: `sbx ls`: `No sandboxes found`; no custom secrets; no `kc-adr015`/`kubeclaw-kc` rules remain.

### Commands and results

- `go build`, `go vet` on `./internal/backend/docker/tools/...` and `./internal/backend/docker/runtime/...`: ok
- `go test -race -count=1 ./internal/backend/docker/tools/... ./internal/backend/docker/runtime/... ./internal/conformance/...`: ok

### Composer and handoff (not owned here)

- Launcher: `BrowserCDPURLFunc: tools.BrowserCDPURL`. Do not pass a capability through `GatewayPlaceholderEnvFunc`; drop `ToolsStatus.BrowserBrokerTokenPlaceholder`/`KUBECLAW_BROWSER_BROKER_TOKEN` from it (now always empty). The capability rotates with each new broker, so re-render `openclaw.json` and restart the gateway after every tools Reconcile whose URL changed.
- Network: keep `BrowserBrokerEndpointFunc: tools.BrowserBrokerSandboxEndpoint` (rule `localhost:<port>` on the OpenClaw sandbox). Apply the workload's compiled allow rules, without the broker rule, to `tools.BrowserSandboxNameForRef(ref)` as well (ADR-012 point 4); until then the browser has no egress. Never add localhost or alias rules to the browser sandbox (tools refuses to launch).
- Order: tools Reconcile after network apply for the browser sandbox; tools Delete on `Down` (removes the browser sandbox).
- Doctor (W3-P06): redact `kc-ph-[0-9a-fA-F]{64}` and any `/s/<...>/` path segment; the capability lives in `openclaw.json` on the persisted state mount (bearer secret at rest, per-workload, rotated on broker restart).
- `test/e2e/local` live gate: replace the DirectDocker browser and the test-only `--host localhost` secret with this path.

### Residual risks

- The capability is at rest in `openclaw.json` (state mount, backups). Mitigated by per-workload scope, rotation and redaction.
- The image-pull window opens four registry hosts for the browser sandbox while it holds no browser. Docker Hub CDN host changes make the pull fail closed.
- The browser VM's `agent` user has passwordless sudo; nothing untrusted runs as `agent` there (only KubeClaw execs and dockerd), and Chromium stays confined by the container.
- HTTPS browsing through the sbx proxy still needs the proxy CA in Chromium (open since Revision 3).
- If sbx ever substitutes placeholders in URL paths, the capability (which has the `kc-ph-` shape) is not a registered placeholder, so nothing changes.

## Orchestrator acceptance, W3-P07 blocker + ADR-015 revisions (2026-11-27)

Combined independent W3 review: **PASS** (after orchestrator-applied W3-P03 Revision 6 NAT64 blocks). Orchestrator also made the W3-P01 post-start and post-409 re-inspect fail closed (`runtime/backend.go`; tests pass). Status set to `complete`.

Carried to W3-P07 rerun (non-blocking): browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present; preflight wildcard check misses `0.0.0.0/0` and `::/0`; `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms; `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled; capability at rest in openclaw.json; Docker Hub pull window; Chromium trust of the sbx proxy CA for HTTPS.
