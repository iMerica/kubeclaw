# W0-P03: Docker Policy and Credential Mediation Spike Evidence

- **Phase**: `W0-P03`
- **Date**: 2026-11-21
- **Baseline repository commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Reproducible spike**: [`hack/spikes/docker-policy/spike.sh`](../../../hack/spikes/docker-policy/spike.sh), [`hack/spikes/docker-policy/echo-server.py`](../../../hack/spikes/docker-policy/echo-server.py), [`hack/spikes/docker-policy/README.md`](../../../hack/spikes/docker-policy/README.md)

---

## 1. Tested Versions & CLI Surface

| Component | Exact Version / Digest | Notes |
|---|---|---|
| `sbx` CLI & `sandboxd` | `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`) | Apple Silicon host; signed in |
| Built-in `shell` kit | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` | Schema `v3`, Kind `sandbox`, Binary `bash` |
| OpenClaw image | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | `OpenClaw 2026.6.10`, Node `v24.16.0` |
| Global `sbx` baseline | `default-deny-all` + `local-policy` | Network: implicit deny fallback (`tcp,udp **`); Filesystem: read/write allow `**` |

### CLI Surface Inspection

- `sbx policy`: subcommands `allow`, `approval`, `check` (`network`, `http`), `deny`, `init`, `inspect`, `log`, `ls`, `profile`, `refresh`, `reset`, `rm`.
- `sbx secret`: subcommands `import`, `ls`, `rm`, `set` (built-in services + `--registry`), `set-custom` (Experimental).
- `sbx network`: **does not exist** as a top-level subcommand (`sbx network --help` prints root `sbx` help); all network rules live under `sbx policy <verb> network`.
- `sbx policy profile ls`: `No policy profiles found`.
- `sbx policy ls --wide` baseline:
  - `local-policy` (`default-fs-read-allow-all`, `default-fs-write-allow-all`, `EDITABLE: no` via CLI).
  - `default-deny-all` (`Implicit fallback when no applicable policy decides the request`, `tcp,udp`, `**`).

---

## 2. Locked Down (`default-deny-all`) Verification Inside Running MicroVM

Executed via `bash hack/spikes/docker-policy/spike.sh` inside `kubeclaw-w0p03-net` (`shell` kit + pinned OpenClaw image). MicroVM environment routes HTTP/HTTPS through `HTTP_PROXY`/`HTTPS_PROXY=http://gateway.docker.internal:3128`, DNS through `172.17.0.0` / `fdc3:3363:3d86::`, and trusts `PROXY_CA_CERT_B64` at `/etc/ssl/certs/ca-certificates.crt` (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`).

| Probe | Mechanism Inside MicroVM | Observed Result | Proxy / Policy Log Reason |
|---|---|---|---|
| `curl https://api.github.com` | `HTTPS_PROXY` (`forward`) | `HTTP/1.1 403 Forbidden` (`Approval required for api.github.com:443`) | `No matching allow rule (default deny)` |
| `curl --noproxy '*' https://api.github.com` | Direct DNS + `transparent` | `RC=6` (`Could not resolve host: api.github.com`) | `<dns proxy policy> DNS lookup blocked by proxy policy` |
| `curl http://example.com` | `HTTP_PROXY` (`forward`) | `HTTP/1.1 403 Forbidden` (`Approval required for example.com:80`) | `No matching allow rule (default deny)` |
| `curl --noproxy '*' http://example.com` | Direct DNS + `transparent` | `RC=6` (`Could not resolve host: example.com`) | `<dns proxy policy> DNS lookup blocked by proxy policy` |
| `curl https://1.1.1.1` | `HTTPS_PROXY` (`forward`) | `HTTP/1.1 403 Forbidden` (`Approval required for 1.1.1.1:443`) | `No matching allow rule (default deny)` |
| `curl --noproxy '*' https://1.1.1.1` | Direct IP TLS (`transparent`) | `RC=35` (`SSL_ERROR_SYSCALL`) | `No matching allow rule (default deny)` (`transparent` closes socket) |
| `curl https://dns.google/dns-query?name=example.com` | DoH via `HTTPS_PROXY` | `HTTP/1.1 403 Forbidden` (`Approval required for dns.google:443`) | `No matching allow rule (default deny)` |
| `socket.getaddrinfo("api.github.com", 443)` | VM DNS resolver (`172.17.0.0:53`) | `gaierror: [Errno -5] No address associated with hostname` | `DNS lookup blocked by proxy policy` |
| Raw UDP to `1.1.1.1:53` | Python `SOCK_DGRAM` | `TimeoutError: timed out` | `<udp proxy policy> Direct UDP connections not allowed` |
| Raw TCP to `1.1.1.1:{53,80,443,22}` | Python `SOCK_STREAM` (DNS/HTTP/non-TLS/SSH) | VM userspace TCP stack completes `SYN/ACK`, then proxy immediately sends EOF (`RECV 0 bytes: b''`) | `No matching allow rule (default deny)` (`transparent`) |

**Key observation**: Although `socket.create_connection(("1.1.1.1", 443))` completes a local TCP handshake with the virtual userspace network stack, `sandboxd` inspects the destination/initial payload and immediately tears down the connection with zero bytes returned when no rule permits it.

---

## 3. Policy Rule Semantics Matrix

All tests used `--sandbox kubeclaw-w0p03-net` so global Locked Down state remained clean.

| Rule / Feature | `sbx policy check` Result | Runtime Behavior Inside MicroVM | Notes / Caveats |
|---|---|---|---|
| Exact host allow (`api.github.com`) | `Allowed: api.github.com:443`; `gist.github.com:443` `Denied` | `200` via both `HTTPS_PROXY` and `--noproxy '*'` | DNS resolves (`140.82.114.6`) once host is allowed |
| Same-scope opposite rule (`allow` then `deny api.github.com`) | — | Refused by CLI (`error: deny network rule: ... conflicts with existing allow rule ... for tcp`) | Must `sbx policy rm network --id ...` first; cross-scope (global allow + sandbox deny) is allowed |
| Explicit deny over wildcard allow (`*.github.com` + `deny gist.github.com`) | `Denied` (`Deny kind: explicit`) | `403 Blocked by local rule for gist.github.com:443` | Explicit deny overrides allow without queuing approval |
| Single-label wildcard (`*.github.com`) | `api.github.com` `Allowed`; `github.com` (apex), `a.b.github.com`, `raw.githubusercontent.com` `Denied` | Matches single subdomain label only | **Does not match apex or nested subdomains** |
| Multi-label wildcard (`**.github.com`) | `api.github.com`, `github.com` (apex), `a.b.github.com` all `Allowed` | Matches apex + arbitrary subdomain depth | Critical for KubeClaw policy compiler parity |
| Bare host (no port): `example.com` | `:443`, `:80`, `:8443`, `:22` all `Allowed` | Allows **all TCP ports** | KubeClaw compiler must append `:443` unless ports are explicitly wide |
| Port-scoped rule: `example.com:443` | `:443` `Allowed`; `:80` and `:8443` `Denied` | `https://example.com` -> `200`; `http://example.com` -> `403` | Port suffix strictly enforced |
| HTTP L7 rule (`--method GET --path '/zen'`) | `check network` -> `Additional policy check required`; `check http GET /zen` -> `Allowed`; `POST /zen` & `GET /users/octocat` -> `Denied` | Via `HTTPS_PROXY`: `GET /zen` -> `200`, `POST /zen` -> `403 Approval required`, `GET /users/octocat` -> `403 Blocked by HTTP policy`. Via `--noproxy '*'`: `curl (35) SSL_ERROR_SYSCALL` | HTTP L7 rules force TLS MITM on `forward` proxy and **break `--noproxy '*'` / transparent clients** (`l7 enforcement unavailable`); unsupported on `--cloud` |
| HTTP query rule (`--query 'q=kubeclaw'`) | `check http` `?q=kubeclaw` `Allowed`; `?q=other` `Denied` | Enforced via MITM `forward` proxy | ASCII case-insensitive path/query matching |
| Direct IP allow (`1.1.1.1:443`) | `Allowed: 1.1.1.1:443` | `301` via both `HTTPS_PROXY` and `--noproxy '*'` | CIDR prefixes (`10.0.0.0/8`) also supported |
| Host allow + resolved-IP CIDR deny (`example.com:443` + deny `/32` & `/128` for all resolved IPs) | `check network example.com:443` still reports `Allowed` (read-only check skips DNS) | Both `HTTPS_PROXY` (`502 Bad Gateway` on `forward-bypass`) and `--noproxy '*'` (`SSL_ERROR_SYSCALL` on `transparent`) blocked (`Denied by local rule` on `net:cidr:...`) | Read-only `sbx policy check` diverges from runtime when DNS resolves to a denied CIDR |
| UDP rule (`--protocol udp 1.1.1.1:53`) | `Denied` (`uDP egress is disabled; enable experimental features and feature.udp-egress to use UDP`) | CLI prints warning on add; UDP traffic timed out; `sbx policy rm network` lacks `--protocol` flag and must remove by `--id` | UDP egress is disabled by default in `sbx v0.54.0` |

---

## 4. Known Hostname Enforcement Limitations & Bypass Proofs

Every documented limitation in `sbx policy --help` and Docker Sandboxes local network-rules docs (`docs.docker.com/ai/governance/local/network-rules/`) was tested executably inside `kubeclaw-w0p03-net`:

1. **Non-decrypted TLS inner `Host` / `:authority` unchecked (`forward-bypass` / `transparent`)**:
   - **Rule**: `example.com:443` (plain network rule, no HTTP L7 rule, no secret).
   - **Observed TLS cert**: `issuer=C = US, O = SSL Corporation, CN = Cloudflare TLS Issuing ECC CA 3` (`sandboxd` does **not** decrypt TLS).
   - **Executable proof**: Opening `CONNECT example.com:443` with TLS SNI `example.com` and sending encrypted `HEAD / HTTP/1.1` with `Host: denied.invalid` reached Cloudflare's edge (`HTTP/1.1 403 Forbidden` from origin, not proxy).
   - **Contrast with L7 HTTP rule**: Adding `--method GET --path '/**'` forced TLS MITM (`issuer=... O = Docker Sandboxes, CN = Docker Sandboxes Proxy CA`), and `Host: denied.invalid` was intercepted and blocked by `sandboxd` (`<host header mismatch>: Blocked: host header mismatch`).
2. **Cleartext HTTP keep-alive / pipelining on `transparent` and `CONNECT` tunnels**:
   - **Rule**: `example.com:80`.
   - **Executable proof (same TCP socket)**:
     - `transparent` (direct TCP `:80`, no `HTTP_PROXY`): Request 1 (`Host: example.com`) -> `HTTP/1.1 200 OK`; Request 2 (`Host: denied.invalid`) -> **`HTTP/1.1 409 Conflict` from Cloudflare** (bypassed `sandboxd`).
     - `CONNECT example.com:80` tunnel: Request 1 (`Host: example.com`) -> `HTTP/1.1 200 OK`; Request 2 (`Host: denied.invalid`) -> **`HTTP/1.1 409 Conflict` from Cloudflare** (bypassed `sandboxd`).
     - Direct `HTTP_PROXY` (absolute-form `HEAD http://...`): Request 1 -> `200 OK`; Request 2 (`http://denied.invalid/`) -> **`HTTP/1.1 403 Forbidden` from proxy** (every request inspected).
3. **Unnamed-host / shared-IP resolution fallback**:
   - **Rule**: `example.com:443` allowed; `one.one.one.one:443` explicitly denied.
   - **Executable proof**: Resolving `example.com` -> `172.66.147.243` inside the microVM and opening a raw TLS socket directly to `(172.66.147.243, 443)` with **no SNI** was **allowed** by `sandboxd` (logged under `ALLOWED REQUESTS` as `example.com:443 transparent`), reaching Cloudflare's TLS handshake (`SSLV3_ALERT_HANDSHAKE_FAILURE` because Cloudflare edge requires SNI).
4. **Shared-IP co-hosting**: Because network-only rules evaluate SNI/resolved IP without inspecting inner HTTP `Host`, any denied domain co-hosted on the same IP as an allowed domain can be reached by connecting with the allowed domain's SNI (or unnamed IP) and sending the denied `Host` inside the encrypted stream.
5. **Default filesystem rules are wide open (`allow **`)**: `local-policy` permits all read/write paths inside the microVM and is non-editable via CLI; host filesystem confidentiality depends strictly on explicit `virtiofs` workspace/mount boundaries.
6. **Locked Down preset queues approval prompts**: Unmatched requests under `default-deny-all` return `Approval required for <host>:<port>` and create entries in `sbx policy approval ls` (auto-cleared on `sbx rm`), rather than failing silently as an explicit deny.
7. **HTTP L7 and UDP rules are not portable to `sbx --cloud`**: `sbx policy allow/deny --help` documents that `--cloud` rejects `--method`, `--path`, `--query`, and `--protocol`.

---

## 5. Credential Mediation Verification (`sbx secret`)

Tested in `kubeclaw-w0p03-cred` (`shell` kit + OpenClaw image) using synthetic dummy credentials against a local host HTTP echo server (`echo-server.py` on `0.0.0.0:64621`, `HOST_IP=192.168.1.162`) and public echo endpoints (`postman-echo.com`, `httpbin.org`).

### 5.1 Custom Secret Mediation (`sbx secret set-custom`)

Configured via stdin (`--value-stdin`) with `--placeholder 'kc-ph-{rand}'` / `'kc-https-{rand}'`:
- `KUBECLAW_TEST_SECRET` -> `--host 192.168.1.162` (real dummy value: `kc-synthetic-http-secret-00001`)
- `KUBECLAW_HTTPS_SECRET` -> `--host postman-echo.com` (real dummy value: `kc-synthetic-https-secret-00002`)

Observed results inside and outside `kubeclaw-w0p03-cred`:

| Check | Target / Transport | Observed Result | Secret Stays Outside VM? |
|---|---|---|---|
| In-VM environment & filesystem scan | `env`, `/etc`, `/home/node`, `/tmp`, `/run` | Only placeholders visible (`KUBECLAW_TEST_SECRET=kc-ph-0oEGz8zu1qahYyS3`, `KUBECLAW_HTTPS_SECRET=kc-https-f6JlNEAs2JgjnEln`); 0 matches for real dummy values | **Yes** |
| HTTP proxy -> matching `--host` (`192.168.1.162`) | `POST http://192.168.1.162:64621/match?q=$KUBECLAW_TEST_SECRET` via `HTTP_PROXY` | Server received **real secret** in headers `Authorization: Bearer kc-synthetic-http-secret-00001` and `X-Custom-Auth: kc-synthetic-http-secret-00001`, while query `?q=kc-ph-...` and body `body_tok=kc-ph-...` remained **placeholder** | **Yes** (headers only) |
| Transparent (`--noproxy '*'`) -> matching `--host` | `GET http://192.168.1.162:64621/transparent` with `--noproxy '*'` | Server received **placeholder** `Authorization: Bearer kc-ph-0oEGz8zu1qahYyS3` (no substitution) | **Yes** (not substituted) |
| HTTP proxy -> non-matching allowed host | `GET http://host.docker.internal:64621/non-matching` (`localhost:64621` allowed, not in `--host`) | Server received **placeholder** in `Authorization` and `X-Custom-Auth` | **Yes** (not leaked) |
| HTTPS proxy -> matching `--host` (`postman-echo.com`) | `GET https://postman-echo.com/headers` via `HTTPS_PROXY` | Proxy MITM'd TLS (`Docker Sandboxes Proxy CA`) and substituted `authorization: Bearer kc-synthetic-https-secret-00002` | **Yes** |
| HTTPS proxy -> non-matching allowed host (`httpbin.org`) | `GET https://httpbin.org/headers` via `HTTPS_PROXY` | Server received **placeholder** `Authorization: Bearer kc-https-4XdhrXZ3AkcRBUQb` | **Yes** (not leaked) |

### 5.2 Supported vs. Unsupported Credential Mediation Paths

- **Supported (`sbx secret set-custom`, Experimental)**:
  - Substitutes placeholders inside **HTTP request headers** (both `Authorization` and arbitrary headers like `X-Custom-Auth`) over `HTTP_PROXY`/`HTTPS_PROXY` (triggers MITM TLS for matching `--host`) when the target host matches `--host` (exact host, IP, `*`, or `**`).
  - Supports `--value-stdin`, `--command`, and `--ref` (`op://`, AWS Secrets Manager ARN).
- **Unsupported / Gaps for KubeClaw Local Backend**:
  - **Query parameters & POST/JSON bodies**: Placeholders in URL query strings or request bodies are **not** replaced (breaks APIs passing keys in query params or body payloads).
  - **Transparent (`--noproxy '*'`) & non-HTTP TCP/UDP protocols**: Bypass placeholder substitution completely.
  - **Built-in `sbx secret set` with `shell` kit + OpenClaw**: `GH_TOKEN=gho_sbxproxymanaged000000000000000000000` is auto-populated in `shell` kit regardless of stored secrets, whereas storing `sbx secret set anthropic` did **not** inject `ANTHROPIC_API_KEY` into the `shell` kit microVM environment. For `shell` + OpenClaw, KubeClaw must either use `sbx secret set-custom --host <provider> --env <VAR>` (for header-based auth) or route model calls through a host/external model gateway.
  - **`--no-verify` constraint**: `sbx secret set --no-verify` fails unless `--ref` or `--command` is used.
  - **Sandbox-scoped removal**: `sbx secret rm --placeholder <ph>` does **not** remove sandbox-scoped custom secrets unless `--sandbox <name>` is also passed.
  - **Cloud divergence**: `sbx --cloud secret set-custom` supports exact DNS names only (no IP/wildcards) and sets `--header` via `--format` rather than placeholder substitution.
  - **Single OAuth/credential slot per built-in provider** (per Docker docs): concurrent distinct OAuth logins for one provider overwrite each other.

---

## 6. Captured Policy Logs (`sbx policy log`)

Representative excerpt captured from `sbx policy log kubeclaw-w0p03-net --limit 25` during `spike.sh`:

```text
  BLOCKED REQUESTS
  SANDBOX              TYPE      HOST                                                PROXY            RULE                                                                                                                                      REASON                                                                                  LAST SEEN         COUNT
  kubeclaw-w0p03-net   network   denied.invalid:80                                   forward          no applicable policies for op(action=net:connect:tcp, resource=net:domain:denied.invalid:80)                                              No matching allow rule (default deny)                                                   13:05:04 21-Nov   3
  kubeclaw-w0p03-net   network   denied.invalid:443                                  forward          <host header mismatch>                                                                                                                    Blocked: host header mismatch                                                           13:05:03 21-Nov   3
  kubeclaw-w0p03-net   network   example.com:443                                     transparent      denied: rule "local:8211dc50-19fb-41ef-a156-cb224d804da7" matched op(action=net:connect:tcp, resource=net:cidr:2606:4700:10::6814:179a)   Denied by local rule                                                                    13:05:00 21-Nov   1
  kubeclaw-w0p03-net   network   example.com:443                                     forward-bypass   denied: rule "local:8211dc50-19fb-41ef-a156-cb224d804da7" matched op(action=net:connect:tcp, resource=net:cidr:2606:4700:10::6814:179a)   Denied by local rule                                                                    13:05:00 21-Nov   1
  kubeclaw-w0p03-net   network   api.github.com:443                                  transparent      l7 enforcement unavailable                                                                                                                HTTP policy requires L7 enforcement, which is unavailable for transparent connections   13:04:57 21-Nov   3
  kubeclaw-w0p03-net   network   api.github.com:443                                  forward          HTTP request (query redacted)                                                                                                             No matching allow rule (default deny)                                                   13:04:57 21-Nov   6
  kubeclaw-w0p03-net   network   gist.github.com:443                                 forward          denied: rule "local:8d077628-a359-41e2-89d3-2d3a2b3b10b9" matched op(action=net:connect:tcp, resource=net:domain:gist.github.com:443)     Denied by local rule                                                                    13:04:52 21-Nov   1
  kubeclaw-w0p03-net   network   1.1.1.1:53                                          network          <udp proxy policy>                                                                                                                        Direct UDP connections not allowed                                                      13:04:48 21-Nov   3
  kubeclaw-w0p03-net   network   api.github.com                                      network          <dns proxy policy>                                                                                                                        DNS lookup blocked by proxy policy                                                      13:04:48 21-Nov   12

  ALLOWED REQUESTS
  SANDBOX              TYPE      HOST                 PROXY            RULE          REASON   LAST SEEN         COUNT
  kubeclaw-w0p03-net   network   example.com:80       forward                                 13:05:04 21-Nov   3
  kubeclaw-w0p03-net   network   example.com:80       forward-bypass                          13:05:04 21-Nov   3
  kubeclaw-w0p03-net   network   example.com:80       transparent                             13:05:04 21-Nov   3
  kubeclaw-w0p03-net   network   example.com:443      transparent                             13:05:02 21-Nov   3
  kubeclaw-w0p03-net   network   example.com:443      forward-bypass                          13:05:02 21-Nov   9
  kubeclaw-w0p03-net   network   1.1.1.1:443          transparent                             13:04:58 21-Nov   3
  kubeclaw-w0p03-net   network   api.github.com:443   forward          l7-required            13:04:57 21-Nov   3
```

---

## 7. Implications for KubeClaw Policy Compiler (`W0-P11` / Wave 2 / Wave 3)

1. **Port specification is mandatory**: Compile `host: api.github.com` to `api.github.com:443` (or explicit requested ports) unless the user intends all TCP ports, because bare hostnames in `sbx policy` allow every TCP port (`22`, `80`, `8443`, etc.).
2. **Wildcard semantics**: Map single-label wildcards (`*.slack.com`) directly to `*.slack.com`, and apex+multi-label wildcards to `**.domain`; never confuse `*` with `**`.
3. **Fail closed on unsupported features**:
   - Reject UDP policies locally unless `feature.udp-egress` is proven enabled (currently disabled by default in `sbx v0.54.0`).
   - Do not assume HTTP L7 rules work for clients that bypass `HTTP_PROXY`/`HTTPS_PROXY` (`transparent` rejects L7 rules).
   - Recognize that without an HTTP rule or custom secret, `sbx` does **not** MITM TLS (`forward-bypass`), exposing the shared-IP / inner-`Host` bypass unless HTTP inspection or strict destination controls are active.
4. **Credential mediation**: Use `sbx secret set-custom` (header-only substitution over `HTTP_PROXY`/`HTTPS_PROXY`) or host/external model gateway; fail closed if a user requests query/body credential injection or non-HTTP protocol credential mediation.

---

## 8. Post-Cleanup Verification

After `spike.sh` finished:
- `sbx policy ls --wide`: Only `local-policy` (`filesystem:read/write **`) and `default-deny-all` (`network deny tcp,udp **`) present.
- `sbx secret ls`: `No secrets found`.
- `sbx ls`: `No sandboxes found`.
- `sbx policy check network api.github.com`: `Denied: api.github.com:443` (`no matching allow rule (default deny)`, exit code `1`).
- `shellcheck -x hack/spikes/docker-policy/spike.sh`: exit `0`.
- `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw`.
