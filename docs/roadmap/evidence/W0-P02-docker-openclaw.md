# W0-P02: Docker Sandbox OpenClaw Spike Evidence

- **Phase**: `W0-P02`
- **Date**: 2026-11-21
- **Baseline repository commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Reproducible spike**: [hack/spikes/docker-sandbox/spike.sh](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/docker-sandbox/spike.sh) ([README.md](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/docker-sandbox/README.md))

---

## 1. Tested Versions & Artifacts

| Component | Exact Version / Digest | Notes |
|---|---|---|
| `sbx` CLI & `sandboxd` | `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`) | Installed via Homebrew Cask (`/opt/homebrew/Caskroom/sbx/0.54.0/Sbx.app/Contents/MacOS/sbx`) |
| Built-in `shell` kit | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` | Schema `v3`, Kind `sandbox`, Binary `bash` |
| OpenClaw image | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | `OpenClaw 2026.6.10`, Node `v24.16.0`, `git version 2.39.5` |
| Guest kernel / arch | `Linux 7.0.14 #1 SMP PREEMPT ... aarch64 GNU/Linux` | Apple Virtualization (`containerd-shim-nerdbox-v1`) |
| Global `sbx` policy | `default-deny-all` + `local-policy` (unchanged) | Network: deny fallback; Filesystem: read/write allow `**` |

### `sbx` CLI Inspection

- `sbx create --help` built-in agents: `claude, codex, copilot, cursor, devin, docker-agent, droid, kiro, opencode, shell`. OpenClaw is **not** a built-in `sbx` agent name.
- Running OpenClaw works directly with the built-in `shell` kit plus `-t ghcr.io/openclaw/openclaw:2026.6.10@sha256:...`, which assembles an image running as `uid=1000(node) gid=1000(node)` with `/app/dist/index.js` and `/app/openclaw.mjs` intact.
- `sbx kit inspect docker.io/sbx/shell:latest`:
  - `Schema: v3`, `Kind: sandbox`, `Policies: none`
  - `Run Options: -c exec "$@" bash bash -l`

---

## 2. Reproducible Commands & Observed Outputs

All lifecycle checks below were executed via `./hack/spikes/docker-sandbox/spike.sh` (exit code `0`) and verified against `sbx` v0.54.0 with Locked Down (`default-deny-all`) policy preserved.

### 2.1 Sandbox Creation & Inspection

Command:

```bash
sbx create --no-input \
  --name kubeclaw-w0p02-spike \
  -t ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1 \
  shell "${WS_DIR}"
sbx inspect kubeclaw-w0p02-spike
```

Observed output (abbreviated path hash):

```text
  SANDBOX
    Name:       kubeclaw-w0p02-spike
    Agent:      shell
    Kit:        docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4
    Workspace:  /var/folders/09/_np5gfw96_x7dssgvw6mypkw0000gn/T/kubeclaw-w0p02.JHfDC7/workspace (rw)
    Image:      ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1
    CPU:        14
    Memory:     18 GiB

    State:                   running (1s)
    Image:                   sandbox-kit-assembled:98aa66f51a0ac84d
    Image digest:            sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1
    Network policy:          global (local policy)
    Mount policy:            allowed
    Proxy:                   172.17.0.0:3128
```

### 2.2 Shell Execution & Host Filesystem Isolation

Command:

```bash
sbx exec kubeclaw-w0p02-spike sh -c 'id && uname -a && node --version && node /app/dist/index.js --version && git --version'
```

Observed output:

```text
uid=1000(node) gid=1000(node) groups=1000(node)
Linux kubeclaw-w0p02-spike 7.0.14 #1 SMP PREEMPT Sat Nov  7 12:30:28 UTC 2026 aarch64 GNU/Linux
v24.16.0
OpenClaw 2026.6.10
git version 2.39.5
OK: host sentinel (/var/folders/09/_np5gfw96_x7dssgvw6mypkw0000gn/T//kubeclaw-w0p02.JHfDC7/host-only-secret.txt) and /Users are unreachable inside microVM
```

Note on filesystem isolation:
- The workspace directory is bind-mounted into the microVM at its identical host path via `virtiofs` (`host on <WS_DIR> type virtiofs (rw,nosuid,nodev,relatime)`).
- Host paths outside explicitly mounted workspaces (`/Users`, sibling host temp files) do not exist inside the microVM.

### 2.3 OpenClaw Gateway Startup, Health, Port Publish & Default-Deny Egress

Inside the microVM, `/home/node/.openclaw/openclaw.json` was configured with `gateway.mode = "local"`, `gateway.bind = "lan"`, `gateway.port = 18789`, `gateway.auth.mode = "token"` (ephemeral local test token), and `node /app/dist/index.js gateway` started in background.

Observed output:

```text
OpenClaw Gateway TCP 18789 ready after 4s
Gateway event loop: ok max=70ms p99=70ms util=0.282 cpu=0.418
Agents: main (default)
Heartbeat interval: 30m (main)
Session store (main): /home/node/.openclaw/agents/main/sessions/sessions.json (0 entries)

  Published 127.0.0.1:18789 -> 18789/tcp4

  HOST IP     HOST PORT   SANDBOX PORT   PROTOCOL
  127.0.0.1   18789       18789          tcp4

Host HTTP GET http://127.0.0.1:18789/ -> 200
```

Gateway startup logs (captured in initial interactive run) showed all 7 built-in plugins loading (`browser, canvas, device-pair, file-transfer, memory-core, phone-control, talk-voice`), `http server listening`, and `[gateway] ready`.

Under Locked Down (`default-deny-all`) egress policy:
- `curl -sS -i --max-time 5 https://example.com` routed via `https_proxy=http://gateway.docker.internal:3128` returned:
  ```text
  HTTP/1.1 200 OK

  HTTP/1.1 403 Forbidden
  Content-Length: 90
  Content-Type: text/plain

  Approval required for example.com:443.
  ```
- `sbx policy log` also recorded OpenClaw's background update check (`registry.npmjs.org:443`) blocked with `No matching allow rule (default deny)`.
- Pending approval entries created during the blocked test were automatically cleared when `sbx rm --force` removed the sandbox.

### 2.4 Git Operations Inside MicroVM

Command inside microVM:

```bash
cd "${WS_DIR}" && printf 'written from microVM\n' > vm-file.txt && git add vm-file.txt && git commit -m 'commit from microVM'
```

Observed output on host (`git -C "${WS_DIR}" log --oneline -n 2`):

```text
68e4073 (HEAD -> main) commit from microVM
dcbd715 host init
```

### 2.5 Stop / Start (Restart) & State Persistence Matrix

Observed behavior across `sbx stop kubeclaw-w0p02-spike` -> `sbx exec kubeclaw-w0p02-spike ...`:

- `sbx stop` transitioned sandbox status to `○ stopped`.
- `sbx exec` on a stopped sandbox automatically started it (`✓ sandbox kubeclaw-w0p02-spike — started`, status `● running`).
- Published port mapping `127.0.0.1:18789 -> 18789/tcp4` persisted across stop/start.
- **Process supervision gap**: PID 1 in `shell` kit is `sh -c trap 'kill -TERM -1; wait' TERM; sleep infinity & wait`. Backgrounded `node /app/dist/index.js gateway` stopped on `sbx stop` and did **not** auto-restart when the microVM started again; it had to be re-invoked explicitly (verified in standalone test: restarted in 4s and returned `HTTP 200`).

#### Persistence Matrix

| Path / Resource | Inside MicroVM Mount | Across `sbx stop` / start | Across `sbx rm --force` | With Explicit `STATE_DIR:/home/node/.openclaw` |
|---|---|---|---|---|
| Host workspace (`<WS_DIR>`) | `virtiofs` (`rw`) | **Persists** | **Persists** (on host) | **Persists** |
| OpenClaw state (`/home/node/.openclaw`) | `/` `overlay` upperdir | **Persists** | **Deleted** | **Persists** (on host `virtiofs`) |
| User home (`/home/node`) | `/` `overlay` upperdir | **Persists** | **Deleted** | **Deleted** (except `.openclaw` mount) |
| `/tmp` (`/tmp/persist-tmp.txt`) | `/` `overlay` upperdir (NOT `tmpfs`) | **Persists** | **Deleted** | **Deleted** |
| `/run`, `/dev`, `/dev/shm`, `/run/secrets` | `tmpfs` | Ephemeral (memory) | **Deleted** | **Deleted** |
| Background Gateway process | Process table | **Terminated** (manual/kit restart needed) | **Terminated** | **Terminated** |
| Published host port (`18789`) | `sandboxd` port mapping | **Persists** | **Removed** | **Removed** |

Explicit OpenClaw state mount verification (`spike.sh` step 9):

```text
  SANDBOX
    Workspace:  .../workspace (rw)
                .../openclaw-state → /home/node/.openclaw (rw)
host on /home/node/.openclaw type virtiofs (rw,nosuid,nodev,relatime)
OK: explicit host state mount persisted across sbx rm
```

---

## 3. Known Local-Runtime Limitations & Failure Modes

1. **No built-in OpenClaw `sbx` agent**: `sbx` ships kits for `claude`, `codex`, `shell`, etc., not `openclaw`. KubeClaw must either layer `shell` + `-t <pinned-openclaw-image>` or author a custom `sbx` kit (`v3` `spec.yaml` / `sbx kit pack`) whose entrypoint supervises `openclaw gateway`.
2. **Process lifecycle on restart**: With the `shell` kit, PID 1 is `sleep infinity`, so OpenClaw Gateway does not auto-start on `sbx create` or restart after `sbx stop` -> `sbx exec`.
3. **`--clone` mode failed with OpenClaw custom template**:
   - Command: `sbx create --no-input --clone --name w0p02-clone-test -t ghcr.io/openclaw/openclaw:2026.6.10@... shell /tmp/w0-p02-ws`
   - Result: Failed at boot with `error: failed to run sandbox container` (exit 1; `sbx` rolled back the failed sandbox cleanly). Do not rely on `--clone` with the `shell` + OpenClaw template without deeper kit integration.
4. **`/tmp` is persistent across stop/start**: In the microVM, `/tmp` resides on the 20 GiB rootfs `overlay` upperdir rather than `tmpfs`, so scratch files in `/tmp` survive `sbx stop`/`start` until `sbx rm`.
5. **Interactive `sbx rm` prompt**: `sbx rm <name>` blocks on `y/N` confirmation unless `--force` (`-f`) is passed; automation must always pass `--force` (and `--no-input` on `create`).
6. **Host Keychain / daemon socket access under macOS sandboxes**: When `sbx` is invoked from a restricted macOS sandbox without `~/.sbx/run` and Keychain access, `sbx policy ls` / `sbx settings ls` fail (`error: docker login service unavailable ... (-50)` or `lstat ~/.sbx/run: operation not permitted`).
7. **Default filesystem policy is `allow **`**: `local-policy` allows read/write `**` for any path inside the microVM; isolation from the host depends strictly on which host directories are explicitly bind-mounted via `virtiofs`.
8. **MITM TLS proxy & background checks**: `sbx` intercepts outbound HTTPS via `gateway.docker.internal:3128` using `PROXY_CA_CERT_B64` (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`). Unapproved outbound traffic (including OpenClaw's npm update check) returns HTTP `403` and queues entries in `sbx policy approval ls` until dismissed or sandbox removal.

---

## 4. Headless / CI Feasibility & Account Requirements

### Platform & Virtualization Requirements

- **macOS (local primary)**: Tested on Apple Silicon with `kern.hv_support=1` (`sbx diagnose`: 17 passed, 3 skipped). Uses Apple Virtualization (`containerd-shim-nerdbox-v1`, `mkfs.erofs`, `mkfs.ext4`) and `sandboxd`. Does **not** require Docker Desktop. Intel Macs are not supported for local sandboxes per upstream docs.
- **Linux CI hosts**: Upstream Docker Sandboxes documentation requires 64-bit Linux (Ubuntu 24.04+ or equivalent), `/dev/kvm` hardware virtualization with the runner user in the `kvm` group, and **nested virtualization** if the CI runner itself is a VM. Standard hosted GitHub Actions `ubuntu-latest` VMs without nested KVM cannot run local `sbx` microVMs; self-hosted bare-metal or KVM-enabled runners (or macOS Apple Silicon runners) are required for local-backend CI.

### Docker Account / Auth / Headless Operation

- **Authentication**: `sbx` requires Docker sign-in (`sbx diagnose` checks `Authentication — authenticated`). Interactive `sbx login` uses browser OAuth (unsuitable for headless CI).
- **CI non-interactive login**: `sbx login --help` documents headless PAT authentication:
  ```bash
  echo "$DOCKER_PAT" | sbx login --username "$DOCKER_USER" --password-stdin
  ```
- **Non-interactive flags**: Use `--no-input` on `sbx create` / global commands and `--force` on `sbx rm` to prevent interactive prompts in automation. Note that pulling `docker.io/sbx/shell` uses Docker Hub (`docker.io/`), whereas `ghcr.io/openclaw/openclaw` pulls from GHCR.

---

## 5. Verification Outputs (Post-Edit)

- `sbx --version`: `sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09`
- `sbx policy ls`: `default-deny-all` (`network: deny when no rule decides`) and `local-policy` (`filesystem read: 1 allow; filesystem write: 1 allow`) intact
- `shellcheck -x hack/spikes/docker-sandbox/spike.sh`: exit `0`
- `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (verified after final edits)
