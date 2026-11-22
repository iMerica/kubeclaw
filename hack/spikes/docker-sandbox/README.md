# W0-P02 Docker Sandbox OpenClaw Spike

Reproducible spike scripts validating OpenClaw inside a Docker Sandbox (`sbx`) microVM.

## Prerequisites

- Docker Sandboxes CLI (`sbx` v0.54.0+) installed, `sandboxd` running, and signed in (`sbx login`).
- Default Locked Down network policy (`default-deny-all`).

## Usage

```bash
./hack/spikes/docker-sandbox/spike.sh
```

Environment overrides:

- `OPENCLAW_IMAGE`: Pinned OpenClaw OCI image (defaults to `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`).
- `HOST_PORT`: Host localhost port for publishing OpenClaw Gateway port `18789` (default `18789`).
- `KEEP_SANDBOX=1`: Retain the test sandbox and temp workspace after completion for manual inspection.

## What `spike.sh` verifies

1. Creating a microVM sandbox using the built-in `shell` kit + `-t <openclaw-image>`.
2. Shell execution, OS/user identity, and host filesystem isolation outside mounted workspace paths.
3. OpenClaw Gateway startup (`bind=lan`, `mode=local`), `node /app/dist/index.js health`, and `sbx port publish` HTTP 200 reachability from host `127.0.0.1`.
4. Locked Down default-deny egress enforcement (`403 Forbidden` from the sandbox forward proxy).
5. Git operations inside the microVM synced back to the host workspace.
6. Persistence across `sbx stop` / restart vs. `sbx rm --force` deletion, plus explicit host state bind-mount (`STATE_DIR:/home/node/.openclaw`) retention across `sbx rm --force`.
