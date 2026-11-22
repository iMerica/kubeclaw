# W0-P06: kagent 1.0+ BYO and A2A Fit Spike

Temporary spike artifacts evaluating `kagent` `v1.0.1` (`api.kagent.dev/v1alpha3`) BYO harness and A2A gRPC contract against OpenClaw Gateway.

**Do NOT promote anything in this directory to the permanent KubeClaw public API.**

## Contents

- `go.mod` — isolated Go module (`github.com/a2aproject/a2a-go/v2 v2.7.0`, `github.com/coder/websocket v1.8.14`, `google.golang.org/grpc`) so root `go test ./...` remains clean.
- `adapter.go`, `main.go` — minimal OpenClaw-to-kagent BYO A2A gRPC adapter:
  - Serves `lf.a2a.v1.A2AService` over gRPC (`h2c`) + `/.well-known/agent-card.json` (default `:80`).
  - Serves `GET /readyz` (default `:8081`), failing closed (`503`) unless OpenClaw Gateway `/healthz` returns `200`.
  - Translates A2A `SendMessage`, `SendStreamingMessage`, and `CancelTask` into OpenClaw Gateway WebSocket v3 frames (`connect.challenge` -> `connect` -> `chat.send` -> `event: "chat"` -> `chat.abort`).
  - Includes `--probe <addr> <text>` to verify A2A gRPC invocations against a running adapter.
- `adapter_test.go` — unit/integration tests proving readiness fail-closed behavior, `AgentCard` GRPC advertisement, unary + streaming A2A gRPC invocation across the boundary, and `CancelTask` -> `chat.abort` translation.
- `Dockerfile` — builds the `openclaw-kagent-byo` binary on top of the pinned OpenClaw image.
- `manifests/kagent-byo-openclaw.yaml` — `api.kagent.dev/v1alpha3` `Harness` (`byo: {}`), `AgentTemplate`, and `Agent` test CRs.
- `manifests/openclaw-byo-pod.yaml` — live in-cluster pod pairing real OpenClaw Gateway (`ghcr.io/openclaw/openclaw@sha256:af7ea052...`) with `openclaw-kagent-byo`.

## Running

```bash
cd hack/spikes/kagent
go test -v -race ./...
```
