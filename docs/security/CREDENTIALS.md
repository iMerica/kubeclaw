# Credential Mediation

KubeClaw minimizes the secrets present inside the OpenClaw sandbox. Durable API keys and tokens should not live in the agent filesystem, process environment, or runtime snapshots when a mediation path exists.

## Exposure Modes

| Mode | Purpose | How It Works |
|---|---|---|
| `expose: mediated` | Third-party APIs (e.g., GitHub, Slack) | The workload receives a placeholder or no raw secret. When the workload calls an allowed host in `hosts`, the proxy (`sbx` locally, `k8s-credential-provider` + `atenet-egress` on Kubernetes) injects the real credential into the specified header. Calls to non-listed hosts never receive the credential. |
| `expose: gateway` | Model providers (e.g., Anthropic, OpenAI) | Direct egress to the provider is blocked. On Kubernetes, Agentgateway holds the provider key and routes model requests. On local, direct provider calls fail closed unless the audited unsafe direct-egress escape hatch is explicitly enabled. |

## Secret Handling Rules

- **No CLI secret flags:** KubeClaw does not pass secret values via Helm `--set` or command-line arguments.
- **No printed secrets:** The installer, CLI, and audit logs redact secret values.
- **Scoped injection:** A mediated credential is bound to explicit `hosts`; attempting to send it to a forbidden or unlisted host is blocked (verified live in `W5-P07`).

## Current Boundaries (ADR-017 / ADR-020)

- **Production Gateway & model gateway tokens (`SEC-03`, ADR-020):** Because SPIFFE-authenticated config delivery (ADR-016.4) is deferred, the production `Actor` entrypoint generates per-boot random 32-byte hex tokens in process memory only (never in `ActorTemplate` env or on disk). This fails closed: no external client can authenticate and model calls are refused by Agentgateway until token delivery lands.
- **Snapshots (`SEC-05`):** Durable provider secrets remain mediated and absent from snapshots. Per-boot random tokens and `/dev/shm` enter `MEMORY` snapshots.
- **In-cluster model gateway transport (`SEC-10`):** The in-cluster Agentgateway endpoint currently uses `http://`, guarded by CNI `NetworkPolicy`.
