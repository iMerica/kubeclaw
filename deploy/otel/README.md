# Hardened OpenTelemetry Collector gateway (`deploy/otel`)

Deploys a gateway-mode OpenTelemetry Collector `Deployment` in namespace `otel-system` (ADR-014, W4-P09). It does not need ClickStack, HyperDX or any storage UI. KubeClaw components (Agentgateway, Agent Substrate, controller and OpenClaw workloads) send OTLP to `otel-collector.otel-system.svc.cluster.local:4317` (gRPC) or `:4318` (HTTP).

Image: `otel/opentelemetry-collector-contrib:0.165.0@sha256:e40d61f10c9a617cca1ffd1be4d7e2b3a4b0f0001798ff07e58cabe82e618cea`. This is the multi-arch manifest list digest, checked on 2026-11-26 against `registry-1.docker.io`. The `Docker-Content-Digest` header, the SHA-256 of the served manifest list and the Docker Hub tag metadata all match. The image runs as `10001:10001`. It must stay equal to `telemetry.OTelCollectorImage`; `telemetry.ValidateReleaseReadiness` enforces this.

## Security posture

- Gateway `Deployment` only. No `DaemonSet`, `hostPath`, host network/PID/IPC, init containers or RBAC.
- Pod Security Admission `restricted`: `runAsNonRoot` (`10001:10001`), `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false` and `enableServiceLinks: false`.
- `ClusterIP` Service exposing only `4317` and `4318`.
- Default-deny `NetworkPolicy`. Ingress on `4317`/`4318` comes only from the Model Gateway, `kubeclaw-system`, selected `ate-system` components and KubeClaw-managed workload pods. Egress goes only to `kube-dns`.
- The default exporter is `debug` with `verbosity: basic`, which logs counts and no payloads. Only `otlp` receivers, `debug`/`nop`/`otlp`/`otlphttp` exporters and the `health_check` extension are allowed.

## Forwarding to an operator backend

Generate the bundle with `telemetry.BuildCollectorManifests` and set `Forward`. It renders the exporter, the Secret-backed env and a single egress rule on the endpoint port, then audits all of it:

- `https://` endpoints use verified TLS. `insecure_skip_verify` is always rejected. `http://` is accepted only for cluster-local Services, or with `AllowPlaintextNonCluster`.
- Auth headers are `HeaderSecretRef`s (Secret name and key, plus an optional scheme prefix such as `Bearer `). They are rendered as `${env:KUBECLAW_OTLP_HEADER_<NAME>}` with `valueFrom.secretKeyRef`. Literal tokens are rejected.
- In-cluster backends need `BackendNamespace` and `BackendPodLabels`. External backends require `BackendCIDRs` for the backend's public addresses. Each CIDR must be /16 or narrower for IPv4 and /32 or narrower for IPv6. Forwarding without `BackendCIDRs` fails closed.
- In-cluster endpoints must be `<svc>.<ns>.svc` or `<svc>.<ns>.svc.cluster.local`. Short names count only when they are listed in `ClusterServiceAliases`, and an alias must not end in an ICANN TLD from the Public Suffix List.
- Only the collector holds backend credentials. OpenClaw workloads export to the collector without authentication.

If you edit these files by hand instead, keep the same rules. The package tests audit this directory.

## KubeClaw audit events

Pass `telemetry.NewOTLPAuditSink` the Collector's HTTP base URL and attach it to `telemetry.NewEmitter`. It exports sanitized audit events to `/v1/logs`. The default Collector exporter logs counts. Configure forwarding to read individual audit records in an operator backend.

The audit also rejects:

- any `$` substitution in the config (`${env:}`, `${file:}`, `${https://}`), except exporter header values of the form `${env:VAR}`;
- extra ConfigMap keys;
- literal container env vars, and Secret env vars that no exporter header references;
- processors other than `memory_limiter` and `batch`, and any connectors;
- `service.telemetry` settings other than `logs.level` and `metrics.level` (`none` or `basic`).
