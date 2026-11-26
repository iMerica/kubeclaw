# Hardened OpenTelemetry Collector Gateway (`deploy/otel`)

Deploys a hardened, gateway-mode `Deployment` (`otel/opentelemetry-collector-contrib:0.120.0`) in namespace `otel-system` without requiring ClickStack, HyperDX, or any bundled storage UI (ADR-014, W4-P09).

## Security posture

- **Gateway Deployment only**: Zero `DaemonSet`, zero `hostPath` mounts, zero host networking/PID/IPC.
- **Pod Security Admission `restricted`**: `runAsNonRoot: true` (`10001:10001`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, zero RBAC roles.
- **Internal ClusterIP only**: Exposes `4317` (OTLP/gRPC) and `4318` (OTLP/HTTP) on `otel-collector.otel-system.svc.cluster.local`.
- **Default-deny NetworkPolicy**: Ingress allowed strictly from `kubeclaw-model-gateway`, `kubeclaw-system`, `ate-system`, and KubeClaw-managed workload namespaces on `4317`/`4318`; egress allowed strictly to `kube-dns` (`53/UDP,TCP`) and external operator-configured OTLP backends (`443`/`4317`/`4318`, excluding all RFC 1918, loopback, CGNAT, and link-local/metadata CIDRs).
- **Zero `insecure_skip_verify` and zero literal tokens**: Default exporter is `debug`. Optional OTLP forwarding uses verified TLS and `${env:...}` header references backed by Kubernetes `SecretKeyRef`.

## C-10 Digest Pin Follow-up

`deployment.yaml` records `otel/opentelemetry-collector-contrib:0.120.0` with `kubeclaw.ai/c10-digest-pin-status: required-unverified-offline`. Before release, verify the immutable manifest list digest from the upstream registry and pin `image: otel/opentelemetry-collector-contrib:0.120.0@sha256:<digest>`. `telemetry.ValidateReleaseReadiness` fails closed until a verified 64-hex `@sha256:` digest is present.
