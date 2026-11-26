package telemetry

import (
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// OTelCollectorRepository is the official OpenTelemetry Collector Contrib image repository (ADR-014).
	OTelCollectorRepository = "otel/opentelemetry-collector-contrib"

	// OTelCollectorVersion is the pinned upstream OpenTelemetry Collector Contrib release version.
	OTelCollectorVersion = "0.120.0"

	// OTelCollectorUnpinnedImage records the exact release image pending offline C-10 digest verification.
	OTelCollectorUnpinnedImage = OTelCollectorRepository + ":" + OTelCollectorVersion

	// DefaultTelemetryNamespace is the isolated namespace hosting the cluster OTel Collector gateway.
	DefaultTelemetryNamespace = "otel-system"

	// DefaultCollectorName is the canonical Kubernetes Deployment/Service/ConfigMap base name.
	DefaultCollectorName = "otel-collector"

	// DefaultOTLPGRPCPort is the normalized OTLP/gRPC port.
	DefaultOTLPGRPCPort int32 = 4317

	// DefaultOTLPHTTPPort is the normalized OTLP/HTTP port.
	DefaultOTLPHTTPPort int32 = 4318

	// DefaultHealthPort is the OTel Collector health_check extension port.
	DefaultHealthPort int32 = 13133

	// DefaultNonRootUID and DefaultNonRootGID enforce non-root execution (C-06 / NT-13).
	DefaultNonRootUID int64 = 10001
	DefaultNonRootGID int64 = 10001

	// Normalized OTLP export protocol values.
	ProtocolGRPC         = "grpc"
	ProtocolHTTP         = "http"
	ProtocolHTTPProtobuf = "http/protobuf"

	// Collector mount and configuration file names.
	ConfigMountPath          = "/etc/otel"
	CollectorConfigFileName  = "otel-collector-config.yaml"
	WorkloadConfigFileName   = "otlp-workload-config.yaml"
	DefaultServiceNamePrefix = "openclaw"

	// Annotations for config drift tracking and C-10 digest auditability.
	AnnotationConfigSHA256     = "kubeclaw.ai/config-sha256"
	AnnotationCollectorVersion = "kubeclaw.ai/otel-collector-version"
	AnnotationDigestPinStatus  = "kubeclaw.ai/c10-digest-pin-status"
	DigestPinStatusPending     = "required-unverified-offline"
	DigestPinStatusVerified    = "verified"

	// Stable KubeClaw OpenTelemetry resource and signal attribute keys.
	AttrServiceName        = "service.name"
	AttrOpenClawName       = "openclaw.name"
	AttrOpenClawNamespace  = "openclaw.namespace"
	AttrOpenClawTarget     = "openclaw.target"
	AttrOpenClawGeneration = "openclaw.generation"
	AttrRuntimeState       = "openclaw.runtime.state"

	// Stable security/policy/credential/sandbox attribute keys.
	AttrPolicyDecision       = "openclaw.policy.decision"
	AttrPolicyRule           = "openclaw.policy.rule"
	AttrPolicyHost           = "openclaw.policy.host"
	AttrPolicyPort           = "openclaw.policy.port"
	AttrPolicyProtocol       = "openclaw.policy.protocol"
	AttrPolicyReason         = "openclaw.policy.reason"
	AttrCredentialName       = "openclaw.credential.name"
	AttrCredentialExposeMode = "openclaw.credential.expose"
	AttrCredentialOutcome    = "openclaw.credential.outcome"
	AttrCredentialHost       = "openclaw.credential.host"
	AttrHTTPStatusCode       = "http.response.status_code"
	AttrSandboxVerified      = "openclaw.sandbox.verified"
	AttrSandboxRuntime       = "openclaw.sandbox.runtime"
	AttrPreflightCheck       = "openclaw.preflight.check"
	AttrPreflightReason      = "openclaw.preflight.reason"

	// Policy decision values.
	PolicyDecisionAllow = "allow"
	PolicyDecisionDeny  = "deny"

	// OpenTelemetry GenAI semantic conventions (aligned with Agentgateway v1.7.0, ADR-010/ADR-014).
	AttrGenAISystem                = "gen_ai.system"
	AttrGenAIOperationName         = "gen_ai.operation.name"
	AttrGenAIRequestModel          = "gen_ai.request.model"
	AttrGenAIResponseModel         = "gen_ai.response.model"
	AttrGenAIUsageInputTokens      = "gen_ai.usage.input_tokens"
	AttrGenAIUsageOutputTokens     = "gen_ai.usage.output_tokens"
	AttrGenAIResponseFinishReasons = "gen_ai.response.finish_reasons"
	AttrErrorType                  = "error.type"

	// Core observable span names.
	SpanPolicyEvaluate    = "kubeclaw.policy.evaluate"
	SpanCredentialMediate = "kubeclaw.credential.mediate"
	SpanGatewayEnforce    = "kubeclaw.model_gateway.enforce"
	SpanGenAIChat         = "gen_ai.chat"
	SpanSandboxVerify     = "kubeclaw.sandbox.verify"
	SpanPreflightCheck    = "kubeclaw.preflight.check"
	SpanRuntimeReconcile  = "kubeclaw.runtime.reconcile"

	// Core observable audit/security event names.
	EventPolicyDecision            = "kubeclaw.policy.decision"
	EventCredentialMediated        = "kubeclaw.credential.mediated"
	EventGatewayAuthRejected401    = "kubeclaw.model_gateway.auth_rejected"
	EventGatewayModelDenied403     = "kubeclaw.model_gateway.model_denied"
	EventGatewayRateLimited429     = "kubeclaw.model_gateway.rate_limited"
	EventGatewayRejected           = "kubeclaw.model_gateway.rejected"
	EventSandboxVerified           = "kubeclaw.sandbox.verified"
	EventSandboxVerificationFailed = "kubeclaw.sandbox.verification_failed"
	EventPreflightFailed           = "kubeclaw.preflight.failed"
	EventRuntimeStateChanged       = "kubeclaw.runtime.state_changed"

	// Core observable metric names.
	MetricPolicyDecisionsTotal         = "kubeclaw.policy.decisions"
	MetricCredentialMediationsTotal    = "kubeclaw.credential.mediations"
	MetricGatewayRejectionsTotal       = "kubeclaw.model_gateway.rejections"
	MetricGenAIClientTokenUsage        = "gen_ai.client.token.usage"
	MetricGenAIClientOperationDuration = "gen_ai.client.operation.duration"
	MetricSandboxVerificationsTotal    = "kubeclaw.sandbox.verifications"
	MetricPreflightFailuresTotal       = "kubeclaw.preflight.failures"
	MetricRuntimeStateTransitionsTotal = "kubeclaw.runtime.state_transitions"

	// RedactedMarker replaces any detected secret value or placeholder in telemetry attributes/bodies.
	RedactedMarker = "[REDACTED]"
)

// DefaultPrivateIPv4CIDRs lists RFC 1918, loopback, CGNAT, unspecified, and
// link-local/metadata IPv4 ranges excluded from collector NetworkPolicy egress (C-06).
var DefaultPrivateIPv4CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

// DefaultPrivateIPv6CIDRs lists ULA, link-local, loopback, unspecified, and
// IPv4-mapped IPv6 ranges denied in IPBlock validation (C-06).
var DefaultPrivateIPv6CIDRs = []string{
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"fc00::/7",
	"fe80::/10",
}

// Capabilities returns the declared backend.TelemetryCapabilities for the
// production Kubernetes OpenTelemetry backend (ADR-014).
func Capabilities() backend.TelemetryCapabilities {
	return backend.TelemetryCapabilities{
		SupportsOTLP: true,
	}
}
