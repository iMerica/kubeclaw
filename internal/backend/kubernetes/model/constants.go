package model

import (
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// AgentgatewayVersion is the pinned upstream Agentgateway release (ADR-010 / COMPATIBILITY.md).
	AgentgatewayVersion = "v1.7.0"

	// DefaultAgentgatewayImage is the digest-pinned Agentgateway v1.7.0 container image (C-10 / ADR-010).
	DefaultAgentgatewayImage = "cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"

	// DefaultGatewayNamespace is the dedicated isolated namespace for Agentgateway
	// and real LLM provider Secrets (C-05). It must NEVER be authorized in
	// k8s-credential-provider-namespace-policy for any agent atespace.
	DefaultGatewayNamespace = "kubeclaw-model-gateway"

	// DefaultGatewayPort is the internal ClusterIP listener port for model inference traffic.
	DefaultGatewayPort int32 = 8080

	// DefaultAdminPort is the internal admin/health/metrics port exposed only inside the pod.
	DefaultAdminPort int32 = 15000

	// DefaultEgressNamespace is the Agent Substrate system namespace hosting atenet-egress.
	DefaultEgressNamespace = "ate-system"

	// DefaultEgressPodLabelKey and DefaultEgressPodLabelVal identify atenet-egress pods
	// permitted to connect to the model gateway over the internal cluster network (C-06).
	DefaultEgressPodLabelKey = "app.kubernetes.io/name"
	DefaultEgressPodLabelVal = "atenet-egress"

	// DefaultOTLPNamespace and pod selector identify the cluster OpenTelemetry collector.
	DefaultOTLPNamespace   = "otel-system"
	DefaultOTLPLabelKey    = "app.kubernetes.io/name"
	DefaultOTLPLabelVal    = "otel-collector"
	DefaultOTLPGRPCPort    = int32(4317)
	DefaultOTLPHTTPPort    = int32(4318)
	DefaultDNSNamespace    = "kube-system"
	DefaultDNSPodLabelKey  = "k8s-app"
	DefaultDNSPodLabelVal  = "kube-dns"
	DefaultDNSPort         = int32(53)
	DefaultHTTPSPort       = int32(443)
	DefaultNonRootUID      = int64(65532)
	DefaultNonRootGID      = int64(65532)
	ConfigMountPath        = "/config"
	ConfigFileName         = "config.yaml"
	ClientAPIKeyEnvVar     = "KUBECLAW_GATEWAY_CLIENT_KEY"
	ClientAPIKeySecretName = "kubeclaw-gateway-client-keys"
	ClientAPIKeySecretKey  = "client-api-key"
	SessionKeyEnvVar       = "SESSION_KEY"
	SessionKeyDisabled     = "disabled"

	// LabelCredentialProviderAuthorized explicitly documents that this namespace is
	// excluded from k8s-credential-provider-namespace-policy (C-05).
	LabelCredentialProviderAuthorized = "kubeclaw.ai/credential-provider-authorized"

	// AnnotationConfigSHA256 records the deterministic digest of rendered Agentgateway config.
	AnnotationConfigSHA256 = "kubeclaw.ai/config-sha256"

	// AnnotationGatewayImageDigest records the pinned image digest for auditability.
	AnnotationGatewayImageDigest = "kubeclaw.ai/gateway-image-digest"

	// DefaultAPIKeyLocationExpression is the Agentgateway v1.7.0 CEL expression extracting
	// client API keys from either Anthropic's x-api-key header or OpenAI's Authorization: Bearer header.
	DefaultAPIKeyLocationExpression = "has(request.headers['x-api-key']) ? request.headers['x-api-key'] : (has(request.headers['authorization']) && request.headers['authorization'].startsWith('Bearer ') ? request.headers['authorization'].substring(7) : '')"
)

// PrivateCIDRs lists RFC 1918, link-local (including cloud metadata 169.254.169.254),
// CGNAT, and loopback ranges excluded from public HTTPS egress in NetworkPolicy (C-06).
var PrivateCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"127.0.0.0/8",
}

// Capabilities returns the declared backend.ModelGatewayCapabilities enforced by
// the production Agentgateway v1.7.0 adapter (ADR-010, C-02, C-07).
func Capabilities() backend.ModelGatewayCapabilities {
	return backend.ModelGatewayCapabilities{
		SupportedProviders: []intent.ModelProvider{
			intent.ModelProviderAnthropic,
			intent.ModelProviderOpenAI,
			intent.ModelProviderGemini,
			intent.ModelProviderVertex,
			intent.ModelProviderCustom,
		},
		SupportsRateLimitsRPM:      true,
		SupportsRateLimitsTPM:      true,
		SupportsFallbacks:          true,
		SupportsStrictAPIKeyAuth:   true,
		BlocksDirectProviderEgress: true,
	}
}

// IsSupportedProvider reports whether provider is supported by the production model gateway.
func IsSupportedProvider(p intent.ModelProvider) bool {
	switch p {
	case intent.ModelProviderAnthropic,
		intent.ModelProviderOpenAI,
		intent.ModelProviderGemini,
		intent.ModelProviderVertex,
		intent.ModelProviderCustom:
		return true
	default:
		return false
	}
}

// ProviderEnvVar returns the canonical environment variable name used inside the
// Agentgateway pod to hold the upstream provider API key (injected strictly from
// a Kubernetes Secret in the isolated gateway namespace).
func ProviderEnvVar(p intent.ModelProvider) string {
	switch p {
	case intent.ModelProviderAnthropic:
		return "ANTHROPIC_API_KEY"
	case intent.ModelProviderOpenAI:
		return "OPENAI_API_KEY"
	case intent.ModelProviderGemini:
		return "GEMINI_API_KEY"
	case intent.ModelProviderVertex:
		return "VERTEX_API_KEY"
	case intent.ModelProviderCustom:
		return "CUSTOM_MODEL_API_KEY"
	default:
		return "MODEL_PROVIDER_API_KEY"
	}
}

// DefaultProviderSecretName returns the default Secret name inside the isolated
// gateway namespace for an upstream provider's credential when not overridden by
// a workload's expose: gateway credential reference.
func DefaultProviderSecretName(p intent.ModelProvider) string {
	return "kubeclaw-provider-" + string(p)
}
