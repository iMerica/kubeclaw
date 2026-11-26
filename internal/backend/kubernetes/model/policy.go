package model

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	coremodel "github.com/iMerica/kubeclaw/internal/model"
)

var (
	rfc1123LabelRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

	// secretPatterns detects common plaintext API key / token prefixes that must
	// never appear in generated ConfigMaps, logs, or GatewayStatus (C-05).
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-(?:live|test)-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{20,}`),
		regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-]{12,}`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
		regexp.MustCompile(`(?i)\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	}
)

type upstreamTarget struct {
	provider        intent.ModelProvider
	host            string
	isVertexPattern bool
	display         string
}

// ValidateDirectEgressBlocked enforces Security Condition C-02:
// When model.gateway.required is true (or any credential uses expose: gateway)
// and !unsafeAllowDirectEgress, desired.Network.Allow must NOT cover any active
// model provider upstream (primary or fallback). Under isolation.level=strict,
// unsafeAllowDirectEgress is always rejected fail-closed.
func ValidateDirectEgressBlocked(desired *intent.OpenClawIntent) error {
	if desired == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}

	if desired.Model.Gateway.UnsafeAllowDirectEgress && desired.Isolation.Level == intent.IsolationStrict {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			`model.gateway.unsafeAllowDirectEgress is forbidden under isolation.level "strict" (C-02)`,
			`set model.gateway.unsafeAllowDirectEgress to false when isolation.level is "strict"`,
			fmt.Errorf("%w: %w", intent.ErrCapability, coremodel.ErrDirectEgressBypass),
		)
	}

	gatewayMediated := desired.Model.Gateway.Required || hasGatewayCredential(desired)
	if !gatewayMediated || desired.Model.Gateway.UnsafeAllowDirectEgress {
		return nil
	}

	customHost, err := extractCustomBaseHost(desired.Model.BaseURL)
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid model.baseURL: %v", err),
			"provide a valid https:// model.baseURL without credentials or query strings",
			intent.ErrValidation,
		)
	}

	upstreams := collectActiveUpstreams(desired.Model.Provider, desired.Model.Fallbacks, customHost)
	for _, rule := range desired.Network.Allow {
		for _, up := range upstreams {
			if allowHostCoversUpstream(rule.Host, up) {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf(
						"C-02 direct provider egress bypass rejected: network.allow host %q covers active provider %q upstream %q while model gateway mediation is active",
						rule.Host,
						up.provider,
						up.display,
					),
					fmt.Sprintf("remove %q from spec.network.allow so model traffic routes exclusively through the model gateway", rule.Host),
					fmt.Errorf("%w: %w", intent.ErrCapability, coremodel.ErrDirectEgressBypass),
				)
			}
		}
	}

	return nil
}

// ValidateNamespaceIsolation enforces Security Condition C-05:
// Agentgateway and real LLM provider Secrets must live in a dedicated isolated
// namespace that is distinct from the agent workload namespace and NEVER
// authorized in k8s-credential-provider-namespace-policy.
func ValidateNamespaceIsolation(gatewayNamespace, workloadNamespace string, authorizedAgentNamespaces []string) error {
	gwNS := strings.TrimSpace(gatewayNamespace)
	if gwNS == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-05 violation: model gateway namespace must not be empty",
			fmt.Sprintf("configure a dedicated isolated gateway namespace such as %q", DefaultGatewayNamespace),
			intent.ErrValidation,
		)
	}
	if !rfc1123LabelRe.MatchString(gwNS) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05 violation: model gateway namespace %q is not a valid RFC 1123 DNS label", gwNS),
			fmt.Sprintf("use a valid lowercase RFC 1123 namespace name such as %q", DefaultGatewayNamespace),
			intent.ErrValidation,
		)
	}

	wlNS := strings.TrimSpace(workloadNamespace)
	if wlNS != "" && strings.EqualFold(gwNS, wlNS) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05 violation: model gateway namespace %q must be isolated from agent workload namespace %q", gwNS, wlNS),
			fmt.Sprintf("deploy the model gateway in a dedicated namespace (e.g. %q) separate from workload namespaces", DefaultGatewayNamespace),
			intent.ErrCapability,
		)
	}

	for _, authNS := range authorizedAgentNamespaces {
		if strings.EqualFold(strings.TrimSpace(authNS), gwNS) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05 violation: model gateway namespace %q is authorized in k8s-credential-provider-namespace-policy", gwNS),
				"remove the model gateway namespace from k8s-credential-provider-namespace-policy so agent sandboxes cannot read LLM provider Secrets",
				intent.ErrCapability,
			)
		}
	}

	return nil
}

// ValidateNoSecretLeaks scans generated text (ConfigMaps, status messages, logs)
// for plaintext secret patterns and optional explicit canary values (C-05).
func ValidateNoSecretLeaks(content string, extraCanaries ...string) error {
	for _, pat := range secretPatterns {
		if pat.MatchString(content) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				"C-05 violation: detected plaintext secret material in generated model gateway artifact",
				"reference provider and client secrets strictly via isolated namespace SecretKeyRef environment variables",
				intent.ErrValidation,
			)
		}
	}
	for _, canary := range extraCanaries {
		if c := strings.TrimSpace(canary); c != "" && strings.Contains(content, c) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				"C-05 violation: detected leaked credential material in generated model gateway artifact",
				"never embed real provider keys in ConfigMaps, logs, or GatewayStatus",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// NormalizeAnthropicBaseURL ensures any custom Anthropic base URL ends with "/v1"
// so Agentgateway v1.7.0 routes requests to /v1/messages rather than /messages (ADR-010 / W0-P09).
func NormalizeAnthropicBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid Anthropic baseUrl: %w", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", fmt.Errorf("invalid Anthropic baseUrl scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("Anthropic baseUrl missing host")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("Anthropic baseUrl must not contain userinfo credentials")
	}
	p := strings.TrimRight(parsed.Path, "/")
	if p == "" {
		parsed.Path = "/v1"
	} else if !strings.HasSuffix(p, "/v1") {
		parsed.Path = p + "/v1"
	} else {
		parsed.Path = p
	}
	return parsed.String(), nil
}

func hasGatewayCredential(desired *intent.OpenClawIntent) bool {
	if len(desired.Model.GatewayCredentials) > 0 {
		return true
	}
	for _, cred := range desired.Credentials {
		if cred.Expose == intent.CredentialExposeGateway {
			return true
		}
	}
	return false
}

func extractCustomBaseHost(rawBaseURL string) (string, error) {
	trimmed := strings.TrimSpace(rawBaseURL)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("missing host in baseURL %q", rawBaseURL)
	}
	return host, nil
}

func collectActiveUpstreams(
	primary intent.ModelProvider,
	fallbacks []intent.ModelFallbackIntent,
	customHost string,
) []upstreamTarget {
	seen := make(map[intent.ModelProvider]struct{}, 1+len(fallbacks))
	var targets []upstreamTarget

	add := func(p intent.ModelProvider) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		if u, ok := providerUpstream(p, customHost); ok {
			targets = append(targets, u)
		}
	}

	add(primary)
	for _, fb := range fallbacks {
		add(fb.Provider)
	}
	return targets
}

func providerUpstream(p intent.ModelProvider, customHost string) (upstreamTarget, bool) {
	switch p {
	case intent.ModelProviderAnthropic:
		return upstreamTarget{
			provider: p,
			host:     "api.anthropic.com",
			display:  "api.anthropic.com",
		}, true
	case intent.ModelProviderOpenAI:
		return upstreamTarget{
			provider: p,
			host:     "api.openai.com",
			display:  "api.openai.com",
		}, true
	case intent.ModelProviderGemini:
		return upstreamTarget{
			provider: p,
			host:     "generativelanguage.googleapis.com",
			display:  "generativelanguage.googleapis.com",
		}, true
	case intent.ModelProviderVertex:
		return upstreamTarget{
			provider:        p,
			isVertexPattern: true,
			display:         "*-aiplatform.googleapis.com",
		}, true
	case intent.ModelProviderCustom:
		if customHost == "" {
			return upstreamTarget{}, false
		}
		return upstreamTarget{
			provider: p,
			host:     customHost,
			display:  customHost,
		}, true
	default:
		return upstreamTarget{}, false
	}
}

func allowHostCoversUpstream(rawRuleHost string, up upstreamTarget) bool {
	ruleHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawRuleHost)), ".")
	if ruleHost == "" {
		return false
	}
	if ruleHost == "*" || ruleHost == "**" {
		return true
	}
	if up.isVertexPattern {
		return allowHostCoversVertex(ruleHost)
	}
	return allowHostCoversConcreteHost(ruleHost, up.host)
}

func allowHostCoversVertex(ruleHost string) bool {
	const vertexSuffix = "-aiplatform.googleapis.com"
	if ruleHost == "aiplatform.googleapis.com" || ruleHost == "*"+vertexSuffix || ruleHost == "*aiplatform.googleapis.com" {
		return true
	}
	if strings.HasSuffix(ruleHost, vertexSuffix) {
		prefix := strings.TrimSuffix(ruleHost, vertexSuffix)
		if prefix != "" && !strings.Contains(prefix, ".") {
			return true
		}
	}
	if strings.HasPrefix(ruleHost, "*.") {
		domain := strings.TrimPrefix(ruleHost, "*.")
		return domain == "googleapis.com" || strings.HasSuffix("googleapis.com", "."+domain)
	}
	if strings.HasPrefix(ruleHost, "**.") {
		domain := strings.TrimPrefix(ruleHost, "**.")
		return domain == "googleapis.com" || strings.HasSuffix("googleapis.com", "."+domain)
	}
	return false
}

func allowHostCoversConcreteHost(ruleHost, targetHost string) bool {
	if ruleHost == targetHost {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") {
		domain := strings.TrimPrefix(ruleHost, "*.")
		return domain != "" && strings.HasSuffix(targetHost, "."+domain)
	}
	if strings.HasPrefix(ruleHost, "**.") {
		domain := strings.TrimPrefix(ruleHost, "**.")
		return domain != "" && (targetHost == domain || strings.HasSuffix(targetHost, "."+domain))
	}
	return false
}
