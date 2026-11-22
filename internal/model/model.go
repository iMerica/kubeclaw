package model

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

var (
	// ErrValidation indicates invalid model specification fields.
	ErrValidation = errors.New("model validation error")
	// ErrDirectEgressBypass indicates a Security Condition C-02 violation where
	// network egress rules permit direct access to an active provider's upstream host.
	ErrDirectEgressBypass = errors.New("direct provider egress bypass prohibited")
)

// ValidationError describes a field-level validation failure in ModelSpec.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s: %s: %s", ErrValidation, e.Field, e.Message)
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

// DirectEgressBypassError describes a Security Condition C-02 violation.
type DirectEgressBypassError struct {
	Provider    v1alpha1.ModelProvider
	AllowedHost string
	Upstream    string
}

func (e *DirectEgressBypassError) Error() string {
	return fmt.Sprintf(
		"%s: network.allow host %q matches or covers active provider %q upstream %q while gateway mediation is active (set model.gateway.unsafeAllowDirectEgress=true to override)",
		ErrDirectEgressBypass,
		e.AllowedHost,
		e.Provider,
		e.Upstream,
	)
}

func (e *DirectEgressBypassError) Unwrap() error {
	return ErrDirectEgressBypass
}

// NormalizedModel represents validated, defaulted, gateway-neutral model governance intent.
type NormalizedModel struct {
	Provider           v1alpha1.ModelProvider
	Model              string
	AllowedModels      []string
	Fallbacks          []NormalizedFallback
	Limits             NormalizedLimits
	Gateway            NormalizedGatewayPolicy
	BaseURL            string
	GatewayCredentials []string
}

// NormalizedFallback represents a validated fallback target.
type NormalizedFallback struct {
	Provider v1alpha1.ModelProvider
	Model    string
}

// NormalizedLimits holds optional validated rate and token limits.
type NormalizedLimits struct {
	RequestsPerMinute *int32
	TokensPerMinute   *int32
}

// NormalizedGatewayPolicy holds defaulted gateway mediation policy.
type NormalizedGatewayPolicy struct {
	Required                bool
	UnsafeAllowDirectEgress bool
}

type upstreamTarget struct {
	provider               v1alpha1.ModelProvider
	host                   string
	isVertexPattern        bool
	displayUpstreamPattern string
}

// ValidateModel validates and normalizes ModelSpec and enforces Security Condition C-02
// against NetworkSpec and CredentialSpec bindings.
func ValidateModel(
	spec v1alpha1.ModelSpec,
	network v1alpha1.NetworkSpec,
	creds map[string]v1alpha1.CredentialSpec,
) (NormalizedModel, error) {
	return ValidateModelWithIsolation(spec, network, creds, v1alpha1.IsolationLevelSandboxed)
}

// ValidateModelWithIsolation validates and normalizes ModelSpec against NetworkSpec,
// CredentialSpec bindings, and the workload IsolationLevel. Under strict isolation,
// unsafeAllowDirectEgress is rejected fail-closed (W1-P10 / C-02).
func ValidateModelWithIsolation(
	spec v1alpha1.ModelSpec,
	network v1alpha1.NetworkSpec,
	creds map[string]v1alpha1.CredentialSpec,
	isolation v1alpha1.IsolationLevel,
) (NormalizedModel, error) {
	provider := v1alpha1.ModelProvider(strings.TrimSpace(string(spec.Provider)))
	if !isValidProvider(provider) {
		if provider == "" {
			return NormalizedModel{}, &ValidationError{Field: "model.provider", Message: "provider is required"}
		}
		return NormalizedModel{}, &ValidationError{
			Field:   "model.provider",
			Message: fmt.Sprintf("unsupported provider %q (must be one of anthropic, openai, gemini, vertex, custom)", provider),
		}
	}

	primaryModel := strings.TrimSpace(spec.Model)
	if primaryModel == "" {
		return NormalizedModel{}, &ValidationError{Field: "model.model", Message: "model is required"}
	}

	allowedModels, err := normalizeAllowedModels(spec.AllowedModels, primaryModel)
	if err != nil {
		return NormalizedModel{}, err
	}

	customHost, normalizedBaseURL, err := validateBaseURL(provider, spec.BaseURL, spec.Fallbacks)
	if err != nil {
		return NormalizedModel{}, err
	}

	fallbacks, err := normalizeFallbacks(spec.Fallbacks)
	if err != nil {
		return NormalizedModel{}, err
	}

	limits, err := normalizeLimits(spec.Limits)
	if err != nil {
		return NormalizedModel{}, err
	}

	gwPolicy := normalizeGatewayPolicy(spec.Gateway)
	if gwPolicy.UnsafeAllowDirectEgress && isolation == v1alpha1.IsolationLevelStrict {
		return NormalizedModel{}, &ValidationError{
			Field:   "model.gateway.unsafeAllowDirectEgress",
			Message: `unsafeAllowDirectEgress is forbidden when isolation.level is "strict"`,
		}
	}
	gatewayCreds := collectGatewayCredentials(creds)

	if (gwPolicy.Required || len(gatewayCreds) > 0) && !gwPolicy.UnsafeAllowDirectEgress {
		upstreams := collectActiveUpstreams(provider, fallbacks, customHost)
		for _, rule := range network.Allow {
			for _, upstream := range upstreams {
				if allowHostCoversUpstream(rule.Host, upstream) {
					return NormalizedModel{}, &DirectEgressBypassError{
						Provider:    upstream.provider,
						AllowedHost: rule.Host,
						Upstream:    upstream.displayUpstreamPattern,
					}
				}
			}
		}
	}

	return NormalizedModel{
		Provider:           provider,
		Model:              primaryModel,
		AllowedModels:      allowedModels,
		Fallbacks:          fallbacks,
		Limits:             limits,
		Gateway:            gwPolicy,
		BaseURL:            normalizedBaseURL,
		GatewayCredentials: gatewayCreds,
	}, nil
}

func isValidProvider(p v1alpha1.ModelProvider) bool {
	switch p {
	case v1alpha1.ModelProviderAnthropic,
		v1alpha1.ModelProviderOpenAI,
		v1alpha1.ModelProviderGemini,
		v1alpha1.ModelProviderVertex,
		v1alpha1.ModelProviderCustom:
		return true
	default:
		return false
	}
}

func normalizeAllowedModels(raw []string, primaryModel string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	primaryIncluded := false
	for i, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			return nil, &ValidationError{
				Field:   fmt.Sprintf("model.allowedModels[%d]", i),
				Message: "allowed model entry must be non-empty",
			}
		}
		if trimmed == primaryModel {
			primaryIncluded = true
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if !primaryIncluded {
		return nil, &ValidationError{
			Field:   "model.allowedModels",
			Message: fmt.Sprintf("primary model %q must be included in allowedModels when allowedModels is non-empty", primaryModel),
		}
	}
	return out, nil
}

func validateBaseURL(
	primaryProvider v1alpha1.ModelProvider,
	rawBaseURL string,
	fallbacks []v1alpha1.ModelFallback,
) (customHost string, normalized string, err error) {
	trimmed := strings.TrimSpace(rawBaseURL)
	usesCustom := primaryProvider == v1alpha1.ModelProviderCustom
	for _, fb := range fallbacks {
		if v1alpha1.ModelProvider(strings.TrimSpace(string(fb.Provider))) == v1alpha1.ModelProviderCustom {
			usesCustom = true
			break
		}
	}

	if !usesCustom {
		if trimmed != "" {
			return "", "", &ValidationError{
				Field:   "model.baseURL",
				Message: "baseURL is only supported when provider is custom",
			}
		}
		return "", "", nil
	}

	if trimmed == "" {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: "baseURL is required when provider is custom",
		}
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: "baseURL must not contain whitespace",
		}
	}

	parsed, parseErr := url.Parse(trimmed)
	if parseErr != nil {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: fmt.Sprintf("invalid URL: %v", parseErr),
		}
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: fmt.Sprintf("baseURL must use https:// scheme, got %q", parsed.Scheme),
		}
	}
	if parsed.User != nil {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: "baseURL must not embed userinfo credentials",
		}
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: "baseURL must not include query parameters or fragments",
		}
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return "", "", &ValidationError{
			Field:   "model.baseURL",
			Message: "baseURL must include a valid host",
		}
	}
	if portStr := parsed.Port(); portStr != "" {
		portNum, convErr := strconv.Atoi(portStr)
		if convErr != nil || portNum < 1 || portNum > 65535 {
			return "", "", &ValidationError{
				Field:   "model.baseURL",
				Message: fmt.Sprintf("baseURL has invalid port %q", portStr),
			}
		}
	}

	parsed.Scheme = "https"
	return host, parsed.String(), nil
}

func normalizeFallbacks(raw []v1alpha1.ModelFallback) ([]NormalizedFallback, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]NormalizedFallback, 0, len(raw))
	for i, fb := range raw {
		p := v1alpha1.ModelProvider(strings.TrimSpace(string(fb.Provider)))
		if !isValidProvider(p) {
			return nil, &ValidationError{
				Field:   fmt.Sprintf("model.fallbacks[%d].provider", i),
				Message: fmt.Sprintf("unsupported provider %q", fb.Provider),
			}
		}
		m := strings.TrimSpace(fb.Model)
		if m == "" {
			return nil, &ValidationError{
				Field:   fmt.Sprintf("model.fallbacks[%d].model", i),
				Message: "fallback model is required",
			}
		}
		out = append(out, NormalizedFallback{Provider: p, Model: m})
	}
	return out, nil
}

func normalizeLimits(limits *v1alpha1.ModelLimits) (NormalizedLimits, error) {
	if limits == nil {
		return NormalizedLimits{}, nil
	}
	var out NormalizedLimits
	if limits.RequestsPerMinute != nil {
		if *limits.RequestsPerMinute <= 0 {
			return NormalizedLimits{}, &ValidationError{
				Field:   "model.limits.requestsPerMinute",
				Message: "requestsPerMinute must be greater than 0",
			}
		}
		v := *limits.RequestsPerMinute
		out.RequestsPerMinute = &v
	}
	if limits.TokensPerMinute != nil {
		if *limits.TokensPerMinute <= 0 {
			return NormalizedLimits{}, &ValidationError{
				Field:   "model.limits.tokensPerMinute",
				Message: "tokensPerMinute must be greater than 0",
			}
		}
		v := *limits.TokensPerMinute
		out.TokensPerMinute = &v
	}
	return out, nil
}

func normalizeGatewayPolicy(gw *v1alpha1.ModelGatewayPolicy) NormalizedGatewayPolicy {
	required := true
	unsafe := false
	if gw != nil {
		if gw.Required != nil {
			required = *gw.Required
		}
		unsafe = gw.UnsafeAllowDirectEgress
	}
	return NormalizedGatewayPolicy{
		Required:                required,
		UnsafeAllowDirectEgress: unsafe,
	}
}

func collectGatewayCredentials(creds map[string]v1alpha1.CredentialSpec) []string {
	var names []string
	for name, cred := range creds {
		if strings.TrimSpace(string(cred.Expose)) == "gateway" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func collectActiveUpstreams(
	primary v1alpha1.ModelProvider,
	fallbacks []NormalizedFallback,
	customHost string,
) []upstreamTarget {
	seen := make(map[v1alpha1.ModelProvider]struct{}, 1+len(fallbacks))
	var targets []upstreamTarget

	addProvider := func(p v1alpha1.ModelProvider) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		if u, ok := providerUpstream(p, customHost); ok {
			targets = append(targets, u)
		}
	}

	addProvider(primary)
	for _, fb := range fallbacks {
		addProvider(fb.Provider)
	}
	return targets
}

func providerUpstream(p v1alpha1.ModelProvider, customHost string) (upstreamTarget, bool) {
	switch p {
	case v1alpha1.ModelProviderAnthropic:
		return upstreamTarget{
			provider:               p,
			host:                   "api.anthropic.com",
			displayUpstreamPattern: "api.anthropic.com",
		}, true
	case v1alpha1.ModelProviderOpenAI:
		return upstreamTarget{
			provider:               p,
			host:                   "api.openai.com",
			displayUpstreamPattern: "api.openai.com",
		}, true
	case v1alpha1.ModelProviderGemini:
		return upstreamTarget{
			provider:               p,
			host:                   "generativelanguage.googleapis.com",
			displayUpstreamPattern: "generativelanguage.googleapis.com",
		}, true
	case v1alpha1.ModelProviderVertex:
		return upstreamTarget{
			provider:               p,
			isVertexPattern:        true,
			displayUpstreamPattern: "*-aiplatform.googleapis.com",
		}, true
	case v1alpha1.ModelProviderCustom:
		if customHost == "" {
			return upstreamTarget{}, false
		}
		return upstreamTarget{
			provider:               p,
			host:                   customHost,
			displayUpstreamPattern: customHost,
		}, true
	default:
		return upstreamTarget{}, false
	}
}

func allowHostCoversUpstream(rawRuleHost string, upstream upstreamTarget) bool {
	ruleHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawRuleHost)), ".")
	if ruleHost == "" {
		return false
	}
	if ruleHost == "*" || ruleHost == "**" {
		return true
	}

	if upstream.isVertexPattern {
		return allowHostCoversVertex(ruleHost)
	}
	return allowHostCoversConcreteHost(ruleHost, upstream.host)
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

func allowHostCoversConcreteHost(ruleHost string, targetHost string) bool {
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
