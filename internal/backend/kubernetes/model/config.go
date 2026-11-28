package model

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// AgentgatewayConfig models the declarative YAML configuration consumed by
// Agentgateway v1.7.0 (`agentgateway -f /config/config.yaml`).
// These types remain strictly internal to the Kubernetes model gateway adapter
// and never leak into kubeclaw.ai/v1alpha1 (ADR-001 / ADR-010).
type AgentgatewayConfig struct {
	Config           GlobalConfig      `yaml:"config"`
	FrontendPolicies *FrontendPolicies `yaml:"frontendPolicies,omitempty"`
	Binds            []Bind            `yaml:"binds"`
}

// GlobalConfig holds top-level Agentgateway daemon settings.
type GlobalConfig struct {
	AdminAddr string          `yaml:"adminAddr,omitempty"`
	Session   *SessionConfig  `yaml:"session,omitempty"`
	Database  *DatabaseConfig `yaml:"database,omitempty"`
}

// SessionConfig configures session key behavior for readOnlyRootFilesystem compatibility (C-07).
type SessionConfig struct {
	Key string `yaml:"key"`
}

// DatabaseConfig represents optional persistent DB storage. KubeClaw leaves this
// nil by default to stay DB-free (ADR-010).
type DatabaseConfig struct {
	URL string `yaml:"url,omitempty"`
}

// FrontendPolicies holds listener-wide observability settings.
type FrontendPolicies struct {
	Tracing *TracingPolicy `yaml:"tracing,omitempty"`
}

// TracingPolicy configures OpenTelemetry OTLP export.
type TracingPolicy struct {
	OTLP string `yaml:"otlp"`
}

// Bind declares a listening port and its HTTP listeners.
type Bind struct {
	Port      int32      `yaml:"port"`
	Listeners []Listener `yaml:"listeners"`
}

// Listener holds routes served on a bind port.
type Listener struct {
	Name     string  `yaml:"name"`
	Protocol string  `yaml:"protocol"`
	Routes   []Route `yaml:"routes"`
}

// Route maps HTTP request paths to governed LLM provider backends.
type Route struct {
	Name     string         `yaml:"name"`
	Matches  []RouteMatch   `yaml:"matches,omitempty"`
	Policies *RoutePolicies `yaml:"policies"`
	Backends []BackendEntry `yaml:"backends"`
}

// RouteMatch matches incoming HTTP request paths.
type RouteMatch struct {
	Path *PathMatch `yaml:"path,omitempty"`
}

// PathMatch matches exact or prefix HTTP paths.
type PathMatch struct {
	PathPrefix string `yaml:"pathPrefix,omitempty"`
	Exact      string `yaml:"exact,omitempty"`
}

// RoutePolicies enforces authentication, allowlisting, and DB-free local rate limits.
type RoutePolicies struct {
	APIKey         *APIKeyPolicy    `yaml:"apiKey"`
	AllowedModels  []string         `yaml:"allowedModels,omitempty"`
	LocalRateLimit []LocalRateLimit `yaml:"localRateLimit,omitempty"`
}

// APIKeyPolicy enforces client authentication at the model gateway.
// Security Condition C-07: Mode MUST always be "strict" (never "optional" or empty).
type APIKeyPolicy struct {
	Mode     string          `yaml:"mode"`
	Location *APIKeyLocation `yaml:"location,omitempty"`
	Keys     []APIKeyEntry   `yaml:"keys"`
}

// APIKeyLocation defines a CEL expression extracting the client API key.
type APIKeyLocation struct {
	Expression string `yaml:"expression"`
}

// APIKeyEntry declares an authorized client key reference (secret-backed env var,
// never plaintext provider credentials). Budgets MUST NOT be emitted without a DB (ADR-010).
type APIKeyEntry struct {
	Name    string         `yaml:"name"`
	Key     string         `yaml:"key"`
	Budgets map[string]any `yaml:"budgets,omitempty"`
}

// apiKeyEntryWire is the agentgateway v1.7.0 LocalAPIKey shape. The binary
// rejects a top-level `name` field, so the caller name travels in metadata.
type apiKeyEntryWire struct {
	Key      string            `yaml:"key"`
	Metadata map[string]string `yaml:"metadata,omitempty"`
	Budgets  map[string]any    `yaml:"budgets,omitempty"`
	// Name is accepted on read only, for configs rendered before W4-P08 Revision 3.
	Name string `yaml:"name,omitempty"`
}

// MarshalYAML emits the agentgateway LocalAPIKey shape ({key, metadata.name}).
func (e APIKeyEntry) MarshalYAML() (any, error) {
	w := apiKeyEntryWire{Key: e.Key, Budgets: e.Budgets}
	if e.Name != "" {
		w.Metadata = map[string]string{"name": e.Name}
	}
	return w, nil
}

// UnmarshalYAML reads both the metadata.name and the legacy name forms.
func (e *APIKeyEntry) UnmarshalYAML(n *yaml.Node) error {
	var w apiKeyEntryWire
	if err := n.Decode(&w); err != nil {
		return err
	}
	e.Key, e.Budgets, e.Name = w.Key, w.Budgets, w.Metadata["name"]
	if e.Name == "" {
		e.Name = w.Name
	}
	return nil
}

// LocalRateLimit enforces DB-free in-memory RPM (`type: requests`) and TPM (`type: tokens`) limits.
type LocalRateLimit struct {
	Type          string `yaml:"type"`
	MaxTokens     int32  `yaml:"maxTokens"`
	TokensPerFill int32  `yaml:"tokensPerFill"`
	FillInterval  string `yaml:"fillInterval"`
}

// BackendEntry selects an upstream LLM provider backend.
type BackendEntry struct {
	Weight int32      `yaml:"weight,omitempty"`
	AI     *AIBackend `yaml:"ai,omitempty"`
}

// AIBackend configures ordered provider failover groups (primary + fallbacks).
type AIBackend struct {
	Groups []AIProviderGroup `yaml:"groups"`
}

// AIProviderGroup represents a single failover priority tier.
type AIProviderGroup struct {
	Providers []AIProvider `yaml:"providers"`
}

// AIProvider targets a concrete upstream LLM provider with its model and env-backed credential.
type AIProvider struct {
	Name          string          `yaml:"name"`
	Model         string          `yaml:"model,omitempty"`
	AllowedModels []string        `yaml:"-"` // enforced by the route authorization rule
	Anthropic     *ProviderConfig `yaml:"anthropic,omitempty"`
	OpenAI        *ProviderConfig `yaml:"openAI,omitempty"`
	Gemini        *ProviderConfig `yaml:"gemini,omitempty"`
	Vertex        *ProviderConfig `yaml:"vertex,omitempty"`
	Custom        *ProviderConfig `yaml:"custom,omitempty"`
}

// ProviderConfig holds upstream endpoint overrides and env-var API key references.
type ProviderConfig struct {
	Model   string            `yaml:"model,omitempty"`
	BaseURL string            `yaml:"baseUrl,omitempty"`
	APIKey  string            `yaml:"apiKey,omitempty"`
	Params  map[string]string `yaml:"params,omitempty"`
}

// RenderOptions configures Agentgateway v1.7.0 config rendering.
type RenderOptions struct {
	Port                   int32
	AdminPort              int32
	OTLPEndpoint           string
	UseSecretSessionKey    bool
	ClientAPIKeyEnvVar     string
	CustomAnthropicBaseURL string
	CustomOpenAIBaseURL    string
	CustomGeminiBaseURL    string
	CustomVertexBaseURL    string
}

// ConfigValidationOptions tunes optional static checks (default is strict fail-closed).
type ConfigValidationOptions struct {
	// AllowEmptyKeys permits keys: [] ONLY when mode: strict is present (used for
	// verifying fail-closed 401 behavior on empty key lists in NT-06 tests).
	AllowEmptyKeys bool
	// ExtraSecretCanaries lists synthetic canary strings that must not appear in config.
	ExtraSecretCanaries []string
}

// EffectiveAllowedModels computes the fail-closed list of models permitted for desired.
// If desired.Model.AllowedModels is explicitly populated, it is preserved verbatim;
// otherwise, it defaults to the primary model plus any configured fallback models.
func EffectiveAllowedModels(m intent.ModelIntent) []string {
	if len(m.AllowedModels) > 0 {
		return slices.Clone(m.AllowedModels)
	}
	seen := make(map[string]struct{}, 1+len(m.Fallbacks))
	out := make([]string, 0, 1+len(m.Fallbacks))
	add := func(name string) {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			return
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	add(m.Model)
	for _, fb := range m.Fallbacks {
		add(fb.Model)
	}
	return out
}

// RenderConfig compiles a normalized OpenClawIntent into a validated, deterministic
// Agentgateway v1.7.0 configuration and its canonical 2-space YAML bytes.
func RenderConfig(desired *intent.OpenClawIntent, opts RenderOptions) (*AgentgatewayConfig, []byte, error) {
	if desired == nil {
		return nil, nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if !IsSupportedProvider(desired.Model.Provider) {
		return nil, nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported model provider %q", desired.Model.Provider),
			"use one of anthropic, openai, gemini, vertex, custom",
			backend.ErrCapabilityUnsupported,
		)
	}
	for i, fb := range desired.Model.Fallbacks {
		if !IsSupportedProvider(fb.Provider) {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported fallback[%d] model provider %q", i, fb.Provider),
				"use one of anthropic, openai, gemini, vertex, custom",
				backend.ErrCapabilityUnsupported,
			)
		}
	}

	port := opts.Port
	if port <= 0 {
		port = DefaultGatewayPort
	}
	adminPort := opts.AdminPort
	if adminPort <= 0 {
		adminPort = DefaultAdminPort
	}
	clientKeyEnv := strings.TrimSpace(opts.ClientAPIKeyEnvVar)
	if clientKeyEnv == "" {
		clientKeyEnv = ClientAPIKeyEnvVar
	}
	if !strings.HasPrefix(clientKeyEnv, "$") {
		clientKeyEnv = "$" + clientKeyEnv
	}

	sessionKey := SessionKeyDisabled
	if opts.UseSecretSessionKey {
		sessionKey = "$" + SessionKeyEnvVar
	}

	allowedModels := EffectiveAllowedModels(desired.Model)
	if len(allowedModels) == 0 {
		return nil, nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"model.model must be non-empty to enforce fail-closed model allowlisting",
			"specify spec.model.model",
			intent.ErrValidation,
		)
	}

	rateLimits, err := buildLocalRateLimits(desired.Model.Limits)
	if err != nil {
		return nil, nil, err
	}

	groups, err := buildProviderGroups(desired, allowedModels, opts)
	if err != nil {
		return nil, nil, err
	}

	// Security Condition C-07: ALWAYS hardcode apiKey.mode: "strict" and CEL
	// extraction of both x-api-key and Authorization: Bearer.
	apiKeyPolicy := &APIKeyPolicy{
		Mode: "strict",
		Location: &APIKeyLocation{
			Expression: DefaultAPIKeyLocationExpression,
		},
		Keys: []APIKeyEntry{
			{
				Name: fmt.Sprintf("%s-client", sanitizeDNSName(desired.Name, "workload")),
				Key:  clientKeyEnv,
			},
		},
	}

	routePolicies := &RoutePolicies{
		APIKey:         apiKeyPolicy,
		AllowedModels:  allowedModels,
		LocalRateLimit: rateLimits,
	}

	backends := []BackendEntry{
		{
			Weight: 1,
			AI: &AIBackend{
				Groups: groups,
			},
		},
	}

	cfg := &AgentgatewayConfig{
		Config: GlobalConfig{
			AdminAddr: fmt.Sprintf("127.0.0.1:%d", adminPort),
			Session: &SessionConfig{
				Key: sessionKey,
			},
		},
		Binds: []Bind{
			{
				Port: port,
				Listeners: []Listener{
					{
						Name:     "model-gateway",
						Protocol: "HTTP",
						Routes: []Route{
							{
								Name: "anthropic-messages",
								Matches: []RouteMatch{
									{Path: &PathMatch{PathPrefix: "/v1/messages"}},
								},
								Policies: cloneRoutePolicies(routePolicies),
								Backends: backends,
							},
							{
								Name: "openai-compatible",
								Matches: []RouteMatch{
									{Path: &PathMatch{PathPrefix: "/v1/chat/completions"}},
									{Path: &PathMatch{PathPrefix: "/v1/responses"}},
									{Path: &PathMatch{PathPrefix: "/v1/models"}},
								},
								Policies: cloneRoutePolicies(routePolicies),
								Backends: backends,
							},
						},
					},
				},
			},
		},
	}

	if ep := strings.TrimSpace(opts.OTLPEndpoint); ep != "" {
		cfg.FrontendPolicies = &FrontendPolicies{
			Tracing: &TracingPolicy{
				OTLP: ep,
			},
		}
	}

	raw, err := MarshalConfigYAML(cfg)
	if err != nil {
		return nil, nil, err
	}

	if err := ValidateConfig(cfg); err != nil {
		return nil, nil, err
	}
	if err := ValidateConfigYAML(raw); err != nil {
		return nil, nil, err
	}

	return cfg, raw, nil
}

// MarshalConfigYAML renders an AgentgatewayConfig into deterministic 2-space YAML.
func MarshalConfigYAML(cfg *AgentgatewayConfig) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode agentgateway config yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("finalize agentgateway config yaml: %w", err)
	}
	return buf.Bytes(), nil
}

// ParseConfigYAML decodes Agentgateway YAML strictly with KnownFields(true).
func ParseConfigYAML(raw []byte) (*AgentgatewayConfig, error) {
	var cfg AgentgatewayConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode agentgateway config yaml: %w", err)
	}
	return &cfg, nil
}

// ValidateConfig performs static security validation of an AgentgatewayConfig
// enforcing C-05, C-07, and ADR-010 invariants fail-closed.
func ValidateConfig(cfg *AgentgatewayConfig) error {
	return ValidateConfigWithOptions(cfg, ConfigValidationOptions{})
}

// ValidateConfigWithOptions validates an AgentgatewayConfig with configurable
// options (default rejects empty keys; AllowEmptyKeys still requires mode: strict).
func ValidateConfigWithOptions(cfg *AgentgatewayConfig, opts ConfigValidationOptions) error {
	if cfg == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"agentgateway config must not be nil",
			"render a valid Agentgateway v1.7.0 config",
			intent.ErrValidation,
		)
	}

	// C-07: Session key must be explicitly configured (Secret-backed $SESSION_KEY or "disabled")
	// to operate cleanly with readOnlyRootFilesystem: true.
	if cfg.Config.Session == nil || strings.TrimSpace(cfg.Config.Session.Key) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-07 violation: config.session.key must be set to \"disabled\" or a Secret-backed $SESSION_KEY reference for readOnlyRootFilesystem compatibility",
			`set config.session.key to "disabled" or "$SESSION_KEY"`,
			intent.ErrValidation,
		)
	}
	sessKey := strings.TrimSpace(cfg.Config.Session.Key)
	if sessKey != SessionKeyDisabled && !strings.HasPrefix(sessKey, "$") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-05/C-07 violation: config.session.key must not contain a literal secret value",
			`use "disabled" or an env-var reference such as "$SESSION_KEY" backed by a Kubernetes Secret`,
			intent.ErrValidation,
		)
	}

	if len(cfg.Binds) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"agentgateway config must define at least one bind",
			"configure a listener bind on the internal model gateway port",
			intent.ErrValidation,
		)
	}

	hasDB := cfg.Config.Database != nil && strings.TrimSpace(cfg.Config.Database.URL) != ""
	routeCount := 0

	for bi, bind := range cfg.Binds {
		if bind.Port <= 0 || bind.Port > 65535 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("binds[%d].port %d is out of range", bi, bind.Port),
				"use a valid TCP port (e.g. 8080)",
				intent.ErrValidation,
			)
		}
		if len(bind.Listeners) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("binds[%d] must define at least one listener", bi),
				"configure an HTTP listener",
				intent.ErrValidation,
			)
		}
		for li, listener := range bind.Listeners {
			if len(listener.Routes) == 0 {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("binds[%d].listeners[%d] must define at least one route", bi, li),
					"configure governed model routes",
					intent.ErrValidation,
				)
			}
			for ri, route := range listener.Routes {
				routeCount++
				if err := validateRoute(route, fmt.Sprintf("binds[%d].listeners[%d].routes[%d]", bi, li, ri), hasDB, opts); err != nil {
					return err
				}
			}
		}
	}

	if routeCount == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"agentgateway config defines zero routes",
			"configure at least one governed model route",
			intent.ErrValidation,
		)
	}

	return nil
}

// ValidateConfigYAML parses raw Agentgateway YAML, checks for secret leaks, and
// runs full static security validation (C-05, C-07, ADR-010).
func ValidateConfigYAML(raw []byte, extraCanaries ...string) error {
	if err := ValidateNoSecretLeaks(string(raw), extraCanaries...); err != nil {
		return err
	}
	cfg, err := ParseConfigYAML(raw)
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid agentgateway config YAML: %v", err),
			"fix YAML syntax and unknown fields",
			intent.ErrValidation,
		)
	}
	return ValidateConfigWithOptions(cfg, ConfigValidationOptions{
		ExtraSecretCanaries: extraCanaries,
	})
}

func validateRoute(route Route, path string, hasDB bool, opts ConfigValidationOptions) error {
	if route.Policies == nil || route.Policies.APIKey == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-07 violation: %s is missing policies.apiKey (fail-open authentication forbidden)", path),
			`configure policies.apiKey with mode: "strict"`,
			intent.ErrValidation,
		)
	}

	ak := route.Policies.APIKey
	// Security Condition C-07: Agentgateway defaults apiKey.mode to "optional" (fail-open 200).
	// Static validator MUST reject anything other than "strict".
	if ak.Mode != "strict" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-07 violation: %s.policies.apiKey.mode is %q, must be \"strict\" (optional/omitted fails open)", path, ak.Mode),
			`hardcode policies.apiKey.mode: "strict"`,
			intent.ErrValidation,
		)
	}

	if ak.Location == nil || strings.TrimSpace(ak.Location.Expression) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-07 violation: %s.policies.apiKey.location.expression is required", path),
			"emit CEL location.expression extracting both x-api-key and Authorization: Bearer",
			intent.ErrValidation,
		)
	}
	// F9: agentgateway v1.7.0 rejects has() over map index expressions and
	// crash-loops. Require `in` membership tests instead.
	if strings.Contains(strings.Join(strings.Fields(ak.Location.Expression), ""), "has(request.headers") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s.policies.apiKey.location.expression uses has() on request.headers, which agentgateway %s rejects", path, AgentgatewayVersion),
			"use `'header' in request.headers` membership tests (DefaultAPIKeyLocationExpression)",
			intent.ErrValidation,
		)
	}
	exprLower := strings.ToLower(ak.Location.Expression)
	if !strings.Contains(exprLower, "x-api-key") || !strings.Contains(exprLower, "authorization") || !strings.Contains(ak.Location.Expression, "Bearer ") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-07 violation: %s.policies.apiKey.location.expression must extract both x-api-key and Authorization: Bearer", path),
			"use DefaultAPIKeyLocationExpression supporting both Anthropic and OpenAI SDK headers",
			intent.ErrValidation,
		)
	}

	if len(ak.Keys) == 0 && !opts.AllowEmptyKeys {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-07 violation: %s.policies.apiKey.keys is empty without explicit fail-closed empty-key authorization", path),
			"configure at least one Secret-backed client API key reference in policies.apiKey.keys",
			intent.ErrValidation,
		)
	}
	for ki, keyEntry := range ak.Keys {
		trimmedKey := strings.TrimSpace(keyEntry.Key)
		if trimmedKey == "" {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-07 violation: %s.policies.apiKey.keys[%d].key must not be empty", path, ki),
				"reference a Secret-backed env var (e.g. $KUBECLAW_GATEWAY_CLIENT_KEY)",
				intent.ErrValidation,
			)
		}
		// C-05/C-07: Client API keys must reference an isolated-namespace SecretKeyRef
		// env var ($VAR), never a hardcoded plaintext literal in the ConfigMap.
		if !strings.HasPrefix(trimmedKey, "$") || len(trimmedKey) < 2 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05/C-07 violation: %s.policies.apiKey.keys[%d].key must reference a Secret-backed env var ($VAR), never a literal key", path, ki),
				"reference a Secret-backed env var (e.g. $KUBECLAW_GATEWAY_CLIENT_KEY)",
				intent.ErrValidation,
			)
		}
		// ADR-010: Agentgateway exits fatally if apiKey.keys[].budgets is used without config.database.
		if len(keyEntry.Budgets) > 0 && !hasDB {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("ADR-010 violation: %s.policies.apiKey.keys[%d].budgets requires config.database (use DB-free localRateLimit instead)", path, ki),
				"replace apiKey.keys[].budgets with policies.localRateLimit (type: requests / tokens)",
				intent.ErrCapability,
			)
		}
		if err := ValidateNoSecretLeaks(trimmedKey, opts.ExtraSecretCanaries...); err != nil {
			return err
		}
	}

	if len(route.Policies.AllowedModels) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s.policies.allowedModels must not be empty", path),
			"populate policies.allowedModels with explicitly approved models",
			intent.ErrValidation,
		)
	}

	for rli, rl := range route.Policies.LocalRateLimit {
		if rl.Type != "requests" && rl.Type != "tokens" {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("ADR-010 violation: %s.policies.localRateLimit[%d].type %q must be \"requests\" or \"tokens\"", path, rli, rl.Type),
				`set localRateLimit.type to "requests" (RPM) or "tokens" (TPM)`,
				intent.ErrValidation,
			)
		}
		if rl.MaxTokens <= 0 || rl.TokensPerFill <= 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.policies.localRateLimit[%d] maxTokens and tokensPerFill must be positive", path, rli),
				"provide positive RPM/TPM ceilings",
				intent.ErrValidation,
			)
		}
		if strings.TrimSpace(rl.FillInterval) == "" {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.policies.localRateLimit[%d].fillInterval must not be empty", path, rli),
				`set fillInterval (e.g. "1m")`,
				intent.ErrValidation,
			)
		}
	}

	if len(route.Backends) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must configure at least one backend", path),
			"configure at least one AI provider backend",
			intent.ErrValidation,
		)
	}
	for bi, be := range route.Backends {
		if be.AI == nil || len(be.AI.Groups) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.backends[%d].ai.groups must not be empty", path, bi),
				"configure at least one AI provider group",
				intent.ErrValidation,
			)
		}
		for gi, grp := range be.AI.Groups {
			if len(grp.Providers) == 0 {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("%s.backends[%d].ai.groups[%d].providers must not be empty", path, bi, gi),
					"configure at least one AI provider in the group",
					intent.ErrValidation,
				)
			}
			for pi, prov := range grp.Providers {
				if err := validateAIProvider(prov, fmt.Sprintf("%s.backends[%d].ai.groups[%d].providers[%d]", path, bi, gi, pi), opts); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func validateAIProvider(prov AIProvider, path string, opts ConfigValidationOptions) error {
	configs := []*ProviderConfig{prov.Anthropic, prov.OpenAI, prov.Gemini, prov.Vertex, prov.Custom}
	active := 0
	for _, pc := range configs {
		if pc != nil {
			active++
			if pc.APIKey != "" && !strings.HasPrefix(pc.APIKey, "$") {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-05 violation: %s apiKey must reference an env var ($VAR), never a literal secret", path),
					"inject provider API keys via isolated namespace Kubernetes SecretKeyRef env vars",
					intent.ErrValidation,
				)
			}
			if err := ValidateNoSecretLeaks(pc.APIKey, opts.ExtraSecretCanaries...); err != nil {
				return err
			}
			for _, v := range pc.Params {
				if err := ValidateNoSecretLeaks(v, opts.ExtraSecretCanaries...); err != nil {
					return err
				}
			}
			if strings.TrimSpace(pc.BaseURL) != "" {
				if err := ValidateProviderBaseURL(pc.BaseURL); err != nil {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentModelGateway,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("%s.baseUrl: %v", path, err),
						"use an https:// provider baseUrl so backendAuth keys never travel in cleartext",
						intent.ErrValidation,
					)
				}
			}
		}
	}
	if active != 1 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must configure exactly one upstream provider block, got %d", path, active),
			"set exactly one of anthropic, openAI, gemini, vertex, or custom",
			intent.ErrValidation,
		)
	}

	// ADR-010: Custom Anthropic baseUrl must end in /v1 so requests hit /v1/messages.
	if prov.Anthropic != nil && strings.TrimSpace(prov.Anthropic.BaseURL) != "" {
		trimmed := strings.TrimRight(strings.TrimSpace(prov.Anthropic.BaseURL), "/")
		if !strings.HasSuffix(trimmed, "/v1") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("ADR-010 violation: %s.anthropic.baseUrl %q must end with \"/v1\"", path, prov.Anthropic.BaseURL),
				"append /v1 to custom Anthropic baseUrl entries so Agentgateway targets /v1/messages",
				intent.ErrValidation,
			)
		}
	}

	return nil
}

func buildLocalRateLimits(limits intent.ModelLimitsIntent) ([]LocalRateLimit, error) {
	var out []LocalRateLimit
	if limits.RequestsPerMinute != nil {
		if *limits.RequestsPerMinute <= 0 {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				"model.limits.requestsPerMinute must be greater than 0",
				"provide a positive integer for requestsPerMinute",
				intent.ErrValidation,
			)
		}
		v := *limits.RequestsPerMinute
		out = append(out, LocalRateLimit{
			Type:          "requests",
			MaxTokens:     v,
			TokensPerFill: v,
			FillInterval:  "1m",
		})
	}
	if limits.TokensPerMinute != nil {
		if *limits.TokensPerMinute <= 0 {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				"model.limits.tokensPerMinute must be greater than 0",
				"provide a positive integer for tokensPerMinute",
				intent.ErrValidation,
			)
		}
		v := *limits.TokensPerMinute
		out = append(out, LocalRateLimit{
			Type:          "tokens",
			MaxTokens:     v,
			TokensPerFill: v,
			FillInterval:  "1m",
		})
	}
	return out, nil
}

func buildProviderGroups(desired *intent.OpenClawIntent, allowedModels []string, opts RenderOptions) ([]AIProviderGroup, error) {
	groups := make([]AIProviderGroup, 0, 1+len(desired.Model.Fallbacks))

	primary, err := buildAIProvider(
		"primary-"+string(desired.Model.Provider),
		desired.Model.Provider,
		desired.Model.Model,
		desired.Model.BaseURL,
		allowedModels,
		opts,
	)
	if err != nil {
		return nil, err
	}
	groups = append(groups, AIProviderGroup{
		Providers: []AIProvider{primary},
	})

	for i, fb := range desired.Model.Fallbacks {
		fbBaseURL := ""
		if fb.Provider == intent.ModelProviderCustom {
			fbBaseURL = desired.Model.BaseURL
		}
		p, err := buildAIProvider(
			fmt.Sprintf("fallback-%d-%s", i+1, fb.Provider),
			fb.Provider,
			fb.Model,
			fbBaseURL,
			allowedModels,
			opts,
		)
		if err != nil {
			return nil, err
		}
		groups = append(groups, AIProviderGroup{
			Providers: []AIProvider{p},
		})
	}

	return groups, nil
}

func buildAIProvider(
	name string,
	provider intent.ModelProvider,
	modelName string,
	customBaseURL string,
	allowedModels []string,
	opts RenderOptions,
) (AIProvider, error) {
	envRef := "$" + ProviderEnvVar(provider)
	aiProv := AIProvider{
		Name:          name,
		Model:         modelName,
		AllowedModels: slices.Clone(allowedModels),
	}

	switch provider {
	case intent.ModelProviderAnthropic:
		baseURL := ""
		if strings.TrimSpace(opts.CustomAnthropicBaseURL) != "" {
			var err error
			baseURL, err = NormalizeAnthropicBaseURL(opts.CustomAnthropicBaseURL)
			if err != nil {
				return AIProvider{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					err.Error(),
					"provide a valid Anthropic baseUrl",
					intent.ErrValidation,
				)
			}
		}
		aiProv.Anthropic = &ProviderConfig{
			Model:   modelName,
			BaseURL: baseURL,
			APIKey:  envRef,
		}
	case intent.ModelProviderOpenAI:
		aiProv.OpenAI = &ProviderConfig{
			Model:   modelName,
			BaseURL: strings.TrimSpace(opts.CustomOpenAIBaseURL),
			APIKey:  envRef,
		}
	case intent.ModelProviderGemini:
		aiProv.Gemini = &ProviderConfig{
			Model:   modelName,
			BaseURL: strings.TrimSpace(opts.CustomGeminiBaseURL),
			APIKey:  envRef,
		}
	case intent.ModelProviderVertex:
		aiProv.Vertex = &ProviderConfig{
			Model:   modelName,
			BaseURL: strings.TrimSpace(opts.CustomVertexBaseURL),
			APIKey:  envRef,
		}
	case intent.ModelProviderCustom:
		trimmedBase := strings.TrimSpace(customBaseURL)
		if trimmedBase == "" {
			return AIProvider{}, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				"model.baseURL is required when provider is custom",
				"specify an https:// baseURL for the custom model provider",
				intent.ErrValidation,
			)
		}
		// ADR-010: If a custom endpoint targets Anthropic-style paths or host, normalize /v1 suffix.
		if strings.Contains(strings.ToLower(trimmedBase), "anthropic") {
			norm, err := NormalizeAnthropicBaseURL(trimmedBase)
			if err != nil {
				return AIProvider{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					err.Error(),
					"provide a valid https:// baseURL",
					intent.ErrValidation,
				)
			}
			trimmedBase = norm
		}
		aiProv.Custom = &ProviderConfig{
			Model:   modelName,
			BaseURL: trimmedBase,
			APIKey:  envRef,
		}
	default:
		return AIProvider{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported model provider %q", provider),
			"use one of anthropic, openai, gemini, vertex, custom",
			backend.ErrCapabilityUnsupported,
		)
	}

	return aiProv, nil
}

func cloneRoutePolicies(in *RoutePolicies) *RoutePolicies {
	if in == nil {
		return nil
	}
	out := &RoutePolicies{
		AllowedModels:  slices.Clone(in.AllowedModels),
		LocalRateLimit: slices.Clone(in.LocalRateLimit),
	}
	if in.APIKey != nil {
		ak := *in.APIKey
		if in.APIKey.Location != nil {
			loc := *in.APIKey.Location
			ak.Location = &loc
		}
		ak.Keys = slices.Clone(in.APIKey.Keys)
		out.APIKey = &ak
	}
	return out
}

func sanitizeDNSName(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return fallback
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-")
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > 48 {
		cleaned = strings.TrimRight(cleaned[:48], "-")
	}
	return cleaned
}
