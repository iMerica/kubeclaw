package openclaw

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// DefaultGatewayPort is the standard OpenClaw Gateway WebSocket/HTTP port.
	DefaultGatewayPort = 18789

	// RequiredGatewayMode is the only valid non-interactive Kubernetes/sandbox mode.
	RequiredGatewayMode = "local"

	// RequiredGatewayBind ensures the OpenClaw Gateway listens on 0.0.0.0 for probes and routing.
	RequiredGatewayBind = "lan"

	// RequiredGatewayProtocol is OpenClaw 2026.6.10's mandatory WebSocket protocol version.
	RequiredGatewayProtocol = 4

	// RequiredDeviceAuthMode enforces Ed25519 paired device identity.
	RequiredDeviceAuthMode = "device-ed25519"

	// DefaultGatewayTokenEnvVar is the environment variable name referenced for gateway auth.
	DefaultGatewayTokenEnvVar = "OPENCLAW_GATEWAY_TOKEN"

	// DefaultModelGatewayTokenEnvVar is the environment variable name referenced for Model Gateway auth.
	DefaultModelGatewayTokenEnvVar = "KUBECLAW_MODEL_GATEWAY_TOKEN"
)

var secretValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-proj-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-live-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`),
	regexp.MustCompile(`\bghp_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`\bgho_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`(?i)\btskey-auth-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._-]{12,}`),
}

// Config represents the hardened openclaw.json configuration schema.
type Config struct {
	Gateway GatewayConfig `json:"gateway"`
	Models  ModelsConfig  `json:"models"`
	Browser BrowserConfig `json:"browser"`
	Tools   ToolsConfig   `json:"tools"`
	Agents  AgentsConfig  `json:"agents"`
}

// GatewayConfig configures the OpenClaw Gateway listener, protocol, and auth posture.
// Note: gateway.host is intentionally omitted because OpenClaw rejects it as an unrecognized key.
type GatewayConfig struct {
	Mode      string            `json:"mode"`
	Bind      string            `json:"bind"`
	Port      int               `json:"port"`
	Protocol  int               `json:"protocol"`
	Auth      GatewayAuthConfig `json:"auth"`
	ControlUI ControlUIConfig   `json:"controlUi"`
}

// GatewayAuthConfig configures Ed25519 device identity and token env var reference.
type GatewayAuthConfig struct {
	Mode                  string `json:"mode"`
	RequireDeviceIdentity bool   `json:"requireDeviceIdentity"`
	TokenEnvVar           string `json:"tokenEnvVar"`
}

// ControlUIConfig configures explicit allowed origins for the Control UI.
type ControlUIConfig struct {
	AllowedOrigins []string `json:"allowedOrigins"`
}

// ModelsConfig configures model provider routing without embedding raw API keys.
type ModelsConfig struct {
	Provider        string                `json:"provider"`
	DefaultModel    string                `json:"defaultModel"`
	AllowedModels   []string              `json:"allowedModels,omitempty"`
	Fallbacks       []ModelFallbackConfig `json:"fallbacks,omitempty"`
	GatewayEnabled  bool                  `json:"gatewayEnabled"`
	GatewayEndpoint string                `json:"gatewayEndpoint,omitempty"`
	APIKeyEnvVar    string                `json:"apiKeyEnvVar,omitempty"`
	BaseURL         string                `json:"baseUrl,omitempty"`
}

// ModelFallbackConfig represents an ordered fallback model target.
type ModelFallbackConfig struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

// BrowserConfig configures the separate brokered browser sandbox endpoint.
type BrowserConfig struct {
	Enabled        bool   `json:"enabled"`
	BrokerEndpoint string `json:"brokerEndpoint,omitempty"`
}

// ToolsConfig records enabled agent tool capabilities.
type ToolsConfig struct {
	Shell   bool `json:"shell"`
	Git     bool `json:"git"`
	Browser bool `json:"browser"`
}

// AgentsConfig captures non-secret workload metadata.
type AgentsConfig struct {
	Name               string `json:"name,omitempty"`
	Namespace          string `json:"namespace,omitempty"`
	Target             string `json:"target,omitempty"`
	Isolation          string `json:"isolation,omitempty"`
	MaxSessions        int32  `json:"maxSessions,omitempty"`
	PersistenceEnabled bool   `json:"persistenceEnabled"`
}

// RenderOptions supplies runtime endpoints and origin policy for configuration rendering.
type RenderOptions struct {
	ModelGatewayEndpoint  string
	BrowserBrokerEndpoint string
	AllowedOrigins        []string
	GatewayPort           int
}

// RenderedConfig holds the typed configuration, canonical JSON bytes, and SHA-256 checksum.
type RenderedConfig struct {
	Config *Config
	JSON   []byte
	SHA256 string
}

// Render validates intent and options fail-closed and produces deterministic openclaw.json output.
func Render(in *intent.OpenClawIntent, opts RenderOptions) (*RenderedConfig, error) {
	if in == nil {
		return nil, errors.New("openclaw intent must not be nil")
	}

	port := opts.GatewayPort
	if port == 0 {
		port = DefaultGatewayPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid gateway port %d: must be between 1 and 65535", port)
	}

	origins, err := validateAndNormalizeOrigins(opts.AllowedOrigins)
	if err != nil {
		return nil, err
	}

	modelEndpoint := strings.TrimSpace(opts.ModelGatewayEndpoint)
	if modelEndpoint != "" {
		if err := validateHTTPSEndpoint("modelGatewayEndpoint", modelEndpoint); err != nil {
			return nil, err
		}
	}

	browserEndpoint := strings.TrimSpace(opts.BrowserBrokerEndpoint)
	if browserEndpoint != "" {
		if err := validateBrowserBrokerEndpoint(browserEndpoint); err != nil {
			return nil, err
		}
	}

	if err := validateIntentNoEmbeddedSecrets(in); err != nil {
		return nil, err
	}

	allowedModels := normalizeUniqueSorted(in.Model.AllowedModels)
	fallbacks := make([]ModelFallbackConfig, 0, len(in.Model.Fallbacks))
	for _, fb := range in.Model.Fallbacks {
		fallbacks = append(fallbacks, ModelFallbackConfig{
			Provider: string(fb.Provider),
			Model:    fb.Model,
		})
	}

	modelsCfg := ModelsConfig{
		Provider:       string(in.Model.Provider),
		DefaultModel:   in.Model.Model,
		AllowedModels:  allowedModels,
		Fallbacks:      fallbacks,
		GatewayEnabled: in.Model.Gateway.Required,
	}

	if in.Model.Gateway.Required {
		modelsCfg.GatewayEndpoint = modelEndpoint
		modelsCfg.APIKeyEnvVar = DefaultModelGatewayTokenEnvVar
		if modelEndpoint != "" {
			modelsCfg.BaseURL = modelEndpoint
		}
	} else if in.Model.BaseURL != "" {
		if err := validateHTTPSEndpoint("model.baseURL", in.Model.BaseURL); err != nil {
			return nil, err
		}
		modelsCfg.BaseURL = strings.TrimSpace(in.Model.BaseURL)
	}

	browserCfg := BrowserConfig{
		Enabled: in.Tools.Browser,
	}
	if in.Tools.Browser && browserEndpoint != "" {
		browserCfg.BrokerEndpoint = browserEndpoint
	}

	cfg := &Config{
		Gateway: GatewayConfig{
			Mode:     RequiredGatewayMode,
			Bind:     RequiredGatewayBind,
			Port:     port,
			Protocol: RequiredGatewayProtocol,
			Auth: GatewayAuthConfig{
				Mode:                  RequiredDeviceAuthMode,
				RequireDeviceIdentity: true,
				TokenEnvVar:           DefaultGatewayTokenEnvVar,
			},
			ControlUI: ControlUIConfig{
				AllowedOrigins: origins,
			},
		},
		Models:  modelsCfg,
		Browser: browserCfg,
		Tools: ToolsConfig{
			Shell:   in.Tools.Shell,
			Git:     in.Tools.Git,
			Browser: in.Tools.Browser,
		},
		Agents: AgentsConfig{
			Name:               in.Name,
			Namespace:          in.Namespace,
			Target:             string(in.Runtime.Target),
			Isolation:          string(in.Isolation.Level),
			MaxSessions:        in.Scale.MaxSessions,
			PersistenceEnabled: in.Persistence.Enabled,
		},
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal openclaw config: %w", err)
	}
	raw = append(raw, '\n')

	if err := ValidateRenderedJSON(raw); err != nil {
		return nil, fmt.Errorf("rendered config failed security validation: %w", err)
	}

	sum := sha256.Sum256(raw)
	return &RenderedConfig{
		Config: cfg,
		JSON:   raw,
		SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

// RenderFromPlan renders openclaw.json from a compiled apply plan.
func RenderFromPlan(plan *compiler.CompiledPlan, opts RenderOptions) (*RenderedConfig, error) {
	if plan == nil {
		return nil, errors.New("compiled plan must not be nil")
	}
	if plan.Mode == compiler.PlanModeTeardown {
		return nil, errors.New("cannot render openclaw config from a teardown plan")
	}

	in := &intent.OpenClawIntent{
		Name:      plan.Ref.Name,
		Namespace: plan.Ref.Namespace,
		Runtime: intent.RuntimeIntent{
			Target: plan.Target,
		},
		Isolation: intent.IsolationIntent{
			Level: plan.IsolationLevel,
		},
	}

	if op, ok := plan.OperationByKind(compiler.OperationEnsureRuntime); ok && op.Spec.Runtime != nil {
		in.Scale = op.Spec.Runtime.Scale
		in.Tools = op.Spec.Runtime.Tools
		in.Persistence.Enabled = op.Spec.Runtime.PersistenceEnabled
		in.Model.Gateway.Required = op.Spec.Runtime.ModelGatewayRequired
	}

	if op, ok := plan.OperationByKind(compiler.OperationReconcileModelGateway); ok && op.Spec.ModelGateway != nil {
		mg := op.Spec.ModelGateway
		in.Model.Provider = mg.Provider
		in.Model.Model = mg.Model
		in.Model.AllowedModels = slices.Clone(mg.AllowedModels)
		in.Model.Fallbacks = slices.Clone(mg.Fallbacks)
		in.Model.Limits = mg.Limits
		in.Model.Gateway = mg.Gateway
		in.Model.BaseURL = mg.BaseURL
		in.Model.GatewayCredentials = slices.Clone(mg.GatewayCredentials)
	}

	if op, ok := plan.OperationByKind(compiler.OperationBindCredentials); ok && op.Spec.Credentials != nil {
		in.Credentials = slices.Clone(op.Spec.Credentials.Credentials)
	}

	if op, ok := plan.OperationByKind(compiler.OperationEnsureStorage); ok && op.Spec.Storage != nil {
		in.Persistence.Enabled = op.Spec.Storage.Enabled
		in.Persistence.Size = op.Spec.Storage.Size
		in.Persistence.SizeBytes = op.Spec.Storage.SizeBytes
		in.Persistence.Retention = op.Spec.Storage.Retention
	}

	return Render(in, opts)
}

// ValidateRenderedJSON performs static security assertions on rendered openclaw.json bytes.
func ValidateRenderedJSON(raw []byte) error {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}

	gwRaw, ok := doc["gateway"]
	if !ok {
		return errors.New("missing required gateway object")
	}
	gw, ok := gwRaw.(map[string]any)
	if !ok {
		return errors.New("gateway must be a JSON object")
	}

	if _, hasHost := gw["host"]; hasHost {
		return errors.New("forbidden gateway.host key present (crashes OpenClaw Gateway)")
	}
	if mode, _ := gw["mode"].(string); mode != RequiredGatewayMode {
		return fmt.Errorf("gateway.mode must be %q, got %q", RequiredGatewayMode, mode)
	}
	if bind, _ := gw["bind"].(string); bind != RequiredGatewayBind {
		return fmt.Errorf("gateway.bind must be %q, got %q", RequiredGatewayBind, bind)
	}
	protoNum, ok := gw["protocol"].(float64)
	if !ok || int(protoNum) != RequiredGatewayProtocol || protoNum != float64(RequiredGatewayProtocol) {
		return fmt.Errorf("gateway.protocol must be %d", RequiredGatewayProtocol)
	}
	portNum, ok := gw["port"].(float64)
	if !ok || portNum < 1 || portNum > 65535 || portNum != float64(int(portNum)) {
		return fmt.Errorf("gateway.port must be an integer between 1 and 65535")
	}

	authRaw, ok := gw["auth"].(map[string]any)
	if !ok {
		return errors.New("missing required gateway.auth object")
	}
	if authMode, _ := authRaw["mode"].(string); authMode != RequiredDeviceAuthMode {
		return fmt.Errorf("gateway.auth.mode must be %q, got %q", RequiredDeviceAuthMode, authMode)
	}
	if reqDev, ok := authRaw["requireDeviceIdentity"].(bool); !ok || !reqDev {
		return errors.New("gateway.auth.requireDeviceIdentity must be true")
	}
	if tokenEnv, _ := authRaw["tokenEnvVar"].(string); strings.TrimSpace(tokenEnv) == "" {
		return errors.New("gateway.auth.tokenEnvVar must be non-empty")
	}

	if ctrlRaw, exists := gw["controlUi"]; exists {
		ctrl, ok := ctrlRaw.(map[string]any)
		if !ok {
			return errors.New("gateway.controlUi must be a JSON object")
		}
		if originsRaw, hasOrigins := ctrl["allowedOrigins"]; hasOrigins && originsRaw != nil {
			originsList, ok := originsRaw.([]any)
			if !ok {
				return errors.New("gateway.controlUi.allowedOrigins must be an array")
			}
			var origins []string
			for _, item := range originsList {
				s, ok := item.(string)
				if !ok {
					return errors.New("gateway.controlUi.allowedOrigins entries must be strings")
				}
				origins = append(origins, s)
			}
			if _, err := validateAndNormalizeOrigins(origins); err != nil {
				return err
			}
		}
	}

	if browserRaw, exists := doc["browser"]; exists {
		if browserMap, ok := browserRaw.(map[string]any); ok {
			if ep, ok := browserMap["brokerEndpoint"].(string); ok && ep != "" {
				if err := validateBrowserBrokerEndpoint(ep); err != nil {
					return err
				}
			}
		}
	}

	return walkAndAssertNoSecretsOrForbiddenKeys(doc, "")
}

func walkAndAssertNoSecretsOrForbiddenKeys(v any, path string) error {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if strings.EqualFold(k, "dangerouslyDisableDeviceAuth") {
				return fmt.Errorf("forbidden key %q at %s", k, childPath)
			}
			if strings.EqualFold(k, "host") && path == "gateway" {
				return fmt.Errorf("forbidden key %q at %s", k, childPath)
			}
			if err := walkAndAssertNoSecretsOrForbiddenKeys(child, childPath); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range val {
			if err := walkAndAssertNoSecretsOrForbiddenKeys(child, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case string:
		if strings.Contains(val, "--no-sandbox") {
			return fmt.Errorf("forbidden flag --no-sandbox at %s", path)
		}
		if looksLikeSecret(val) {
			return fmt.Errorf("potential secret literal detected at %s", path)
		}
	}
	return nil
}

func validateAndNormalizeOrigins(origins []string) ([]string, error) {
	if len(origins) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(origins))
	out := make([]string, 0, len(origins))
	for _, raw := range origins {
		origin := strings.TrimSpace(raw)
		if origin == "" {
			return nil, errors.New("allowedOrigins must not contain empty entries")
		}
		if origin == "*" || strings.Contains(origin, "*") {
			return nil, fmt.Errorf("wildcard origin %q is forbidden in allowedOrigins", origin)
		}
		u, err := url.Parse(origin)
		if err != nil {
			return nil, fmt.Errorf("invalid origin %q: %w", origin, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("invalid origin %q: scheme must be http or https", origin)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("invalid origin %q: host must not be empty", origin)
		}
		if u.User != nil {
			return nil, fmt.Errorf("invalid origin %q: embedded credentials are forbidden", origin)
		}
		if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("invalid origin %q: path, query, and fragment are not allowed", origin)
		}
		normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		if _, exists := seen[normalized]; !exists {
			seen[normalized] = struct{}{}
			out = append(out, normalized)
		}
	}
	slices.Sort(out)
	return out, nil
}

func validateHTTPSEndpoint(field, raw string) error {
	if looksLikeSecret(raw) {
		return fmt.Errorf("%s must not contain embedded secrets", field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid %s %q: scheme must be http or https", field, raw)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid %s %q: host must not be empty", field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s %q: embedded userinfo is forbidden", field, raw)
	}
	return nil
}

func validateBrowserBrokerEndpoint(raw string) error {
	if strings.Contains(raw, "--no-sandbox") {
		return errors.New("browserBrokerEndpoint must not contain --no-sandbox")
	}
	if err := validateHTTPSEndpoint("browserBrokerEndpoint", raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err == nil && u.Port() == "9222" {
		return errors.New("browserBrokerEndpoint must not point directly at raw CDP port 9222")
	}
	return nil
}

func validateIntentNoEmbeddedSecrets(in *intent.OpenClawIntent) error {
	for _, c := range in.Credentials {
		if looksLikeSecret(c.Env) || looksLikeSecret(c.Name) {
			return fmt.Errorf("credential %q contains a secret-like literal", c.Name)
		}
	}
	if looksLikeSecret(in.Model.BaseURL) {
		return errors.New("model.baseURL must not contain embedded secrets")
	}
	return nil
}

func looksLikeSecret(val string) bool {
	if val == "" {
		return false
	}
	if u, err := url.Parse(val); err == nil && u.User != nil {
		if _, hasPass := u.User.Password(); hasPass || u.User.Username() != "" {
			return true
		}
	}
	for _, pat := range secretValuePatterns {
		if pat.MatchString(val) {
			return true
		}
	}
	return false
}

func normalizeUniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return out
}
