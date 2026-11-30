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
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// The renderer targets the pinned OpenClaw 2026.6.10 config schema
// (testdata/openclaw-2026.6.10.schema.json, ADR-015, W3-P07 B3). Every emitted key path exists
// in that schema; ValidateRenderedJSON rejects any other key.

const (
	// PinnedOpenClawVersion is the OpenClaw release whose config schema this renderer targets.
	PinnedOpenClawVersion = "2026.6.10"

	// DefaultGatewayPort is the standard OpenClaw Gateway WebSocket/HTTP port.
	DefaultGatewayPort = 18789

	// RequiredGatewayMode is the only valid non-interactive Kubernetes/sandbox mode.
	RequiredGatewayMode = "local"

	// RequiredGatewayBind ensures the OpenClaw Gateway listens on 0.0.0.0 for probes and routing.
	RequiredGatewayBind = "lan"

	// RequiredGatewayProtocol is OpenClaw 2026.6.10's WebSocket protocol version. It is a wire
	// fact reported in status; it is NOT a config key (gateway.protocol does not exist).
	RequiredGatewayProtocol = 4

	// RequiredGatewayAuthMode is the rendered gateway.auth.mode: a shared token read from env.
	RequiredGatewayAuthMode = "token"

	// RequiredDeviceAuthMode names the Control UI device identity posture reported in status.
	// Device identity stays on because controlUi.dangerouslyDisableDeviceAuth is never rendered
	// (and is rejected). It is NOT a gateway.auth.mode value.
	RequiredDeviceAuthMode = "device-ed25519"

	// DefaultGatewayTokenEnvVar is the environment variable the gateway token SecretRef reads.
	DefaultGatewayTokenEnvVar = "OPENCLAW_GATEWAY_TOKEN"

	// DefaultModelGatewayTokenEnvVar is the environment variable the Model Gateway apiKey reads.
	DefaultModelGatewayTokenEnvVar = "KUBECLAW_MODEL_GATEWAY_TOKEN"

	// SecretProviderName is the env secret provider declared in secrets.providers; its allowlist
	// limits which env vars any SecretRef in openclaw.json may read.
	SecretProviderName = "kubeclaw"

	// SecretSourceEnv is the only SecretRef source KubeClaw renders.
	SecretSourceEnv = "env"

	// ModelCatalogMode "replace" makes OpenClaw use only the providers KubeClaw declares.
	ModelCatalogMode = "replace"

	// DefaultBrowserBrokerTokenEnvVar is retained for API compatibility only. OpenClaw 2026.6.10
	// has no browser header auth, so nothing renders it (ADR-015: capability URL instead).
	DefaultBrowserBrokerTokenEnvVar = "KUBECLAW_BROWSER_BROKER_TOKEN"

	// BrowserBrokerAuthHeader and BrowserBrokerAuthScheme are retained for API compatibility only.
	BrowserBrokerAuthHeader = "Authorization"
	BrowserBrokerAuthScheme = "Bearer"

	// ToolGroupRuntime is OpenClaw's exec/process/code_execution tool group (shell).
	ToolGroupRuntime = "group:runtime"
	// ToolBrowser is OpenClaw's browser tool id.
	ToolBrowser = "browser"
	// RawCDPPort is Chromium's raw CDP port; a rendered cdpUrl must never name it.
	RawCDPPort = 9222
)

var envVarNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)

// secretRefIDRe and secretProviderRe are the schema patterns for env SecretRefs.
var (
	secretRefIDRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	secretProviderRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	modelIDRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,255}$`)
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

// providerAPI maps a KubeClaw provider to its OpenClaw provider id and API adapter.
var providerAPI = map[intent.ModelProvider]string{
	intent.ModelProviderAnthropic: "anthropic-messages",
	intent.ModelProviderOpenAI:    "openai-completions",
	intent.ModelProviderGemini:    "google-generative-ai",
	intent.ModelProviderVertex:    "google-vertex",
	intent.ModelProviderCustom:    "openai-completions",
}

var allowedProviderAPIs = []string{
	"anthropic-messages", "openai-completions", "google-generative-ai", "google-vertex",
}

// Config is the typed openclaw.json document. Fields tagged json:"-" are API-compatibility
// mirrors for callers; they are never serialized.
type Config struct {
	Secrets SecretsConfig `json:"secrets"`
	Gateway GatewayConfig `json:"gateway"`
	Models  *ModelsConfig `json:"models,omitempty"`
	Agents  *AgentsConfig `json:"agents,omitempty"`
	Tools   *ToolsConfig  `json:"tools,omitempty"`
	Browser BrowserConfig `json:"browser"`
}

// SecretsConfig declares the env secret provider referenced by every SecretRef.
type SecretsConfig struct {
	Providers map[string]SecretProviderConfig `json:"providers"`
}

// SecretProviderConfig is an env provider with an explicit env var allowlist.
type SecretProviderConfig struct {
	Source    string   `json:"source"`
	Allowlist []string `json:"allowlist"`
}

// SecretRef is OpenClaw's {source, provider, id} reference. KubeClaw only renders source "env".
type SecretRef struct {
	Source   string `json:"source"`
	Provider string `json:"provider"`
	ID       string `json:"id"`
}

// GatewayConfig configures the OpenClaw Gateway listener and auth posture.
// gateway.host does not exist (OpenClaw rejects it); gateway.protocol does not exist either.
type GatewayConfig struct {
	Mode      string            `json:"mode"`
	Bind      string            `json:"bind"`
	Port      int               `json:"port"`
	Auth      GatewayAuthConfig `json:"auth"`
	ControlUI ControlUIConfig   `json:"controlUi"`

	// Protocol mirrors RequiredGatewayProtocol for callers; not serialized.
	Protocol int `json:"-"`
}

// GatewayAuthConfig is gateway.auth: mode "token" with an env SecretRef.
type GatewayAuthConfig struct {
	Mode  string     `json:"mode"`
	Token *SecretRef `json:"token"`

	// RequireDeviceIdentity mirrors the always-on Control UI device identity; not serialized.
	RequireDeviceIdentity bool `json:"-"`
	// TokenEnvVar mirrors Token.ID for callers; not serialized.
	TokenEnvVar string `json:"-"`
}

// ControlUIConfig configures explicit allowed origins for the Control UI.
type ControlUIConfig struct {
	AllowedOrigins []string `json:"allowedOrigins"`
}

// ModelsConfig is the provider catalog. Mode "replace" keeps OpenClaw on declared providers only.
type ModelsConfig struct {
	Mode      string                         `json:"mode"`
	Providers map[string]ModelProviderConfig `json:"providers"`
}

// ModelProviderConfig is one provider entry routed to the Model Gateway or an explicit base URL.
type ModelProviderConfig struct {
	BaseURL    string            `json:"baseUrl,omitempty"`
	API        string            `json:"api"`
	APIKey     *SecretRef        `json:"apiKey,omitempty"`
	AuthHeader bool              `json:"authHeader,omitempty"`
	Models     []ModelDefinition `json:"models"`
}

// ModelDefinition is a provider model entry (schema requires id and name).
type ModelDefinition struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AgentsConfig is agents; KubeClaw renders only agents.defaults.
type AgentsConfig struct {
	Defaults AgentDefaultsConfig `json:"defaults"`
}

// AgentDefaultsConfig carries the primary/fallback models, the model allowlist and concurrency.
type AgentDefaultsConfig struct {
	Model         *AgentModelConfig          `json:"model,omitempty"`
	Models        map[string]AgentModelEntry `json:"models,omitempty"`
	MaxConcurrent int32                      `json:"maxConcurrent,omitempty"`
}

// AgentModelConfig is agents.defaults.model in object form (provider/model refs).
type AgentModelConfig struct {
	Primary   string   `json:"primary"`
	Fallbacks []string `json:"fallbacks,omitempty"`
}

// AgentModelEntry is an allowlist entry under agents.defaults.models (rendered as {}).
type AgentModelEntry struct{}

// ToolsConfig is tools; KubeClaw renders only a deny list for disabled tool intents.
type ToolsConfig struct {
	Deny []string `json:"deny,omitempty"`
}

// BrowserConfig is browser. When enabled, OpenClaw attaches only to the brokered cdpUrl and never
// launches a local Chromium (attachOnly true, noSandbox false).
type BrowserConfig struct {
	Enabled    bool   `json:"enabled"`
	CDPURL     string `json:"cdpUrl,omitempty"`
	AttachOnly *bool  `json:"attachOnly,omitempty"`
	NoSandbox  *bool  `json:"noSandbox,omitempty"`

	// BrokerEndpoint mirrors CDPURL for callers; not serialized.
	BrokerEndpoint string `json:"-"`
	// BrokerAuth is retained for API compatibility; always nil, never serialized.
	BrokerAuth *BrowserBrokerAuthConfig `json:"-"`
}

// BrowserBrokerAuthConfig is retained for API compatibility only (OpenClaw 2026.6.10 cannot
// send broker auth headers). It is never rendered.
type BrowserBrokerAuthConfig struct {
	Header      string `json:"header"`
	Scheme      string `json:"scheme"`
	TokenEnvVar string `json:"tokenEnvVar"`
}

// RenderOptions supplies runtime endpoints and origin policy for configuration rendering.
type RenderOptions struct {
	ModelGatewayEndpoint string
	// BrowserCDPURL is the brokered CDP URL rendered as browser.cdpUrl. It may carry a capability
	// (ADR-015) and is treated as a secret: render errors never echo it.
	BrowserCDPURL string
	// BrowserBrokerEndpoint is the legacy name for BrowserCDPURL (same semantics). If both are
	// set they must be equal.
	BrowserBrokerEndpoint string
	// BrowserBrokerTokenEnvVar is ignored (retained for API compatibility).
	BrowserBrokerTokenEnvVar string
	AllowedOrigins           []string
	GatewayPort              int
}

// RenderedConfig holds the typed configuration, canonical JSON bytes, and SHA-256 checksum.
type RenderedConfig struct {
	Config *Config
	JSON   []byte
	SHA256 string
}

func boolPtr(b bool) *bool { return &b }

func envRef(id string) *SecretRef {
	return &SecretRef{Source: SecretSourceEnv, Provider: SecretProviderName, ID: id}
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
		if err := validateBaseURL("modelGatewayEndpoint", modelEndpoint); err != nil {
			return nil, err
		}
	}

	cdpURL := opts.BrowserCDPURL
	if legacy := opts.BrowserBrokerEndpoint; legacy != "" {
		if cdpURL != "" && cdpURL != legacy {
			return nil, errors.New("browserCDPURL and browserBrokerEndpoint disagree")
		}
		cdpURL = legacy
	}
	if cdpURL != "" {
		if err := ValidateCDPURL(cdpURL); err != nil {
			return nil, err
		}
	}

	if err := validateIntentNoEmbeddedSecrets(in); err != nil {
		return nil, err
	}

	allowEnv := []string{DefaultGatewayTokenEnvVar}
	models, agents, usesModelToken, err := renderModels(in, modelEndpoint)
	if err != nil {
		return nil, err
	}
	if usesModelToken {
		allowEnv = append(allowEnv, DefaultModelGatewayTokenEnvVar)
	}
	if in.Scale.MaxSessions < 0 {
		return nil, errors.New("scale.maxSessions must not be negative")
	}
	if in.Scale.MaxSessions > 0 {
		if agents == nil {
			agents = &AgentsConfig{}
		}
		agents.Defaults.MaxConcurrent = in.Scale.MaxSessions
	}

	tools, err := renderTools(in.Tools, in.Explicit.ToolsGitExplicit)
	if err != nil {
		return nil, err
	}

	browserCfg := BrowserConfig{Enabled: in.Tools.Browser}
	if in.Tools.Browser {
		browserCfg.AttachOnly = boolPtr(true)
		browserCfg.NoSandbox = boolPtr(false)
		browserCfg.CDPURL = cdpURL
		browserCfg.BrokerEndpoint = cdpURL
	}

	cfg := &Config{
		Secrets: SecretsConfig{Providers: map[string]SecretProviderConfig{
			SecretProviderName: {Source: SecretSourceEnv, Allowlist: allowEnv},
		}},
		Gateway: GatewayConfig{
			Mode: RequiredGatewayMode,
			Bind: RequiredGatewayBind,
			Port: port,
			Auth: GatewayAuthConfig{
				Mode:                  RequiredGatewayAuthMode,
				Token:                 envRef(DefaultGatewayTokenEnvVar),
				RequireDeviceIdentity: true,
				TokenEnvVar:           DefaultGatewayTokenEnvVar,
			},
			ControlUI: ControlUIConfig{AllowedOrigins: origins},
			Protocol:  RequiredGatewayProtocol,
		},
		Models:  models,
		Agents:  agents,
		Tools:   tools,
		Browser: browserCfg,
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

// renderModels maps model intent onto models.providers and agents.defaults. With the Model
// Gateway required, every referenced provider is routed to the gateway endpoint with an env
// apiKey and the catalog is "replace" so OpenClaw has no built-in direct provider.
func renderModels(in *intent.OpenClawIntent, gatewayEndpoint string) (*ModelsConfig, *AgentsConfig, bool, error) {
	m := in.Model
	if m.Model == "" {
		if m.Provider != "" || len(m.AllowedModels) > 0 || len(m.Fallbacks) > 0 {
			return nil, nil, false, errors.New("model.model is required when a provider, allowedModels or fallbacks are set")
		}
		if m.Gateway.Required && gatewayEndpoint == "" {
			return nil, nil, false, errors.New("model gateway is required but no model gateway endpoint is configured")
		}
		return nil, nil, false, nil
	}
	if _, ok := providerAPI[m.Provider]; !ok {
		return nil, nil, false, fmt.Errorf("model.provider %q cannot be expressed in OpenClaw config", m.Provider)
	}

	type ref struct {
		provider intent.ModelProvider
		model    string
	}
	primary := ref{m.Provider, strings.TrimSpace(m.Model)}
	refs := []ref{primary}
	for _, am := range normalizeUniqueSorted(m.AllowedModels) {
		refs = append(refs, ref{m.Provider, am})
	}
	fallbackRefs := make([]string, 0, len(m.Fallbacks))
	for _, fb := range m.Fallbacks {
		if _, ok := providerAPI[fb.Provider]; !ok {
			return nil, nil, false, fmt.Errorf("model fallback provider %q cannot be expressed in OpenClaw config", fb.Provider)
		}
		r := ref{fb.Provider, strings.TrimSpace(fb.Model)}
		refs = append(refs, r)
		fallbackRefs = append(fallbackRefs, string(r.provider)+"/"+r.model)
	}
	for _, r := range refs {
		if !modelIDRe.MatchString(r.model) {
			return nil, nil, false, errors.New("model ids must be non-empty and contain no whitespace or control characters")
		}
	}

	agents := &AgentsConfig{Defaults: AgentDefaultsConfig{
		Model: &AgentModelConfig{Primary: string(primary.provider) + "/" + primary.model, Fallbacks: fallbackRefs},
	}}
	if len(m.AllowedModels) > 0 {
		agents.Defaults.Models = map[string]AgentModelEntry{}
		for _, r := range refs {
			agents.Defaults.Models[string(r.provider)+"/"+r.model] = AgentModelEntry{}
		}
	}

	providers := map[string]ModelProviderConfig{}
	addModel := func(p intent.ModelProvider, base string, key *SecretRef, model string) {
		pc := providers[string(p)]
		pc.API = providerAPI[p]
		pc.BaseURL = base
		pc.APIKey = key
		pc.AuthHeader = key != nil
		for _, d := range pc.Models {
			if d.ID == model {
				providers[string(p)] = pc
				return
			}
		}
		pc.Models = append(pc.Models, ModelDefinition{ID: model, Name: model})
		providers[string(p)] = pc
	}

	if m.Gateway.Required {
		if gatewayEndpoint == "" {
			return nil, nil, false, errors.New("model gateway is required but no model gateway endpoint is configured")
		}
		for _, r := range refs {
			addModel(r.provider, gatewayEndpoint, envRef(DefaultModelGatewayTokenEnvVar), r.model)
		}
		sortProviderModels(providers)
		return &ModelsConfig{Mode: ModelCatalogMode, Providers: providers}, agents, true, nil
	}

	// Unsafe direct egress (gateway not required). An explicit baseURL applies to the primary
	// provider only; OpenClaw's built-in catalog serves the rest. A custom provider has no
	// built-in endpoint, so it needs a baseURL.
	base := strings.TrimSpace(m.BaseURL)
	if base != "" {
		if err := validateBaseURL("model.baseURL", base); err != nil {
			return nil, nil, false, err
		}
	}
	for _, r := range refs {
		if r.provider == intent.ModelProviderCustom && base == "" {
			return nil, nil, false, errors.New("custom model provider requires model.baseURL or the model gateway")
		}
		if r.provider == m.Provider && base != "" {
			addModel(r.provider, base, nil, r.model)
		}
	}
	if len(providers) == 0 {
		return nil, agents, false, nil
	}
	sortProviderModels(providers)
	return &ModelsConfig{Mode: "merge", Providers: providers}, agents, false, nil
}

func sortProviderModels(p map[string]ModelProviderConfig) {
	for k, v := range p {
		slices.SortFunc(v.Models, func(a, b ModelDefinition) int { return strings.Compare(a.ID, b.ID) })
		p[k] = v
	}
}

// renderTools maps KubeClaw tool intent to an OpenClaw deny list. Git is not an OpenClaw tool: it
// runs through exec, so git without shell cannot be granted and fails closed when explicit. A
// disabled git with shell enabled is enforced by the tool kit and network policy, not here.
func renderTools(t intent.ToolsIntent, gitExplicit bool) (*ToolsConfig, error) {
	if t.Git && !t.Shell && gitExplicit {
		return nil, errors.New("tools.git=true requires tools.shell=true: OpenClaw runs git through the exec tool")
	}
	var deny []string
	if !t.Shell {
		deny = append(deny, ToolGroupRuntime)
	}
	if !t.Browser {
		deny = append(deny, ToolBrowser)
	}
	if len(deny) == 0 {
		return nil, nil
	}
	slices.Sort(deny)
	return &ToolsConfig{Deny: deny}, nil
}

// ValidateCDPURL checks a brokered CDP URL without ever echoing it (it may carry a capability).
// It accepts http(s), a host, an optional port that is not raw CDP 9222, no userinfo, no
// query or fragment, and a path made only of URL-safe characters.
func ValidateCDPURL(raw string) error {
	fail := func(why string) error { return errors.New("browser cdpUrl rejected: " + why) }
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n\t \\") {
		return fail("empty or contains whitespace/control characters")
	}
	if strings.Contains(raw, "--no-sandbox") {
		return fail("must not contain --no-sandbox")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fail("unparseable URL")
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return fail("scheme must be http or https")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return fail("host must not be empty")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return fail("embedded userinfo is forbidden")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return fail("query and fragment are forbidden")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return fail("invalid port")
		}
		if n == RawCDPPort {
			return fail("must not point directly at raw CDP port 9222")
		}
	}
	if u.RawPath != "" || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "%") {
		return fail("path must not be escaped or contain traversal")
	}
	for _, c := range u.Path {
		if !(c == '/' || c == '-' || c == '_' || c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return fail("path contains forbidden characters")
		}
	}
	return nil
}

func validateBaseURL(field, raw string) error {
	if err := validateHTTPSEndpoint(field, raw); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("invalid %s: query and fragment are not allowed", field)
	}
	return nil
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

// validateTokenEnvVarName accepts only a POSIX env var name. The error never echoes the value,
// because a caller passing a literal token here must not leak it into errors or logs.
func validateTokenEnvVarName(field, name string) error {
	if !envVarNameRe.MatchString(name) || looksLikeSecret(name) {
		return fmt.Errorf("%s must be an environment variable name (A-Z, 0-9, _), not a value", field)
	}
	return nil
}
