package model

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// W4-P08 Revision 3 (W4-P10 F9 follow-up): the in-memory config structs keep their
// shape (the evaluator and validators read them), but YAML marshaling emits
// the agentgateway v1.7.0 wire schema, verified with `agentgateway
// --validate-only` and a live request matrix against the pinned image:
//   - route allowedModels -> policies.authorization.rules
//     ["llm.requestModel in [...]"] (unlisted model -> 403)
//   - provider -> {name, provider: {<kind>: {model}}, hostOverride,
//     pathPrefix, policies: {backendAuth: {key}, backendTLS}}
// Unmarshal accepts both the wire form and the legacy form.

// AllowedModelsRulePrefix starts the CEL authorization rule that enforces the
// model allowlist inside agentgateway.
const AllowedModelsRulePrefix = "llm.requestModel in ["

var celStringRe = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)

// AllowedModelsRule renders the CEL allowlist rule for models.
func AllowedModelsRule(models []string) string {
	q := make([]string, 0, len(models))
	for _, m := range models {
		m = strings.ReplaceAll(m, `\`, `\\`)
		m = strings.ReplaceAll(m, `'`, `\'`)
		q = append(q, "'"+m+"'")
	}
	return AllowedModelsRulePrefix + strings.Join(q, ", ") + "]"
}

func parseAllowedModelsRule(rule string) ([]string, bool) {
	rule = strings.TrimSpace(rule)
	if !strings.HasPrefix(rule, AllowedModelsRulePrefix) || !strings.HasSuffix(rule, "]") {
		return nil, false
	}
	body := rule[len(AllowedModelsRulePrefix) : len(rule)-1]
	var out []string
	for _, m := range celStringRe.FindAllStringSubmatch(body, -1) {
		v := strings.ReplaceAll(m[1], `\'`, `'`)
		out = append(out, strings.ReplaceAll(v, `\\`, `\`))
	}
	if AllowedModelsRule(out) != rule {
		return nil, false // anything we did not render ourselves fails closed
	}
	return out, true
}

type authorizationWire struct {
	Rules []string `yaml:"rules"`
}

type routePoliciesWire struct {
	APIKey         *APIKeyPolicy      `yaml:"apiKey"`
	Authorization  *authorizationWire `yaml:"authorization,omitempty"`
	LocalRateLimit []LocalRateLimit   `yaml:"localRateLimit,omitempty"`
	// Legacy read-only field.
	AllowedModels []string `yaml:"allowedModels,omitempty"`
}

// MarshalYAML emits the agentgateway route policy wire form.
func (p RoutePolicies) MarshalYAML() (any, error) {
	w := routePoliciesWire{APIKey: p.APIKey, LocalRateLimit: p.LocalRateLimit}
	if len(p.AllowedModels) > 0 {
		w.Authorization = &authorizationWire{Rules: []string{AllowedModelsRule(p.AllowedModels)}}
	}
	return w, nil
}

// UnmarshalYAML reads wire or legacy route policies. Unknown authorization
// rules leave AllowedModels empty, which ValidateConfig rejects.
func (p *RoutePolicies) UnmarshalYAML(n *yaml.Node) error {
	var w routePoliciesWire
	if err := n.Decode(&w); err != nil {
		return err
	}
	p.APIKey, p.LocalRateLimit, p.AllowedModels = w.APIKey, w.LocalRateLimit, w.AllowedModels
	if w.Authorization != nil {
		if len(w.Authorization.Rules) != 1 {
			p.AllowedModels = nil
			return nil
		}
		models, ok := parseAllowedModelsRule(w.Authorization.Rules[0])
		if !ok {
			p.AllowedModels = nil
			return nil
		}
		p.AllowedModels = models
	}
	return nil
}

type providerModelWire struct {
	Model     string `yaml:"model,omitempty"`
	ProjectID string `yaml:"projectId,omitempty"`
	Region    string `yaml:"region,omitempty"`
}

type providerKindWire struct {
	Anthropic *providerModelWire `yaml:"anthropic,omitempty"`
	OpenAI    *providerModelWire `yaml:"openAI,omitempty"`
	Gemini    *providerModelWire `yaml:"gemini,omitempty"`
	Vertex    *providerModelWire `yaml:"vertex,omitempty"`
}

type backendAuthWire struct {
	Key string `yaml:"key"`
}

type providerPoliciesWire struct {
	BackendAuth *backendAuthWire `yaml:"backendAuth,omitempty"`
	BackendTLS  *struct{}        `yaml:"backendTLS,omitempty"`
}

type aiProviderWire struct {
	Name         string                `yaml:"name"`
	Provider     *providerKindWire     `yaml:"provider,omitempty"`
	HostOverride string                `yaml:"hostOverride,omitempty"`
	PathPrefix   string                `yaml:"pathPrefix,omitempty"`
	Policies     *providerPoliciesWire `yaml:"policies,omitempty"`
	// agentgateway rejects unknown fields, so the custom kind is recorded in
	// the provider name suffix only.
}

// customProviderNameSuffix marks an OpenAI-compatible custom provider on the
// wire so Unmarshal can restore the Custom kind.
const customProviderNameSuffix = "-custom"

// MarshalYAML emits the agentgateway v1.7.0 provider wire form.
func (a AIProvider) MarshalYAML() (any, error) {
	w := aiProviderWire{Name: a.Name, Provider: &providerKindWire{}}
	var pc *ProviderConfig
	switch {
	case a.Anthropic != nil:
		pc = a.Anthropic
		w.Provider.Anthropic = &providerModelWire{Model: pc.Model}
	case a.OpenAI != nil:
		pc = a.OpenAI
		w.Provider.OpenAI = &providerModelWire{Model: pc.Model}
		if strings.HasSuffix(w.Name, customProviderNameSuffix) {
			// Would round-trip as Custom; refuse instead of drifting.
			return nil, fmt.Errorf("openAI provider name %q must not end with %q", a.Name, customProviderNameSuffix)
		}
	case a.Gemini != nil:
		pc = a.Gemini
		w.Provider.Gemini = &providerModelWire{Model: pc.Model}
	case a.Vertex != nil:
		pc = a.Vertex
		w.Provider.Vertex = &providerModelWire{Model: pc.Model, ProjectID: pc.Params["projectId"], Region: pc.Params["region"]}
	case a.Custom != nil:
		pc = a.Custom
		w.Provider.OpenAI = &providerModelWire{Model: pc.Model}
		// Always append; UnmarshalYAML strips exactly one suffix (lossless).
		w.Name += customProviderNameSuffix
	default:
		return nil, fmt.Errorf("provider %q has no kind", a.Name)
	}
	if pc.APIKey != "" {
		w.Policies = &providerPoliciesWire{BackendAuth: &backendAuthWire{Key: pc.APIKey}}
	}
	if strings.TrimSpace(pc.BaseURL) != "" {
		host, path, tls, err := splitBaseURL(pc.BaseURL)
		if err != nil {
			return nil, err
		}
		if !tls {
			return nil, fmt.Errorf("provider %q baseUrl must use https", a.Name)
		}
		w.HostOverride, w.PathPrefix = host, path
		if w.Policies == nil {
			w.Policies = &providerPoliciesWire{}
		}
		w.Policies.BackendTLS = &struct{}{}
	}
	return w, nil
}

// UnmarshalYAML reads wire or legacy providers.
func (a *AIProvider) UnmarshalYAML(n *yaml.Node) error {
	type legacy AIProvider
	var probe map[string]any
	if err := n.Decode(&probe); err != nil {
		return err
	}
	if _, ok := probe["provider"]; !ok {
		var l legacy
		if err := n.Decode(&l); err != nil {
			return err
		}
		*a = AIProvider(l)
		return nil
	}
	var w aiProviderWire
	if err := n.Decode(&w); err != nil {
		return err
	}
	*a = AIProvider{Name: w.Name}
	pc := &ProviderConfig{}
	if w.Policies != nil && w.Policies.BackendAuth != nil {
		pc.APIKey = w.Policies.BackendAuth.Key
	}
	if w.HostOverride != "" {
		if w.Policies != nil && w.Policies.BackendTLS != nil {
			pc.BaseURL = "https://" + strings.TrimSuffix(w.HostOverride, ":443") + w.PathPrefix
		} else {
			// Cleartext upstream: keep the port so ValidateConfig sees and
			// rejects the http scheme rather than a silently rewritten URL.
			pc.BaseURL = "http://" + w.HostOverride + w.PathPrefix
		}
	}
	if w.Provider == nil {
		return nil
	}
	switch {
	case w.Provider.Anthropic != nil:
		pc.Model, a.Anthropic = w.Provider.Anthropic.Model, pc
	case w.Provider.OpenAI != nil && strings.HasSuffix(w.Name, customProviderNameSuffix):
		a.Name = strings.TrimSuffix(w.Name, customProviderNameSuffix)
		pc.Model, a.Custom = w.Provider.OpenAI.Model, pc
	case w.Provider.OpenAI != nil:
		pc.Model, a.OpenAI = w.Provider.OpenAI.Model, pc
	case w.Provider.Gemini != nil:
		pc.Model, a.Gemini = w.Provider.Gemini.Model, pc
	case w.Provider.Vertex != nil:
		pc.Model, a.Vertex = w.Provider.Vertex.Model, pc
		pc.Params = map[string]string{}
		if w.Provider.Vertex.ProjectID != "" {
			pc.Params["projectId"] = w.Provider.Vertex.ProjectID
		}
		if w.Provider.Vertex.Region != "" {
			pc.Params["region"] = w.Provider.Vertex.Region
		}
	}
	a.Model = pc.Model
	return nil
}

// ValidateProviderBaseURL requires an absolute https:// URL with a host and
// no userinfo. backendAuth keys are only ever sent over TLS.
func ValidateProviderBaseURL(raw string) error {
	t := strings.TrimSpace(raw)
	if !strings.HasPrefix(t, "https://") {
		return fmt.Errorf("provider baseUrl must start with lowercase https://")
	}
	u, err := url.Parse(t)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return fmt.Errorf("provider baseUrl must be an absolute https URL with a host and no userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.Contains(t, "#") || strings.Contains(t, "?") {
		return fmt.Errorf("provider baseUrl must not carry a query or fragment")
	}
	if p := u.Port(); p != "" {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 || strings.HasPrefix(p, "0") {
			return fmt.Errorf("provider baseUrl port is invalid")
		}
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") || h == "metadata" {
		return fmt.Errorf("provider baseUrl host must be a public provider host")
	}
	if ip, perr := netip.ParseAddr(h); perr == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("provider baseUrl host must be a public provider host")
		}
	}
	return nil
}

func splitBaseURL(raw string) (hostPort, path string, tls bool, err error) {
	if err := ValidateProviderBaseURL(raw); err != nil {
		return "", "", false, err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", "", false, fmt.Errorf("invalid provider baseUrl")
	}
	tls = u.Scheme == "https"
	host := u.Host
	if u.Port() == "" {
		port := "80"
		if tls {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	return host, strings.TrimSuffix(u.Path, "/"), tls, nil
}

type tracingWire struct {
	Host     string `yaml:"host,omitempty"`
	Protocol string `yaml:"protocol,omitempty"`
	// Legacy read-only field.
	OTLP string `yaml:"otlp,omitempty"`
}

// MarshalYAML emits agentgateway tracing {host, protocol} from the OTLP URL.
// Port 4317 selects grpc; anything else selects http.
func (t TracingPolicy) MarshalYAML() (any, error) {
	u, err := url.Parse(strings.TrimSpace(t.OTLP))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid OTLP endpoint")
	}
	host := u.Host
	if u.Port() == "" {
		port := "4318"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	proto := "http"
	if _, p, _ := net.SplitHostPort(host); p == "4317" {
		proto = "grpc"
	}
	return tracingWire{Host: host, Protocol: proto}, nil
}

// UnmarshalYAML reads wire or legacy tracing.
func (t *TracingPolicy) UnmarshalYAML(n *yaml.Node) error {
	var w tracingWire
	if err := n.Decode(&w); err != nil {
		return err
	}
	switch {
	case w.OTLP != "":
		t.OTLP = w.OTLP
	case w.Host != "":
		t.OTLP = "http://" + w.Host
	}
	return nil
}
