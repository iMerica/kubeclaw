package openclaw

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ValidateRenderedJSON checks rendered openclaw.json against the subset of the pinned OpenClaw
// 2026.6.10 schema that KubeClaw renders, plus KubeClaw security invariants. It is a closed-world
// check: any key outside the paths below is rejected. Errors never echo string values.
func ValidateRenderedJSON(raw []byte) error {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := onlyKeys("", doc, "secrets", "gateway", "models", "agents", "tools", "browser"); err != nil {
		return err
	}

	providers, err := validateSecrets(doc["secrets"])
	if err != nil {
		return err
	}
	if err := validateGateway(doc["gateway"], providers); err != nil {
		return err
	}
	if v, ok := doc["models"]; ok {
		if err := validateModels(v, providers); err != nil {
			return err
		}
	}
	if v, ok := doc["agents"]; ok {
		if err := validateAgents(v); err != nil {
			return err
		}
	}
	if v, ok := doc["tools"]; ok {
		if err := validateTools(v); err != nil {
			return err
		}
	}
	if err := validateBrowser(doc["browser"]); err != nil {
		return err
	}
	return walkAndAssertNoSecretsOrForbiddenKeys(doc, "")
}

func asObject(path string, v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a JSON object", path)
	}
	return m, nil
}

func onlyKeys(path string, m map[string]any, allowed ...string) error {
	for k := range m {
		if !slices.Contains(allowed, k) {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if strings.EqualFold(k, "host") && path == "gateway" {
				return errors.New("forbidden gateway.host key present (crashes OpenClaw Gateway)")
			}
			return fmt.Errorf("key %s is not in the KubeClaw-rendered OpenClaw %s schema subset", p, PinnedOpenClawVersion)
		}
	}
	return nil
}

func requireString(path string, v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", path)
	}
	return s, nil
}

func requireStringArray(path string, v any) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array", path)
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		s, ok := it.(string)
		if !ok {
			return nil, fmt.Errorf("%s entries must be strings", path)
		}
		out = append(out, s)
	}
	return out, nil
}

func requireInt(path string, v any, lo, hi float64) (int, error) {
	n, ok := v.(float64)
	if !ok || n != float64(int64(n)) || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be an integer between %.0f and %.0f", path, lo, hi)
	}
	return int(n), nil
}

// validateSecrets returns provider name -> allowlisted env ids.
func validateSecrets(v any) (map[string][]string, error) {
	if v == nil {
		return nil, errors.New("missing required secrets object")
	}
	m, err := asObject("secrets", v)
	if err != nil {
		return nil, err
	}
	if err := onlyKeys("secrets", m, "providers"); err != nil {
		return nil, err
	}
	pm, err := asObject("secrets.providers", m["providers"])
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for name, pv := range pm {
		path := "secrets.providers." + name
		if !secretProviderRe.MatchString(name) {
			return nil, errors.New("secrets.providers name does not match the schema pattern")
		}
		p, err := asObject(path, pv)
		if err != nil {
			return nil, err
		}
		if err := onlyKeys(path, p, "source", "allowlist"); err != nil {
			return nil, err
		}
		if src, _ := p["source"].(string); src != SecretSourceEnv {
			return nil, fmt.Errorf("%s.source must be %q", path, SecretSourceEnv)
		}
		al, err := requireStringArray(path+".allowlist", p["allowlist"])
		if err != nil {
			return nil, err
		}
		if len(al) == 0 || len(al) > 256 {
			return nil, fmt.Errorf("%s.allowlist must have 1 to 256 entries", path)
		}
		for _, id := range al {
			if !secretRefIDRe.MatchString(id) {
				return nil, fmt.Errorf("%s.allowlist entries must be env var names", path)
			}
		}
		out[name] = al
	}
	if len(out) == 0 {
		return nil, errors.New("secrets.providers must declare the env provider")
	}
	return out, nil
}

// validateEnvSecretRef requires {source:"env", provider:<declared>, id:<allowlisted>} exactly.
// A string (inline literal) or file/exec ref is rejected.
func validateEnvSecretRef(path string, v any, providers map[string][]string, wantID string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("%s must be an env SecretRef object, never an inline value", path)
	}
	if err := onlyKeys(path, m, "source", "provider", "id"); err != nil {
		return err
	}
	if src, _ := m["source"].(string); src != SecretSourceEnv {
		return fmt.Errorf("%s.source must be %q", path, SecretSourceEnv)
	}
	prov, _ := m["provider"].(string)
	if !secretProviderRe.MatchString(prov) {
		return fmt.Errorf("%s.provider does not match the schema pattern", path)
	}
	allow, declared := providers[prov]
	if !declared {
		return fmt.Errorf("%s.provider is not declared in secrets.providers", path)
	}
	id, _ := m["id"].(string)
	if !secretRefIDRe.MatchString(id) {
		return fmt.Errorf("%s.id must be an env var name", path)
	}
	if wantID != "" && id != wantID {
		return fmt.Errorf("%s.id must be %q", path, wantID)
	}
	if !slices.Contains(allow, id) {
		return fmt.Errorf("%s.id is not in the provider allowlist", path)
	}
	return nil
}

func validateGateway(v any, providers map[string][]string) error {
	if v == nil {
		return errors.New("missing required gateway object")
	}
	gw, err := asObject("gateway", v)
	if err != nil {
		return err
	}
	if err := onlyKeys("gateway", gw, "mode", "bind", "port", "auth", "controlUi"); err != nil {
		return err
	}
	if mode, _ := gw["mode"].(string); mode != RequiredGatewayMode {
		return fmt.Errorf("gateway.mode must be %q", RequiredGatewayMode)
	}
	if bind, _ := gw["bind"].(string); bind != RequiredGatewayBind {
		return fmt.Errorf("gateway.bind must be %q", RequiredGatewayBind)
	}
	if _, err := requireInt("gateway.port", gw["port"], 1, 65535); err != nil {
		return err
	}

	if gw["auth"] == nil {
		return errors.New("missing required gateway.auth object")
	}
	auth, err := asObject("gateway.auth", gw["auth"])
	if err != nil {
		return err
	}
	if err := onlyKeys("gateway.auth", auth, "mode", "token"); err != nil {
		return err
	}
	if mode, _ := auth["mode"].(string); mode != RequiredGatewayAuthMode {
		return fmt.Errorf("gateway.auth.mode must be %q", RequiredGatewayAuthMode)
	}
	if err := validateEnvSecretRef("gateway.auth.token", auth["token"], providers, DefaultGatewayTokenEnvVar); err != nil {
		return err
	}

	if gw["controlUi"] == nil {
		return errors.New("missing required gateway.controlUi object")
	}
	ctrl, err := asObject("gateway.controlUi", gw["controlUi"])
	if err != nil {
		return err
	}
	if err := onlyKeys("gateway.controlUi", ctrl, "allowedOrigins"); err != nil {
		return err
	}
	origins, err := requireStringArray("gateway.controlUi.allowedOrigins", ctrl["allowedOrigins"])
	if err != nil {
		return err
	}
	if _, err := validateAndNormalizeOrigins(origins); err != nil {
		return err
	}
	return nil
}

func validateModels(v any, providers map[string][]string) error {
	m, err := asObject("models", v)
	if err != nil {
		return err
	}
	if err := onlyKeys("models", m, "mode", "providers"); err != nil {
		return err
	}
	mode, _ := m["mode"].(string)
	if mode != "merge" && mode != "replace" {
		return errors.New(`models.mode must be "merge" or "replace"`)
	}
	pm, err := asObject("models.providers", m["providers"])
	if err != nil {
		return err
	}
	if len(pm) == 0 {
		return errors.New("models.providers must not be empty")
	}
	for name, pv := range pm {
		path := "models.providers." + name
		if name == "" || strings.ContainsAny(name, "/ \t\r\n") {
			return errors.New("models.providers name is invalid")
		}
		p, err := asObject(path, pv)
		if err != nil {
			return err
		}
		if err := onlyKeys(path, p, "baseUrl", "api", "apiKey", "authHeader", "models"); err != nil {
			return err
		}
		if bv, ok := p["baseUrl"]; ok {
			b, err := requireString(path+".baseUrl", bv)
			if err != nil {
				return err
			}
			if err := validateBaseURL(path+".baseUrl", b); err != nil {
				return errors.New(path + ".baseUrl must be an http(s) URL without userinfo, query or fragment")
			}
		} else if mode == ModelCatalogMode {
			return fmt.Errorf("%s.baseUrl is required in %q mode", path, ModelCatalogMode)
		}
		if api, _ := p["api"].(string); !slices.Contains(allowedProviderAPIs, api) {
			return fmt.Errorf("%s.api is not an allowed adapter", path)
		}
		if kv, ok := p["apiKey"]; ok {
			if err := validateEnvSecretRef(path+".apiKey", kv, providers, DefaultModelGatewayTokenEnvVar); err != nil {
				return err
			}
		}
		if av, ok := p["authHeader"]; ok {
			if _, ok := av.(bool); !ok {
				return fmt.Errorf("%s.authHeader must be a boolean", path)
			}
		}
		arr, ok := p["models"].([]any)
		if !ok || len(arr) == 0 {
			return fmt.Errorf("%s.models must be a non-empty array", path)
		}
		for i, it := range arr {
			ip := fmt.Sprintf("%s.models[%d]", path, i)
			mm, err := asObject(ip, it)
			if err != nil {
				return err
			}
			if err := onlyKeys(ip, mm, "id", "name"); err != nil {
				return err
			}
			id, _ := mm["id"].(string)
			nm, _ := mm["name"].(string)
			if !modelIDRe.MatchString(id) || nm == "" {
				return fmt.Errorf("%s requires non-empty id and name", ip)
			}
		}
	}
	return nil
}

func validateModelRef(path, ref string) error {
	prov, model, ok := strings.Cut(ref, "/")
	if !ok || prov == "" || !modelIDRe.MatchString(model) || strings.ContainsAny(prov, " \t\r\n") {
		return fmt.Errorf("%s must be a provider/model reference", path)
	}
	return nil
}

func validateAgents(v any) error {
	a, err := asObject("agents", v)
	if err != nil {
		return err
	}
	if err := onlyKeys("agents", a, "defaults"); err != nil {
		return err
	}
	d, err := asObject("agents.defaults", a["defaults"])
	if err != nil {
		return err
	}
	if err := onlyKeys("agents.defaults", d, "model", "models", "maxConcurrent"); err != nil {
		return err
	}
	if mv, ok := d["model"]; ok {
		mm, err := asObject("agents.defaults.model", mv)
		if err != nil {
			return err
		}
		if err := onlyKeys("agents.defaults.model", mm, "primary", "fallbacks"); err != nil {
			return err
		}
		p, err := requireString("agents.defaults.model.primary", mm["primary"])
		if err != nil {
			return err
		}
		if err := validateModelRef("agents.defaults.model.primary", p); err != nil {
			return err
		}
		if fv, ok := mm["fallbacks"]; ok {
			fbs, err := requireStringArray("agents.defaults.model.fallbacks", fv)
			if err != nil {
				return err
			}
			for _, f := range fbs {
				if err := validateModelRef("agents.defaults.model.fallbacks", f); err != nil {
					return err
				}
			}
		}
	}
	if mv, ok := d["models"]; ok {
		mm, err := asObject("agents.defaults.models", mv)
		if err != nil {
			return err
		}
		for k, ev := range mm {
			if err := validateModelRef("agents.defaults.models key", k); err != nil {
				return err
			}
			e, err := asObject("agents.defaults.models entry", ev)
			if err != nil {
				return err
			}
			if len(e) != 0 {
				return errors.New("agents.defaults.models entries must be empty objects")
			}
		}
	}
	if cv, ok := d["maxConcurrent"]; ok {
		if _, err := requireInt("agents.defaults.maxConcurrent", cv, 1, 9007199254740991); err != nil {
			return err
		}
	}
	return nil
}

func validateTools(v any) error {
	t, err := asObject("tools", v)
	if err != nil {
		return err
	}
	if err := onlyKeys("tools", t, "deny"); err != nil {
		return err
	}
	deny, err := requireStringArray("tools.deny", t["deny"])
	if err != nil {
		return err
	}
	for _, d := range deny {
		if d != ToolGroupRuntime && d != ToolBrowser {
			return errors.New("tools.deny contains an unknown tool id")
		}
	}
	return nil
}

func validateBrowser(v any) error {
	if v == nil {
		return errors.New("missing required browser object")
	}
	b, err := asObject("browser", v)
	if err != nil {
		return err
	}
	if err := onlyKeys("browser", b, "enabled", "cdpUrl", "attachOnly", "noSandbox"); err != nil {
		return err
	}
	enabled, ok := b["enabled"].(bool)
	if !ok {
		return errors.New("browser.enabled must be a boolean")
	}
	if !enabled {
		if len(b) != 1 {
			return errors.New("a disabled browser must render only browser.enabled")
		}
		return nil
	}
	if ns, ok := b["noSandbox"].(bool); !ok || ns {
		return errors.New("browser.noSandbox must be false")
	}
	if ao, ok := b["attachOnly"].(bool); !ok || !ao {
		return errors.New("browser.attachOnly must be true (never launch a local Chromium)")
	}
	if cv, ok := b["cdpUrl"]; ok {
		c, err := requireString("browser.cdpUrl", cv)
		if err != nil {
			return err
		}
		if err := ValidateCDPURL(c); err != nil {
			return err
		}
	}
	return nil
}
