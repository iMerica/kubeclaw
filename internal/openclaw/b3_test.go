package openclaw

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
)

const testCapability = "kc-ph-AbCdEf0123456789"

func b3Opts() RenderOptions {
	return RenderOptions{
		ModelGatewayEndpoint: "http://host.docker.internal:18080",
		BrowserCDPURL:        testCDPURL,
	}
}

func TestB3RenderShape(t *testing.T) {
	r, err := Render(baseIntent(), b3Opts())
	if err != nil {
		t.Fatal(err)
	}
	c := r.Config
	if c.Gateway.Auth.Mode != "token" || c.Gateway.Auth.Token.ID != DefaultGatewayTokenEnvVar {
		t.Fatalf("auth: %+v", c.Gateway.Auth)
	}
	if c.Models == nil || c.Models.Mode != "replace" {
		t.Fatalf("models must be replace mode: %+v", c.Models)
	}
	for name, p := range c.Models.Providers {
		if p.BaseURL != "http://host.docker.internal:18080" || p.APIKey == nil || p.APIKey.ID != DefaultModelGatewayTokenEnvVar {
			t.Fatalf("provider %s not routed to gateway with env apiKey: %+v", name, p)
		}
	}
	if c.Agents.Defaults.Model.Primary != "anthropic/claude-sonnet" ||
		!slices.Equal(c.Agents.Defaults.Model.Fallbacks, []string{"openai/gpt-4o"}) {
		t.Fatalf("agents model: %+v", c.Agents.Defaults.Model)
	}
	for _, k := range []string{"anthropic/claude-sonnet", "anthropic/claude-opus", "anthropic/claude-haiku", "openai/gpt-4o"} {
		if _, ok := c.Agents.Defaults.Models[k]; !ok {
			t.Fatalf("allowlist missing %s", k)
		}
	}
	if len(c.Agents.Defaults.Models) != 4 || c.Agents.Defaults.MaxConcurrent != 100 {
		t.Fatalf("agents defaults: %+v", c.Agents.Defaults)
	}
	if c.Tools != nil {
		t.Fatalf("all tools enabled must render no deny list: %+v", c.Tools)
	}
	if !c.Browser.Enabled || c.Browser.CDPURL != testCDPURL || !*c.Browser.AttachOnly || *c.Browser.NoSandbox {
		t.Fatalf("browser: %+v", c.Browser)
	}
	if !slices.Equal(c.Secrets.Providers["kubeclaw"].Allowlist, []string{DefaultGatewayTokenEnvVar, DefaultModelGatewayTokenEnvVar}) {
		t.Fatalf("secret allowlist: %+v", c.Secrets)
	}
}

func TestB3ToolsDenyMapping(t *testing.T) {
	in := baseIntent()
	in.Tools = intent.ToolsIntent{Shell: false, Git: true, Browser: false}
	r, err := Render(in, b3Opts())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Config.Tools.Deny, []string{"browser", "group:runtime"}) {
		t.Fatalf("deny: %v", r.Config.Tools.Deny)
	}
	if r.Config.Browser.Enabled || r.Config.Browser.CDPURL != "" || r.Config.Browser.AttachOnly != nil {
		t.Fatalf("disabled browser leaked config: %+v", r.Config.Browser)
	}
	if strings.Contains(string(r.JSON), testCapability) {
		t.Fatal("capability rendered although browser disabled")
	}
}

func TestB3RenderFailsClosed(t *testing.T) {
	cases := map[string]func() (*intent.OpenClawIntent, RenderOptions){
		"gateway_required_without_endpoint": func() (*intent.OpenClawIntent, RenderOptions) {
			o := b3Opts()
			o.ModelGatewayEndpoint = ""
			return baseIntent(), o
		},
		"unknown_provider": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Model.Provider = "bedrock"
			return in, b3Opts()
		},
		"unknown_fallback_provider": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Model.Fallbacks = []intent.ModelFallbackIntent{{Provider: "x", Model: "y"}}
			return in, b3Opts()
		},
		"custom_direct_without_baseurl": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Model.Gateway.Required = false
			in.Model.Provider = intent.ModelProviderCustom
			in.Model.Fallbacks = nil
			return in, b3Opts()
		},
		"model_id_whitespace": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Model.Model = "claude sonnet"
			return in, b3Opts()
		},
		"allowlist_without_model": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Model.Model = ""
			return in, b3Opts()
		},
		"explicit_git_without_shell": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Tools.Shell = false
			in.Explicit.ToolsGitExplicit = true
			return in, b3Opts()
		},
		"cdp_and_legacy_disagree": func() (*intent.OpenClawIntent, RenderOptions) {
			o := b3Opts()
			o.BrowserBrokerEndpoint = "http://host.docker.internal:1/s/kc-ph-other0000/"
			return baseIntent(), o
		},
		"negative_max_sessions": func() (*intent.OpenClawIntent, RenderOptions) {
			in := baseIntent()
			in.Scale.MaxSessions = -1
			return in, b3Opts()
		},
		"baseurl_query": func() (*intent.OpenClawIntent, RenderOptions) {
			o := b3Opts()
			o.ModelGatewayEndpoint = "http://gw:1/?k=v"
			return baseIntent(), o
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			in, o := mk()
			if _, err := Render(in, o); err == nil {
				t.Fatal("expected fail-closed render error")
			}
		})
	}
}

// TestB3CDPURLRejectedWithoutEcho: every malformed cdpUrl fails and the error never contains the
// capability (it is a bearer secret, ADR-015).
func TestB3CDPURLRejectedWithoutEcho(t *testing.T) {
	bad := []string{
		"http://u:p@host.docker.internal:1/s/" + testCapability + "/",
		"http://host.docker.internal:1/s/" + testCapability + "/?x=1",
		"http://host.docker.internal:1/s/" + testCapability + "/#f",
		"http://host.docker.internal:9222/s/" + testCapability + "/",
		"ws://host.docker.internal:1/s/" + testCapability + "/",
		"file:///s/" + testCapability,
		" http://host.docker.internal:1/s/" + testCapability + "/",
		"http://host.docker.internal:1/s/" + testCapability + "/%2e%2e/",
		"http://host.docker.internal:1/s/../" + testCapability + "/",
		"http://host.docker.internal:1/s/" + testCapability + "/--no-sandbox",
		"http://host.docker.internal:99999/s/" + testCapability + "/",
		"http://host.docker.internal:01/s/" + testCapability + "/",
		"http:///s/" + testCapability + "/",
	}
	for _, u := range bad {
		t.Run(u, func(t *testing.T) {
			o := b3Opts()
			o.BrowserCDPURL = u
			_, err := Render(baseIntent(), o)
			if err == nil {
				t.Fatal("expected rejection")
			}
			if strings.Contains(err.Error(), testCapability) {
				t.Fatalf("error echoed capability: %v", err)
			}
		})
	}
}

func TestB3ValidateRenderedJSONNegative(t *testing.T) {
	r, err := Render(baseIntent(), b3Opts())
	if err != nil {
		t.Fatal(err)
	}
	mut := func(fn func(d map[string]any)) []byte {
		var d map[string]any
		_ = json.Unmarshal(r.JSON, &d)
		fn(d)
		b, _ := json.Marshal(d)
		return b
	}
	obj := func(d map[string]any, path ...string) map[string]any {
		cur := d
		for _, p := range path {
			cur = cur[p].(map[string]any)
		}
		return cur
	}
	cases := map[string][]byte{
		"inline_token_literal": mut(func(d map[string]any) { obj(d, "gateway", "auth")["token"] = "kc-gw-literal" }),
		"token_file_source": mut(func(d map[string]any) {
			obj(d, "gateway", "auth")["token"] = map[string]any{"source": "file", "provider": "kubeclaw", "id": "/etc/x"}
		}),
		"token_exec_source": mut(func(d map[string]any) {
			obj(d, "gateway", "auth")["token"] = map[string]any{"source": "exec", "provider": "kubeclaw", "id": "x"}
		}),
		"token_undeclared_provider": mut(func(d map[string]any) { obj(d, "gateway", "auth", "token")["provider"] = "default" }),
		"token_wrong_id":            mut(func(d map[string]any) { obj(d, "gateway", "auth", "token")["id"] = "KUBECLAW_MODEL_GATEWAY_TOKEN" }),
		"token_extra_key":           mut(func(d map[string]any) { obj(d, "gateway", "auth", "token")["value"] = "x" }),
		"token_missing":             mut(func(d map[string]any) { delete(obj(d, "gateway", "auth"), "token") }),
		"auth_mode_none":            mut(func(d map[string]any) { obj(d, "gateway", "auth")["mode"] = "none" }),
		"auth_mode_trusted_proxy":   mut(func(d map[string]any) { obj(d, "gateway", "auth")["mode"] = "trusted-proxy" }),
		"auth_allowTailscale":       mut(func(d map[string]any) { obj(d, "gateway", "auth")["allowTailscale"] = true }),
		"gateway_protocol":          mut(func(d map[string]any) { obj(d, "gateway")["protocol"] = 4 }),
		"gateway_trustedProxies":    mut(func(d map[string]any) { obj(d, "gateway")["trustedProxies"] = []any{"0.0.0.0/0"} }),
		"controlui_disable_device":  mut(func(d map[string]any) { obj(d, "gateway", "controlUi")["dangerouslyDisableDeviceAuth"] = true }),
		"controlui_insecure_auth":   mut(func(d map[string]any) { obj(d, "gateway", "controlUi")["allowInsecureAuth"] = true }),
		"controlui_host_fallback": mut(func(d map[string]any) {
			obj(d, "gateway", "controlUi")["dangerouslyAllowHostHeaderOriginFallback"] = true
		}),
		"secrets_file_provider": mut(func(d map[string]any) {
			obj(d, "secrets", "providers")["kubeclaw"] = map[string]any{"source": "file", "path": "/etc/passwd"}
		}),
		"secrets_allowlist_bad": mut(func(d map[string]any) {
			obj(d, "secrets", "providers", "kubeclaw")["allowlist"] = []any{"lower"}
		}),
		"secrets_missing": mut(func(d map[string]any) { delete(d, "secrets") }),
		"apikey_literal":  mut(func(d map[string]any) { obj(d, "models", "providers", "anthropic")["apiKey"] = "plain" }),
		"apikey_wrong_id": mut(func(d map[string]any) {
			obj(d, "models", "providers", "anthropic", "apiKey")["id"] = "OPENCLAW_GATEWAY_TOKEN"
		}),
		"provider_headers":    mut(func(d map[string]any) { obj(d, "models", "providers", "anthropic")["headers"] = map[string]any{} }),
		"provider_userinfo":   mut(func(d map[string]any) { obj(d, "models", "providers", "anthropic")["baseUrl"] = "https://u:p@gw" }),
		"provider_no_baseurl": mut(func(d map[string]any) { delete(obj(d, "models", "providers", "anthropic"), "baseUrl") }),
		"provider_api_bad":    mut(func(d map[string]any) { obj(d, "models", "providers", "anthropic")["api"] = "ollama" }),
		"models_mode_bad":     mut(func(d map[string]any) { obj(d, "models")["mode"] = "x" }),
		"agents_list":         mut(func(d map[string]any) { obj(d, "agents")["list"] = []any{} }),
		"agents_sandbox":      mut(func(d map[string]any) { obj(d, "agents", "defaults")["sandbox"] = map[string]any{} }),
		"agents_models_param": mut(func(d map[string]any) {
			obj(d, "agents", "defaults", "models")["anthropic/claude-sonnet"] = map[string]any{"alias": "x"}
		}),
		"tools_allow":            mut(func(d map[string]any) { d["tools"] = map[string]any{"allow": []any{"exec"}} }),
		"tools_deny_other":       mut(func(d map[string]any) { d["tools"] = map[string]any{"deny": []any{"read"}} }),
		"tools_elevated":         mut(func(d map[string]any) { d["tools"] = map[string]any{"elevated": map[string]any{}} }),
		"browser_nosandbox":      mut(func(d map[string]any) { obj(d, "browser")["noSandbox"] = true }),
		"browser_attach_false":   mut(func(d map[string]any) { obj(d, "browser")["attachOnly"] = false }),
		"browser_attach_missing": mut(func(d map[string]any) { delete(obj(d, "browser"), "attachOnly") }),
		"browser_executable":     mut(func(d map[string]any) { obj(d, "browser")["executablePath"] = "/bin/sh" }),
		"browser_extraargs":      mut(func(d map[string]any) { obj(d, "browser")["extraArgs"] = []any{"--x"} }),
		"browser_brokerAuth":     mut(func(d map[string]any) { obj(d, "browser")["brokerAuth"] = map[string]any{} }),
		"browser_ssrf_private": mut(func(d map[string]any) {
			obj(d, "browser")["ssrfPolicy"] = map[string]any{"dangerouslyAllowPrivateNetwork": true}
		}),
		"browser_cdp_9222":     mut(func(d map[string]any) { obj(d, "browser")["cdpUrl"] = "http://host.docker.internal:9222/" }),
		"browser_cdp_userinfo": mut(func(d map[string]any) { obj(d, "browser")["cdpUrl"] = "http://a:b@h:1/" }),
		"browser_disabled_cdp": mut(func(d map[string]any) { obj(d, "browser")["enabled"] = false }),
		"browser_profiles":     mut(func(d map[string]any) { obj(d, "browser")["profiles"] = map[string]any{} }),
		"top_level_plugins":    mut(func(d map[string]any) { d["plugins"] = map[string]any{} }),
		"top_level_env":        mut(func(d map[string]any) { d["env"] = map[string]any{} }),
		"browser_missing":      mut(func(d map[string]any) { delete(d, "browser") }),
		"controlui_wildcard":   mut(func(d map[string]any) { obj(d, "gateway", "controlUi")["allowedOrigins"] = []any{"*"} }),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateRenderedJSON(raw); err == nil {
				t.Fatalf("accepted forbidden config:\n%s", raw)
			}
		})
	}
}
