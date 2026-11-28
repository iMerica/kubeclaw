package openclaw

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func baseIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:      "personal",
		Namespace: "default",
		Runtime: intent.RuntimeIntent{
			Target: intent.TargetKubernetes,
		},
		Isolation: intent.IsolationIntent{
			Level: intent.IsolationSandboxed,
		},
		Scale: intent.ScaleIntent{
			MinReady:    1,
			MaxSessions: 100,
			IdleSuspend: false,
		},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "anthropic",
				SecretName: "anthropic-api-key",
				SecretKey:  "api-key",
				Expose:     intent.CredentialExposeGateway,
			},
			{
				Name:       "github",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "Authorization",
					Prefix:   "Bearer ",
				},
			},
		},
		Model: intent.ModelIntent{
			Provider:      intent.ModelProviderAnthropic,
			Model:         "claude-sonnet",
			AllowedModels: []string{"claude-sonnet", "claude-opus", "claude-haiku"},
			Fallbacks: []intent.ModelFallbackIntent{
				{Provider: intent.ModelProviderOpenAI, Model: "gpt-4o"},
			},
			Gateway: intent.ModelGatewayIntent{
				Required: true,
			},
		},
		Persistence: intent.PersistenceIntent{
			Enabled:   true,
			Size:      "20Gi",
			Retention: intent.RetentionRetain,
		},
		Tools: intent.ToolsIntent{
			Shell:   true,
			Git:     true,
			Browser: true,
		},
	}
}

func defaultRenderOpts() RenderOptions {
	return RenderOptions{
		ModelGatewayEndpoint:  "https://model-gateway.kubeclaw.svc.cluster.local",
		BrowserBrokerEndpoint: "https://browser-broker.kubeclaw.svc.cluster.local:9443",
		AllowedOrigins:        []string{"https://ui.example.com", "https://admin.example.com"},
	}
}

func TestRenderDeterminismAndPermutedInputs(t *testing.T) {
	in1 := baseIntent()
	opts1 := defaultRenderOpts()

	in2 := baseIntent()
	in2.Model.AllowedModels = []string{"claude-haiku", "claude-sonnet", "claude-opus", "claude-sonnet"}
	opts2 := RenderOptions{
		ModelGatewayEndpoint:  opts1.ModelGatewayEndpoint,
		BrowserBrokerEndpoint: opts1.BrowserBrokerEndpoint,
		AllowedOrigins:        []string{"HTTPS://ADMIN.EXAMPLE.COM", "https://ui.example.com", "https://ui.example.com"},
	}

	r1, err := Render(in1, opts1)
	if err != nil {
		t.Fatalf("Render(in1) unexpected error: %v", err)
	}
	r2, err := Render(in2, opts2)
	if err != nil {
		t.Fatalf("Render(in2) unexpected error: %v", err)
	}

	if r1.SHA256 == "" {
		t.Fatal("expected non-empty SHA256")
	}
	if r1.SHA256 != r2.SHA256 {
		t.Fatalf("SHA256 mismatch across permuted inputs: %s != %s", r1.SHA256, r2.SHA256)
	}
	if !bytes.Equal(r1.JSON, r2.JSON) {
		t.Fatalf("JSON mismatch across permuted inputs:\n%s\n---\n%s", r1.JSON, r2.JSON)
	}
}

func TestRenderHardenedDefaults(t *testing.T) {
	r, err := Render(baseIntent(), defaultRenderOpts())
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	if r.Config.Gateway.Mode != "local" {
		t.Fatalf("expected gateway.mode=local, got %q", r.Config.Gateway.Mode)
	}
	if r.Config.Gateway.Bind != "lan" {
		t.Fatalf("expected gateway.bind=lan, got %q", r.Config.Gateway.Bind)
	}
	if r.Config.Gateway.Protocol != 4 {
		t.Fatalf("expected gateway.protocol=4, got %d", r.Config.Gateway.Protocol)
	}
	if r.Config.Gateway.Port != 18789 {
		t.Fatalf("expected default gateway.port=18789, got %d", r.Config.Gateway.Port)
	}
	if r.Config.Gateway.Auth.Mode != "token" || r.Config.Gateway.Auth.Token == nil ||
		*r.Config.Gateway.Auth.Token != (SecretRef{Source: "env", Provider: "kubeclaw", ID: "OPENCLAW_GATEWAY_TOKEN"}) {
		t.Fatalf("expected auth.mode=token with env SecretRef, got %+v", r.Config.Gateway.Auth)
	}
	if !r.Config.Gateway.Auth.RequireDeviceIdentity {
		t.Fatal("expected requireDeviceIdentity=true")
	}
	if r.Config.Gateway.Auth.TokenEnvVar != "OPENCLAW_GATEWAY_TOKEN" {
		t.Fatalf("expected tokenEnvVar=OPENCLAW_GATEWAY_TOKEN, got %q", r.Config.Gateway.Auth.TokenEnvVar)
	}
	if !r.Config.Browser.Enabled || r.Config.Browser.BrokerEndpoint != "https://browser-broker.kubeclaw.svc.cluster.local:9443" {
		t.Fatalf("unexpected browser config: %+v", r.Config.Browser)
	}

	raw := string(r.JSON)
	if strings.Contains(raw, "dangerouslyDisableDeviceAuth") {
		t.Fatal("rendered JSON must never contain dangerouslyDisableDeviceAuth")
	}
	if strings.Contains(raw, `"host"`) {
		t.Fatal("rendered JSON must never contain gateway.host")
	}
	if strings.Contains(raw, `"*"`) {
		t.Fatal("rendered JSON must never contain wildcard origin")
	}
	if strings.Contains(raw, "--no-sandbox") {
		t.Fatal("rendered JSON must never contain --no-sandbox")
	}

	if err := ValidateRenderedJSON(r.JSON); err != nil {
		t.Fatalf("ValidateRenderedJSON failed on valid config: %v", err)
	}

	// Browser disabled should omit broker endpoint.
	noBrowser := baseIntent()
	noBrowser.Tools.Browser = false
	rNoBrowser, err := Render(noBrowser, defaultRenderOpts())
	if err != nil {
		t.Fatalf("Render(noBrowser) failed: %v", err)
	}
	if rNoBrowser.Config.Browser.Enabled || rNoBrowser.Config.Browser.BrokerEndpoint != "" || rNoBrowser.Config.Browser.CDPURL != "" {
		t.Fatalf("expected disabled browser with empty endpoint, got %+v", rNoBrowser.Config.Browser)
	}
}

func TestRenderNegativeSecurityInputs(t *testing.T) {
	if _, err := Render(nil, defaultRenderOpts()); err == nil {
		t.Fatal("expected error for nil intent")
	}

	badOriginCases := []struct {
		name    string
		origins []string
	}{
		{"wildcard star", []string{"*"}},
		{"wildcard subdomain", []string{"https://*.example.com"}},
		{"empty origin", []string{""}},
		{"ftp scheme", []string{"ftp://example.com"}},
		{"missing host", []string{"https://"}},
		{"path not allowed", []string{"https://example.com/app"}},
		{"userinfo forbidden", []string{"https://user:pass@example.com"}},
	}

	for _, tc := range badOriginCases {
		t.Run("origin_"+tc.name, func(t *testing.T) {
			opts := defaultRenderOpts()
			opts.AllowedOrigins = tc.origins
			if _, err := Render(baseIntent(), opts); err == nil {
				t.Fatalf("expected error for origin %v", tc.origins)
			}
		})
	}

	badEndpointCases := []struct {
		name string
		opts RenderOptions
	}{
		{
			name: "non-http model gateway",
			opts: RenderOptions{ModelGatewayEndpoint: "grpc://model-gateway:8080"},
		},
		{
			name: "userinfo in model gateway",
			opts: RenderOptions{ModelGatewayEndpoint: "https://user:secret@model-gateway.local"},
		},
		{
			name: "non-http browser broker",
			opts: RenderOptions{BrowserBrokerEndpoint: "ws://browser:9443"},
		},
		{
			name: "raw cdp port 9222",
			opts: RenderOptions{BrowserBrokerEndpoint: "http://127.0.0.1:9222"},
		},
		{
			name: "invalid gateway port",
			opts: RenderOptions{GatewayPort: 70000},
		},
	}

	for _, tc := range badEndpointCases {
		t.Run("endpoint_"+tc.name, func(t *testing.T) {
			if _, err := Render(baseIntent(), tc.opts); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestValidateRenderedJSONRejectsInsecureConfigs(t *testing.T) {
	r, err := Render(baseIntent(), defaultRenderOpts())
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	mutate := func(fn func(doc map[string]any)) []byte {
		var doc map[string]any
		if err := json.Unmarshal(r.JSON, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		fn(doc)
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "invalid json",
			raw:  []byte("{not-json"),
		},
		{
			name: "dangerouslyDisableDeviceAuth true",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				gw["dangerouslyDisableDeviceAuth"] = true
			}),
		},
		{
			name: "wildcard allowedOrigins",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				ctrl := gw["controlUi"].(map[string]any)
				ctrl["allowedOrigins"] = []any{"*"}
			}),
		},
		{
			name: "gateway.host present",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				gw["host"] = "0.0.0.0"
			}),
		},
		{
			name: "wrong protocol",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				gw["protocol"] = 3
			}),
		},
		{
			name: "wrong bind",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				gw["bind"] = "loopback"
			}),
		},
		{
			name: "wrong mode",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				gw["mode"] = "remote"
			}),
		},
		{
			name: "legacy device-ed25519 auth mode",
			raw: mutate(func(doc map[string]any) {
				gw := doc["gateway"].(map[string]any)
				auth := gw["auth"].(map[string]any)
				auth["mode"] = "device-ed25519"
			}),
		},
		{
			name: "embedded anthropic secret",
			raw: mutate(func(doc map[string]any) {
				models := doc["models"].(map[string]any)
				p := models["providers"].(map[string]any)["anthropic"].(map[string]any)
				p["apiKey"] = "sk-ant-api03-verysecretvalue12345"
			}),
		},
		{
			name: "no-sandbox flag",
			raw: mutate(func(doc map[string]any) {
				browser := doc["browser"].(map[string]any)
				browser["cdpUrl"] = "https://browser:9443/--no-sandbox"
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRenderedJSON(tc.raw); err == nil {
				t.Fatalf("expected ValidateRenderedJSON to reject %s", tc.name)
			}
		})
	}
}

func TestRenderZeroSecrets(t *testing.T) {
	in := baseIntent()
	r, err := Render(in, defaultRenderOpts())
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	raw := string(r.JSON)
	for _, forbidden := range []string{"anthropic-api-key", "github-token", "sk-ant-", "ghp_"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("rendered JSON must not contain secret ref or literal %q", forbidden)
		}
	}

	badIn := baseIntent()
	badIn.Credentials[0].Env = "sk-ant-api03-leaked-secret-value"
	if _, err := Render(badIn, defaultRenderOpts()); err == nil {
		t.Fatal("expected Render to reject secret-like value in credential env")
	}
}

func TestRoundTripExamplesAndCompiledPlan(t *testing.T) {
	examples := []string{
		filepath.Join("..", "..", "examples", "openclaw.local.yaml"),
		filepath.Join("..", "..", "examples", "openclaw.production.yaml"),
	}

	c := compiler.NewCompiler()
	opts := defaultRenderOpts()

	for _, path := range examples {
		t.Run(filepath.Base(path), func(t *testing.T) {
			oc, err := configfile.LoadFile(path)
			if err != nil {
				t.Fatalf("LoadFile(%s) failed: %v", path, err)
			}
			in, err := intent.Normalize(oc)
			if err != nil {
				t.Fatalf("Normalize(%s) failed: %v", path, err)
			}

			rIntent, err := Render(in, opts)
			if err != nil {
				t.Fatalf("Render(%s) failed: %v", path, err)
			}
			if err := ValidateRenderedJSON(rIntent.JSON); err != nil {
				t.Fatalf("ValidateRenderedJSON(%s) failed: %v", path, err)
			}

			plan, err := c.Compile(in)
			if err != nil {
				t.Fatalf("Compile(%s) failed: %v", path, err)
			}
			rPlan, err := RenderFromPlan(plan, opts)
			if err != nil {
				t.Fatalf("RenderFromPlan(%s) failed: %v", path, err)
			}

			if rIntent.SHA256 != rPlan.SHA256 {
				t.Fatalf("Render and RenderFromPlan SHA256 mismatch for %s: %s != %s", path, rIntent.SHA256, rPlan.SHA256)
			}
		})
	}

	if _, err := RenderFromPlan(nil, opts); err == nil {
		t.Fatal("expected error for nil plan")
	}
	if _, err := RenderFromPlan(&compiler.CompiledPlan{Mode: compiler.PlanModeTeardown}, opts); err == nil {
		t.Fatal("expected error for teardown plan")
	}
}
