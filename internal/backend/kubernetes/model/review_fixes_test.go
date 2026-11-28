package model_test

import (
	"testing"

	"gopkg.in/yaml.v3"

	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var cleartextBaseURLs = []string{
	"http://evil.example:443/v1",
	"http://evil.example/v1",
	"HTTP://evil.example/v1",
	"HTTPS://evil.example/v1",
	"//evil.example/v1",
	"evil.example/v1",
	"evil.example:443/v1",
	"https:///v1",
	"https://user:pw@evil.example/v1",
}

func firstProvider(cfg *k8smodel.AgentgatewayConfig) *k8smodel.AIProvider {
	return &cfg.Binds[0].Listeners[0].Routes[0].Backends[0].AI.Groups[0].Providers[0]
}

// Review fix 1: a non-https baseURL never yields backendAuth over cleartext.
func TestReview_RejectsNonHTTPSProviderBaseURL(t *testing.T) {
	for _, bad := range cleartextBaseURLs {
		t.Run("render/"+bad, func(t *testing.T) {
			d := testIntent(intent.ModelProviderCustom, "llama")
			d.Model.BaseURL = bad
			d.Model.AllowedModels = []string{"llama"}
			if _, raw, err := k8smodel.RenderConfig(d, k8smodel.RenderOptions{}); err == nil {
				t.Fatalf("rendered config for %q:\n%s", bad, raw)
			}
		})
		t.Run("openai-render/"+bad, func(t *testing.T) {
			d := testIntent(intent.ModelProviderOpenAI, "gpt-5")
			if _, raw, err := k8smodel.RenderConfig(d, k8smodel.RenderOptions{CustomOpenAIBaseURL: bad}); err == nil {
				t.Fatalf("rendered config for %q:\n%s", bad, raw)
			}
		})
		t.Run("validate+marshal/"+bad, func(t *testing.T) {
			cfg, _, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderOpenAI, "gpt-5"), k8smodel.RenderOptions{})
			if err != nil {
				t.Fatal(err)
			}
			firstProvider(cfg).OpenAI.BaseURL = bad
			if err := k8smodel.ValidateConfig(cfg); err == nil {
				t.Fatalf("ValidateConfig accepted %q", bad)
			}
			if raw, err := k8smodel.MarshalConfigYAML(cfg); err == nil {
				t.Fatalf("MarshalYAML emitted %q:\n%s", bad, raw)
			}
		})
	}
	// Wire form without backendTLS parses to an http URL that validation rejects.
	wire := "name: p\nprovider:\n  openAI:\n    model: m\nhostOverride: evil.example:443\npolicies:\n  backendAuth:\n    key: $OPENAI_API_KEY\n"
	var p k8smodel.AIProvider
	if err := yaml.Unmarshal([]byte(wire), &p); err != nil {
		t.Fatal(err)
	}
	if p.OpenAI == nil || p.OpenAI.BaseURL != "http://evil.example:443" {
		t.Fatalf("unexpected parse: %+v", p.OpenAI)
	}
	if err := k8smodel.ValidateProviderBaseURL(p.OpenAI.BaseURL); err == nil {
		t.Fatal("cleartext wire provider accepted")
	}
}

// Review fix 6: provider round trip is lossless.
func TestReview_ProviderRoundTrip(t *testing.T) {
	for _, p := range []k8smodel.AIProvider{
		{Name: "c", Model: "m", Custom: &k8smodel.ProviderConfig{Model: "m", BaseURL: "https://h.example:8443/v1", APIKey: "$K"}},
		{Name: "c-custom", Model: "m", Custom: &k8smodel.ProviderConfig{Model: "m", BaseURL: "https://h.example/v1", APIKey: "$K"}},
	} {
		raw, err := yaml.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var back k8smodel.AIProvider
		if err := yaml.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if back.Name != p.Name || back.Custom == nil || back.Custom.BaseURL != p.Custom.BaseURL {
			t.Fatalf("drift: %+v -> %s -> %+v", p, raw, back.Custom)
		}
	}
	bad := k8smodel.AIProvider{Name: "x-custom", Model: "m", OpenAI: &k8smodel.ProviderConfig{Model: "m"}}
	if raw, err := yaml.Marshal(bad); err == nil {
		t.Fatalf("openAI name ending -custom marshaled (would round-trip as custom):\n%s", raw)
	}
}

// Review fix 4 (validator): has() with tabs or newlines is still rejected.
func TestReview_HasMacroWhitespaceNormalized(t *testing.T) {
	for _, expr := range []string{
		"has(\trequest.headers['x-api-key']) ? request.headers['x-api-key'] : ''",
		"has(\nrequest.headers['x-api-key']) ? request.headers['x-api-key'] : ''",
		"has (\r\n request . headers['x-api-key']) ? request.headers['x-api-key'] : ''",
	} {
		cfg, _, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
		if err != nil {
			t.Fatal(err)
		}
		setExpression(cfg, expr)
		if err := k8smodel.ValidateConfig(cfg); err == nil {
			t.Fatalf("accepted %q", expr)
		}
	}
}
