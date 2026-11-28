package model

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func int32Ptr(v int32) *int32 { return &v }
func boolPtr(v bool) *bool    { return &v }

func TestValidateModelValidConfigs(t *testing.T) {
	t.Run("anthropic defaults and allowed models", func(t *testing.T) {
		spec := v1alpha1.ModelSpec{
			Provider:      v1alpha1.ModelProviderAnthropic,
			Model:         "claude-sonnet-4",
			AllowedModels: []string{"claude-sonnet-4", "claude-haiku-3-5", "claude-sonnet-4"},
			Fallbacks: []v1alpha1.ModelFallback{
				{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"},
			},
			Limits: &v1alpha1.ModelLimits{
				RequestsPerMinute: int32Ptr(60),
				TokensPerMinute:   int32Ptr(100000),
			},
		}
		network := v1alpha1.NetworkSpec{
			Default: "deny",
			Allow: []v1alpha1.NetworkAllowRule{
				{Host: "api.github.com", Protocol: "https"},
				{Host: "docs.anthropic.com", Protocol: "https"},
			},
		}
		creds := map[string]v1alpha1.CredentialSpec{
			"anthropic": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "llm-keys", Key: "anthropic"}},
				Expose: "gateway",
			},
			"github": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "token"}},
				Expose: "mediated",
			},
		}

		norm, err := ValidateModel(spec, network, creds)
		if err != nil {
			t.Fatalf("expected valid config, got err: %v", err)
		}
		if !norm.Gateway.Required {
			t.Fatal("expected Gateway.Required to default to true")
		}
		if norm.Gateway.UnsafeAllowDirectEgress {
			t.Fatal("expected Gateway.UnsafeAllowDirectEgress to default to false")
		}
		if len(norm.AllowedModels) != 2 {
			t.Fatalf("expected deduplicated AllowedModels of len 2, got %v", norm.AllowedModels)
		}
		if len(norm.GatewayCredentials) != 1 || norm.GatewayCredentials[0] != "anthropic" {
			t.Fatalf("expected gateway credential [anthropic], got %v", norm.GatewayCredentials)
		}
		if *norm.Limits.RequestsPerMinute != 60 || *norm.Limits.TokensPerMinute != 100000 {
			t.Fatalf("unexpected limits: %+v", norm.Limits)
		}
	})

	t.Run("custom provider with https baseURL and non-matching allow rule", func(t *testing.T) {
		spec := v1alpha1.ModelSpec{
			Provider: v1alpha1.ModelProviderCustom,
			Model:    "llama-3.3-70b",
			BaseURL:  "https://llm.internal.example.com:8443/v1",
		}
		network := v1alpha1.NetworkSpec{
			Default: "deny",
			Allow: []v1alpha1.NetworkAllowRule{
				{Host: "auth.internal.example.com", Protocol: "https"},
			},
		}
		norm, err := ValidateModel(spec, network, nil)
		if err != nil {
			t.Fatalf("expected valid custom config, got err: %v", err)
		}
		if norm.BaseURL != "https://llm.internal.example.com:8443/v1" {
			t.Fatalf("unexpected normalized BaseURL: %q", norm.BaseURL)
		}
	})

	t.Run("vertex allows non-vertex googleapis host", func(t *testing.T) {
		spec := v1alpha1.ModelSpec{
			Provider: v1alpha1.ModelProviderVertex,
			Model:    "gemini-2.5-pro",
		}
		network := v1alpha1.NetworkSpec{
			Default: "deny",
			Allow: []v1alpha1.NetworkAllowRule{
				{Host: "storage.googleapis.com", Protocol: "https"},
			},
		}
		if _, err := ValidateModel(spec, network, nil); err != nil {
			t.Fatalf("expected storage.googleapis.com to be allowed for vertex, got: %v", err)
		}
	})

	t.Run("gateway required false without gateway credentials allows direct egress", func(t *testing.T) {
		spec := v1alpha1.ModelSpec{
			Provider: v1alpha1.ModelProviderOpenAI,
			Model:    "gpt-4o",
			Gateway: &v1alpha1.ModelGatewayPolicy{
				Required: boolPtr(false),
			},
		}
		network := v1alpha1.NetworkSpec{
			Default: "deny",
			Allow: []v1alpha1.NetworkAllowRule{
				{Host: "api.openai.com", Protocol: "https"},
			},
		}
		creds := map[string]v1alpha1.CredentialSpec{
			"github": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "token"}},
				Expose: "mediated",
			},
		}
		norm, err := ValidateModel(spec, network, creds)
		if err != nil {
			t.Fatalf("expected direct egress allowed when gateway.required=false and no gateway creds, got: %v", err)
		}
		if norm.Gateway.Required {
			t.Fatal("expected Gateway.Required=false")
		}
	})
}

func TestValidateModelValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		spec v1alpha1.ModelSpec
	}{
		{
			name: "missing provider",
			spec: v1alpha1.ModelSpec{Model: "claude-sonnet-4"},
		},
		{
			name: "unsupported provider",
			spec: v1alpha1.ModelSpec{Provider: "bedrock", Model: "claude-sonnet-4"},
		},
		{
			name: "missing model",
			spec: v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic},
		},
		{
			name: "primary model missing from non-empty allowedModels",
			spec: v1alpha1.ModelSpec{
				Provider:      v1alpha1.ModelProviderAnthropic,
				Model:         "claude-opus-4",
				AllowedModels: []string{"claude-sonnet-4"},
			},
		},
		{
			name: "empty entry in allowedModels",
			spec: v1alpha1.ModelSpec{
				Provider:      v1alpha1.ModelProviderAnthropic,
				Model:         "claude-sonnet-4",
				AllowedModels: []string{"claude-sonnet-4", "   "},
			},
		},
		{
			name: "zero requestsPerMinute",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderOpenAI,
				Model:    "gpt-4o",
				Limits:   &v1alpha1.ModelLimits{RequestsPerMinute: int32Ptr(0)},
			},
		},
		{
			name: "negative tokensPerMinute",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderOpenAI,
				Model:    "gpt-4o",
				Limits:   &v1alpha1.ModelLimits{TokensPerMinute: int32Ptr(-10)},
			},
		},
		{
			name: "custom provider missing baseURL",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "local-model",
			},
		},
		{
			name: "custom provider http baseURL rejected",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "local-model",
				BaseURL:  "http://llm.internal.example.com/v1",
			},
		},
		{
			name: "custom provider baseURL with userinfo rejected",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "local-model",
				BaseURL:  "https://user:pass@llm.internal.example.com/v1",
			},
		},
		{
			name: "custom provider baseURL with query rejected",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "local-model",
				BaseURL:  "https://llm.internal.example.com/v1?api-version=1",
			},
		},
		{
			name: "non-custom provider with baseURL rejected",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				BaseURL:  "https://api.anthropic.com",
			},
		},
		{
			name: "fallback invalid provider",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				Fallbacks: []v1alpha1.ModelFallback{
					{Provider: "unknown", Model: "m1"},
				},
			},
		},
		{
			name: "fallback empty model",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				Fallbacks: []v1alpha1.ModelFallback{
					{Provider: v1alpha1.ModelProviderOpenAI, Model: ""},
				},
			},
		},
		{
			name: "fallback custom without baseURL",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				Fallbacks: []v1alpha1.ModelFallback{
					{Provider: v1alpha1.ModelProviderCustom, Model: "llama"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateModel(tc.spec, v1alpha1.NetworkSpec{Default: "deny"}, nil)
			if err == nil {
				t.Fatalf("expected validation error, got nil")
			}
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

func TestValidateModelC02DirectProviderBypassRejected(t *testing.T) {
	tests := []struct {
		name      string
		spec      v1alpha1.ModelSpec
		allowHost string
		creds     map[string]v1alpha1.CredentialSpec
	}{
		{
			name:      "anthropic exact host",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4"},
			allowHost: "api.anthropic.com",
		},
		{
			name:      "anthropic wildcard *.anthropic.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4"},
			allowHost: "*.anthropic.com",
		},
		{
			name:      "anthropic uppercase trailing dot",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4"},
			allowHost: "API.ANTHROPIC.COM.",
		},
		{
			name:      "openai exact host",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"},
			allowHost: "api.openai.com",
		},
		{
			name:      "openai wildcard *.openai.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"},
			allowHost: "*.openai.com",
		},
		{
			name:      "gemini exact host",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderGemini, Model: "gemini-2.5-flash"},
			allowHost: "generativelanguage.googleapis.com",
		},
		{
			name:      "gemini wildcard *.googleapis.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderGemini, Model: "gemini-2.5-flash"},
			allowHost: "*.googleapis.com",
		},
		{
			name:      "vertex global host aiplatform.googleapis.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderVertex, Model: "gemini-2.5-pro"},
			allowHost: "aiplatform.googleapis.com",
		},
		{
			name:      "vertex regional host us-central1-aiplatform.googleapis.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderVertex, Model: "gemini-2.5-pro"},
			allowHost: "us-central1-aiplatform.googleapis.com",
		},
		{
			name:      "vertex pattern *-aiplatform.googleapis.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderVertex, Model: "gemini-2.5-pro"},
			allowHost: "*-aiplatform.googleapis.com",
		},
		{
			name:      "vertex wildcard *.googleapis.com",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderVertex, Model: "gemini-2.5-pro"},
			allowHost: "*.googleapis.com",
		},
		{
			name: "custom exact baseURL host",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "qwen-2.5",
				BaseURL:  "https://llm.internal.example.com:8443/v1",
			},
			allowHost: "llm.internal.example.com",
		},
		{
			name: "custom wildcard baseURL parent",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderCustom,
				Model:    "qwen-2.5",
				BaseURL:  "https://llm.internal.example.com/v1",
			},
			allowHost: "*.internal.example.com",
		},
		{
			name: "fallback provider direct upstream host",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				Fallbacks: []v1alpha1.ModelFallback{
					{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"},
				},
			},
			allowHost: "api.openai.com",
		},
		{
			name:      "bare star wildcard",
			spec:      v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4"},
			allowHost: "*",
		},
		{
			name: "gateway.required=false still enforces C-02 when expose=gateway credential exists",
			spec: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
				Gateway:  &v1alpha1.ModelGatewayPolicy{Required: boolPtr(false)},
			},
			allowHost: "api.anthropic.com",
			creds: map[string]v1alpha1.CredentialSpec{
				"anthropic": {
					Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "k", Key: "v"}},
					Expose: "gateway",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			netSpec := v1alpha1.NetworkSpec{
				Default: "deny",
				Allow: []v1alpha1.NetworkAllowRule{
					{Host: tc.allowHost, Protocol: "https"},
				},
			}
			_, err := ValidateModel(tc.spec, netSpec, tc.creds)
			if err == nil {
				t.Fatalf("expected C-02 direct egress bypass error for host %q, got nil", tc.allowHost)
			}
			if !errors.Is(err, ErrDirectEgressBypass) {
				t.Fatalf("expected ErrDirectEgressBypass, got %v", err)
			}
		})
	}
}

func TestValidateModelUnsafeAllowDirectEgressEscapeHatch(t *testing.T) {
	spec := v1alpha1.ModelSpec{
		Provider: v1alpha1.ModelProviderAnthropic,
		Model:    "claude-sonnet-4",
		Gateway: &v1alpha1.ModelGatewayPolicy{
			Required:                boolPtr(true),
			UnsafeAllowDirectEgress: true,
		},
	}
	netSpec := v1alpha1.NetworkSpec{
		Default: "deny",
		Allow: []v1alpha1.NetworkAllowRule{
			{Host: "*.anthropic.com", Protocol: "https"},
		},
	}
	creds := map[string]v1alpha1.CredentialSpec{
		"anthropic": {
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "llm", Key: "anthropic"}},
			Expose: "gateway",
		},
	}

	norm, err := ValidateModel(spec, netSpec, creds)
	if err != nil {
		t.Fatalf("expected UnsafeAllowDirectEgress=true to permit direct egress rule, got: %v", err)
	}
	if !norm.Gateway.UnsafeAllowDirectEgress {
		t.Fatal("expected NormalizedModel.Gateway.UnsafeAllowDirectEgress to be true")
	}
	if !norm.Gateway.Required {
		t.Fatal("expected NormalizedModel.Gateway.Required to remain true")
	}

	t.Run("permitted under sandboxed isolation", func(t *testing.T) {
		normSandboxed, err := ValidateModelWithIsolation(spec, netSpec, creds, v1alpha1.IsolationLevelSandboxed)
		if err != nil {
			t.Fatalf("expected UnsafeAllowDirectEgress=true to succeed under sandboxed isolation, got: %v", err)
		}
		if !normSandboxed.Gateway.UnsafeAllowDirectEgress {
			t.Fatal("expected UnsafeAllowDirectEgress=true")
		}
	})

	t.Run("rejected under strict isolation (W1-P10 / C-02)", func(t *testing.T) {
		_, err := ValidateModelWithIsolation(spec, netSpec, creds, v1alpha1.IsolationLevelStrict)
		if err == nil {
			t.Fatal("expected UnsafeAllowDirectEgress=true to be rejected under strict isolation, got nil")
		}
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation, got %v", err)
		}
		var valErr *ValidationError
		if !errors.As(err, &valErr) {
			t.Fatalf("expected *ValidationError, got %T", err)
		}
		if valErr.Field != "model.gateway.unsafeAllowDirectEgress" {
			t.Fatalf("expected field model.gateway.unsafeAllowDirectEgress, got %q", valErr.Field)
		}
	})
}

func TestModelTypesGatewayNeutral(t *testing.T) {
	path := filepath.Join("..", "..", "..", "api", "v1alpha1", "model_types.go")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	lower := strings.ToLower(string(raw))
	forbidden := []string{
		"agentgateway",
		"agentrouter",
		"litellm",
		"bifrost",
		"envoy",
		"localratelimit",
		"aigatewayroute",
		"actor",
		"workerpool",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"kagent",
		"sbx",
		"durabledir",
		"gvisor",
		"runsc",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("api/v1alpha1/model_types.go contains forbidden gateway/backend term %q", term)
		}
	}
}
