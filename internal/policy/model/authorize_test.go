package model

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
)

func boolp(b bool) *bool { return &b }

func govPolicy(t *testing.T, gw *v1alpha1.ModelGatewayPolicy, allowed []string) NormalizedModel {
	t.Helper()
	m, err := ValidateModel(v1alpha1.ModelSpec{
		Provider:      v1alpha1.ModelProviderAnthropic,
		Model:         "claude-sonnet-4",
		AllowedModels: allowed,
		Fallbacks:     []v1alpha1.ModelFallback{{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"}},
		Gateway:       gw,
	}, v1alpha1.NetworkSpec{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAuthorize(t *testing.T) {
	req := govPolicy(t, nil, nil) // gateway required by default
	listed := govPolicy(t, nil, []string{"claude-sonnet-4", "claude-haiku-4"})
	unsafe := govPolicy(t, &v1alpha1.ModelGatewayPolicy{Required: boolp(true), UnsafeAllowDirectEgress: true}, nil)
	optional := govPolicy(t, &v1alpha1.ModelGatewayPolicy{Required: boolp(false)}, nil)
	cases := []struct {
		name            string
		m               NormalizedModel
		provider, model string
		route           Route
		allowed, warn   bool
		reason          Reason
	}{
		{"primary via gateway", req, "anthropic", "claude-sonnet-4", RouteGateway, true, false, ReasonAllowed},
		{"fallback via gateway", req, "openai", "gpt-4o", RouteGateway, true, false, ReasonAllowed},
		{"case-insensitive provider", req, " Anthropic ", "claude-sonnet-4", RouteGateway, true, false, ReasonAllowed},
		{"disallowed provider", req, "gemini", "gemini-2.5-pro", RouteGateway, false, false, ReasonProviderNotAllowed},
		{"custom provider not configured", req, "custom", "x", RouteGateway, false, false, ReasonProviderNotAllowed},
		{"unconfigured model", req, "anthropic", "claude-opus-4", RouteGateway, false, false, ReasonModelNotAllowed},
		{"fallback model under wrong provider", req, "anthropic", "gpt-4o", RouteGateway, false, false, ReasonModelNotAllowed},
		{"allowedModels member", listed, "anthropic", "claude-haiku-4", RouteGateway, true, false, ReasonAllowed},
		{"allowedModels excludes fallback model", listed, "openai", "gpt-4o", RouteGateway, false, false, ReasonModelNotAllowed},
		{"wildcard model is literal", listed, "anthropic", "*", RouteGateway, false, false, ReasonModelNotAllowed},
		{"empty model", req, "anthropic", "", RouteGateway, false, false, ReasonInvalidRequest},
		{"empty provider", req, "", "claude-sonnet-4", RouteGateway, false, false, ReasonInvalidRequest},
		{"unknown route", req, "anthropic", "claude-sonnet-4", Route("local"), false, false, ReasonUnknownRoute},
		{"direct bypass primary", req, "anthropic", "claude-sonnet-4", RouteDirect, false, false, ReasonDirectBypass},
		{"direct bypass fallback", req, "openai", "gpt-4o", RouteDirect, false, false, ReasonDirectBypass},
		{"direct via unsafe hatch warns", unsafe, "anthropic", "claude-sonnet-4", RouteDirect, true, true, ReasonUnsafeDirectEgress},
		{"unsafe hatch never allows other models", unsafe, "anthropic", "claude-opus-4", RouteDirect, false, false, ReasonModelNotAllowed},
		{"direct when gateway optional", optional, "anthropic", "claude-sonnet-4", RouteDirect, true, false, ReasonAllowed},
	}
	for _, c := range cases {
		d := Authorize(c.m, c.provider, c.model, c.route)
		if d.Allowed != c.allowed || d.Warn != c.warn || d.Reason != c.reason {
			t.Errorf("%s: got %+v want allowed=%v warn=%v reason=%s", c.name, d, c.allowed, c.warn, c.reason)
		}
	}
}

// Gateway-exposed credentials force mediation even with required=false.
func TestAuthorizeGatewayCredentialForcesMediation(t *testing.T) {
	m, err := ValidateModel(v1alpha1.ModelSpec{
		Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4",
		Gateway: &v1alpha1.ModelGatewayPolicy{Required: boolp(false)},
	}, v1alpha1.NetworkSpec{}, map[string]v1alpha1.CredentialSpec{"anthropic": {Expose: v1alpha1.CredentialExposeGateway}})
	if err != nil {
		t.Fatal(err)
	}
	if d := Authorize(m, "anthropic", "claude-sonnet-4", RouteDirect); d.Allowed || d.Reason != ReasonDirectBypass {
		t.Fatalf("got %+v", d)
	}
}

// Bypass: an allow rule covering a gateway-credential provider upstream is
// rejected even when that provider is neither primary nor fallback.
func TestValidateModelBypassViaGatewayCredentialProvider(t *testing.T) {
	_, err := ValidateModel(v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet-4"},
		v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.openai.com"}}},
		map[string]v1alpha1.CredentialSpec{"openai": {Expose: v1alpha1.CredentialExposeGateway}})
	if !errors.Is(err, ErrDirectEgressBypass) {
		t.Fatalf("want bypass error, got %v", err)
	}
}

// Bypass via custom baseURL host and via fallback provider.
func TestValidateModelBypassCustomAndFallback(t *testing.T) {
	cases := []struct {
		spec v1alpha1.ModelSpec
		host string
	}{
		{v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderCustom, Model: "m", BaseURL: "https://llm.corp.example.com/v1"}, "*.corp.example.com"},
		{v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderCustom, Model: "m", BaseURL: "https://llm.corp.example.com/v1"}, "llm.corp.example.com"},
		{v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "c", Fallbacks: []v1alpha1.ModelFallback{{Provider: v1alpha1.ModelProviderVertex, Model: "g"}}}, "us-east1-aiplatform.googleapis.com"},
	}
	for _, c := range cases {
		_, err := ValidateModel(c.spec, v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: c.host}}}, nil)
		if !errors.Is(err, ErrDirectEgressBypass) {
			t.Errorf("%s: want bypass error, got %v", c.host, err)
		}
	}
}

func TestAuthorizeAudited(t *testing.T) {
	unsafe := govPolicy(t, &v1alpha1.ModelGatewayPolicy{UnsafeAllowDirectEgress: true}, nil)
	var mem audit.Memory
	w := audit.Workload{Name: "demo"}
	if _, err := AuthorizeAudited(&mem, w, "local", unsafe, "anthropic", "claude-sonnet-4", RouteDirect); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeAudited(&mem, w, "local", unsafe, "gemini", "x", RouteGateway); err != nil {
		t.Fatal(err)
	}
	ev := mem.Events()
	if len(ev) != 3 || ev[0].Kind != audit.KindModelRouting || ev[0].Outcome != audit.OutcomeAllow ||
		ev[1].Kind != audit.KindEscapeHatch || ev[1].Outcome != audit.OutcomeWarn ||
		ev[2].Outcome != audit.OutcomeDeny || ev[2].Reason != string(ReasonProviderNotAllowed) {
		t.Fatalf("events: %+v", ev)
	}
}
