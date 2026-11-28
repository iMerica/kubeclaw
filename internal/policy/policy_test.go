package policy_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/model"
)

func i32(v int32) *int32 { return &v }

func netIntent() intent.NetworkIntent {
	return intent.NetworkIntent{
		Default: "deny",
		Allow: []intent.NetworkAllowRuleIntent{
			{Host: "api.github.com", Port: 443, Protocol: "https"},
			{Host: "*.example.com", Port: 443, Protocol: "https"},
			{Host: "plain.example.org", Port: 80, Protocol: "http"},
		},
	}
}

func TestDecidePrecedence(t *testing.T) {
	n := netIntent()
	n.Extensions = &intent.NetworkExtensionsIntent{Deny: []intent.NetworkDenyRuleIntent{{Host: "bad.example.com"}}}
	cases := []struct {
		name, host string
		port       int32
		proto      string
		want       policy.Decision
	}{
		{"exact allow", "api.github.com", 443, "https", policy.Decision{Verdict: policy.Allow, Reason: policy.ReasonAllowRule, Rule: "api.github.com"}},
		{"case and trailing dot", "API.GitHub.com.", 443, "HTTPS", policy.Decision{Verdict: policy.Allow, Reason: policy.ReasonAllowRule, Rule: "api.github.com"}},
		{"wildcard one label", "a.example.com", 443, "https", policy.Decision{Verdict: policy.Allow, Reason: policy.ReasonAllowRule, Rule: "*.example.com"}},
		{"deny beats wildcard allow", "bad.example.com", 443, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonExplicitDeny, Rule: "bad.example.com"}},
		{"wildcard excludes apex", "example.com", 443, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonDefaultDeny}},
		{"wildcard excludes nested", "a.b.example.com", 443, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonDefaultDeny}},
		{"port must match", "api.github.com", 22, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonDefaultDeny}},
		{"protocol must match", "plain.example.org", 80, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonDefaultDeny}},
		{"unlisted host", "evil.test", 443, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonDefaultDeny}},
		{"wildcard target invalid", "*.example.com", 443, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonInvalidTarget}},
		{"bad port", "api.github.com", 0, "https", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonInvalidTarget}},
		{"empty protocol", "api.github.com", 443, "", policy.Decision{Verdict: policy.Deny, Reason: policy.ReasonInvalidTarget}},
	}
	for _, c := range cases {
		if got := policy.Decide(n, c.host, c.port, c.proto); got != c.want {
			t.Errorf("%s: Decide=%+v want %+v", c.name, got, c.want)
		}
	}
}

func TestDecideDeterministicOrderIndependent(t *testing.T) {
	a := netIntent()
	b := netIntent()
	b.Allow[0], b.Allow[2] = b.Allow[2], b.Allow[0]
	for _, h := range []string{"api.github.com", "x.example.com", "plain.example.org", "nope.test"} {
		for _, p := range []int32{80, 443} {
			for _, pr := range []string{"http", "https"} {
				if policy.Decide(a, h, p, pr).Verdict != policy.Decide(b, h, p, pr).Verdict {
					t.Errorf("verdict for %s:%d/%s depends on rule order", h, p, pr)
				}
			}
		}
	}
}

func spec(target v1alpha1.RuntimeTarget, allow ...string) *v1alpha1.OpenClaw {
	oc := &v1alpha1.OpenClaw{}
	oc.Name = "w"
	oc.Spec.Runtime.Target = target
	oc.Spec.Network.Default = "deny"
	oc.Spec.Model.Provider = v1alpha1.ModelProviderAnthropic
	oc.Spec.Model.Model = "claude-sonnet-5-5"
	for _, h := range allow {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: h})
	}
	return oc
}

// Both backends consume the same normalized policy: the same portable spec
// normalizes to an identical network intent and identical decisions.
func TestSameNormalizedPolicyAcrossTargets(t *testing.T) {
	local, err := intent.Normalize(spec(v1alpha1.RuntimeTarget("local"), "api.github.com", "*.example.com"))
	if err != nil {
		t.Fatalf("local: %v", err)
	}
	kube, err := intent.Normalize(spec(v1alpha1.RuntimeTarget("kubernetes"), "api.github.com", "*.example.com"))
	if err != nil {
		t.Fatalf("kubernetes: %v", err)
	}
	if !reflect.DeepEqual(local.Network, kube.Network) {
		t.Fatalf("network intent differs:\nlocal=%+v\nkube=%+v", local.Network, kube.Network)
	}
	if local.Network.Allow[0].Host != "api.github.com" || local.Network.Allow[0].Port != 443 {
		t.Fatalf("not normalized: %+v", local.Network.Allow[0])
	}
}

func gatewayIntent(allow ...string) *intent.OpenClawIntent {
	d := &intent.OpenClawIntent{
		Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Model:     intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Gateway: intent.ModelGatewayIntent{Required: true}},
	}
	for _, h := range allow {
		d.Network.Allow = append(d.Network.Allow, intent.NetworkAllowRuleIntent{Host: h, Port: 443, Protocol: "https"})
	}
	return d
}

func TestCheckDirectProviderEgress(t *testing.T) {
	t.Run("direct host rejected", func(t *testing.T) {
		_, err := policy.CheckDirectProviderEgress(gatewayIntent("api.github.com", "api.anthropic.com"))
		var pe *policy.DirectEgressError
		if !errors.As(err, &pe) || pe.Kind != policy.ViolationDirectBypass || pe.RuleHost != "api.anthropic.com" {
			t.Fatalf("got %v", err)
		}
		if !errors.Is(err, model.ErrDirectEgressBypass) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("wrong error chain: %v", err)
		}
	})
	t.Run("wildcard covering rejected", func(t *testing.T) {
		if _, err := policy.CheckDirectProviderEgress(gatewayIntent("*.anthropic.com")); !policy.IsDirectEgressError(err) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("fallback provider rejected", func(t *testing.T) {
		d := gatewayIntent("api.openai.com")
		d.Model.Fallbacks = []intent.ModelFallbackIntent{{Provider: intent.ModelProviderOpenAI}}
		if _, err := policy.CheckDirectProviderEgress(d); !policy.IsDirectEgressError(err) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("gateway credential provider rejected without required", func(t *testing.T) {
		d := gatewayIntent("api.openai.com")
		d.Model.Gateway.Required = false
		d.Credentials = []intent.CredentialIntent{{Name: "openai", Expose: intent.CredentialExposeGateway}}
		if _, err := policy.CheckDirectProviderEgress(d); !policy.IsDirectEgressError(err) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unrelated host allowed", func(t *testing.T) {
		if w, err := policy.CheckDirectProviderEgress(gatewayIntent("api.github.com")); err != nil || w != nil {
			t.Fatalf("got %v %v", w, err)
		}
	})
	t.Run("not mediated is not checked", func(t *testing.T) {
		d := gatewayIntent("api.anthropic.com")
		d.Model.Gateway.Required = false
		if _, err := policy.CheckDirectProviderEgress(d); err != nil {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unsafe hatch warns", func(t *testing.T) {
		d := gatewayIntent("api.anthropic.com")
		d.Model.Gateway.UnsafeAllowDirectEgress = true
		if w, err := policy.CheckDirectProviderEgress(d); err != nil || len(w) != 1 {
			t.Fatalf("got %v %v", w, err)
		}
	})
	t.Run("unsafe hatch forbidden under strict", func(t *testing.T) {
		d := gatewayIntent()
		d.Model.Gateway.UnsafeAllowDirectEgress = true
		d.Isolation.Level = intent.IsolationStrict
		var pe *policy.DirectEgressError
		if _, err := policy.CheckDirectProviderEgress(d); !errors.As(err, &pe) || pe.Kind != policy.ViolationUnsafeUnderStrict {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("custom provider without host fails closed", func(t *testing.T) {
		d := gatewayIntent("api.github.com")
		d.Model.Provider = intent.ModelProviderCustom
		_, err := policy.CheckDirectProviderEgress(d)
		if !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("custom provider host rejected", func(t *testing.T) {
		d := gatewayIntent("llm.corp.example")
		d.Model.Provider = intent.ModelProviderCustom
		d.Model.BaseURL = "https://LLM.corp.example/v1"
		if _, err := policy.CheckDirectProviderEgress(d); !policy.IsDirectEgressError(err) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nil intent", func(t *testing.T) {
		if _, err := policy.CheckDirectProviderEgress(nil); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAuditHooks(t *testing.T) {
	var m audit.Memory
	w := audit.Workload{Name: "w"}
	d, err := policy.DecideAudited(&m, w, "local", netIntent(), "evil.test", 443, "https")
	if err != nil || d.Verdict != policy.Deny {
		t.Fatal(d, err)
	}
	_, _ = policy.DecideAudited(&m, w, "local", netIntent(), "*.bad", 443, "https")
	g := gatewayIntent("api.anthropic.com")
	g.Model.Gateway.UnsafeAllowDirectEgress = true
	_, _ = policy.CheckDirectProviderEgressAudited(&m, w, "local", g)
	ev := m.Events()
	if len(ev) != 2 || ev[0].Outcome != audit.OutcomeDeny || ev[0].Reason != "default-deny" || ev[1].Kind != audit.KindEscapeHatch || ev[1].Outcome != audit.OutcomeWarn {
		t.Fatalf("got %+v", ev)
	}
}
