package promotion

import (
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
)

func samplePortableIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:      "personal",
		Namespace: "kubeclaw",
		Runtime:   intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Persistence: intent.PersistenceIntent{
			Enabled:   true,
			Size:      "20Gi",
			Retention: intent.RetentionRetain,
		},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
			Gateway:  intent.ModelGatewayIntent{Required: true},
		},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{Name: "github", Expose: intent.CredentialExposeMediated},
			{Name: "anthropic", Expose: intent.CredentialExposeGateway},
		},
		Tools: intent.ToolsIntent{
			Shell:   true,
			Git:     true,
			Browser: false,
		},
		Scale: intent.ScaleIntent{
			MinReady:    1,
			MaxSessions: 100,
		},
	}
}

func TestComparePortable(t *testing.T) {
	in := samplePortableIntent()
	r := Compare(in, nil)
	if !r.Portable() {
		t.Fatalf("expected portable report, got gaps: %+v", r.Gaps)
	}
	out := Format(r)
	for _, want := range []string{
		"local microVM sandbox -> isolated cluster sandbox",
		"local volume (20Gi) -> cluster volume (20Gi, retain on delete)",
		"local direct route -> model gateway (anthropic/claude-sonnet)",
		"deny by default; 1 allow rule (identical)",
		"1 mediated via host proxy, 1 via model gateway -> 1 mediated via cluster proxy, 1 via model gateway",
		"single local instance -> minReady 1, maxSessions 100",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Format output missing %q:\n%s", want, out)
		}
	}
}

func TestComparePersistenceDisabledAndUnsafeModel(t *testing.T) {
	in := samplePortableIntent()
	in.Persistence.Enabled = false
	in.Model.Gateway.UnsafeAllowDirectEgress = true
	r := Compare(in, []string{"set net.ipv4.conf.all.proxy_arp=1 on node kind-control-plane"})
	if !r.Portable() {
		t.Fatalf("expected portable report, got gaps: %+v", r.Gaps)
	}
	out := Format(r)
	for _, want := range []string{
		"disabled (ephemeral) (identical)",
		"direct to provider (unsafe hatch, audited) (identical)",
		SectionPrep,
		"proxy_arp=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Format output missing %q:\n%s", want, out)
		}
	}
}

func TestCompareCapabilityGaps(t *testing.T) {
	in := samplePortableIntent()
	in.Tools.Browser = true
	in.Credentials = append(in.Credentials, intent.CredentialIntent{
		Name:   "raw",
		Expose: intent.CredentialExposeEnv,
	})
	in.Network.Extensions = &intent.NetworkExtensionsIntent{
		Deny:                 []intent.NetworkDenyRuleIntent{{Host: "bad.example.com"}},
		HTTPConstraints:      []intent.NetworkHTTPConstraintIntent{{Host: "api.github.com", Methods: []string{"GET"}}},
		CIDRs:                []string{"10.0.0.0/8"},
		AllowWebSocketOnHTTP: true,
	}
	r := Compare(in, nil)
	if r.Portable() {
		t.Fatalf("expected non-portable report")
	}
	if len(r.Gaps) != 5 {
		t.Fatalf("expected 5 gaps, got %d: %+v", len(r.Gaps), r.Gaps)
	}
	out := Format(r)
	if !strings.Contains(out, SectionGaps) {
		t.Errorf("expected gaps section in output:\n%s", out)
	}
	if !strings.Contains(out, "browser not yet active in production") {
		t.Errorf("expected browser note in output:\n%s", out)
	}
}

func TestCompareNoBackendNouns(t *testing.T) {
	in := samplePortableIntent()
	in.Tools.Browser = true
	in.Credentials = append(in.Credentials, intent.CredentialIntent{
		Name:   "raw",
		Expose: intent.CredentialExposeEnv,
	})
	in.Network.Extensions = &intent.NetworkExtensionsIntent{
		Deny: []intent.NetworkDenyRuleIntent{{Host: "bad.example.com"}},
	}
	out := strings.ToLower(Format(Compare(in, nil)))
	for _, banned := range []string{
		"sbx", "substrate", "gvisor", "actor", "workerpool", "agentgateway",
		"atenet", "runtimeclass", "egresspolicy", "helm", "docker", "runsc",
	} {
		if strings.Contains(out, banned) {
			t.Errorf("promotion output leaked backend noun %q:\n%s", banned, out)
		}
	}
}
