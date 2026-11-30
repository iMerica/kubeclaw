package production

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestCompileIdentityBoundPolicyNegativeBypasses(t *testing.T) {
	trusted := oce.Identity{
		InstallationID: "inst-1",
		NamespaceID:    "tenant-a",
		AgentID:        "agent-1",
		RevisionID:     "rev-0123456789abcdef",
	}

	baseIntent := func(hosts ...string) *intent.OpenClawIntent {
		rules := make([]intent.NetworkAllowRuleIntent, 0, len(hosts))
		for _, h := range hosts {
			rules = append(rules, intent.NetworkAllowRuleIntent{Host: h, Port: 443, Protocol: "https"})
		}
		return &intent.OpenClawIntent{
			Namespace: "tenant-a",
			Name:      "agent-1",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetKubernetes},
			Model:     intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
			Network:   intent.NetworkIntent{Default: "deny", Allow: rules},
		}
	}

	// Positive case.
	pol, err := CompileIdentityBoundPolicy(trusted, trusted, baseIntent("api.github.com"), []oce.SecretBinding{
		{
			Name:        "github",
			SourceKind:  "secret",
			NamespaceID: "tenant-a",
			SecretID:    "sec-gh",
			Delivery:    oce.SecretDeliveryMediated,
			Hosts:       []string{"api.github.com"},
			Header:      "Authorization",
		},
	})
	if err != nil {
		t.Fatalf("positive policy failed: %v", err)
	}
	if pol.SPIFFEID == "" || len(pol.AllowedHosts) != 1 {
		t.Fatalf("unexpected policy: %+v", pol)
	}

	// Negative: spoofed/stale identity.
	spoofed := trusted
	spoofed.NamespaceID = "tenant-b"
	if _, err := CompileIdentityBoundPolicy(trusted, spoofed, baseIntent("api.github.com"), nil); !errors.Is(err, oce.ErrSpoofedIdentity) {
		t.Fatalf("expected ErrSpoofedIdentity, got %v", err)
	}

	// Negative: raw IP, DoH, metadata, direct model-provider bypasses.
	for _, host := range []string{"93.184.216.34", "dns.google", "cloudflare-dns.com", "169.254.169.254", "api.anthropic.com", "api.openai.com"} {
		if _, err := CompileIdentityBoundPolicy(trusted, trusted, baseIntent(host), nil); !errors.Is(err, ErrPolicyBypassBlocked) {
			t.Fatalf("expected ErrPolicyBypassBlocked for host %q, got %v", host, err)
		}
	}
}
