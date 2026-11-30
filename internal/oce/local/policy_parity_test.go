package local

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestCompileLocalPolicyParityAndFailClosed(t *testing.T) {
	trusted := oce.Identity{
		InstallationID: "inst-local",
		NamespaceID:    "dev",
		AgentID:        "personal",
		RevisionID:     "rev-0123456789abcdef",
	}

	in := &intent.OpenClawIntent{
		Namespace: "dev",
		Name:      "personal",
		Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
		},
	}

	plan, err := CompileLocalPolicy(trusted, in, []oce.SecretBinding{
		{
			Name:        "github",
			SourceKind:  "secret",
			NamespaceID: "dev",
			SecretID:    "sec-gh",
			Delivery:    oce.SecretDeliveryMediated,
			Hosts:       []string{"api.github.com"},
			Header:      "Authorization",
		},
	})
	if err != nil {
		t.Fatalf("CompileLocalPolicy positive: %v", err)
	}
	if len(plan.AllowedHosts) != 1 || len(plan.CapabilityGaps) == 0 {
		t.Fatalf("unexpected local policy plan: %+v", plan)
	}

	// Raw IP / DoH / metadata must fail closed.
	for _, host := range []string{"1.1.1.1", "dns.google", "169.254.169.254"} {
		bad := *in
		bad.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: host, Port: 443, Protocol: "https"}}
		if _, err := CompileLocalPolicy(trusted, &bad, nil); !errors.Is(err, ErrLocalPolicyViolation) {
			t.Fatalf("expected ErrLocalPolicyViolation for %q, got %v", host, err)
		}
	}
}
