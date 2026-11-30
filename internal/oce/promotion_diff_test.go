package oce

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestComputePromotionDiffPortableAndFailClosed(t *testing.T) {
	base := &intent.OpenClawIntent{
		Namespace:   "team-alpha",
		Name:        "personal",
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny", Allow: []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}}},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}

	mediated := []SecretBinding{{
		Name:        "github",
		SourceKind:  "secret",
		NamespaceID: "team-alpha",
		SecretID:    "sec-gh",
		Delivery:    SecretDeliveryMediated,
		Hosts:       []string{"api.github.com"},
		Header:      "Authorization",
	}}

	diff, err := ComputePromotionDiff("inst-local", "inst-prod", base, mediated)
	if err != nil {
		t.Fatalf("ComputePromotionDiff portable: %v", err)
	}
	if diff.PolicyRewriteNeeded || len(diff.BackendChanges) == 0 {
		t.Fatalf("unexpected promotion diff: %+v", diff)
	}
	if diff.LocalGraph.Agent.Name != diff.ProductionGraph.Agent.Name || diff.LocalGraph.Namespace.Name != diff.ProductionGraph.Namespace.Name {
		t.Fatalf("OCE identity drifted across promotion")
	}

	// Non-portable raw env binding MUST block promotion before mutation.
	rawEnv := []SecretBinding{{
		Name:        "local-only",
		SourceKind:  "secret",
		NamespaceID: "team-alpha",
		SecretID:    "sec-raw",
		Delivery:    SecretDeliveryEnv,
		EnvName:     "CUSTOM_KEY",
	}}
	if _, err := ComputePromotionDiff("inst-local", "inst-prod", base, rawEnv); !errors.Is(err, ErrPromotionBlocked) || !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrPromotionBlocked wrapping ErrCapabilityUnsupported, got %v", err)
	}
}
