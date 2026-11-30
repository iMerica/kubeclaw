package oce

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestTranslateIntentDeterministicAndReversible(t *testing.T) {
	in := &intent.OpenClawIntent{
		Namespace: "team-alpha",
		Name:      "personal",
		Runtime:   intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Persistence: intent.PersistenceIntent{
			Enabled: true,
		},
	}

	g1, err := TranslateIntent("inst-prod-1", in)
	if err != nil {
		t.Fatalf("TranslateIntent 1: %v", err)
	}
	g2, err := TranslateIntent("inst-prod-1", in)
	if err != nil {
		t.Fatalf("TranslateIntent 2: %v", err)
	}

	if g1.Revision.Identity != g2.Revision.Identity {
		t.Fatalf("non-deterministic identity: %+v vs %+v", g1.Revision.Identity, g2.Revision.Identity)
	}
	if g1.Revision.ContentDigest != g2.Revision.ContentDigest {
		t.Fatalf("non-deterministic digest: %q vs %q", g1.Revision.ContentDigest, g2.Revision.ContentDigest)
	}
	if len(g1.Revision.RetainedDirs) != 2 {
		t.Fatalf("expected 2 retained dirs, got %d", len(g1.Revision.RetainedDirs))
	}

	key, err := g1.Revision.Identity.ResourceKey()
	if err != nil {
		t.Fatalf("ResourceKey: %v", err)
	}
	parsed, err := ParseResourceKey(key)
	if err != nil {
		t.Fatalf("ParseResourceKey(%q): %v", key, err)
	}
	if parsed != g1.Revision.Identity {
		t.Fatalf("round-trip mismatch: got %+v want %+v", parsed, g1.Revision.Identity)
	}
}

func TestVerifyWorkloadClaimRejectsSpoofing(t *testing.T) {
	trusted := Identity{
		InstallationID: "inst-prod-1",
		NamespaceID:    "team-alpha",
		AgentID:        "personal",
		RevisionID:     "rev-0123456789abcdef",
	}

	if err := VerifyWorkloadClaim(trusted, trusted); err != nil {
		t.Fatalf("expected matching claim to pass, got %v", err)
	}

	spoofedCases := []struct {
		name    string
		claimed Identity
	}{
		{"wrong namespace", Identity{"inst-prod-1", "team-beta", "personal", "rev-0123456789abcdef"}},
		{"wrong agent", Identity{"inst-prod-1", "team-alpha", "other-agent", "rev-0123456789abcdef"}},
		{"wrong revision", Identity{"inst-prod-1", "team-alpha", "personal", "rev-fedcba9876543210"}},
		{"wrong installation", Identity{"inst-other", "team-alpha", "personal", "rev-0123456789abcdef"}},
		{"malformed claim", Identity{"inst-prod-1", "../escape", "personal", "rev-0123456789abcdef"}},
	}

	for _, tc := range spoofedCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyWorkloadClaim(tc.claimed, trusted); !errors.Is(err, ErrSpoofedIdentity) {
				t.Fatalf("expected ErrSpoofedIdentity for %s, got %v", tc.name, err)
			}
		})
	}
}
