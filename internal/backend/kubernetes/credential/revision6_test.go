package credential

import (
	"context"
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
)

// liveLikeClient wraps FakeClient behaviour without embedding it, so it does not
// carry the in-memory marker and is treated as a live client.
type liveLikeClient struct{ Client }

// TestRev6_UnsafeDirectWritesRejectedWithLiveClient: the test-only second writer
// cannot be enabled with a live client or alongside the single-writer registry.
func TestRev6_UnsafeDirectWritesRejectedWithLiveClient(t *testing.T) {
	live := liveLikeClient{Client: NewFakeClient()}
	if _, err := New(Config{Client: live, UnsafeDirectEgressPolicyWrites: true}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("live client + UnsafeDirectEgressPolicyWrites: want ErrPolicyViolation, got %v", err)
	}
	if _, err := New(Config{Client: NewFakeClient(), UnsafeDirectEgressPolicyWrites: true, EgressContributions: network.NewContributionRegistry()}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("registry + UnsafeDirectEgressPolicyWrites: want ErrPolicyViolation, got %v", err)
	}
	if _, err := New(Config{Client: live, EgressContributions: network.NewContributionRegistry()}); err != nil {
		t.Fatalf("live client with registry must be accepted: %v", err)
	}
	if _, err := New(Config{Client: NewFakeClient(), UnsafeDirectEgressPolicyWrites: true}); err != nil {
		t.Fatalf("in-memory fake with opt-in must stay usable in tests: %v", err)
	}
}

// TestRev6_UnbindRevokesLiveEgressPolicy: UnbindCredentials blocks until the
// network backend has removed every credential-bearing rule from the live object.
func TestRev6_UnbindRevokesLiveEgressPolicy(t *testing.T) {
	h := newSWHarness(t)
	ctx := context.Background()
	if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials: %v", err)
	}
	if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	if len(storedSlots(t, h, swRef)) == 0 {
		t.Fatal("precondition: live policy should carry credential slots")
	}
	if err := h.cred.UnbindCredentials(ctx, swRef, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials: %v", err)
	}
	sp, err := h.egress.GetEgressPolicy(ctx, network.AtespaceNameForRef(swRef), network.EgressPolicyNameForRef(swRef))
	if err != nil && !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("GetEgressPolicy: %v", err)
	}
	for _, r := range sp.Policy.Rules {
		for _, e := range []*network.HTTPRuleEffects{effOf(r)} {
			if e != nil && len(e.ReplaceHeaders) > 0 {
				t.Fatalf("credential rule survived unbind: %+v", r)
			}
		}
	}
	if st, err := h.net.VerifyEnforcement(ctx, swRef); err == nil && st.Enforced {
		t.Fatal("VerifyEnforcement must not report enforced after revocation until ApplyPolicy reconciles")
	}
	// A re-apply at the same generation without a contribution fails closed.
	if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); err == nil {
		t.Fatal("ApplyPolicy after unbind must fail closed without a contribution")
	}
}

func effOf(r network.EgressRule) *network.HTTPRuleEffects {
	switch {
	case r.HTTPS != nil:
		return r.HTTPS.Effects
	case r.HTTP != nil:
		return r.HTTP.Effects
	}
	return nil
}

// TestRev6_UnbindFailsClosedWithoutRevocation: unbind reports failure when no
// network backend is registered or the live revocation write fails.
func TestRev6_UnbindFailsClosedWithoutRevocation(t *testing.T) {
	ctx := context.Background()
	t.Run("no network backend registered", func(t *testing.T) {
		reg := network.NewContributionRegistry()
		fc := NewFakeClient().SeedSecret("tenant-a", "github-token", "token", "gh-canary").
			SeedSecret("tenant-a", "slack-webhook", "bot-token", "slack-canary").
			SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "anth-canary")
		cb, err := New(Config{Client: fc, EgressContributions: reg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cb.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatalf("BindCredentials: %v", err)
		}
		if err := cb.UnbindCredentials(ctx, swRef, backend.DeleteOptions{}); err == nil {
			t.Fatal("unbind must fail when nothing can revoke the live EgressPolicy")
		}
	})
	t.Run("revocation write and delete fail", func(t *testing.T) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		h.egress.PutErr = errors.New("put down")
		h.egress.DeleteErr = errors.New("delete down")
		if err := h.cred.UnbindCredentials(ctx, swRef, backend.DeleteOptions{}); err == nil {
			t.Fatal("unbind must report failure when the live EgressPolicy still carries credentials")
		}
		h.egress.PutErr, h.egress.DeleteErr = nil, nil
		if len(storedSlots(t, h, swRef)) == 0 {
			t.Fatal("fault injection did not take effect")
		}
	})
	t.Run("narrowing write fails, delete succeeds", func(t *testing.T) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		h.egress.PutErr = errors.New("put down")
		if err := h.cred.UnbindCredentials(ctx, swRef, backend.DeleteOptions{}); err != nil {
			t.Fatalf("unbind: %v", err)
		}
		if _, err := h.egress.GetEgressPolicy(ctx, network.AtespaceNameForRef(swRef), network.EgressPolicyNameForRef(swRef)); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("EgressPolicy should be deleted (deny all), got %v", err)
		}
	})
}
