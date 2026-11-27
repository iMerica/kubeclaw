package network

import (
	"context"
	"errors"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 4 negative tests.

// --- Item 1: tracking key / ref identity collision ---

func TestRev4_1_RefIdentityCollisionRejected(t *testing.T) {
	a := backend.WorkloadRef{Namespace: "tenant-a", Name: "b/c"}
	b := backend.WorkloadRef{Namespace: "tenant-a/b", Name: "c"}
	if canonicalRefKey(a) == canonicalRefKey(b) {
		t.Fatal("distinct refs must not share a tracking key")
	}

	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	bk, _, _ := newTestBackend(t, clk, nil)
	ctx := context.Background()
	for _, ref := range []backend.WorkloadRef{
		a, b,
		{Namespace: "Tenant-A", Name: "ok"},
		{Namespace: "tenant-a", Name: "UPPER"},
		{Namespace: "tenant_a", Name: "ok"},
		{Namespace: "tenant-a", Name: "a\x00b"},
	} {
		t.Run(ref.Namespace+"|"+ref.Name, func(t *testing.T) {
			if err := ValidateRefIdentity(ref); err == nil {
				t.Fatalf("ValidateRefIdentity must reject %+v", ref)
			}
			if err := bk.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err == nil {
				t.Fatalf("DeletePolicy must reject %+v", ref)
			}
			if _, err := bk.VerifyEnforcement(ctx, ref); err == nil || !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("VerifyEnforcement must reject %+v with a validation error, got %v", ref, err)
			}
			d := baseK8sIntent()
			d.Namespace, d.Name = ref.Namespace, ref.Name
			if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); err == nil {
				t.Fatalf("CompileEgressPolicy must reject %+v", ref)
			}
			if _, err := bk.ApplyPolicy(ctx, d, backend.ApplyOptions{}); err == nil {
				t.Fatalf("ApplyPolicy must reject %+v", ref)
			}
		})
	}
	for _, ok := range []backend.WorkloadRef{{Namespace: "", Name: "personal"}, {Namespace: "tenant-a", Name: "b.c"}} {
		if err := ValidateRefIdentity(ok); err != nil {
			t.Fatalf("valid ref %+v rejected: %v", ok, err)
		}
	}
}

// --- Item 2: UnsafeAllowInMemoryClients never replaces a single nil client ---

func TestRev4_2_InMemoryOptInRequiresBothNil(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	live := NewFakeEgressPolicyClient(FakeEgressPolicyClientOptions{Now: clk.Now})
	applier := NewMemoryNetworkPolicyApplier()
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"nil CNIApplier with opt-in", Config{EgressClient: live, UnsafeAllowInMemoryClients: true}},
		{"nil EgressClient with opt-in", Config{CNIApplier: applier, UnsafeAllowInMemoryClients: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatalf("expected New to reject %s", tc.name)
			}
		})
	}
}

// --- Item 3: header case-insensitive effects key in rule conflict detection ---

func TestRev4_3_HeaderCaseInsensitiveEffectsKey(t *testing.T) {
	uri := CredentialProviderURIScheme + "team-alpha/github-token/token"
	// Same effects differing only by header case are equivalent, so the wildcard's
	// effect counts as carried by the exact rule (credential backend parity).
	p := EgressPolicy{Rules: []EgressRule{
		{HTTPS: &HTTPSRule{Hostnames: []string{"*.example.com"}, Ports: &Ports{Numbers: []int32{443}}, Effects: &HTTPRuleEffects{ReplaceHeaders: []ReplaceHeader{{Header: "Authorization", CredentialURI: uri}}}}},
		{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: &Ports{Numbers: []int32{443}}, Effects: &HTTPRuleEffects{ReplaceHeaders: []ReplaceHeader{{Header: "authorization", CredentialURI: uri}}}}},
	}}
	if err := ValidateEgressPolicy(&p); err != nil {
		t.Fatalf("header case must not create a spurious conflict: %v", err)
	}
	views := ruleViews(&p)
	for k := range views[0].effects {
		if _, ok := views[1].effects[k]; !ok {
			t.Fatalf("effects keys differ only by header case: %v vs %v", views[0].effects, views[1].effects)
		}
	}
}

// --- Item 4: default-route-equivalent APIServerCIDRs / ClusterCIDRs rejected ---

func TestRev4_4_DefaultRouteEquivalentCIDRsRejected(t *testing.T) {
	for _, c := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96", "::ffff:0.0.0.0/96", "::/80", "::ffff:0:0/95"} {
		for _, field := range []string{"api", "cluster"} {
			cfg := Config{UnsafeAllowInMemoryClients: true, CNIProbe: verifiedCNIProbe()}
			if field == "api" {
				cfg.APIServerCIDRs = []string{c}
			} else {
				cfg.ClusterCIDRs = []string{c}
			}
			if _, err := New(cfg); err == nil {
				t.Fatalf("New must reject %s CIDR %q", field, c)
			}
			if err := validateCNIConfig(cfg); err == nil {
				t.Fatalf("validateCNIConfig must reject %s CIDR %q", field, c)
			}
		}
	}
	if _, err := New(Config{UnsafeAllowInMemoryClients: true, ClusterCIDRs: []string{"44.0.0.0/16", "2001:db8:42::/56"}}); err != nil {
		t.Fatalf("specific cluster CIDRs must be accepted: %v", err)
	}
}

// --- Item 5: additional deny prefixes ---

func TestRev4_5_AdditionalDenyPrefixes(t *testing.T) {
	for _, cidr := range []string{
		"2001::1/128", "2001:0:4136:e378::/64", "::a00:1/128", "::/96",
		"192.0.2.1/32", "198.51.100.0/24", "203.0.113.7/32", "192.88.99.1/32",
	} {
		t.Run(cidr, func(t *testing.T) {
			if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: cidr}, nil, nil, "test"); err == nil {
				t.Fatalf("expected %s to be denied", cidr)
			}
		})
	}
	// Public GUA outside Teredo 2001::/32 is not affected.
	if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: "2001:4860::/32"}, nil, nil, "test"); err != nil {
		t.Fatalf("public GUA must still pass: %v", err)
	}
}
