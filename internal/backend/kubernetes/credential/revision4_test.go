package credential

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 4 tests for the W4-P07 rev3 re-review.

// B1: refs whose ns/name contain "/" can no longer alias tracking keys.
func TestRev4SlashRefsRejectedAndKeysDistinct(t *testing.T) {
	ctx := context.Background()
	fc := rev3Seed()
	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})

	victim := rev3Intent("tenant-a", "c")
	if _, err := b.BindCredentials(ctx, victim, backend.ApplyOptions{}); err != nil {
		t.Fatalf("victim bind: %v", err)
	}
	victimRef := backend.WorkloadRefFromIntent(victim)

	a := backend.WorkloadRef{Namespace: "tenant-a", Name: "b/c"}
	c := backend.WorkloadRef{Namespace: "tenant-a/b", Name: "c"}
	if CanonicalWorkloadKey(a) == CanonicalWorkloadKey(c) {
		t.Fatalf("keys collide: %q", CanonicalWorkloadKey(a))
	}

	for name, ref := range map[string]backend.WorkloadRef{
		"slash_in_name":      a,
		"slash_in_namespace": c,
		"uppercase_name":     {Namespace: "tenant-a", Name: "C"},
		"bad_namespace":      {Namespace: "Tenant_A", Name: "c"},
	} {
		t.Run(name, func(t *testing.T) {
			in := rev3Intent(ref.Namespace, ref.Name)
			in.Credentials = nil // attacker bind with no credentials (previously pruned victim RBAC)
			if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("Bind(%+v) must be rejected, got %v", ref, err)
			}
			if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{Force: true}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("Unbind(%+v) must be rejected, got %v", ref, err)
			}
			if _, ok := b.Binding(ref); ok {
				t.Fatal("Binding must not resolve an invalid ref")
			}
			if b.ActorPlaceholders(ref) != nil {
				t.Fatal("ActorPlaceholders must not resolve an invalid ref")
			}
			if bound, pol, rbac, grant := rev3State(t, fc, b, victimRef); !bound || !pol || !rbac || !grant {
				t.Fatalf("victim state disturbed: binding=%v policy=%v rbac=%v grant=%v", bound, pol, rbac, grant)
			}
		})
	}
}

func TestRev4ExplicitZeroPortRejected(t *testing.T) {
	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: rev3Seed()})
	in := rev3Intent("tenant-a", "port0")
	in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "example.com", Port: 0, PortExplicit: true, Protocol: "https"})
	if _, err := b.BindCredentials(context.Background(), in, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("explicit port 0 must be rejected, got %v", err)
	}
}

// failNthRBACClient fails the n-th UpsertRBAC call and, when failEgress is set, every UpsertEgressPolicy.
type failNthRBACClient struct {
	*FakeClient
	n          int32
	calls      atomic.Int32
	failEgress atomic.Bool
}

func (f *failNthRBACClient) UpsertRBAC(ctx context.Context, key string, bundle CredentialRBACBundle) error {
	if f.calls.Add(1) == f.n {
		return errors.New("rbac write failed")
	}
	return f.FakeClient.UpsertRBAC(ctx, key, bundle)
}

func (f *failNthRBACClient) UpsertEgressPolicy(ctx context.Context, atespace, actor string, p EgressPolicy) error {
	if f.failEgress.Load() {
		return errors.New("ateapi unavailable")
	}
	return f.FakeClient.UpsertEgressPolicy(ctx, atespace, actor, p)
}

func TestRev4RestoreRBACFallbacks(t *testing.T) {
	ctx := context.Background()
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "w"}
	widened := func() *intent.OpenClawIntent {
		in := buildTestK8sIntent("tenant-a", "w")
		in.Credentials = in.Credentials[1:3]
		return in
	}

	t.Run("restore_upsert_failure_deletes_rbac", func(t *testing.T) {
		fc := rev3Seed()
		// UpsertRBAC #1 initial bind, #2 re-bind forward, #3 restore (fails).
		c := &failNthRBACClient{FakeClient: fc, n: 3}
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: c})
		if _, err := b.BindCredentials(ctx, rev3Intent("tenant-a", "w"), backend.ApplyOptions{}); err != nil {
			t.Fatalf("initial bind: %v", err)
		}
		c.failEgress.Store(true)
		if _, err := b.BindCredentials(ctx, widened(), backend.ApplyOptions{}); err == nil {
			t.Fatal("expected re-bind failure")
		}
		if _, ok := fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]; ok {
			t.Fatal("widened RBAC left in place after failed restore")
		}
	})

	foreign := map[string]func() CredentialRBACBundle{
		"other_atespace": func() CredentialRBACBundle {
			bundle, _ := BuildCredentialProviderRBAC(RBACOptions{Atespace: "kc-other-victim", SecretNamespace: "tenant-a", SecretNames: []string{"github-token"}})
			return bundle
		},
		"other_namespace": func() CredentialRBACBundle {
			bundle, _ := BuildCredentialProviderRBAC(RBACOptions{Atespace: AtespaceNameForRef(ref), SecretNamespace: "tenant-b", SecretNames: []string{"github-token"}})
			return bundle
		},
		"missing_atespace_label": func() CredentialRBACBundle {
			bundle, _ := BuildCredentialProviderRBAC(RBACOptions{Atespace: AtespaceNameForRef(ref), SecretNamespace: "tenant-a", SecretNames: []string{"github-token"}})
			delete(bundle.Roles[0].Labels, "kubeclaw.ai/atespace")
			return bundle
		},
	}
	for name, mk := range foreign {
		t.Run("foreign_snapshot_deleted_"+name, func(t *testing.T) {
			fc := rev3Seed()
			if err := fc.UpsertRBAC(ctx, CanonicalWorkloadKey(ref), mk()); err != nil {
				t.Fatal(err)
			}
			fc.SetFaults(FakeClientFaults{UpsertEgressPolicyErr: errors.New("ateapi unavailable")})
			b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
			if _, err := b.BindCredentials(ctx, rev3Intent("tenant-a", "w"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected foreign-snapshot rejection in rollback, got %v", err)
			}
			if _, ok := fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]; ok {
				t.Fatal("foreign RBAC snapshot was restored instead of deleted")
			}
		})
	}

	t.Run("own_snapshot_restored", func(t *testing.T) {
		fc := rev3Seed()
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b.BindCredentials(ctx, rev3Intent("tenant-a", "w"), backend.ApplyOptions{}); err != nil {
			t.Fatalf("initial bind: %v", err)
		}
		fc.SetFaults(FakeClientFaults{UpsertEgressPolicyErr: errors.New("ateapi unavailable")})
		if _, err := b.BindCredentials(ctx, widened(), backend.ApplyOptions{}); err == nil {
			t.Fatal("expected failure")
		}
		bundle, ok := fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]
		if !ok || len(bundle.Roles[0].Rules[0].ResourceNames) != 1 {
			t.Fatalf("own previous RBAC should be restored, got %+v", bundle)
		}
	})
}
