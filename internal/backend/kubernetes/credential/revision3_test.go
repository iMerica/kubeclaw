package credential

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 3 tests for the W4-P07 re-review (B1 + non-blocking items).

// gatedClient blocks UpsertEgressPolicy until gate is closed, signalling entered first.
type gatedClient struct {
	*FakeClient
	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func (g *gatedClient) UpsertEgressPolicy(ctx context.Context, atespace, actor string, p EgressPolicy) error {
	g.once.Do(func() { close(g.entered) })
	<-g.gate
	return g.FakeClient.UpsertEgressPolicy(ctx, atespace, actor, p)
}

// failNthPutClient fails the n-th PutNamespacePolicy call (1-based) and fails every
// UpsertEgressPolicy when failEgress is set.
type failNthPutClient struct {
	*FakeClient
	n          int32
	calls      atomic.Int32
	failEgress atomic.Bool
}

func (f *failNthPutClient) PutNamespacePolicy(ctx context.Context, cm *corev1.ConfigMap, doc NamespacePolicyDocument) error {
	if f.calls.Add(1) == f.n {
		return errors.New("configmap write failed")
	}
	return f.FakeClient.PutNamespacePolicy(ctx, cm, doc)
}

func (f *failNthPutClient) UpsertEgressPolicy(ctx context.Context, atespace, actor string, p EgressPolicy) error {
	if f.failEgress.Load() {
		return errors.New("ateapi unavailable")
	}
	return f.FakeClient.UpsertEgressPolicy(ctx, atespace, actor, p)
}

func rev3Seed() *FakeClient {
	return NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "kc-canary-rev3-gh").
		SeedSecret("tenant-a", "slack-webhook", "bot-token", "kc-canary-rev3-slack").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-rev3-gw")
}

func rev3Intent(ns, name string) *intent.OpenClawIntent {
	in := buildTestK8sIntent(ns, name)
	in.Credentials = in.Credentials[1:2] // github mediated
	return in
}

func rev3State(t *testing.T, fc *FakeClient, b *Backend, ref backend.WorkloadRef) (bound, policy, rbac, grant bool) {
	t.Helper()
	_, bound = b.Binding(ref)
	_, err := fc.GetEgressPolicy(context.Background(), AtespaceNameForRef(ref), ActorNameForRef(ref))
	policy = err == nil
	_, rbac = fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]
	doc, _ := fc.GetNamespacePolicy(context.Background())
	for _, e := range doc.Policies {
		if e.Atespace == AtespaceNameForRef(ref) {
			grant = true
		}
	}
	return
}

// B1: aliases of the same workload share one lock, RBAC key, and binding record.
func TestRev3CanonicalWorkloadKeyAliases(t *testing.T) {
	ctx := context.Background()

	t.Run("aliases_share_canonical_key", func(t *testing.T) {
		pairs := [][2]backend.WorkloadRef{
			{{Namespace: "tenant-a", Name: "w"}, {Namespace: "tenant-a", Name: "w "}},
			{{Namespace: "tenant-a", Name: "w"}, {Namespace: " tenant-a", Name: " w"}},
			{{Namespace: "", Name: "x"}, {Namespace: "default", Name: "x"}},
		}
		for _, p := range pairs {
			if CanonicalWorkloadKey(p[0]) != CanonicalWorkloadKey(p[1]) ||
				AtespaceNameForRef(p[0]) != AtespaceNameForRef(p[1]) ||
				PlaceholderForCredential(p[0], "c") != PlaceholderForCredential(p[1], "c") {
				t.Fatalf("aliases %+v and %+v diverge", p[0], p[1])
			}
		}
	})

	t.Run("whitespace_alias_unbind_revokes_everything", func(t *testing.T) {
		fc := rev3Seed()
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		in := rev3Intent("tenant-a", "w")
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("bind: %v", err)
		}
		alias := backend.WorkloadRef{Namespace: "tenant-a", Name: "w "}
		if _, ok := b.Binding(alias); !ok {
			t.Fatal("Binding(alias) should resolve the canonical record")
		}
		if err := b.UnbindCredentials(ctx, alias, backend.DeleteOptions{}); err != nil {
			t.Fatalf("alias unbind: %v", err)
		}
		orig := backend.WorkloadRefFromIntent(in)
		if bound, pol, rbac, grant := rev3State(t, fc, b, orig); bound || pol || rbac || grant {
			t.Fatalf("alias unbind left state: binding=%v policy=%v rbac=%v grant=%v", bound, pol, rbac, grant)
		}
		// Second alias unbind is idempotent and leaves nothing behind.
		if err := b.UnbindCredentials(ctx, backend.WorkloadRef{Namespace: " tenant-a ", Name: "w"}, backend.DeleteOptions{}); err != nil {
			t.Fatalf("second alias unbind: %v", err)
		}
		if len(fc.RBACSnapshot()) != 0 || fc.EgressPolicyCount() != 0 {
			t.Fatal("second alias unbind left RBAC or EgressPolicy")
		}
	})

	t.Run("empty_namespace_alias_of_default", func(t *testing.T) {
		fc := rev3Seed().SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-rev3-gw")
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		in := buildTestK8sIntent("default", "x")
		in.Credentials = in.Credentials[:1] // gateway-only: allowed in the default workload namespace
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("bind: %v", err)
		}
		empty := backend.WorkloadRef{Namespace: "", Name: "x"}
		if _, ok := b.Binding(empty); !ok {
			t.Fatal(`Binding({"",x}) should resolve {default,x}`)
		}
		if err := b.UnbindCredentials(ctx, empty, backend.DeleteOptions{}); err != nil {
			t.Fatalf("unbind: %v", err)
		}
		if _, ok := b.Binding(backend.WorkloadRef{Namespace: "default", Name: "x"}); ok {
			t.Fatal(`Unbind({"",x}) left {default,x} binding behind`)
		}
		if fc.EgressPolicyCount() != 0 {
			t.Fatal("EgressPolicy left behind")
		}
	})
}

// Deterministic replacement for the probabilistic concurrency test, including aliases.
func TestRev3GatedBindBlocksUnbindIncludingAliases(t *testing.T) {
	ctx := context.Background()
	for name, unbindRef := range map[string]backend.WorkloadRef{
		"same_ref":         {Namespace: "tenant-a", Name: "w"},
		"whitespace_alias": {Namespace: "tenant-a", Name: "w "},
	} {
		t.Run(name, func(t *testing.T) {
			fc := rev3Seed()
			gc := &gatedClient{FakeClient: fc, entered: make(chan struct{}), gate: make(chan struct{})}
			b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: gc})
			in := rev3Intent("tenant-a", "w")

			bindErr := make(chan error, 1)
			go func() {
				_, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
				bindErr <- err
			}()
			<-gc.entered

			unbindDone := make(chan error, 1)
			go func() { unbindDone <- b.UnbindCredentials(ctx, unbindRef, backend.DeleteOptions{}) }()

			select {
			case err := <-unbindDone:
				t.Fatalf("Unbind completed while Bind held the workload lock (err=%v)", err)
			case <-time.After(150 * time.Millisecond):
			}

			close(gc.gate)
			if err := <-bindErr; err != nil {
				t.Fatalf("bind: %v", err)
			}
			if err := <-unbindDone; err != nil {
				t.Fatalf("unbind: %v", err)
			}
			if bound, pol, rbac, grant := rev3State(t, fc, b, backend.WorkloadRefFromIntent(in)); bound || pol || rbac || grant {
				t.Fatalf("ghost state after serialized bind->unbind: binding=%v policy=%v rbac=%v grant=%v", bound, pol, rbac, grant)
			}
			if n := b.workloadLockCount(); n != 0 {
				t.Fatalf("workload lock entries leaked: %d", n)
			}
		})
	}
}

func TestRev3RollbackFallsBackToStrictlyNarrower(t *testing.T) {
	ctx := context.Background()
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "w"}

	t.Run("grant_restore_failure_prunes_grant_and_deletes_rbac", func(t *testing.T) {
		fc := rev3Seed()
		// Put #1: initial bind. Put #2: re-bind forward write. Put #3: restore (fails). Put #4: prune.
		c := &failNthPutClient{FakeClient: fc, n: 3}
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: c})
		if _, err := b.BindCredentials(ctx, rev3Intent("tenant-a", "w"), backend.ApplyOptions{}); err != nil {
			t.Fatalf("initial bind: %v", err)
		}
		c.failEgress.Store(true)
		widened := buildTestK8sIntent("tenant-a", "w")
		widened.Credentials = widened.Credentials[1:3]
		if _, err := b.BindCredentials(ctx, widened, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected re-bind failure")
		}
		_, _, rbac, grant := rev3State(t, fc, b, ref)
		if rbac || grant {
			t.Fatalf("failed grant restore must leave strictly narrower state, got rbac=%v grant=%v", rbac, grant)
		}
	})

	t.Run("unaudited_rbac_snapshot_is_deleted_not_restored", func(t *testing.T) {
		fc := rev3Seed()
		bad := CredentialRBACBundle{
			Roles: []*rbacv1.Role{{
				ObjectMeta: metav1ObjectMeta("kc-cred-provider-bad", "tenant-a"),
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}, ResourceNames: []string{"github-token"}}},
			}},
		}
		if err := fc.UpsertRBAC(ctx, CanonicalWorkloadKey(ref), bad); err != nil {
			t.Fatal(err)
		}
		fc.SetFaults(FakeClientFaults{UpsertEgressPolicyErr: errors.New("ateapi unavailable")})
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b.BindCredentials(ctx, rev3Intent("tenant-a", "w"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected rollback to report the audit failure, got %v", err)
		}
		if _, ok := fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]; ok {
			t.Fatal("over-privileged RBAC snapshot was restored instead of deleted")
		}
	})
}

func TestRev3DuplicateHostPortRejected(t *testing.T) {
	fc := rev3Seed()
	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	for name, dup := range map[string]intent.NetworkAllowRuleIntent{
		"identical":        {Host: "api.github.com", Port: 443, Protocol: "https"},
		"default_port":     {Host: "api.github.com", Protocol: "https"},
		"protocol_differs": {Host: "api.github.com", Port: 443, Protocol: "tls"},
	} {
		t.Run(name, func(t *testing.T) {
			in := rev3Intent("tenant-a", "dup")
			in.Network.Allow = append(in.Network.Allow, dup)
			if _, err := b.BindCredentials(context.Background(), in, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("expected duplicate host:port rejection, got %v", err)
			}
			if fc.EgressPolicyCount() != 0 {
				t.Fatal("rejected bind mutated state")
			}
		})
	}
}

func metav1ObjectMeta(name, ns string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: ns}
}

func TestMissingClientFailsClosed(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("expected unavailable credential client, got %v", err)
	}
}

type writeAcknowledgmentLost struct {
	*FakeClient
	egress bool
}

func (c *writeAcknowledgmentLost) UpsertEgressPolicy(ctx context.Context, space, actor string, p EgressPolicy) error {
	if err := c.FakeClient.UpsertEgressPolicy(ctx, space, actor, p); err != nil {
		return err
	}
	if c.egress {
		return errors.New("lost egress acknowledgment")
	}
	return nil
}

func (c *writeAcknowledgmentLost) PutNamespacePolicy(ctx context.Context, cm *corev1.ConfigMap, doc NamespacePolicyDocument) error {
	if err := c.FakeClient.PutNamespacePolicy(ctx, cm, doc); err != nil {
		return err
	}
	if !c.egress && len(doc.Policies) > 0 {
		return errors.New("lost namespace policy acknowledgment")
	}
	return nil
}

func TestFirstBindRollsBackAfterLostAcknowledgment(t *testing.T) {
	for _, egress := range []bool{false, true} {
		c := &writeAcknowledgmentLost{FakeClient: rev3Seed(), egress: egress}
		b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: c})
		if err != nil {
			t.Fatal(err)
		}
		in := rev3Intent("tenant-a", "w")
		if _, err := b.BindCredentials(context.Background(), in, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected write acknowledgment error")
		}
		if bound, policy, rbac, grant := rev3State(t, c.FakeClient, b, backend.WorkloadRefFromIntent(in)); bound || policy || rbac || grant {
			t.Fatalf("incomplete rollback: bound=%v policy=%v rbac=%v grant=%v", bound, policy, rbac, grant)
		}
	}
}
