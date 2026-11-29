package network

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	networkingv1 "k8s.io/api/networking/v1"
)

// Expose only the read methods. Any write, convergence wait or probe by the
// cold diagnostic backend fails this test through an unimplemented method.
type readEgress struct {
	EgressPolicyClient
	inner EgressPolicyClient
}

func (r readEgress) GetEgressPolicy(ctx context.Context, space, name string) (StoredEgressPolicy, error) {
	return r.inner.GetEgressPolicy(ctx, space, name)
}

type readCNI struct {
	NetworkPolicyApplier
	inner NetworkPolicyApplier
}

func (r readCNI) Get(ctx context.Context, ns, name string) (*networkingv1.NetworkPolicy, error) {
	return r.inner.Get(ctx, ns, name)
}

func TestCheckInstalledPolicyAfterProcessRestart(t *testing.T) {
	b, eg, cni := newTestBackend(t, newFakeClock(time.Now(), true), nil)
	ctx := context.Background()
	in := baseK8sIntent()
	if _, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	observer, err := New(Config{EgressClient: readEgress{inner: eg}, CNIApplier: readCNI{inner: cni}})
	if err != nil {
		t.Fatal(err)
	}
	if err := observer.CheckInstalledPolicy(ctx, in); err != nil {
		t.Fatal(err)
	}
	// Change a mediated credential's source while keeping its rule and host.
	saved := in.Credentials[1].SecretName
	in.Credentials[1].SecretName = "changed-source"
	if err := observer.CheckInstalledPolicy(ctx, in); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("credential source drift: %v", err)
	}
	in.Credentials[1].SecretName = saved
	tr := b.tracked[canonicalRefKey(backend.WorkloadRefFromIntent(in))]
	np, err := cni.Get(ctx, tr.workerNamespace, tr.workerNPName)
	if err != nil {
		t.Fatal(err)
	}
	np.Spec.PodSelector.MatchLabels = map[string]string{"unexpected": "selector"}
	if err := cni.Apply(ctx, np); err != nil {
		t.Fatal(err)
	}
	if err := observer.CheckInstalledPolicy(ctx, in); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("selector drift: %v", err)
	}
}
