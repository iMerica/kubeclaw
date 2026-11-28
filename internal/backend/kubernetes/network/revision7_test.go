package network

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

// unknown99 is field 99 (varint 1): a field KubeClaw's stubs do not know.
func unknown99() []byte {
	b := protowire.AppendTag(nil, 99, protowire.VarintType)
	return protowire.AppendVarint(b, 1)
}

func setUnknown(m proto.Message) { m.ProtoReflect().SetUnknown(unknown99()) }

func httpRuleWithCred() *ateapi.EgressRule {
	return &ateapi.EgressRule{Http: &ateapi.HttpRule{
		Hostnames: []string{"api.github.com"}, Ports: &ateapi.Ports{Numbers: []int32{80}},
		Effects: &ateapi.HttpRuleEffects{ReplaceHeaders: []*ateapi.CredentialHeader{{Header: "authorization", CredentialUri: "ate-secret://k8s.io/default/tenant-a/gh/token"}}},
	}}
}

// Finding 1: unknown fields at any depth fail closed on every decoded response.
func TestRev7_1_UnknownFieldsRejectedAtAnyDepth(t *testing.T) {
	cases := map[string]func(*ateapi.EgressPolicy){
		"EgressPolicy":     func(p *ateapi.EgressPolicy) { setUnknown(p) },
		"ResourceMetadata": func(p *ateapi.EgressPolicy) { setUnknown(p.Metadata) },
		"EgressRule":       func(p *ateapi.EgressPolicy) { setUnknown(p.Rules[0]) },
		"HttpsRule":        func(p *ateapi.EgressPolicy) { setUnknown(p.Rules[0].Https) },
		"HttpRule": func(p *ateapi.EgressPolicy) {
			p.Rules[0] = httpRuleWithCred()
			setUnknown(p.Rules[0].Http)
		},
		"TlsPassthroughRule": func(p *ateapi.EgressPolicy) {
			p.Rules[0] = &ateapi.EgressRule{TlsPassthrough: &ateapi.TlsPassthroughRule{Hostnames: []string{"a.example.com"}, Ports: &ateapi.Ports{Numbers: []int32{443}}}}
			setUnknown(p.Rules[0].TlsPassthrough)
		},
		"HttpRuleEffects":  func(p *ateapi.EgressPolicy) { setUnknown(p.Rules[0].Https.Effects) },
		"CredentialHeader": func(p *ateapi.EgressPolicy) { setUnknown(p.Rules[0].Https.Effects.ReplaceHeaders[0]) },
		"Ports":            func(p *ateapi.EgressPolicy) { setUnknown(p.Rules[0].Https.Ports) },
		"UpdateTime":       func(p *ateapi.EgressPolicy) { setUnknown(p.Metadata.UpdateTime) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			h := newAteapiHarness(t)
			c := h.client(t, nil)
			h.fake.mutateResp = mut
			if _, err := c.PutEgressPolicy(context.Background(), sampleStored("api.github.com")); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("put: want ErrPolicyViolation, got %v", err)
			}
			if _, err := c.GetEgressPolicy(context.Background(), "kc-tenant-a-x", "kc-egress-x"); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("get: want ErrPolicyViolation, got %v", err)
			}
			h.fake.actors["kc-tenant-a-x"] = []string{"actor-kc-egress-x"}
			if _, err := c.ListEgressPolicies(context.Background(), "kc-tenant-a-x"); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("list: want ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("ListActorsResponse Actor", func(t *testing.T) {
		h := newAteapiHarness(t)
		c := h.client(t, nil)
		h.fake.actors["kc-tenant-a-x"] = []string{"a1"}
		h.fake.mutateList = func(r *ateapi.ListActorsResponse) { setUnknown(r.Actors[0]) }
		if _, err := c.ListEgressPolicies(context.Background(), "kc-tenant-a-x"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("want ErrPolicyViolation, got %v", err)
		}
	})
	t.Run("hidden credential effect is not a no-op put", func(t *testing.T) {
		h := newAteapiHarness(t)
		c := h.client(t, nil)
		if _, err := c.PutEgressPolicy(context.Background(), sampleStored("api.github.com")); err != nil {
			t.Fatal(err)
		}
		for _, p := range h.fake.policies {
			setUnknown(p.Rules[0].Https.Effects.ReplaceHeaders[0])
		}
		if _, err := c.PutEgressPolicy(context.Background(), sampleStored("api.github.com")); err != nil {
			t.Fatalf("put: %v", err)
		}
		if h.fake.lastUpd == nil {
			t.Fatal("put treated a policy with unknown fields as unchanged")
		}
		for _, p := range h.fake.policies {
			if err := rejectUnknownFields(p.ProtoReflect(), "stored"); err != nil {
				t.Fatalf("unknown fields survived rewrite: %v", err)
			}
		}
	})
}

func revokeBackend(f EgressPolicyClient) *Backend {
	return &Backend{egressClient: f, refLocks: map[string]*refLock{}, tracked: map[string]trackedPolicyState{}}
}

// Finding 2: an unreadable live policy is deleted (deny all) on revoke.
func TestRev7_2_RevokeDeletesOnReadError(t *testing.T) {
	ref := backend.WorkloadRef{Namespace: "team-alpha", Name: "personal"}
	seed := func(t *testing.T) *FakeEgressPolicyClient {
		f := NewFakeEgressPolicyClient()
		sp := sampleStored("api.github.com")
		sp.Atespace, sp.Name = AtespaceNameForRef(ref), EgressPolicyNameForRef(ref)
		if _, err := f.PutEgressPolicy(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		return f
	}
	for name, getErr := range map[string]error{
		"policy violation": ateapiViolation("unknown fields"),
		"unmodelled":       ateapiViolation("actor jwt"),
		"transient":        wrapTransient("get", errors.New("boom")),
		"unavailable":      ateapiUnavailable("down"),
	} {
		t.Run(name, func(t *testing.T) {
			f := seed(t)
			f.GetErr = getErr
			if err := revokeBackend(f).RevokeCredentials(context.Background(), ref); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			if f.Count() != 0 {
				t.Fatal("credential-bearing policy survived an unreadable revoke")
			}
		})
	}
	t.Run("delete also fails", func(t *testing.T) {
		f := seed(t)
		f.GetErr = ateapiViolation("unknown fields")
		f.DeleteErr = wrapTransient("delete", errors.New("boom"))
		if err := revokeBackend(f).RevokeCredentials(context.Background(), ref); err == nil {
			t.Fatal("revoke must fail when the fallback delete fails")
		}
	})
}

// Finding 3: one revoker per registry.
func TestRev7_3_SetRevokerOnce(t *testing.T) {
	reg := NewContributionRegistry()
	fn := func(context.Context, backend.WorkloadRef) error { return nil }
	if err := reg.SetRevoker(fn); err != nil {
		t.Fatal(err)
	}
	if err := reg.SetRevoker(fn); err == nil {
		t.Fatal("second SetRevoker accepted")
	}
	if err := NewContributionRegistry().SetRevoker(nil); err == nil {
		t.Fatal("nil revoker accepted")
	}
	shared := NewContributionRegistry()
	cfg := Config{EgressClient: NewFakeEgressPolicyClient(), CNIApplier: NewMemoryNetworkPolicyApplier(), UnsafeAllowInMemoryClients: true, CredentialContributions: shared, CNIProbe: verifiedCNIProbe()}
	if _, err := New(cfg); err != nil {
		t.Fatalf("first New: %v", err)
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("second backend on the same registry accepted")
	}
}

// Finding 4: positive revision required; clock-skew margin applied.
func TestRev7_4_ConvergenceRevisionAndSkew(t *testing.T) {
	h := newAteapiHarness(t)
	c := h.client(t, nil)
	ctx := context.Background()
	s, err := c.PutEgressPolicy(ctx, sampleStored("api.github.com"))
	if err != nil {
		t.Fatal(err)
	}
	h.advance(DefaultPolicyCacheTTL + AteapiClockSkewMargin)
	for _, rev := range []int64{0, -1} {
		if ok, err := c.IsPolicyConverged(ctx, s.Atespace, s.Name, rev); ok || !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("revision %d: want ErrPolicyViolation, got %v %v", rev, ok, err)
		}
	}
	h2 := newAteapiHarness(t)
	c2 := h2.client(t, nil)
	s2, _ := c2.PutEgressPolicy(ctx, sampleStored("api.github.com"))
	h2.advance(DefaultPolicyCacheTTL + AteapiClockSkewMargin - 1)
	if ok, _ := c2.IsPolicyConverged(ctx, s2.Atespace, s2.Name, s2.Revision); ok {
		t.Fatal("converged inside skew margin")
	}
	h2.advance(1)
	if ok, err := c2.IsPolicyConverged(ctx, s2.Atespace, s2.Name, s2.Revision); !ok || err != nil {
		t.Fatalf("want converged: %v %v", ok, err)
	}
}

// Finding 5: TlsPassthroughRule.ports is required on write.
func TestRev7_5_TLSPassthroughPortsRequired(t *testing.T) {
	for name, ports := range map[string]*Ports{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			h := newAteapiHarness(t)
			c := h.client(t, nil)
			sp := sampleStored("api.github.com")
			sp.Policy = EgressPolicy{Rules: []EgressRule{{TLSPassthrough: &TLSPassthroughRule{Hostnames: []string{"ws.postman-echo.com"}, Ports: ports}}}}
			if _, err := c.PutEgressPolicy(context.Background(), sp); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("want ErrPolicyViolation, got %v", err)
			}
			if h.fake.calls != 0 {
				t.Fatal("RPC sent for invalid policy")
			}
			if _, err := egressPolicyToProto(sp.Policy); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("egressPolicyToProto: want ErrPolicyViolation, got %v", err)
			}
		})
	}
}

// Probe target must be an IP literal so nc exit 1 cannot mean DNS failure.
func TestRev7_ProbeTargetMustBeIPLiteral(t *testing.T) {
	cs, _ := probeCluster(t, nil, nil)
	svc, err := cs.CoreV1().Services("default").Get(context.Background(), "kubernetes", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svc.Spec.ClusterIP = "kubernetes.default.svc"
	if _, err := cs.CoreV1().Services("default").Update(context.Background(), svc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := newTestProbe(t, cs).ProbeDefaultDenyEgress(context.Background()); err == nil {
		t.Fatal("hostname probe target accepted")
	}
}
