package network

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/backend"
)

func kindLikeObjects() []runtime.Object {
	return []runtime.Object{
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.1", ClusterIPs: []string{"10.96.0.1"}, Ports: []corev1.ServicePort{{Port: 443}}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
			AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"172.18.0.2"}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/24"}}},
		&networkingv1.ServiceCIDR{ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"}, Spec: networkingv1.ServiceCIDRSpec{CIDRs: []string{"10.96.0.0/16"}}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubeadm-config"},
			Data: map[string]string{"ClusterConfiguration": "networking:\n  podSubnet: 10.244.0.0/16\n  serviceSubnet: 10.96.0.0/16\n"}},
	}
}

func TestRev5_DiscoveryKindLike(t *testing.T) {
	got, err := DiscoverClusterNetwork(context.Background(), fake.NewSimpleClientset(kindLikeObjects()...))
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if !slices.Equal(got.APIServerCIDRs, []string{"10.96.0.1/32", "172.18.0.2/32"}) {
		t.Fatalf("APIServerCIDRs = %v", got.APIServerCIDRs)
	}
	if !slices.Equal(got.ClusterCIDRs, []string{"10.244.0.0/16", "10.244.0.0/24", "10.96.0.0/16"}) {
		t.Fatalf("ClusterCIDRs = %v", got.ClusterCIDRs)
	}
}

// TestRev5_DiscoveryFailsClosed: each missing source yields an error, never a partial result.
func TestRev5_DiscoveryFailsClosed(t *testing.T) {
	drop := func(kind string) []runtime.Object {
		var out []runtime.Object
		for _, o := range kindLikeObjects() {
			switch o.(type) {
			case *corev1.Service:
				if kind == "svc" {
					continue
				}
			case *discoveryv1.EndpointSlice:
				if kind == "eps" {
					continue
				}
			case *corev1.Node:
				if kind == "pods" {
					continue
				}
			case *networkingv1.ServiceCIDR:
				if kind == "svccidr" {
					continue
				}
			case *corev1.ConfigMap:
				if kind == "pods" || kind == "svccidr" {
					continue
				}
			}
			out = append(out, o)
		}
		return out
	}
	for _, k := range []string{"svc", "eps", "pods", "svccidr"} {
		t.Run(k, func(t *testing.T) {
			if _, err := DiscoverClusterNetwork(context.Background(), fake.NewSimpleClientset(drop(k)...)); err == nil {
				t.Fatalf("discovery without %s must fail closed", k)
			}
		})
	}
	t.Run("clusterIP outside service CIDR", func(t *testing.T) {
		objs := kindLikeObjects()
		objs[3] = &networkingv1.ServiceCIDR{ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"}, Spec: networkingv1.ServiceCIDRSpec{CIDRs: []string{"10.200.0.0/16"}}}
		objs[4] = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "other"}}
		if _, err := DiscoverClusterNetwork(context.Background(), fake.NewSimpleClientset(objs...)); err == nil {
			t.Fatal("inconsistent discovery must fail closed")
		}
	})
	t.Run("nil clientset", func(t *testing.T) {
		var cs *fake.Clientset
		if _, err := DiscoverClusterNetwork(context.Background(), cs); err == nil {
			t.Fatal("typed-nil clientset must fail")
		}
	})
}

func TestRev5_NewLiveConfig(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset(kindLikeObjects()...)
	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	reg := NewContributionRegistry()
	base := LiveOptions{Clientset: cs, Dynamic: dyn, EgressClient: NewFakeEgressPolicyClient(), CredentialContributions: reg, ProbeNamespace: "kubeclaw-system", ProbeImage: "busybox@sha256:0000000000000000000000000000000000000000000000000000000000000000"}

	cfg, err := NewLiveConfig(ctx, base)
	if err != nil {
		t.Fatalf("NewLiveConfig: %v", err)
	}
	if _, ok := cfg.CNIApplier.(*ClientSetNetworkPolicyApplier); !ok || cfg.ClusterProbe == nil || cfg.CNIProbe == nil {
		t.Fatalf("live clients not wired: %+v", cfg)
	}
	if !slices.Contains(cfg.APIServerCIDRs, "172.18.0.2/32") || !slices.Contains(cfg.ClusterCIDRs, "10.244.0.0/16") {
		t.Fatalf("discovered CIDRs not applied: %v %v", cfg.APIServerCIDRs, cfg.ClusterCIDRs)
	}
	if _, err := New(cfg); err != nil {
		t.Fatalf("New(live cfg): %v", err)
	}

	var nilEgress *FakeEgressPolicyClient
	var nilCS *fake.Clientset
	bad := map[string]func(*LiveOptions){
		"nil clientset":       func(o *LiveOptions) { o.Clientset = nil },
		"typed-nil clientset": func(o *LiveOptions) { o.Clientset = nilCS },
		"nil dynamic":         func(o *LiveOptions) { o.Dynamic = nil },
		"typed-nil egress":    func(o *LiveOptions) { o.EgressClient = nilEgress },
		"nil registry":        func(o *LiveOptions) { o.CredentialContributions = nil },
		"no probe image":      func(o *LiveOptions) { o.ProbeImage = "" },
		"unsafe base":         func(o *LiveOptions) { o.Base.UnsafeSkipCredentialContributions = true },
		"incomplete discovery": func(o *LiveOptions) {
			o.Clientset = fake.NewSimpleClientset(kindLikeObjects()[:2]...)
		},
	}
	for name, mut := range bad {
		t.Run(name, func(t *testing.T) {
			o := base
			mut(&o)
			if _, err := NewLiveConfig(ctx, o); err == nil {
				t.Fatalf("%s must fail closed", name)
			}
		})
	}
}

// TestRev5_NewRejectsTypedNilClients: typed-nil clients no longer pass the "live" check.
func TestRev5_NewRejectsTypedNilClients(t *testing.T) {
	var nilEgress *FakeEgressPolicyClient
	var nilApplier *ClientSetNetworkPolicyApplier
	var nilProbe *PodCNIProbe
	cases := map[string]Config{
		"typed-nil EgressClient": {EgressClient: nilEgress, CNIApplier: NewMemoryNetworkPolicyApplier()},
		"typed-nil CNIApplier":   {EgressClient: NewFakeEgressPolicyClient(), CNIApplier: nilApplier},
		"typed-nil CNIProbe":     {EgressClient: NewFakeEgressPolicyClient(), CNIApplier: NewMemoryNetworkPolicyApplier(), CNIProbe: nilProbe},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg); !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("expected ErrBackendUnavailable, got %v", err)
			}
		})
	}
}

// TestRev5_DefaultNamespaceCredentialURIRejected: mediated credentials in an empty or
// "default" namespace no longer emit ate-secret://k8s.io/default/default/... URIs.
func TestRev5_DefaultNamespaceCredentialURIRejected(t *testing.T) {
	for _, ns := range []string{"", "default", " Default "} {
		d := baseK8sIntent()
		d.Namespace = ns
		if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("namespace %q: expected policy violation, got %v", ns, err)
		}
	}
	d := baseK8sIntent()
	compiled, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range policySlots(compiled.EgressPolicy) {
		if ns, _ := credentialURINamespace(s.CredentialURI); ns != d.Namespace {
			t.Fatalf("URI %q not pinned to workload namespace %q", s.CredentialURI, d.Namespace)
		}
	}
}

// TestRev5_MissingRegistryFailsClosed: a live backend without a registry refuses
// mediated credentials instead of writing intent-derived URIs.
func TestRev5_MissingRegistryFailsClosed(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), true)
	b, egress, _ := newTestBackend(t, clk, func(c *Config) { c.UnsafeSkipCredentialContributions = false })
	if _, err := b.ApplyPolicy(context.Background(), baseK8sIntent(), backend.ApplyOptions{}); err == nil {
		t.Fatal("expected fail closed without CredentialContributions")
	}
	if egress.Count() != 0 {
		t.Fatal("EgressPolicy written without registry")
	}
}

// TestRev5_LiveKindDiscovery runs read-only discovery against the kind-substrate cluster.
func TestRev5_LiveKindDiscovery(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 to run against kube context kind-substrate")
	}
	rc, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: "kind-substrate"},
	).ClientConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverClusterNetwork(context.Background(), cs)
	if err != nil {
		t.Fatalf("live discovery: %v", err)
	}
	t.Logf("live discovery: %+v", got)
	if len(got.APIServerCIDRs) < 2 || len(got.ClusterCIDRs) == 0 {
		t.Fatalf("incomplete live discovery: %+v", got)
	}
	if _, _, err := parseAPIServerCIDRs(got.APIServerCIDRs); err != nil {
		t.Fatalf("discovered APIServerCIDRs rejected: %v", err)
	}
	if _, _, err := parseClusterCIDRs(got.ClusterCIDRs); err != nil {
		t.Fatalf("discovered ClusterCIDRs rejected: %v", err)
	}
}
