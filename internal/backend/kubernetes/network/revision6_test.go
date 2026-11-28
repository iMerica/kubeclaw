package network

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// --- B1: discovery must never accept partial data ---

type discoveryFixture struct {
	clusterIPs   []string
	svcPorts     []int32
	epPorts      []int32
	nodes        map[string][]string
	serviceCIDRs []string // empty: no ServiceCIDR objects
	podSubnet    string
	svcSubnet    string
	noKubeadm    bool
}

func (f discoveryFixture) objects() []runtime.Object {
	var ports []corev1.ServicePort
	for _, p := range f.svcPorts {
		ports = append(ports, corev1.ServicePort{Port: p})
	}
	if len(ports) == 0 {
		ports = []corev1.ServicePort{{Port: 443}}
	}
	var epPorts []discoveryv1.EndpointPort
	for _, p := range f.epPorts {
		epPorts = append(epPorts, discoveryv1.EndpointPort{Port: &p})
	}
	objs := []runtime.Object{
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec: corev1.ServiceSpec{ClusterIP: f.clusterIPs[0], ClusterIPs: f.clusterIPs, Ports: ports}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
			AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"172.18.0.2"}}}, Ports: epPorts},
	}
	for name, cidrs := range f.nodes {
		objs = append(objs, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.NodeSpec{PodCIDRs: cidrs}})
	}
	if len(f.serviceCIDRs) > 0 {
		objs = append(objs, &networkingv1.ServiceCIDR{ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"}, Spec: networkingv1.ServiceCIDRSpec{CIDRs: f.serviceCIDRs}})
	}
	if !f.noKubeadm {
		doc := "networking:\n"
		if f.podSubnet != "" {
			doc += "  podSubnet: " + f.podSubnet + "\n"
		}
		if f.svcSubnet != "" {
			doc += "  serviceSubnet: " + f.svcSubnet + "\n"
		}
		objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubeadm-config"},
			Data: map[string]string{"ClusterConfiguration": doc}})
	}
	return objs
}

func reviewerDualStackFixture() discoveryFixture {
	return discoveryFixture{
		clusterIPs: []string{"10.96.0.1", "fd00::1"},
		nodes:      map[string][]string{"n1": {"10.244.0.0/24"}, "n2": nil},
		svcSubnet:  "10.96.0.0/16,fd00::/108",
	}
}

func validDualStackFixture() discoveryFixture {
	return discoveryFixture{
		clusterIPs: []string{"10.96.0.1", "fd00::1"},
		svcPorts:   []int32{443},
		epPorts:    []int32{6443},
		nodes:      map[string][]string{"n1": {"10.244.0.0/24", "fd10::/64"}, "n2": {"10.244.1.0/24", "fd10:0:0:1::/64"}},
		podSubnet:  "10.244.0.0/16,fd10::/56",
		svcSubnet:  "10.96.0.0/16,fd00::/108",
	}
}

func TestRev6_1_DiscoveryRejectsPartialData(t *testing.T) {
	ctx := context.Background()
	t.Run("reviewer payload", func(t *testing.T) {
		got, err := DiscoverClusterNetwork(ctx, fake.NewSimpleClientset(reviewerDualStackFixture().objects()...))
		if err == nil {
			t.Fatalf("partial dual-stack discovery accepted: %+v", got)
		}
	})
	cases := map[string]func(*discoveryFixture){
		"node without podCIDRs":         func(f *discoveryFixture) { f.nodes["n2"] = nil },
		"no authoritative pod supernet": func(f *discoveryFixture) { f.podSubnet = "" },
		"node podCIDR outside supernet": func(f *discoveryFixture) { f.nodes["n2"] = []string{"10.250.0.0/24", "fd10:0:0:1::/64"} },
		"no IPv6 pod CIDR": func(f *discoveryFixture) {
			f.podSubnet = "10.244.0.0/16"
			f.nodes = map[string][]string{"n1": {"10.244.0.0/24"}}
		},
		"no IPv6 service CIDR": func(f *discoveryFixture) { f.svcSubnet = "10.96.0.0/16" },
		"IPv6 ClusterIP outside service CIDR": func(f *discoveryFixture) {
			f.svcSubnet = "10.96.0.0/16,fd01::/108"
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := validDualStackFixture()
			mut(&f)
			if got, err := DiscoverClusterNetwork(ctx, fake.NewSimpleClientset(f.objects()...)); err == nil {
				t.Fatalf("discovery accepted %s: %+v", name, got)
			}
		})
	}
	t.Run("valid dual stack uses all ClusterIPs and ports", func(t *testing.T) {
		got, err := DiscoverClusterNetwork(ctx, fake.NewSimpleClientset(validDualStackFixture().objects()...))
		if err != nil {
			t.Fatalf("discover: %v", err)
		}
		if !slices.Contains(got.APIServerCIDRs, "fd00::1/128") || !slices.Contains(got.APIServerCIDRs, "10.96.0.1/32") {
			t.Fatalf("APIServerCIDRs missing a ClusterIP: %v", got.APIServerCIDRs)
		}
		if !slices.Equal(got.APIServerPorts, []int32{443, 6443}) {
			t.Fatalf("APIServerPorts = %v", got.APIServerPorts)
		}
	})
	t.Run("explicit ClusterCIDRs cover nodes without podCIDRs", func(t *testing.T) {
		f := validDualStackFixture()
		f.nodes["n2"] = nil
		f.podSubnet = ""
		got, err := DiscoverClusterNetworkWithOptions(ctx, fake.NewSimpleClientset(f.objects()...),
			DiscoveryOptions{ExplicitClusterCIDRs: []string{"10.244.0.0/16", "fd10::/56"}})
		if err != nil {
			t.Fatalf("explicit CIDRs should satisfy discovery: %v", err)
		}
		if !slices.Contains(got.ClusterCIDRs, "fd10::/56") {
			t.Fatalf("explicit CIDR missing: %v", got.ClusterCIDRs)
		}
	})
}

func TestRev6_1_DiscoveryForbiddenSourcesNotSilent(t *testing.T) {
	ctx := context.Background()
	f := validDualStackFixture()
	f.noKubeadm = true
	cs := fake.NewSimpleClientset(f.objects()...)
	forbid := func(resource string) k8stesting.ReactionFunc {
		return func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", errors.New("rbac"))
		}
	}
	cs.PrependReactor("list", "servicecidrs", forbid("servicecidrs"))
	cs.PrependReactor("get", "configmaps", forbid("configmaps"))
	_, err := DiscoverClusterNetwork(ctx, cs)
	if err == nil {
		t.Fatal("Forbidden ServiceCIDRs + kubeadm-config must fail closed")
	}
	if !strings.Contains(err.Error(), "unavailable (Forbidden)") {
		t.Fatalf("error must name the forbidden source: %v", err)
	}
	if !apierrors.IsForbidden(errors.Unwrap(err)) && !strings.Contains(err.Error(), "kubeadm-config unavailable") {
		t.Fatalf("forbidden cause dropped: %v", err)
	}
}

func TestRev6_1_DiscoveryPaginatesNodes(t *testing.T) {
	ctx := context.Background()
	f := validDualStackFixture()
	cs := fake.NewSimpleClientset(f.objects()...)
	calls := 0
	cs.PrependReactor("list", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		opts := a.(k8stesting.ListActionImpl).GetListOptions()
		if opts.Continue == "" {
			return true, &corev1.NodeList{ListMeta: metav1.ListMeta{Continue: "page2"},
				Items: []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/24", "fd10::/64"}}}}}, nil
		}
		// Second page: a node without podCIDRs. Only a paginating client sees it.
		return true, &corev1.NodeList{Items: []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "n-page2"}}}}, nil
	})
	if _, err := DiscoverClusterNetwork(ctx, cs); err == nil || !strings.Contains(err.Error(), "n-page2") {
		t.Fatalf("second node page not inspected: err=%v calls=%d", err, calls)
	}
}

// --- B2: PodCNIProbe verdicts ---

func TestRev6_2_ProbeImageMustBeDigestPinned(t *testing.T) {
	cs := fake.NewSimpleClientset()
	for _, img := range []string{"busybox", "busybox:1.36", "busybox@sha256:abc", "busybox@sha256:" + strings.Repeat("A", 64), "busybox:1.36@sha512:" + strings.Repeat("a", 128)} {
		if _, err := NewPodCNIProbe(cs, "kubeclaw-system", img, 0); err == nil {
			t.Fatalf("image %q accepted", img)
		}
	}
	if _, err := NewPodCNIProbe(cs, "kubeclaw-system", "docker.io/library/busybox:1.36@sha256:"+strings.Repeat("a", 64), 0); err != nil {
		t.Fatalf("digest-pinned image rejected: %v", err)
	}
}

func terminatedPod(phase corev1.PodPhase, reason string, code int32) *corev1.Pod {
	return &corev1.Pod{Status: corev1.PodStatus{Phase: phase, ContainerStatuses: []corev1.ContainerStatus{{
		Name: "probe", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: reason, ExitCode: code}},
	}}}}
}

func TestRev6_2_ClassifyProbePod(t *testing.T) {
	cases := []struct {
		name string
		pod  *corev1.Pod
		want probeOutcome
		done bool
	}{
		{"nc connect failure", terminatedPod(corev1.PodFailed, "Error", 1), probeBlocked, true},
		{"OOMKilled", terminatedPod(corev1.PodFailed, "OOMKilled", 137), probeInconclusive, true},
		{"nc missing exit 127", terminatedPod(corev1.PodFailed, "Error", 127), probeInconclusive, true},
		{"exit 2", terminatedPod(corev1.PodFailed, "Error", 2), probeInconclusive, true},
		{"signal", terminatedPod(corev1.PodFailed, "Error", 143), probeInconclusive, true},
		{"failed without status", &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodFailed}}, probeInconclusive, true},
		{"evicted", &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"}}, probeInconclusive, true},
		{"success", terminatedPod(corev1.PodSucceeded, "Completed", 0), probeReached, true},
		{"success odd reason", terminatedPod(corev1.PodSucceeded, "", 0), probeInconclusive, true},
		{"image pull error", &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "probe", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ErrImagePull"}}}}}}, probeInconclusive, true},
		{"pending", &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending}}, probeInconclusive, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, _, done := classifyProbePod(c.pod)
			if got != c.want || done != c.done {
				t.Fatalf("got (%v,%v), want (%v,%v)", got, done, c.want, c.done)
			}
		})
	}
}

// probeCluster simulates pod termination: the control pod uses ctl, the deny pod uses deny.
func probeCluster(t *testing.T, ctl, deny *corev1.Pod) (*fake.Clientset, *[]*corev1.Pod) {
	t.Helper()
	cs := fake.NewSimpleClientset(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
		Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.1", Ports: []corev1.ServicePort{{Port: 443}}}})
	var created []*corev1.Pod
	cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		created = append(created, a.(k8stesting.CreateAction).GetObject().(*corev1.Pod).DeepCopy())
		return false, nil, nil
	})
	cs.PrependReactor("get", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		name := a.(k8stesting.GetAction).GetName()
		src := deny
		if strings.HasPrefix(name, "kc-cni-ctl-") {
			src = ctl
		}
		p := src.DeepCopy()
		p.Name = name
		return true, p, nil
	})
	return cs, &created
}

func newTestProbe(t *testing.T, cs *fake.Clientset) *PodCNIProbe {
	t.Helper()
	p, err := NewPodCNIProbe(cs, "kubeclaw-system", "busybox@sha256:"+strings.Repeat("a", 64), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p.poll = time.Millisecond
	return p
}

func TestRev6_2_ProbeVerdicts(t *testing.T) {
	ok := terminatedPod(corev1.PodSucceeded, "Completed", 0)
	t.Run("blocked only on Error exit 1", func(t *testing.T) {
		cs, created := probeCluster(t, ok, terminatedPod(corev1.PodFailed, "Error", 1))
		res, err := newTestProbe(t, cs).ProbeDefaultDenyEgress(context.Background())
		if err != nil || !res.ActiveProbeExecuted || !res.DefaultDenyBlockedEgress {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		for _, p := range *created {
			c := p.Spec.Containers[0]
			if c.ImagePullPolicy != corev1.PullIfNotPresent {
				t.Fatalf("imagePullPolicy = %q", c.ImagePullPolicy)
			}
			if c.Resources.Limits.Cpu().IsZero() || c.Resources.Limits.Memory().IsZero() {
				t.Fatalf("missing resource limits: %+v", c.Resources)
			}
		}
	})
	for name, deny := range map[string]*corev1.Pod{
		"OOMKilled":       terminatedPod(corev1.PodFailed, "OOMKilled", 137),
		"exit 127":        terminatedPod(corev1.PodFailed, "Error", 127),
		"evicted":         {Status: corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"}},
		"image pull fail": {Status: corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{Name: "probe", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}}},
	} {
		t.Run("deny "+name+" is inconclusive", func(t *testing.T) {
			cs, _ := probeCluster(t, ok, deny)
			res, err := newTestProbe(t, cs).ProbeDefaultDenyEgress(context.Background())
			if err == nil || res.DefaultDenyBlockedEgress || res.ActiveProbeExecuted {
				t.Fatalf("must fail closed: res=%+v err=%v", res, err)
			}
		})
	}
	t.Run("control pod failure is an error", func(t *testing.T) {
		cs, _ := probeCluster(t, terminatedPod(corev1.PodFailed, "Error", 1), terminatedPod(corev1.PodFailed, "Error", 1))
		res, err := newTestProbe(t, cs).ProbeDefaultDenyEgress(context.Background())
		if err == nil || res.DefaultDenyBlockedEgress {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
	t.Run("cleanup failure is reported", func(t *testing.T) {
		cs, _ := probeCluster(t, ok, terminatedPod(corev1.PodFailed, "Error", 1))
		cs.PrependReactor("delete", "networkpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver down")
		})
		res, err := newTestProbe(t, cs).ProbeDefaultDenyEgress(context.Background())
		if err == nil || res.DefaultDenyBlockedEgress || res.ActiveProbeExecuted {
			t.Fatalf("cleanup error swallowed: res=%+v err=%v", res, err)
		}
	})
}

// --- Non-blocking items ---

func TestRev6_MergePinsURINamespace(t *testing.T) {
	b, _, _ := newTestBackend(t, newFakeClock(time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC), true), nil)
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, b.cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	slots := policySlots(compiled.EgressPolicy)
	if len(slots) == 0 {
		t.Skip("base intent has no mediated credentials")
	}
	refNS, _ := canonicalRefParts(compiled.Ref)
	for _, ns := range []string{"tenant-b", "kube-system", strings.ToUpper(refNS)} {
		t.Run(ns, func(t *testing.T) {
			hs := slices.Clone(slots)
			hs[0].CredentialURI = CredentialProviderURIScheme + ns + "/github-token/token"
			c := &CredentialContribution{Ref: compiled.Ref, Generation: desired.Generation, Headers: hs}
			cp := compiled.Clone()
			if err := mergeCredentialContribution(&cp, c, desired.Generation); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("cross-namespace URI %q: want ErrPolicyViolation, got %v", hs[0].CredentialURI, err)
			}
		})
	}
	t.Run("DEFAULT namespace URI rejected at publish", func(t *testing.T) {
		hs := slices.Clone(slots)
		hs[0].CredentialURI = CredentialProviderURIScheme + "DEFAULT/github-token/token"
		if err := NewContributionRegistry().Publish(CredentialContribution{Ref: compiled.Ref, Generation: 1, Headers: hs}); err == nil {
			t.Fatal("DEFAULT namespace accepted")
		}
	})
}

func TestRev6_PublishGenerationBounds(t *testing.T) {
	reg := NewContributionRegistry()
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "agent"}
	for _, g := range []int64{0, -1, math.MinInt64} {
		if err := reg.Publish(CredentialContribution{Ref: ref, Generation: g}); err == nil {
			t.Fatalf("generation %d accepted", g)
		}
	}
	if err := reg.Publish(CredentialContribution{Ref: ref, Generation: math.MaxInt64}); err != nil {
		t.Fatalf("MaxInt64: %v", err)
	}
	if err := reg.Publish(CredentialContribution{Ref: ref, Generation: math.MaxInt64 - 1}); err == nil {
		t.Fatal("older generation accepted after MaxInt64")
	}
}

func TestRev6_UnsafeOptionsRejectedWithLiveClients(t *testing.T) {
	h := newAteapiHarness(t)
	liveEgress := h.client(t, nil)
	liveCNI, err := NewClientSetNetworkPolicyApplier(fake.NewSimpleClientset())
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"live egress + UnsafeAllowInMemoryClients":      {EgressClient: liveEgress, CNIApplier: NewMemoryNetworkPolicyApplier(), UnsafeAllowInMemoryClients: true},
		"live CNI + UnsafeSkipCredentialContributions":  {EgressClient: NewFakeEgressPolicyClient(), CNIApplier: liveCNI, UnsafeSkipCredentialContributions: true},
		"both live + UnsafeSkipCredentialContributions": {EgressClient: liveEgress, CNIApplier: liveCNI, UnsafeSkipCredentialContributions: true},
		"both live + UnsafeSkipDNSLookupFamilyProbe":    {EgressClient: liveEgress, CNIApplier: liveCNI, UnsafeSkipDNSLookupFamilyProbe: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.CNIProbe = verifiedCNIProbe()
			if _, err := New(cfg); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("want ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("merge never skipped with live clients", func(t *testing.T) {
		b := &Backend{cfg: Config{UnsafeAllowInMemoryClients: true, UnsafeSkipCredentialContributions: true}, liveClients: true}
		compiled, err := CompileEgressPolicy(baseK8sIntent(), Config{UnsafeAllowInMemoryClients: true}, backend.ApplyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(policySlots(compiled.EgressPolicy)) == 0 {
			t.Skip("base intent has no mediated credentials")
		}
		if err := b.mergeContribution(compiled, baseK8sIntent().Generation); err == nil {
			t.Fatal("merge skipped with live clients")
		}
	})
}
