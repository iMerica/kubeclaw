package bootstrap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	certv1beta1 "k8s.io/api/certificates/v1beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// ---- F1: only egress-mitm.ate.dev:mitm:primary-bundle is required ----

func TestW4P10_F1_SystemRootsNotRequired(t *testing.T) {
	if got := RequiredTrustBundles(); !slices.Equal(got, []string{"egress-mitm.ate.dev:mitm:primary-bundle"}) {
		t.Fatalf("RequiredTrustBundles = %v", got)
	}
	p := healthyProbe()
	p.certStatus.TrustBundles = []string{TrustBundleEgressMITM, TrustBundleEgressMITMSigner}
	res, err := NewPreflightChecker(p).Preflight(context.Background())
	if err != nil || !res.Ready {
		t.Fatalf("preflight without system-roots CTB must pass: ready=%v err=%v", res.Ready, err)
	}
}

func TestW4P10_F1_EgressMITMBundleStillFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bundles []string
	}{
		{"none", nil},
		{"system-roots-only", []string{TrustBundleSystemRoots}},
		{"signer-only", []string{TrustBundleEgressMITMSigner}},
		{"bare-domain-prefix", []string{"egress-mitm.ate.dev"}},
		{"other-bundle-same-signer", []string{"egress-mitm.ate.dev:mitm:attacker-bundle"}},
		{"suffix-extended", []string{TrustBundleEgressMITM + "-x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := healthyProbe()
			p.certStatus.TrustBundles = tc.bundles
			res, err := NewPreflightChecker(p).Preflight(context.Background())
			if err == nil || res.Ready {
				t.Fatalf("expected fail closed, ready=%v", res.Ready)
			}
			if !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// ---- F10: prefer certificates.k8s.io/v1, fall back to v1beta1 ----

func certResources(gv string) *metav1.APIResourceList {
	return &metav1.APIResourceList{GroupVersion: gv, APIResources: []metav1.APIResource{{Name: "podcertificaterequests"}, {Name: "clustertrustbundles"}}}
}

func v1Bundle(name, signer string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "certificates.k8s.io/v1", "kind": "ClusterTrustBundle",
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"signerName": signer, "trustBundle": "pem"},
	}}
}

func TestW4P10_F10_PrefersV1ClusterTrustBundle(t *testing.T) {
	cs := k8sfake.NewSimpleClientset(&certv1beta1.ClusterTrustBundle{
		// Present only at v1beta1: must NOT be consulted when v1 is served.
		ObjectMeta: metav1.ObjectMeta{Name: "beta-only"},
	})
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{certResources(CertAPIGroupVersionV1), certResources(CertAPIGroupVersion)}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{ClusterTrustBundleV1GVR: "ClusterTrustBundleList"},
		v1Bundle(TrustBundleEgressMITM, TrustBundleEgressMITMSigner))
	st, err := NewKubeClusterProbe(cs, dyn, KubeProbeOptions{}).CheckCertificateAPIs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.APIGroupVersion != CertAPIGroupVersionV1 {
		t.Fatalf("APIGroupVersion = %q", st.APIGroupVersion)
	}
	if !slices.Contains(st.TrustBundles, TrustBundleEgressMITM) || slices.Contains(st.TrustBundles, "beta-only") {
		t.Fatalf("bundles = %v", st.TrustBundles)
	}
	if !strings.Contains(evaluateCertificateAPIs(st).Message, "certificates.k8s.io/v1 ") {
		t.Fatalf("message should name v1: %s", evaluateCertificateAPIs(st).Message)
	}
}

func TestW4P10_F10_FallsBackToV1beta1(t *testing.T) {
	cs := k8sfake.NewSimpleClientset(&certv1beta1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: TrustBundleEgressMITM},
		Spec:       certv1beta1.ClusterTrustBundleSpec{SignerName: TrustBundleEgressMITMSigner},
	})
	// v1 serves only CSRs (older cluster): v1 is not usable.
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{
		{GroupVersion: CertAPIGroupVersionV1, APIResources: []metav1.APIResource{{Name: "certificatesigningrequests"}}},
		certResources(CertAPIGroupVersion),
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{ClusterTrustBundleV1GVR: "ClusterTrustBundleList"})
	for name, d := range map[string]*dynamicfake.FakeDynamicClient{"with-dynamic": dyn, "nil-dynamic": nil} {
		t.Run(name, func(t *testing.T) {
			p := NewKubeClusterProbe(cs, nil, KubeProbeOptions{})
			if d != nil {
				p = NewKubeClusterProbe(cs, d, KubeProbeOptions{})
			}
			st, err := p.CheckCertificateAPIs(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if st.APIGroupVersion != CertAPIGroupVersion || !slices.Contains(st.TrustBundles, TrustBundleEgressMITM) {
				t.Fatalf("st = %+v", st)
			}
		})
	}
}

func TestW4P10_F10_NeitherVersionFailsClosed(t *testing.T) {
	cs := k8sfake.NewSimpleClientset()
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = nil
	st, err := NewKubeClusterProbe(cs, nil, KubeProbeOptions{}).CheckCertificateAPIs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if evaluateCertificateAPIs(st).Passed {
		t.Fatal("cluster without certificate APIs must fail")
	}
}

// ---- F2: CNI name detection ----

type namedCNIProbe struct{ res CNIProbeResult }

func (n namedCNIProbe) ProbeDefaultDenyEgress(context.Context) (CNIProbeResult, error) {
	return n.res, nil
}

func TestW4P10_F2_DetectsKindnet(t *testing.T) {
	for _, tc := range []struct {
		ds, want string
	}{
		{"kindnet", "kindnet"}, {"cilium", "cilium"}, {"calico-node", "calico"}, {"anetd", "gke-dataplane-v2"}, {"coredns-not-cni", "unknown"},
	} {
		t.Run(tc.ds, func(t *testing.T) {
			cs := k8sfake.NewSimpleClientset(&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: tc.ds, Namespace: "kube-system"}})
			p := NewKubeClusterProbe(cs, nil, KubeProbeOptions{CNIProbe: namedCNIProbe{CNIProbeResult{ActiveProbeExecuted: true, DefaultDenyBlockedEgress: true, CNIName: "unknown"}}})
			res, err := p.CheckCNIEnforcement(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.CNIName != tc.want {
				t.Fatalf("CNIName = %q want %q", res.CNIName, tc.want)
			}
		})
	}
}

// Negative: naming a CNI never turns a failed enforcement probe into a pass.
func TestW4P10_F2_NameNeverImpliesEnforcement(t *testing.T) {
	cs := k8sfake.NewSimpleClientset(&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "cilium", Namespace: "kube-system"}})
	p := NewKubeClusterProbe(cs, nil, KubeProbeOptions{CNIProbe: namedCNIProbe{CNIProbeResult{ActiveProbeExecuted: true, DefaultDenyBlockedEgress: false}}})
	res, _ := p.CheckCNIEnforcement(context.Background())
	if res.CNIName != "cilium" || evaluateCNIEnforcement(res).Passed {
		t.Fatalf("res=%+v passed=%v", res, evaluateCNIEnforcement(res).Passed)
	}
}

// ---- E1/E2: ReconcileEnvironment ----

// upstreamEgressEnvoy mirrors the relevant lines of upstream v1.0.1
// manifests/ate-install/atenet-egress.yaml (several dns_cache_config blocks).
const upstreamEgressEnvoy = `node:
  id: atenet-egress
static_resources:
  listeners:
    - http_filters:
        - typed_config:
            dns_cache_config:
              name: egress_dns_cache
              # V4_ONLY resolves nothing on an IPv6-only cluster.
              dns_lookup_family: ALL
  clusters:
    - cluster_type:
        typed_config:
          dns_cache_config:
            name: egress_dns_cache
            dns_lookup_family: ALL # inline comment kept
    - dns_cache_config:
        dns_lookup_family: "ALL"
`

type statefulInspector struct {
	mu      sync.Mutex
	enabled map[string]bool
}

func (s *statefulInspector) InspectNodes(_ context.Context, nodes []corev1.Node) (NodeSysctlStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := NodeSysctlStatus{NodesChecked: len(nodes), AllProxyARPEnabled: true}
	for _, n := range nodes {
		if !s.enabled[n.Name] {
			st.AllProxyARPEnabled = false
			st.FailingNodes = append(st.FailingNodes, n.Name)
		}
	}
	return st, nil
}

type recordingSetter struct {
	insp  *statefulInspector
	calls []string
	noop  bool
	err   error
}

func (r *recordingSetter) SetSysctl(_ context.Context, node, key, value string, bestEffort bool) error {
	r.calls = append(r.calls, node+" "+key+"="+value)
	if r.err != nil {
		return r.err
	}
	if key == RequiredProxyARPSysctl && !r.noop {
		r.insp.mu.Lock()
		r.insp.enabled[node] = true
		r.insp.mu.Unlock()
	}
	return nil
}

func ipv4Node(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/24", PodCIDRs: []string{"10.244.0.0/24"}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "172.18.0.2"}}},
	}
}

func envCluster(nodes ...*corev1.Node) *k8sfake.Clientset {
	objs := []runtime.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace},
			Data: map[string]string{"envoy.yaml": upstreamEgressEnvoy, "sds-servicedns-cert.yaml": "resources: []\n"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace}},
	}
	for _, n := range nodes {
		objs = append(objs, n)
	}
	return k8sfake.NewSimpleClientset(objs...)
}

func TestW4P10_E1E2_DryRunShowsChangesAndMutatesNothing(t *testing.T) {
	cs := envCluster(ipv4Node("substrate-control-plane"))
	insp := &statefulInspector{enabled: map[string]bool{}}
	setter := &recordingSetter{insp: insp}
	plan, err := ReconcileEnvironment(context.Background(), cs, EnvironmentOptions{
		DryRun: true, NodeInspector: insp, SysctlSetter: setter, AllowPrivilegedInstall: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.IPv4Only || plan.TargetFamily != DNSLookupFamilyV4Only {
		t.Fatalf("plan = %+v", plan)
	}
	var cmChanges, depChanges, sysChanges int
	for _, c := range plan.Changes {
		switch c.Kind {
		case EnvChangeConfigMap:
			cmChanges++
			if c.From != "ALL" || c.To != "V4_ONLY" {
				t.Fatalf("change = %s", c)
			}
		case EnvChangeDeployment:
			depChanges++
		case EnvChangeNodeSysctl:
			sysChanges++
			if c.Target != "substrate-control-plane" || c.Field != RequiredProxyARPSysctl {
				t.Fatalf("change = %s", c)
			}
		}
	}
	if cmChanges != 3 || depChanges != 1 || sysChanges != 1 {
		t.Fatalf("changes cm=%d dep=%d sys=%d: %v", cmChanges, depChanges, sysChanges, plan.Changes)
	}
	cm, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(context.Background(), "atenet-egress", metav1.GetOptions{})
	if cm.Data["envoy.yaml"] != upstreamEgressEnvoy {
		t.Fatal("dry run mutated the ConfigMap")
	}
	if len(setter.calls) != 0 {
		t.Fatalf("dry run called sysctl setter: %v", setter.calls)
	}
}

func TestW4P10_E1E2_ApplyIsIdempotentAndPreflightPasses(t *testing.T) {
	cs := envCluster(ipv4Node("n1"), ipv4Node("n2"))
	insp := &statefulInspector{enabled: map[string]bool{"n2": true}}
	setter := &recordingSetter{insp: insp}
	opts := EnvironmentOptions{NodeInspector: insp, SysctlSetter: setter, AllowPrivilegedInstall: true}
	if _, err := ReconcileEnvironment(context.Background(), cs, opts); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(setter.calls, []string{"n1 " + RequiredProxyARPSysctl + "=1", "n1 " + ProxyNDPSysctl + "=1"}) {
		t.Fatalf("setter calls = %v", setter.calls)
	}
	cm, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(context.Background(), "atenet-egress", metav1.GetOptions{})
	env := cm.Data["envoy.yaml"]
	if strings.Contains(env, "ALL") || strings.Count(env, "dns_lookup_family: V4_ONLY") != 3 {
		t.Fatalf("rewrite incomplete:\n%s", env)
	}
	if !strings.Contains(env, "dns_lookup_family: V4_ONLY # inline comment kept") || !strings.Contains(env, "# V4_ONLY resolves nothing") {
		t.Fatalf("comments not preserved:\n%s", env)
	}
	if cm.Data["sds-servicedns-cert.yaml"] != "resources: []\n" {
		t.Fatal("unrelated key modified")
	}
	dep, _ := cs.AppsV1().Deployments(SubstrateNamespace).Get(context.Background(), "atenet-egress", metav1.GetOptions{})
	if dep.Spec.Template.Annotations[AnnotationEgressDNSFamily] != DNSLookupFamilyV4Only {
		t.Fatal("atenet-egress not rolled")
	}
	if fam := extractDNSLookupFamily(cm.Data); fam != DNSLookupFamilyV4Only {
		t.Fatalf("preflight would read %q", fam)
	}

	// Second run: converged, zero changes, no further writes.
	setter.calls = nil
	plan, err := ReconcileEnvironment(context.Background(), cs, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 0 || len(setter.calls) != 0 {
		t.Fatalf("not idempotent: changes=%v calls=%v", plan.Changes, setter.calls)
	}
}

func TestW4P10_E1_NoRewriteUnlessIPv4Only(t *testing.T) {
	v6 := ipv4Node("v6")
	v6.Status.Addresses = append(v6.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "fc00::2"})
	dualPod := ipv4Node("dualpod")
	dualPod.Spec.PodCIDRs = []string{"10.244.0.0/24", "fd00:10:244::/64"}
	noAddr := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "noaddr"}}
	for name, tc := range map[string]struct {
		node *corev1.Node
		dual bool
	}{
		"ipv6-node-address": {v6, false},
		"ipv6-pod-cidr":     {dualPod, false},
		"no-addresses":      {noAddr, false},
		"dual-stack-flag":   {ipv4Node("n"), true},
	} {
		t.Run(name, func(t *testing.T) {
			cs := envCluster(tc.node)
			insp := &statefulInspector{enabled: map[string]bool{tc.node.Name: true}}
			plan, err := ReconcileEnvironment(context.Background(), cs, EnvironmentOptions{NodeInspector: insp, DualStackIPv6Verified: tc.dual})
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Changes) != 0 {
				t.Fatalf("unexpected changes %v", plan.Changes)
			}
			cm, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(context.Background(), "atenet-egress", metav1.GetOptions{})
			if cm.Data["envoy.yaml"] != upstreamEgressEnvoy {
				t.Fatal("ConfigMap rewritten")
			}
		})
	}
}

func TestW4P10_E1_MissingEgressFailsClosed(t *testing.T) {
	cs := k8sfake.NewSimpleClientset(ipv4Node("n"))
	_, err := ReconcileEnvironment(context.Background(), cs, EnvironmentOptions{NodeInspector: &statefulInspector{enabled: map[string]bool{"n": true}}})
	if err == nil {
		t.Fatal("expected error when atenet-egress ConfigMap is missing")
	}
}

// Negative: one stray ALL after a V4_ONLY line must still fail preflight.
func TestW4P10_E1_PreflightRejectsAnyNonV4Occurrence(t *testing.T) {
	fam := extractDNSLookupFamily(map[string]string{"a.yaml": "dns_lookup_family: V4_ONLY\n", "envoy.yaml": "x:\n  dns_lookup_family: V4_ONLY\n  dns_lookup_family: ALL\n"})
	if fam != DNSLookupFamilyDualStack {
		t.Fatalf("fam = %q", fam)
	}
	for _, bad := range []string{"ALL", "AUTO", "V6_ONLY", "V4_PREFERRED"} {
		p := healthyProbe()
		p.subStatus.AtenetEgressDNSLookupFamily = bad
		if _, err := NewPreflightChecker(p).Preflight(context.Background()); err == nil {
			t.Fatalf("%s on IPv4-only cluster must fail closed", bad)
		}
	}
}

func TestW4P10_E2_FailClosedPaths(t *testing.T) {
	t.Run("no-consent", func(t *testing.T) {
		insp := &statefulInspector{enabled: map[string]bool{}}
		setter := &recordingSetter{insp: insp}
		_, err := ReconcileEnvironment(context.Background(), envCluster(ipv4Node("n")), EnvironmentOptions{NodeInspector: insp, SysctlSetter: setter})
		if !errors.Is(err, backend.ErrPolicyViolation) || len(setter.calls) != 0 {
			t.Fatalf("err=%v calls=%v", err, setter.calls)
		}
	})
	t.Run("no-setter", func(t *testing.T) {
		insp := &statefulInspector{enabled: map[string]bool{}}
		if _, err := ReconcileEnvironment(context.Background(), envCluster(ipv4Node("n")), EnvironmentOptions{NodeInspector: insp, AllowPrivilegedInstall: true}); err == nil {
			t.Fatal("expected error without setter")
		}
	})
	t.Run("no-inspector", func(t *testing.T) {
		if _, err := ReconcileEnvironment(context.Background(), envCluster(ipv4Node("n")), EnvironmentOptions{AllowPrivilegedInstall: true}); err == nil {
			t.Fatal("expected error without inspector")
		}
	})
	t.Run("write-did-not-take", func(t *testing.T) {
		insp := &statefulInspector{enabled: map[string]bool{}}
		setter := &recordingSetter{insp: insp, noop: true}
		if _, err := ReconcileEnvironment(context.Background(), envCluster(ipv4Node("n")), EnvironmentOptions{NodeInspector: insp, SysctlSetter: setter, AllowPrivilegedInstall: true}); err == nil {
			t.Fatal("expected verification failure")
		}
	})
	t.Run("setter-error", func(t *testing.T) {
		insp := &statefulInspector{enabled: map[string]bool{}}
		setter := &recordingSetter{insp: insp, err: errors.New("boom")}
		if _, err := ReconcileEnvironment(context.Background(), envCluster(ipv4Node("n")), EnvironmentOptions{NodeInspector: insp, SysctlSetter: setter, AllowPrivilegedInstall: true}); err == nil {
			t.Fatal("expected setter error")
		}
	})
}

func TestW4P10_E2_KindDockerSysctlSetter(t *testing.T) {
	var got [][]string
	k := KindDockerSysctlSetter{ClusterName: "substrate", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "inspect" {
			return []byte("substrate\n"), nil
		}
		got = append(got, append([]string{name}, args...))
		return nil, nil
	}}
	if err := k.SetSysctl(context.Background(), "substrate-control-plane", RequiredProxyARPSysctl, "1", false); err != nil {
		t.Fatal(err)
	}
	if err := k.SetSysctl(context.Background(), "substrate-control-plane", ProxyNDPSysctl, "1", true); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"docker", "exec", "substrate-control-plane", "sysctl", "-w", "net.ipv4.conf.all.proxy_arp=1"},
		{"docker", "exec", "substrate-control-plane", "sysctl", "-e", "-w", "net.ipv6.conf.all.proxy_ndp=1"},
	}
	if len(got) != 2 || !slices.Equal(got[0], want[0]) || !slices.Equal(got[1], want[1]) {
		t.Fatalf("got %v", got)
	}
	// Negative: injection-shaped node names and other sysctls are refused before exec.
	got = nil
	for _, bad := range []struct{ node, key, val string }{
		{"n; rm -rf /", RequiredProxyARPSysctl, "1"},
		{"-it", RequiredProxyARPSysctl, "1"},
		{"n", "kernel.core_pattern", "1"},
		{"n", RequiredProxyARPSysctl, "0"},
	} {
		if err := k.SetSysctl(context.Background(), bad.node, bad.key, bad.val, false); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if len(got) != 0 {
		t.Fatalf("exec ran for refused input: %v", got)
	}
}
