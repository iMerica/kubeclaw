package network

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 2 negative tests for rev-w4-p06 findings 1-6 and minor items.

func protoPtr(p corev1.Protocol) *corev1.Protocol { return &p }
func int32Ptr(v int32) *int32                     { return &v }
func portPtr(v int32) *intstr.IntOrString {
	p := intstr.FromInt32(v)
	return &p
}

func buildTestBundle(t *testing.T, cfg Config) (*CNIManifestBundle, *CompiledPolicy) {
	t.Helper()
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}
	return bundle, compiled
}

func netipMustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return p.Masked()
}

// ruleIndex returns the first egress rule index matching pred.
func ruleIndex(t *testing.T, np *networkingv1.NetworkPolicy, pred func(networkingv1.NetworkPolicyEgressRule) bool) int {
	t.Helper()
	for i, r := range np.Spec.Egress {
		if pred(r) {
			return i
		}
	}
	t.Fatalf("no egress rule matched in %s", np.Name)
	return -1
}

func targetsNS(ns string) func(networkingv1.NetworkPolicyEgressRule) bool {
	return func(r networkingv1.NetworkPolicyEgressRule) bool {
		return len(r.To) > 0 && r.To[0].NamespaceSelector != nil && r.To[0].NamespaceSelector.MatchLabels[namespaceNameLabel] == ns
	}
}

func isIPBlockRule(r networkingv1.NetworkPolicyEgressRule) bool {
	return len(r.To) > 0 && r.To[0].IPBlock != nil
}

// --- Finding 1: EndPort / Protocol bypass ---

func TestRev2_F1_PortRangeAndProtocolBypass(t *testing.T) {
	cfg := Config{}
	bundle, compiled := buildTestBundle(t, cfg)
	wp := bundle.WorkerPoolEgress
	ae := bundle.AtenetEgress
	dnsWP := ruleIndex(t, wp, targetsNS(DefaultDNSNamespace))
	dnsAE := ruleIndex(t, ae, targetsNS(DefaultDNSNamespace))
	pubAE := ruleIndex(t, ae, isIPBlockRule)
	gwAE := ruleIndex(t, ae, targetsNS(DefaultModelGatewayNamespace))
	ateWP := ruleIndex(t, wp, targetsNS(SubstrateNamespace))

	wpCases := []struct {
		name   string
		mutate func(np *networkingv1.NetworkPolicy)
	}{
		{"dns port 53 endPort 65535 to kube-system", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsWP].Ports[0].EndPort = int32Ptr(65535)
		}},
		{"dns port 53 nil protocol", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsWP].Ports[0].Protocol = nil
		}},
		{"dns port 53 SCTP", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsWP].Ports[0].Protocol = protoPtr(corev1.ProtocolSCTP)
		}},
		{"ate-system endpoint endPort range", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[ateWP].Ports[0].EndPort = int32Ptr(65535)
		}},
		{"ate-system endpoint UDP instead of TCP", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[ateWP].Ports[0].Protocol = protoPtr(corev1.ProtocolUDP)
		}},
		{"named port", func(np *networkingv1.NetworkPolicy) {
			p := intstr.FromString("dns")
			np.Spec.Egress[dnsWP].Ports[0].Port = &p
		}},
	}
	for _, tc := range wpCases {
		t.Run("workerpool_"+tc.name, func(t *testing.T) {
			mut := wp.DeepCopy()
			tc.mutate(mut)
			if err := ValidateWorkerPoolNetworkPolicy(mut, cfg); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	aeCases := []struct {
		name   string
		mutate func(np *networkingv1.NetworkPolicy)
	}{
		{"dns port 53 endPort 65535 to kube-system", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsAE].Ports[0].EndPort = int32Ptr(65535)
		}},
		{"public ipBlock TCP 443-65535", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[pubAE].Ports[0].EndPort = int32Ptr(65535)
		}},
		{"public ipBlock UDP/443", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[pubAE].Ports[0].Protocol = protoPtr(corev1.ProtocolUDP)
		}},
		{"public ipBlock nil protocol", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[pubAE].Ports[0].Protocol = nil
		}},
		{"model gateway endPort range", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[gwAE].Ports[0].EndPort = int32Ptr(65535)
		}},
		{"ipBlock mixed with DNS selector peer in one rule", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsAE].To = append(np.Spec.Egress[dnsAE].To, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: np.Spec.Egress[pubAE].To[0].IPBlock.Except},
			})
		}},
	}
	for _, tc := range aeCases {
		t.Run("atenet_"+tc.name, func(t *testing.T) {
			mut := ae.DeepCopy()
			tc.mutate(mut)
			if err := ValidateAtenetEgressNetworkPolicy(mut, cfg); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	// Drift detector rejects EndPort / UDP on public ports even without the validator.
	for _, tc := range []struct {
		name   string
		mutate func(p *networkingv1.NetworkPolicyPort)
	}{
		{"endPort", func(p *networkingv1.NetworkPolicyPort) { p.EndPort = int32Ptr(65535) }},
		{"udp", func(p *networkingv1.NetworkPolicyPort) { p.Protocol = protoPtr(corev1.ProtocolUDP) }},
	} {
		t.Run("public_ports_drift_"+tc.name, func(t *testing.T) {
			mut := ae.DeepCopy()
			tc.mutate(&mut.Spec.Egress[pubAE].Ports[0])
			if err := verifyAtenetEgressPublicPortsMatch(mut, compiled.ExternalTCPPorts); err == nil {
				t.Fatalf("expected public port drift rejection for %s", tc.name)
			}
		})
	}
	if err := verifyAtenetEgressPublicPortsMatch(ae, compiled.ExternalTCPPorts); err != nil {
		t.Fatalf("unmodified atenet-egress policy must pass public port check: %v", err)
	}
}

// --- Finding 2: IPBlock except supernet, ::ffff:0:0/96 coverage, blank APIServerCIDRs ---

func TestRev2_F2_IPBlockExceptAndAPIServerCIDRs(t *testing.T) {
	api := []string{DefaultKubeAPIServerServiceCIDR}
	for _, tc := range []struct {
		name  string
		block *networkingv1.IPBlock
	}{
		{"10/8 except 0/0 supernet", &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"0.0.0.0/0"}}},
		{"metadata /32 except 169.254/16 supernet", &networkingv1.IPBlock{CIDR: "169.254.169.254/32", Except: []string{"169.254.0.0/16"}}},
		{"except equal to cidr", &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.0.0.0/8"}}},
		{"except disjoint from cidr", &networkingv1.IPBlock{CIDR: "8.8.8.0/24", Except: []string{"10.0.0.0/8"}}},
		{"public IPv4-mapped IPv6 ::ffff:8.8.8.0/120", &networkingv1.IPBlock{CIDR: "::ffff:8.8.8.0/120"}},
		{"::/0 excepting only private mapped subsets", &networkingv1.IPBlock{CIDR: "::/0", Except: []string{
			"::/128", "::1/128", "fc00::/7", "fe80::/10",
			"::ffff:0.0.0.0/104", "::ffff:10.0.0.0/104", "::ffff:100.64.0.0/106", "::ffff:127.0.0.0/104",
			"::ffff:169.254.0.0/112", "::ffff:172.16.0.0/108", "::ffff:192.168.0.0/112", "::ffff:10.96.0.1/128",
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateIPBlockNoPrivateOverlap(tc.block, api, nil, "test"); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	mapped := netipMustPrefix(t, "::ffff:0:0/96")
	found := false
	for _, p := range forbiddenIPv6Prefixes {
		if p == mapped {
			found = true
		}
	}
	if !found {
		t.Fatalf("forbiddenIPv6Prefixes must contain full ::ffff:0:0/96, got %v", forbiddenIPv6Prefixes)
	}

	for _, raw := range [][]string{{""}, {"   "}, {"10.96.0.1/32", ""}} {
		if _, _, err := parseAPIServerCIDRs(raw); err == nil {
			t.Fatalf("parseAPIServerCIDRs(%q) must fail closed on blank entries", raw)
		}
		if _, err := New(Config{APIServerCIDRs: raw, CNIProbe: verifiedCNIProbe(), UnsafeAllowInMemoryClients: true}); err == nil {
			t.Fatalf("New must reject blank APIServerCIDRs %q", raw)
		}
		if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: "8.8.8.0/24"}, raw, nil, "test"); err == nil {
			t.Fatalf("ValidateIPBlockNoPrivateOverlap must fail closed on blank APIServerCIDRs %q", raw)
		}
	}
}

// --- Finding 3: match-all selectors, ate-system endpoints, Model Gateway selector/port, drift ---

func TestRev2_F3_SelectorsEndpointsAndGateway(t *testing.T) {
	for _, tc := range []struct {
		name string
		sel  *metav1.LabelSelector
	}{
		{"nil", nil},
		{"empty", &metav1.LabelSelector{}},
		{"DoesNotExist only", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpDoesNotExist}}}},
		{"NotIn only", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"y"}}}}},
		{"In with no values", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpIn}}}},
		{"blank matchLabels", &metav1.LabelSelector{MatchLabels: map[string]string{"": ""}}},
	} {
		t.Run("match_all_"+tc.name, func(t *testing.T) {
			if isSelectorConstraining(tc.sel) {
				t.Fatalf("selector %s must be treated as match-all", tc.name)
			}
		})
	}

	cfg := Config{}
	bundle, _ := buildTestBundle(t, cfg)
	wp := bundle.WorkerPoolEgress
	ae := bundle.AtenetEgress
	ateWP := ruleIndex(t, wp, targetsNS(SubstrateNamespace))
	dnsWP := ruleIndex(t, wp, targetsNS(DefaultDNSNamespace))
	gwAE := ruleIndex(t, ae, targetsNS(DefaultModelGatewayNamespace))

	ateRule := func(labels map[string]string, port int32) networkingv1.NetworkPolicyEgressRule {
		return networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{namespaceNameLabel: SubstrateNamespace}},
				PodSelector:       &metav1.LabelSelector{MatchLabels: labels},
			}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: protoPtr(corev1.ProtocolTCP), Port: portPtr(port)}},
		}
	}
	notIn := []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"y"}}}

	wpCases := []struct {
		name   string
		mutate func(np *networkingv1.NetworkPolicy)
	}{
		{"peer namespaceSelector DoesNotExist only", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[ateWP].To[0].NamespaceSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpDoesNotExist}}}
		}},
		{"peer podSelector NotIn only", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[ateWP].To[0].PodSelector = &metav1.LabelSelector{MatchExpressions: notIn}
		}},
		{"peer namespaceSelector extra NotIn expression", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[ateWP].To[0].NamespaceSelector.MatchExpressions = notIn
		}},
		{"ate-system postgres:5432", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress = append(np.Spec.Egress, ateRule(map[string]string{"app": "postgres"}, 5432))
		}},
		{"ate-system rustfs:9000", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress = append(np.Spec.Egress, ateRule(map[string]string{"app": "rustfs"}, 9000))
		}},
		{"ate-system k8s-credential-provider", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress = append(np.Spec.Egress, ateRule(map[string]string{"app": "k8s-credential-provider"}, 8443))
		}},
		{"ate-api-server on unconfigured port 5432", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress = append(np.Spec.Egress, ateRule(map[string]string{DefaultAteAPIServerPodLabelKey: DefaultAteAPIServerPodLabelVal}, 5432))
		}},
		{"kube-system non-DNS pod on 53", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[dnsWP].To[0].PodSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"component": "kube-apiserver"}}
		}},
		{"policy podSelector NotIn expression", func(np *networkingv1.NetworkPolicy) {
			np.Spec.PodSelector.MatchExpressions = notIn
		}},
		{"policy podSelector missing workload label", func(np *networkingv1.NetworkPolicy) {
			delete(np.Spec.PodSelector.MatchLabels, substrate.LabelWorkloadKey)
		}},
		{"policy podSelector missing sandbox class", func(np *networkingv1.NetworkPolicy) {
			delete(np.Spec.PodSelector.MatchLabels, substrate.LabelSandboxClass)
		}},
	}
	for _, tc := range wpCases {
		t.Run("workerpool_"+tc.name, func(t *testing.T) {
			mut := wp.DeepCopy()
			tc.mutate(mut)
			if err := ValidateWorkerPoolNetworkPolicy(mut, cfg); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	aeCases := []struct {
		name   string
		mutate func(np *networkingv1.NetworkPolicy)
	}{
		{"agentgateway admin port 15000", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[gwAE].Ports = append(np.Spec.Egress[gwAE].Ports, networkingv1.NetworkPolicyPort{Protocol: protoPtr(corev1.ProtocolTCP), Port: portPtr(15000)})
		}},
		{"model gateway any pod (different selector)", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[gwAE].To[0].PodSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "anything"}}
		}},
		{"model gateway podSelector NotIn only", func(np *networkingv1.NetworkPolicy) {
			np.Spec.Egress[gwAE].To[0].PodSelector = &metav1.LabelSelector{MatchExpressions: notIn}
		}},
		{"policy podSelector NotIn only", func(np *networkingv1.NetworkPolicy) {
			np.Spec.PodSelector = metav1.LabelSelector{MatchExpressions: notIn}
		}},
		{"policy podSelector different labels", func(np *networkingv1.NetworkPolicy) {
			np.Spec.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}
		}},
	}
	for _, tc := range aeCases {
		t.Run("atenet_"+tc.name, func(t *testing.T) {
			mut := ae.DeepCopy()
			tc.mutate(mut)
			if err := ValidateAtenetEgressNetworkPolicy(mut, cfg); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	// Default-deny with NotIn-only podSelector is match-all and must be rejected.
	dd := bundle.NonSubstrateDefaultDeny.DeepCopy()
	dd.Spec.PodSelector = metav1.LabelSelector{MatchExpressions: notIn}
	if err := ValidateDefaultDenyNetworkPolicy(dd); err == nil {
		t.Fatal("expected default-deny validator to reject NotIn-only podSelector")
	}

	// Config fail-closed: empty endpoint labels, out-of-range ports, blank labels.
	for _, bad := range []Config{
		{WorkerSubstrateEndpoints: []SubstrateEndpoint{{Name: "x", Port: 8443}}},
		{WorkerSubstrateEndpoints: []SubstrateEndpoint{{Name: "x", PodLabels: map[string]string{"app": "x"}, Port: 0}}},
		{WorkerSubstrateEndpoints: []SubstrateEndpoint{{Name: "x", PodLabels: map[string]string{"app": "x"}, Port: 8443, Protocol: corev1.ProtocolSCTP}}},
		{ModelGatewayPodLabels: map[string]string{"app": ""}},
		{ModelGatewayPort: 70000},
	} {
		bad.CNIProbe = verifiedCNIProbe()
		bad.UnsafeAllowInMemoryClients = true
		if _, err := New(bad); err == nil {
			t.Fatalf("expected New to reject config %+v", bad)
		}
	}
}

func TestRev2_F3_VerifyEnforcementDetectsSelectorDrift(t *testing.T) {
	cases := []struct {
		name   string
		get    func(ref backend.WorkloadRef, b *Backend) (string, string)
		mutate func(np *networkingv1.NetworkPolicy)
	}{
		{
			name: "WorkerPool tenant label retargeted",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return WorkerNamespaceForTenant(DefaultWorkerNamespacePrefix, ref.Namespace), WorkerPoolNetworkPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.PodSelector.MatchLabels[substrate.LabelTenant] = "team-beta"
			},
		},
		{
			name: "WorkerPool workload label retargeted",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return WorkerNamespaceForTenant(DefaultWorkerNamespacePrefix, ref.Namespace), WorkerPoolNetworkPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.PodSelector.MatchLabels[substrate.LabelWorkloadKey] = "other"
			},
		},
		{
			name: "WorkerPool ate-system endpoint rule removed",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return WorkerNamespaceForTenant(DefaultWorkerNamespacePrefix, ref.Namespace), WorkerPoolNetworkPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) { np.Spec.Egress = np.Spec.Egress[:len(np.Spec.Egress)-1] },
		},
		{
			name: "atenet-egress ipBlock except narrowed to a still-valid set",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return SubstrateNamespace, AtenetEgressNetworkPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) {
				for i := range np.Spec.Egress {
					if isIPBlockRule(np.Spec.Egress[i]) {
						np.Spec.Egress[i].To[0].IPBlock.Except = append(np.Spec.Egress[i].To[0].IPBlock.Except, "198.51.100.0/24")
					}
				}
			},
		},
		{
			name: "atenet-egress Model Gateway rule removed",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return SubstrateNamespace, AtenetEgressNetworkPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) {
				var kept []networkingv1.NetworkPolicyEgressRule
				for _, r := range np.Spec.Egress {
					if !targetsNS(DefaultModelGatewayNamespace)(r) {
						kept = append(kept, r)
					}
				}
				np.Spec.Egress = kept
			},
		},
		{
			name: "default-deny workload label retargeted",
			get: func(ref backend.WorkloadRef, b *Backend) (string, string) {
				return ref.Namespace, NonSubstrateDefaultDenyPolicyName(ref)
			},
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.PodSelector.MatchLabels[substrate.LabelWorkloadKey] = "other"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
			b, _, applier := newTestBackend(t, clk, nil)
			ctx := context.Background()
			desired := baseK8sIntent()
			ref := backend.WorkloadRefFromIntent(desired)
			if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
				t.Fatalf("ApplyPolicy: %v", err)
			}
			if _, err := b.VerifyEnforcement(ctx, ref); err != nil {
				t.Fatalf("clean VerifyEnforcement: %v", err)
			}
			ns, name := tc.get(ref, b)
			np, err := applier.Get(ctx, ns, name)
			if err != nil {
				t.Fatalf("Get %s/%s: %v", ns, name, err)
			}
			tc.mutate(np)
			if err := applier.Apply(ctx, np); err != nil {
				t.Fatalf("Apply tampered: %v", err)
			}
			st, err := b.VerifyEnforcement(ctx, ref)
			if err == nil || !errors.Is(err, backend.ErrPolicyViolation) || st.Enforced || st.Converged {
				t.Fatalf("expected fail-closed drift detection, got status=%+v err=%v", st, err)
			}
		})
	}
}

// --- Finding 4: silent drop of mediated credential effects ---

func TestRev2_F4_MediatedCredentialNeverSilentlyDropped(t *testing.T) {
	t.Run("wildcard https + exact tls on same host:port", func(t *testing.T) {
		desired := baseK8sIntent()
		desired.Network.Allow = []intent.NetworkAllowRuleIntent{
			{Host: "*.github.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
			{Host: "api.github.com", Port: 443, Protocol: "tls", PortExplicit: true, ProtocolExplicit: true},
		}
		if _, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected compile error: credential for api.github.com would be dropped on opaque tlsPassthrough rule")
		}
	})
	t.Run("mediated credential with empty hosts", func(t *testing.T) {
		desired := baseK8sIntent()
		desired.Credentials[1].Hosts = nil
		if _, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected compile error for mediated credential with empty hosts")
		}
	})
	t.Run("clean wildcard materialization still binds credential", func(t *testing.T) {
		desired := baseK8sIntent()
		desired.Network.Allow = []intent.NetworkAllowRuleIntent{
			{Host: "*.github.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
		}
		compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("CompileEgressPolicy: %v", err)
		}
		bound := false
		for _, r := range compiled.EgressPolicy.Rules {
			if r.HTTPS != nil && r.HTTPS.Hostnames[0] == "api.github.com" && r.HTTPS.Effects != nil {
				bound = true
			}
		}
		if !bound {
			t.Fatal("expected credential bound to materialized exact api.github.com rule")
		}
	})
}

// --- Finding 5: dns_lookup_family must be exactly V4_ONLY unless dual-stack verified ---

func TestRev2_F5_DNSLookupFamilyExactV4Only(t *testing.T) {
	run := func(t *testing.T, cfgDual, nodeDual bool, family string) error {
		t.Helper()
		clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
		b, _, _ := newTestBackend(t, clk, func(c *Config) {
			c.CNIProbe = nil
			c.DualStackIPv6Verified = cfgDual
			c.ClusterProbe = &fakeClusterProbe{
				subStatus:  bootstrap.SubstrateControlPlaneStatus{AtenetEgressReady: true, AtenetEgressDNSLookupFamily: family},
				nodeStatus: bootstrap.NodeSysctlStatus{NodesChecked: 1, AllProxyARPEnabled: true, DualStackIPv6Verified: nodeDual},
				cniRes:     verifiedCNIProbe().res,
			}
		})
		_, err := b.ApplyPolicy(context.Background(), baseK8sIntent(), backend.ApplyOptions{})
		return err
	}
	for _, fam := range []string{"AUTO", "V6_ONLY", "", "v4_only", "V4_PREFERRED", "ALL"} {
		t.Run("ipv4_only_rejects_"+fam, func(t *testing.T) {
			if err := run(t, false, false, fam); err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected fail-closed for dns_lookup_family %q on IPv4-only cluster, got %v", fam, err)
			}
		})
	}
	t.Run("node dual-stack but not configured rejects ALL", func(t *testing.T) {
		if err := run(t, false, true, "ALL"); err == nil {
			t.Fatal("expected ALL rejected when DualStackIPv6Verified is not configured")
		}
	})
	t.Run("dual-stack rejects AUTO", func(t *testing.T) {
		if err := run(t, true, true, "AUTO"); err == nil {
			t.Fatal("expected AUTO rejected on verified dual-stack cluster")
		}
	})
	t.Run("ipv4_only accepts V4_ONLY", func(t *testing.T) {
		if err := run(t, false, false, DNSLookupFamilyV4Only); err != nil {
			t.Fatalf("V4_ONLY must be accepted: %v", err)
		}
	})
	t.Run("dual-stack accepts ALL", func(t *testing.T) {
		if err := run(t, true, true, DNSLookupFamilyDualStack); err != nil {
			t.Fatalf("ALL must be accepted on verified dual-stack: %v", err)
		}
	})
}

// --- Finding 6: label overflow and post-restart name hash mismatch ---

func TestRev2_F6_LabelLengthAndCanonicalNames(t *testing.T) {
	desired := baseK8sIntent()
	desired.Name = strings.Repeat("n", 100)
	desired.Namespace = strings.Repeat("s", 63)
	compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}
	for _, np := range bundle.AllPolicies() {
		if errs := validation.IsDNS1123Label(np.Name); len(errs) > 0 {
			t.Fatalf("NetworkPolicy name %q invalid: %v", np.Name, errs)
		}
		for k, v := range np.Labels {
			if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
				t.Fatalf("label %s=%q invalid (len %d): %v", k, v, len(v), errs)
			}
		}
	}
	// Distinct long names still produce distinct owner-name labels.
	a := labelValueFor(strings.Repeat("n", 100) + "a")
	b := labelValueFor(strings.Repeat("n", 100) + "b")
	if a == b || len(a) > 63 {
		t.Fatalf("label value collision or overflow: %q vs %q", a, b)
	}

	for _, fn := range []struct {
		name string
		f    func(backend.WorkloadRef) string
	}{
		{"EgressPolicyNameForRef", EgressPolicyNameForRef},
		{"WorkerPoolNetworkPolicyName", WorkerPoolNetworkPolicyName},
		{"AtenetEgressNetworkPolicyName", AtenetEgressNetworkPolicyName},
		{"NonSubstrateDefaultDenyPolicyName", NonSubstrateDefaultDenyPolicyName},
		{"AtespaceNameForRef", AtespaceNameForRef},
	} {
		empty := fn.f(backend.WorkloadRef{Namespace: "", Name: "personal"})
		def := fn.f(backend.WorkloadRef{Namespace: "default", Name: "personal"})
		ws := fn.f(backend.WorkloadRef{Namespace: "  default ", Name: " personal "})
		if empty != def || def != ws {
			t.Fatalf("%s not canonical: %q / %q / %q", fn.name, empty, def, ws)
		}
	}

	// Post-restart DeletePolicy with canonical "default" removes resources applied with "".
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	bk, egressClient, applier := newTestBackend(t, clk, nil)
	ctx := context.Background()
	noNS := baseK8sIntent()
	noNS.Namespace = ""
	// Mediated credentials are rejected for the "default" namespace (W4-P10 rev); exercise naming only.
	noNS.Credentials = nil
	if _, err := bk.ApplyPolicy(ctx, noNS, backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy (empty namespace): %v", err)
	}
	restarted, err := New(Config{EgressClient: egressClient, CNIApplier: applier, CNIProbe: verifiedCNIProbe(), Now: clk.Now, Wait: clk.Wait})
	if err != nil {
		t.Fatalf("New(restarted): %v", err)
	}
	if err := restarted.DeletePolicy(ctx, backend.WorkloadRef{Namespace: "default", Name: noNS.Name}, backend.DeleteOptions{}); err != nil {
		t.Fatalf("post-restart DeletePolicy: %v", err)
	}
	if egressClient.Count() != 0 || applier.Count() != 0 {
		t.Fatalf("post-restart DeletePolicy with \"default\" missed resources applied with \"\": egress=%d cni=%d", egressClient.Count(), applier.Count())
	}
}

// --- Minor: wildcard ModelGatewayServiceHost ---

func TestRev2_Minor_WildcardModelGatewayServiceHostRejected(t *testing.T) {
	cfg := Config{ModelGatewayServiceHost: "*.kubeclaw-model-gateway.svc.cluster.local"}
	if _, err := CompileEgressPolicy(baseK8sIntent(), cfg, backend.ApplyOptions{}); err == nil {
		t.Fatal("expected compile rejection of wildcard ModelGatewayServiceHost")
	}
	cfg.CNIProbe = verifiedCNIProbe()
	cfg.UnsafeAllowInMemoryClients = true
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New rejection of wildcard ModelGatewayServiceHost")
	}
}
