package network

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// forbiddenIPv4Prefixes and forbiddenIPv6Prefixes are derived from the canonical
// PrivateIPv4CIDRs / PrivateIPv6CIDRs lists so validation and emitted except
// lists can never drift apart. The IPv6 list covers the FULL IPv4-mapped block
// ::ffff:0:0/96 (not only mapped private subsets).
var (
	forbiddenIPv4Prefixes = mustParsePrefixes(PrivateIPv4CIDRs)
	forbiddenIPv6Prefixes = mustParsePrefixes(PrivateIPv6CIDRs)
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s).Masked())
	}
	return out
}

// namespaceNameLabel is the immutable namespace name label set by Kubernetes.
const namespaceNameLabel = "kubernetes.io/metadata.name"

// DNSLookupFamily returns V4_ONLY on IPv4-only clusters (default, preventing
// Envoy 503 UF on dual-stack domains, ADR-008 / W0-P11) and ALL only when
// dualStackIPv6Verified is true.
func DNSLookupFamily(dualStackIPv6Verified bool) string {
	if dualStackIPv6Verified {
		return DNSLookupFamilyDualStack
	}
	return DNSLookupFamilyV4Only
}

// RenderAtenetEgressDNSConfig renders the atenet-egress egress_dns_cache ConfigMap
// YAML using bootstrap.RenderAtenetEgressConfigMap (V4_ONLY by default).
func RenderAtenetEgressDNSConfig(namespace string, dualStackIPv6Verified bool) string {
	return bootstrap.RenderAtenetEgressConfigMap(namespace, dualStackIPv6Verified)
}

// WorkerPoolNetworkPolicyName returns the deterministic C-06(a) NetworkPolicy name.
func WorkerPoolNetworkPolicyName(ref backend.WorkloadRef) string {
	return refScopedName("kc-wp-egress-", ref)
}

// AtenetEgressNetworkPolicyName returns the deterministic C-06(b) NetworkPolicy name.
func AtenetEgressNetworkPolicyName(ref backend.WorkloadRef) string {
	return refScopedName("kc-atenet-egress-", ref)
}

// NonSubstrateDefaultDenyPolicyName returns the deterministic C-06(c) NetworkPolicy name.
func NonSubstrateDefaultDenyPolicyName(ref backend.WorkloadRef) string {
	return refScopedName("kc-default-deny-", ref)
}

// BuildCNIBundle builds and statically validates all mandatory C-06 Kubernetes
// networking.k8s.io/v1 NetworkPolicy manifests for compiled:
//   - (a) WorkerPool pods egress lockdown (NT-02),
//   - (b) atenet-egress egress lockdown defeating DNS-rebinding SSRF (NT-04),
//   - (c) default-deny Ingress+Egress for non-Substrate pods.
func BuildCNIBundle(
	desired *intent.OpenClawIntent,
	compiled *CompiledPolicy,
	cfg Config,
	opts backend.ApplyOptions,
) (*CNIManifestBundle, error) {
	if compiled == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"compiled policy must not be nil",
			"compile EgressPolicy before building CNI NetworkPolicies",
			intent.ErrValidation,
		)
	}

	if err := validateCNIConfig(cfg); err != nil {
		return nil, err
	}
	subNS := resolveSubstrateNamespace(cfg)
	baseLabels := buildNetworkLabels(compiled, opts.OwnershipLabels)
	annotations := map[string]string{
		ownership.AnnotationGeneration: strconv.FormatInt(compiled.Ref.Generation, 10),
		AnnotationPolicyDigest:         compiled.Digest,
		AnnotationDNSLookupFamily:      compiled.DNSLookupFamily,
	}

	wpNP, err := BuildWorkerPoolEgressNetworkPolicy(compiled, cfg, baseLabels, annotations)
	if err != nil {
		return nil, err
	}
	egressNP, err := BuildAtenetEgressNetworkPolicy(compiled, cfg, baseLabels, annotations)
	if err != nil {
		return nil, err
	}
	defaultDenyNP, err := BuildNonSubstrateDefaultDenyNetworkPolicy(desired, compiled, baseLabels, annotations)
	if err != nil {
		return nil, err
	}

	bundle := &CNIManifestBundle{
		WorkerPoolEgress:          wpNP,
		AtenetEgress:              egressNP,
		NonSubstrateDefaultDeny:   defaultDenyNP,
		AtenetEgressDNSConfigYAML: RenderAtenetEgressDNSConfig(subNS, cfg.DualStackIPv6Verified),
	}

	if err := ValidateCNIBundle(bundle, cfg); err != nil {
		return nil, err
	}
	return bundle, nil
}

// BuildWorkerPoolEgressNetworkPolicy constructs the C-06(a) / NT-02 WorkerPool
// egress lockdown NetworkPolicy restricting per-tenant ateworker-gvisor pods
// strictly to kube-system DNS (:53) and minimal ate-system endpoints/ports.
func BuildWorkerPoolEgressNetworkPolicy(
	compiled *CompiledPolicy,
	cfg Config,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	endpoints := resolveWorkerSubstrateEndpoints(cfg)

	udp := corev1.ProtocolUDP
	tcp := corev1.ProtocolTCP
	dnsPort := intstr.FromInt32(DefaultDNSPort)

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": dnsNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(dnsLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
	}

	for _, ep := range endpoints {
		proto := ep.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		p := intstr.FromInt32(ep.Port)
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": subNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(ep.PodLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &proto, Port: &p},
			},
		})
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        WorkerPoolNetworkPolicyName(compiled.Ref),
			Namespace:   compiled.WorkerNamespace,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					ownership.LabelManagedBy:           ownership.ManagedByValue,
					substrate.LabelWorkerPoolIsolation: substrate.WorkerPoolIsolationValue,
					substrate.LabelTenant:              compiled.TenantID,
					substrate.LabelWorkloadKey:         compiled.WorkloadLabel,
					substrate.LabelSandboxClass:        substrate.GVisorSandboxClass,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: egressRules,
		},
	}

	if err := ValidateWorkerPoolNetworkPolicy(np, cfg); err != nil {
		return nil, err
	}
	return np, nil
}

// BuildAtenetEgressNetworkPolicy constructs the C-06(b) / NT-04 atenet-egress
// egress NetworkPolicy denying all private/RFC1918/link-local/CGNAT/loopback/
// IPv6-ULA/IPv4-mapped-IPv6 CIDRs and K8s apiserver IP(s), while permitting only
// DNS, explicit podSelector for Model Gateway, and public internet on explicit
// ports declared in compiled.ExternalTCPPorts.
func BuildAtenetEgressNetworkPolicy(
	compiled *CompiledPolicy,
	cfg Config,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	gwNS, gwLabels, gwPort := resolveModelGatewaySelector(cfg)
	egressPodLabels := resolveAtenetEgressSelector(cfg)

	apiV4, apiV6, err := parseAPIServerCIDRs(cfg.APIServerCIDRs)
	if err != nil {
		return nil, err
	}
	clusterV4, clusterV6, err := parseClusterCIDRs(cfg.ClusterCIDRs)
	if err != nil {
		return nil, err
	}
	apiV4 = append(apiV4, clusterV4...)
	apiV6 = append(apiV6, clusterV6...)

	udp := corev1.ProtocolUDP
	tcp := corev1.ProtocolTCP
	dnsPort := intstr.FromInt32(DefaultDNSPort)
	modelGWPort := intstr.FromInt32(gwPort)

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		// 1. DNS strictly to kube-system kube-dns (:53 UDP/TCP).
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": dnsNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(dnsLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
		// 2. Explicit podSelector + namespaceSelector for Model Gateway (never broad RFC 1918).
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": gwNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(gwLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &modelGWPort},
			},
		},
	}

	// 3. Public internet egress ONLY when compiled policy declares explicit external ports.
	// Never emit an unconditional allow-all HTTPS (TCP/443) rule when no allow rules exist.
	if len(compiled.ExternalTCPPorts) > 0 {
		ports := make([]networkingv1.NetworkPolicyPort, 0, len(compiled.ExternalTCPPorts))
		for _, portNum := range compiled.ExternalTCPPorts {
			p := intstr.FromInt32(portNum)
			ports = append(ports, networkingv1.NetworkPolicyPort{
				Protocol: &tcp,
				Port:     &p,
			})
		}

		v4Except := buildUniqueSortedCIDRs(PrivateIPv4CIDRs, apiV4)
		peers := []networkingv1.NetworkPolicyPeer{
			{
				IPBlock: &networkingv1.IPBlock{
					CIDR:   "0.0.0.0/0",
					Except: v4Except,
				},
			},
		}

		if cfg.DualStackIPv6Verified {
			v6Except := buildUniqueSortedCIDRs(PrivateIPv6CIDRs, apiV6)
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{
					CIDR:   "::/0",
					Except: v6Except,
				},
			})
		}

		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To:    peers,
			Ports: ports,
		})
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        AtenetEgressNetworkPolicyName(compiled.Ref),
			Namespace:   subNS,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: maps.Clone(egressPodLabels),
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: egressRules,
		},
	}

	if err := ValidateAtenetEgressNetworkPolicy(np, cfg); err != nil {
		return nil, err
	}
	return np, nil
}

// BuildNonSubstrateDefaultDenyNetworkPolicy constructs the C-06(c) default-deny
// Ingress+Egress NetworkPolicy for non-Substrate pods scoped to the workload.
func BuildNonSubstrateDefaultDenyNetworkPolicy(
	desired *intent.OpenClawIntent,
	compiled *CompiledPolicy,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	ns := "default"
	if desired != nil && strings.TrimSpace(desired.Namespace) != "" {
		ns = strings.TrimSpace(desired.Namespace)
	} else if strings.TrimSpace(compiled.Ref.Namespace) != "" {
		ns = strings.TrimSpace(compiled.Ref.Namespace)
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        NonSubstrateDefaultDenyPolicyName(compiled.Ref),
			Namespace:   ns,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					ownership.LabelManagedBy:         ownership.ManagedByValue,
					substrate.LabelWorkloadKey:       compiled.WorkloadLabel,
					NonSubstratePodComponentLabelKey: NonSubstratePodComponentLabelVal,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{},
			Egress:  []networkingv1.NetworkPolicyEgressRule{},
		},
	}

	if err := ValidateDefaultDenyNetworkPolicy(np); err != nil {
		return nil, err
	}
	return np, nil
}

// ValidateCNIBundle audits all three mandatory C-06 NetworkPolicies fail-closed.
func ValidateCNIBundle(bundle *CNIManifestBundle, cfg Config) error {
	if bundle == nil || bundle.WorkerPoolEgress == nil || bundle.AtenetEgress == nil || bundle.NonSubstrateDefaultDeny == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: incomplete CNI NetworkPolicy bundle (WorkerPool egress, atenet-egress egress, and non-Substrate default-deny policies are all required)",
			"build and reconcile all three C-06 CNI NetworkPolicies",
			intent.ErrValidation,
		)
	}
	if err := ValidateWorkerPoolNetworkPolicy(bundle.WorkerPoolEgress, cfg); err != nil {
		return err
	}
	if err := ValidateAtenetEgressNetworkPolicy(bundle.AtenetEgress, cfg); err != nil {
		return err
	}
	if err := ValidateDefaultDenyNetworkPolicy(bundle.NonSubstrateDefaultDeny); err != nil {
		return err
	}
	return nil
}

// portKey identifies one explicit NetworkPolicy port (exact port, no range).
type portKey struct {
	port  int32
	proto corev1.Protocol
}

func dnsPortKeys() map[portKey]struct{} {
	return map[portKey]struct{}{
		{port: DefaultDNSPort, proto: corev1.ProtocolUDP}: {},
		{port: DefaultDNSPort, proto: corev1.ProtocolTCP}: {},
	}
}

// ValidateWorkerPoolNetworkPolicy enforces C-06(a) / NT-02 on WorkerPool egress lockdown:
//   - podSelector uses MatchLabels only and binds managed-by, per-tenant isolation,
//     tenant, workload, and gVisor sandbox class labels.
//   - PolicyTypes includes Egress.
//   - Every egress rule has explicit exact ports (explicit TCP/UDP protocol, no endPort)
//     and non-empty To peers.
//   - ZERO IPBlock egress.
//   - Every peer is exactly the configured DNS selector (port 53 UDP/TCP only) or exactly
//     one of the configured minimal ate-system endpoints (its configured port/protocol only).
func ValidateWorkerPoolNetworkPolicy(np *networkingv1.NetworkPolicy, cfg Config) error {
	if np == nil {
		return c06Err("WorkerPool NetworkPolicy must not be nil", "emit a WorkerPool egress NetworkPolicy")
	}
	if err := validateCNIConfig(cfg); err != nil {
		return err
	}
	subNS := resolveSubstrateNamespace(cfg)
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	endpoints := resolveWorkerSubstrateEndpoints(cfg)

	sel := &np.Spec.PodSelector
	if !isSelectorConstraining(sel) {
		return c06Err("WorkerPool NetworkPolicy podSelector must not be empty or match-all", "select per-tenant WorkerPool pods explicitly")
	}
	if len(sel.MatchExpressions) > 0 {
		return c06Err("WorkerPool NetworkPolicy podSelector must not use matchExpressions", "select WorkerPool pods with exact matchLabels only")
	}
	ml := sel.MatchLabels
	if ml[ownership.LabelManagedBy] != ownership.ManagedByValue ||
		ml[substrate.LabelWorkerPoolIsolation] != substrate.WorkerPoolIsolationValue ||
		strings.TrimSpace(ml[substrate.LabelTenant]) == "" ||
		strings.TrimSpace(ml[substrate.LabelWorkloadKey]) == "" ||
		ml[substrate.LabelSandboxClass] != substrate.GVisorSandboxClass {
		return c06Err("WorkerPool NetworkPolicy podSelector missing per-tenant isolation labels", "bind managed-by, kubeclaw.ai/workerpool-isolation=per-tenant, kubeclaw.ai/tenant, workload, and sandbox class labels")
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return c06Err("WorkerPool NetworkPolicy must declare policyTypes: [Egress]", "add Egress to spec.policyTypes")
	}
	if len(np.Spec.Egress) == 0 {
		return c06Err("WorkerPool NetworkPolicy must declare explicit DNS and ate-system egress rules", "add minimal DNS (:53) and ate-system egress rules")
	}

	for ei, rule := range np.Spec.Egress {
		rulePath := fmt.Sprintf("WorkerPool NetworkPolicy egress[%d]", ei)
		if err := validateExplicitPorts(rule.Ports, rulePath); err != nil {
			return err
		}
		if len(rule.To) == 0 {
			return c06Err(rulePath+" has empty 'to' (permits unrestricted egress)", "scope every WorkerPool egress rule")
		}
		for pi, peer := range rule.To {
			path := fmt.Sprintf("%s.to[%d]", rulePath, pi)
			if peer.IPBlock != nil {
				return c06Err(
					fmt.Sprintf("%s uses ipBlock %q (external/direct-IP egress from WorkerPool pods is forbidden, NT-02)", path, peer.IPBlock.CIDR),
					"restrict WorkerPool pods strictly via namespaceSelector + podSelector to kube-system DNS and ate-system endpoints",
				)
			}
			if !isSelectorConstraining(peer.NamespaceSelector) || !isSelectorConstraining(peer.PodSelector) {
				return c06Err(path+" must specify non-empty, non-match-all namespaceSelector and podSelector", "avoid empty {} or negative-only selectors on WorkerPool egress peers")
			}
			targetNS, ok := exactNamespaceTarget(peer.NamespaceSelector)
			if !ok {
				return c06Err(path+" namespaceSelector must be exactly {kubernetes.io/metadata.name: <ns>}", "select a single namespace by its immutable name label")
			}
			allowed := map[portKey]struct{}{}
			if targetNS == dnsNS && podSelectorEquals(peer.PodSelector, dnsLabels) {
				maps.Copy(allowed, dnsPortKeys())
			}
			if targetNS == subNS {
				for _, ep := range endpoints {
					if podSelectorEquals(peer.PodSelector, ep.PodLabels) {
						allowed[portKey{port: ep.Port, proto: endpointProtocol(ep)}] = struct{}{}
					}
				}
			}
			if targetNS != dnsNS && targetNS != subNS {
				return c06Err(
					fmt.Sprintf("%s targets unauthorized namespace %q (only %q DNS and %q allowed, NT-02)", path, targetNS, dnsNS, subNS),
					"restrict WorkerPool pod egress strictly to kube-system DNS and ate-system endpoints",
				)
			}
			if len(allowed) == 0 {
				return c06Err(
					fmt.Sprintf("%s podSelector %v in namespace %q is not a configured DNS or minimal ate-system endpoint (C-06a)", path, peer.PodSelector.MatchLabels, targetNS),
					"restrict WorkerPool egress to the configured WorkerSubstrateEndpoints and DNS selector",
				)
			}
			for xi, p := range rule.Ports {
				if _, ok := allowed[portKey{port: p.Port.IntVal, proto: *p.Protocol}]; !ok {
					return c06Err(
						fmt.Sprintf("%s.ports[%d] %s/%d is not permitted for peer %v in namespace %q (DNS: 53 UDP/TCP; ate-system: configured endpoint port only)", rulePath, xi, *p.Protocol, p.Port.IntVal, peer.PodSelector.MatchLabels, targetNS),
						"restrict WorkerPool egress ports to DNS :53 and configured ate-system endpoint ports",
					)
				}
			}
		}
	}
	return nil
}

// ValidateAtenetEgressNetworkPolicy enforces C-06(b) / NT-04 on atenet-egress:
//   - Resides in the Substrate namespace and selects exactly the configured
//     atenet-egress pod labels (MatchLabels only), with Egress policyType.
//   - Every rule has explicit exact ports (explicit TCP/UDP, no endPort) and non-empty To.
//   - A rule never mixes ipBlock peers with selector peers (ports apply to all peers).
//   - ipBlock rules permit TCP only and every ipBlock passes ValidateIPBlockNoPrivateOverlap.
//   - IPv6 ipBlocks are rejected unless DualStackIPv6Verified.
//   - Selector peers are exactly the configured DNS selector (53 UDP/TCP only) or exactly
//     the configured Model Gateway selector (configured port, TCP only).
func ValidateAtenetEgressNetworkPolicy(np *networkingv1.NetworkPolicy, cfg Config) error {
	if np == nil {
		return c06Err("atenet-egress NetworkPolicy must not be nil", "emit an atenet-egress egress NetworkPolicy")
	}
	if err := validateCNIConfig(cfg); err != nil {
		return err
	}
	subNS := resolveSubstrateNamespace(cfg)
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	gwNS, gwLabels, gwPort := resolveModelGatewaySelector(cfg)
	egressLabels := resolveAtenetEgressSelector(cfg)

	if np.Namespace != subNS {
		return c06Err(
			fmt.Sprintf("atenet-egress NetworkPolicy namespace %q must match Substrate namespace %q", np.Namespace, subNS),
			"place the atenet-egress NetworkPolicy in "+subNS,
		)
	}
	if !podSelectorEquals(&np.Spec.PodSelector, egressLabels) {
		return c06Err(
			fmt.Sprintf("atenet-egress NetworkPolicy podSelector must be exactly %v (got matchLabels=%v, matchExpressions=%d)", egressLabels, np.Spec.PodSelector.MatchLabels, len(np.Spec.PodSelector.MatchExpressions)),
			"select atenet-egress pods explicitly with the configured matchLabels",
		)
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return c06Err("atenet-egress NetworkPolicy must declare policyTypes: [Egress]", "add Egress to spec.policyTypes")
	}
	if len(np.Spec.Egress) == 0 {
		return c06Err("atenet-egress NetworkPolicy must declare explicit DNS and Model Gateway egress rules", "add explicit DNS and Model Gateway rules")
	}

	for ei, rule := range np.Spec.Egress {
		rulePath := fmt.Sprintf("atenet-egress NetworkPolicy egress[%d]", ei)
		if err := validateExplicitPorts(rule.Ports, rulePath); err != nil {
			return err
		}
		if len(rule.To) == 0 {
			return c06Err(rulePath+" has empty 'to' (permits unrestricted egress)", "scope every atenet-egress egress rule")
		}
		hasIPBlock, hasSelector := false, false
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				hasIPBlock = true
			} else {
				hasSelector = true
			}
		}
		if hasIPBlock && hasSelector {
			return c06Err(rulePath+" mixes ipBlock peers with selector peers (ports would apply to both)", "emit ipBlock and selector peers in separate egress rules")
		}

		for pi, peer := range rule.To {
			path := fmt.Sprintf("%s.to[%d]", rulePath, pi)
			if peer.IPBlock != nil {
				if peer.NamespaceSelector != nil || peer.PodSelector != nil {
					return c06Err(path+" mixes ipBlock with namespaceSelector/podSelector", "keep ipBlock peers separate from selector peers")
				}
				cidr, err := netip.ParsePrefix(strings.TrimSpace(peer.IPBlock.CIDR))
				if err != nil {
					return c06Err(fmt.Sprintf("%s has invalid CIDR %q: %v", path, peer.IPBlock.CIDR, err), "provide a valid CIDR prefix")
				}
				if cidr.Addr().Is6() && !cfg.DualStackIPv6Verified {
					return c06Err(
						fmt.Sprintf("%s uses IPv6 CIDR %q on an IPv4-only cluster (dns_lookup_family: V4_ONLY)", path, peer.IPBlock.CIDR),
						"omit IPv6 ipBlock egress unless DualStackIPv6Verified=true",
					)
				}
				if err := ValidateIPBlockNoPrivateOverlap(peer.IPBlock, cfg.APIServerCIDRs, cfg.ClusterCIDRs, path); err != nil {
					return err
				}
				for xi, p := range rule.Ports {
					if *p.Protocol != corev1.ProtocolTCP {
						return c06Err(
							fmt.Sprintf("%s.ports[%d] permits %s to public ipBlock (only TCP to explicit allowed ports is permitted)", rulePath, xi, *p.Protocol),
							"restrict public internet egress to TCP on compiled allow-rule ports",
						)
					}
				}
				continue
			}

			if !isSelectorConstraining(peer.NamespaceSelector) || !isSelectorConstraining(peer.PodSelector) {
				return c06Err(path+" must specify non-empty, non-match-all namespaceSelector and podSelector", "avoid empty {} or negative-only selectors on atenet-egress peers")
			}
			targetNS, ok := exactNamespaceTarget(peer.NamespaceSelector)
			if !ok {
				return c06Err(path+" namespaceSelector must be exactly {kubernetes.io/metadata.name: <ns>}", "select a single namespace by its immutable name label")
			}
			allowed := map[portKey]struct{}{}
			switch {
			case targetNS == dnsNS && podSelectorEquals(peer.PodSelector, dnsLabels):
				maps.Copy(allowed, dnsPortKeys())
			case targetNS == gwNS && podSelectorEquals(peer.PodSelector, gwLabels):
				allowed[portKey{port: gwPort, proto: corev1.ProtocolTCP}] = struct{}{}
			case targetNS == dnsNS || targetNS == gwNS:
				return c06Err(
					fmt.Sprintf("%s podSelector %v in namespace %q does not match the configured DNS or Model Gateway selector (NT-04)", path, peer.PodSelector.MatchLabels, targetNS),
					"select exactly the configured DNS or Model Gateway pods",
				)
			default:
				return c06Err(
					fmt.Sprintf("%s targets unauthorized internal namespace %q (only %q DNS and %q Model Gateway allowed, NT-04)", path, targetNS, dnsNS, gwNS),
					"remove internal lateral-movement peer from atenet-egress NetworkPolicy",
				)
			}
			for xi, p := range rule.Ports {
				if _, ok := allowed[portKey{port: p.Port.IntVal, proto: *p.Protocol}]; !ok {
					return c06Err(
						fmt.Sprintf("%s.ports[%d] %s/%d is not permitted for peer namespace %q (DNS: 53 UDP/TCP; Model Gateway: TCP/%d)", rulePath, xi, *p.Protocol, p.Port.IntVal, targetNS, gwPort),
						"restrict atenet-egress internal egress to DNS :53 and the configured Model Gateway port",
					)
				}
			}
		}
	}
	return nil
}

// ValidateDefaultDenyNetworkPolicy enforces C-06(c) on non-Substrate pods:
// non-empty podSelector, both Ingress and Egress policyTypes, and zero allow rules.
func ValidateDefaultDenyNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if np == nil {
		return c06Err("non-Substrate default-deny NetworkPolicy must not be nil", "emit a default-deny NetworkPolicy for non-Substrate pods")
	}
	if !isSelectorConstraining(&np.Spec.PodSelector) {
		return c06Err("non-Substrate default-deny NetworkPolicy podSelector must not be empty or match-all", "select non-Substrate workload pods explicitly")
	}
	hasIngress := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
	hasEgress := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)
	if !hasIngress || !hasEgress {
		return c06Err("non-Substrate default-deny NetworkPolicy must declare both Ingress and Egress policyTypes", "set spec.policyTypes: [Ingress, Egress]")
	}
	if len(np.Spec.Ingress) > 0 || len(np.Spec.Egress) > 0 {
		return c06Err("non-Substrate default-deny NetworkPolicy must not permit ingress or egress rules", "leave spec.ingress and spec.egress empty")
	}
	return nil
}

// ValidateIPBlockNoPrivateOverlap validates block using net/netip and rejects any
// overlap with IPv4 private/metadata/CGNAT/loopback/unspecified ranges, IPv6
// ULA/link-local/loopback/unspecified ranges, IPv4-mapped IPv6 private ranges,
// or configured Kubernetes API server CIDRs unless completely excluded by block.Except.
// clusterCIDRs lists additional pod/service CIDRs (non-RFC 1918 IPv4, IPv6 GUA pod
// ranges) that are denied exactly like API server CIDRs.
func ValidateIPBlockNoPrivateOverlap(block *networkingv1.IPBlock, apiServerCIDRs, clusterCIDRs []string, path string) error {
	if block == nil {
		return c06Err(path+" ipBlock must not be nil", "provide a valid ipBlock")
	}
	cidr, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return c06Err(fmt.Sprintf("%s has invalid CIDR %q: %v", path, block.CIDR, err), "provide a valid CIDR prefix in ipBlock.cidr")
	}
	cidr = cidr.Masked()

	excepts := make([]netip.Prefix, 0, len(block.Except))
	for xi, rawEx := range block.Except {
		ex, err := netip.ParsePrefix(strings.TrimSpace(rawEx))
		if err != nil {
			return c06Err(fmt.Sprintf("%s.except[%d] has invalid CIDR %q: %v", path, xi, rawEx, err), "provide valid CIDR prefixes in ipBlock.except")
		}
		ex = ex.Masked()
		if ex.Addr().Is4() != cidr.Addr().Is4() {
			return c06Err(
				fmt.Sprintf("%s.except[%d] %q IP family mismatches ipBlock.cidr %q", path, xi, rawEx, cidr.String()),
				"use matching IP family prefixes in ipBlock.except",
			)
		}
		// Kubernetes requires every except entry to be a strict subset of cidr; CNIs
		// reject or ignore supernet/equal/disjoint entries, so never count them as exclusions.
		if !isStrictSubPrefix(ex, cidr) {
			return c06Err(
				fmt.Sprintf("%s.except[%d] %q is not a strict subset of ipBlock.cidr %q", path, xi, rawEx, cidr.String()),
				"use except entries strictly contained in ipBlock.cidr",
			)
		}
		excepts = append(excepts, ex)
	}

	apiV4Strings, apiV6Strings, err := parseAPIServerCIDRs(apiServerCIDRs)
	if err != nil {
		return err
	}
	clusterV4, clusterV6, err := parseClusterCIDRs(clusterCIDRs)
	if err != nil {
		return err
	}
	apiV4Strings = append(apiV4Strings, clusterV4...)
	apiV6Strings = append(apiV6Strings, clusterV6...)

	var forbidden []netip.Prefix
	if cidr.Addr().Is4() {
		forbidden = append(forbidden, forbiddenIPv4Prefixes...)
		for _, s := range apiV4Strings {
			forbidden = append(forbidden, netip.MustParsePrefix(s))
		}
	} else {
		forbidden = append(forbidden, forbiddenIPv6Prefixes...)
		for _, s := range apiV6Strings {
			forbidden = append(forbidden, netip.MustParsePrefix(s))
		}
		// Also include IPv4-mapped IPv6 representations of every IPv4 API server CIDR
		// so IPv6 IPBlocks can never bypass API server denial via ::ffff:a.b.c.d.
		for _, s := range apiV4Strings {
			v4p := netip.MustParsePrefix(s)
			forbidden = append(forbidden, mapIPv4PrefixToIPv6(v4p))
		}
	}

	for _, forb := range forbidden {
		if !cidr.Overlaps(forb) {
			continue
		}
		// Both are valid prefixes in the same address family; their intersection
		// is whichever prefix is more specific (larger bit length).
		intersection := forb
		if cidr.Bits() > forb.Bits() {
			intersection = cidr
		}
		if !isPrefixCovered(intersection, excepts) {
			return c06Err(
				fmt.Sprintf("%s CIDR %q overlaps forbidden private/metadata/loopback/apiserver range %q without complete exclusion in except (NT-04)", path, cidr.String(), forb.String()),
				"exclude all IPv4/IPv6 private, link-local, CGNAT, loopback, IPv4-mapped IPv6, and K8s apiserver CIDRs in ipBlock.except",
			)
		}
	}

	// Extra defense-in-depth for explicit IPv4-mapped IPv6 CIDRs (e.g., ::ffff:10.1.2.3/128):
	// unmap to IPv4 and verify against all IPv4 forbidden ranges + API server IPv4 ranges.
	if cidr.Addr().Is4In6() && cidr.Bits() >= 96 {
		unmappedCIDR := netip.PrefixFrom(cidr.Addr().Unmap(), cidr.Bits()-96).Masked()
		var unmappedExcepts []netip.Prefix
		for _, ex := range excepts {
			if ex.Addr().Is4In6() && ex.Bits() >= 96 {
				unmappedExcepts = append(unmappedExcepts, netip.PrefixFrom(ex.Addr().Unmap(), ex.Bits()-96).Masked())
			}
		}
		v4Forbidden := slices.Clone(forbiddenIPv4Prefixes)
		for _, s := range apiV4Strings {
			v4Forbidden = append(v4Forbidden, netip.MustParsePrefix(s))
		}
		for _, forb := range v4Forbidden {
			if !unmappedCIDR.Overlaps(forb) {
				continue
			}
			intersection := forb
			if unmappedCIDR.Bits() > forb.Bits() {
				intersection = unmappedCIDR
			}
			if !isPrefixCovered(intersection, unmappedExcepts) {
				return c06Err(
					fmt.Sprintf("%s IPv4-mapped IPv6 CIDR %q overlaps forbidden IPv4 range %q without exclusion in except (NT-04)", path, cidr.String(), forb.String()),
					"exclude IPv4-mapped IPv6 private/metadata/apiserver ranges (::ffff:0:0/96) from IPv6 ipBlocks",
				)
			}
		}
	}

	return nil
}

// isPrefixCovered reports whether target is completely covered by the union of
// excepts using exact binary prefix subtraction in net/netip.
func isPrefixCovered(target netip.Prefix, excepts []netip.Prefix) bool {
	remaining := []netip.Prefix{target.Masked()}
	for _, ex := range excepts {
		ex = ex.Masked()
		if ex.Addr().Is4() != target.Addr().Is4() {
			continue
		}
		var next []netip.Prefix
		for _, rem := range remaining {
			if !rem.Overlaps(ex) {
				next = append(next, rem)
				continue
			}
			if ex.Bits() <= rem.Bits() {
				// ex completely covers rem.
				continue
			}
			next = append(next, subtractPrefix(rem, ex)...)
		}
		remaining = next
		if len(remaining) == 0 {
			return true
		}
	}
	return len(remaining) == 0
}

// subtractPrefix returns the disjoint prefixes remaining after removing strict
// subnet sub from supernet sup.
func subtractPrefix(sup, sub netip.Prefix) []netip.Prefix {
	var leftovers []netip.Prefix
	cur := sup.Masked()
	for cur.Bits() < sub.Bits() {
		left, right := splitPrefix(cur)
		if left.Overlaps(sub) {
			leftovers = append(leftovers, right)
			cur = left
		} else {
			leftovers = append(leftovers, left)
			cur = right
		}
	}
	return leftovers
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	left := netip.PrefixFrom(p.Addr(), bits+1).Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		byteIdx := bits / 8
		bitMask := byte(1 << (7 - (bits % 8)))
		b[byteIdx] |= bitMask
		right := netip.PrefixFrom(netip.AddrFrom4(b), bits+1).Masked()
		return left, right
	}
	b := p.Addr().As16()
	byteIdx := bits / 8
	bitMask := byte(1 << (7 - (bits % 8)))
	b[byteIdx] |= bitMask
	right := netip.PrefixFrom(netip.AddrFrom16(b), bits+1).Masked()
	return left, right
}

func mapIPv4PrefixToIPv6(v4 netip.Prefix) netip.Prefix {
	v4 = v4.Masked()
	a4 := v4.Addr().As4()
	var a16 [16]byte
	a16[10] = 0xff
	a16[11] = 0xff
	copy(a16[12:], a4[:])
	return netip.PrefixFrom(netip.AddrFrom16(a16), 96+v4.Bits()).Masked()
}

func parseAPIServerCIDRs(raw []string) (v4 []string, v6 []string, err error) {
	items := raw
	if len(items) == 0 {
		items = []string{DefaultKubeAPIServerServiceCIDR}
	}
	return parseDenyCIDRs("apiServerCIDRs", items)
}

// parseClusterCIDRs parses optional Config.ClusterCIDRs (no default).
func parseClusterCIDRs(raw []string) (v4 []string, v6 []string, err error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	return parseDenyCIDRs("clusterCIDRs", raw)
}

func parseDenyCIDRs(field string, items []string) (v4 []string, v6 []string, err error) {
	for i, s := range items {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return nil, nil, c06Err(fmt.Sprintf("config.%s[%d] is blank (a blank entry would silently drop the exclusion)", field, i), "remove blank entries or provide valid IP/CIDR strings for "+field)
		}
		var p netip.Prefix
		if strings.Contains(trimmed, "/") {
			p, err = netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, nil, c06Err(fmt.Sprintf("config.%s[%d] invalid CIDR %q: %v", field, i, s, err), "provide valid IP or CIDR strings for "+field)
			}
		} else {
			addr, addrErr := netip.ParseAddr(trimmed)
			if addrErr != nil {
				return nil, nil, c06Err(fmt.Sprintf("config.%s[%d] invalid IP %q: %v", field, i, s, addrErr), "provide valid IP or CIDR strings for "+field)
			}
			if addr.Is4In6() {
				v4p := netip.PrefixFrom(addr.Unmap(), 32)
				v4 = append(v4, v4p.String())
				v6 = append(v6, mapIPv4PrefixToIPv6(v4p).String())
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		p = p.Masked()
		// A default-route-equivalent entry (0.0.0.0/0, ::/0, ::ffff:0:0/96, or any
		// prefix that unmaps to all of IPv4) can never be a strict-subset exception and
		// would collapse public egress; reject it outright.
		if p.Bits() == 0 || (p.Addr().Is4In6() && p.Bits() <= 96) || (p.Addr().Is6() && !p.Addr().Is4In6() && p.Contains(netip.MustParseAddr("::ffff:0.0.0.0")) && p.Bits() <= 96) {
			return nil, nil, c06Err(fmt.Sprintf("config.%s[%d] %q is a default-route-equivalent prefix", field, i, s), "list only specific API server or cluster CIDRs")
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else if p.Addr().Is4In6() && p.Bits() >= 96 {
			v4p := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			v4 = append(v4, v4p.String())
			v6 = append(v6, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6, nil
}

// buildUniqueSortedCIDRs merges base and extra, dropping duplicates and entries
// already contained in another entry, and returns them sorted.
func buildUniqueSortedCIDRs(base []string, extra []string) []string {
	var prefixes []netip.Prefix
	// Keep the first-seen spelling (e.g. "::ffff:0:0/96" rather than netip's
	// "::ffff:0.0.0.0/96") so emitted except lists match the canonical constants.
	spelling := make(map[netip.Prefix]string, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, item := range list {
			p := netip.MustParsePrefix(item).Masked()
			if _, ok := spelling[p]; ok {
				continue
			}
			spelling[p] = item
			prefixes = append(prefixes, p)
		}
	}
	out := make([]string, 0, len(prefixes))
	for i, p := range prefixes {
		covered := false
		for j, q := range prefixes {
			if i != j && q.Bits() < p.Bits() && q.Addr().Is4() == p.Addr().Is4() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, spelling[p])
		}
	}
	slices.Sort(out)
	return out
}

// validateExplicitPorts requires every port to be an exact numeric port in
// [1, 65535] with an explicit TCP or UDP protocol and NO endPort. KubeClaw never
// emits port ranges, so any endPort is treated as tampering (finding: EndPort bypass).
func validateExplicitPorts(ports []networkingv1.NetworkPolicyPort, path string) error {
	if len(ports) == 0 {
		return c06Err(path+" must specify explicit ports (empty ports permits all ports/protocols)", "specify explicit protocol and TCP/UDP port numbers")
	}
	for i, p := range ports {
		if p.Port == nil {
			return c06Err(fmt.Sprintf("%s.ports[%d] has nil port", path, i), "specify an explicit numeric port")
		}
		if p.Port.Type != intstr.Int || p.Port.IntVal < 1 || p.Port.IntVal > 65535 {
			return c06Err(fmt.Sprintf("%s.ports[%d] has invalid port %v (must be numeric 1-65535)", path, i, p.Port), "use numeric ports in [1, 65535]")
		}
		if p.EndPort != nil {
			return c06Err(fmt.Sprintf("%s.ports[%d] declares endPort %d (port ranges are forbidden)", path, i, *p.EndPort), "use exact single ports without endPort")
		}
		if p.Protocol == nil {
			return c06Err(fmt.Sprintf("%s.ports[%d] has no explicit protocol", path, i), "set protocol to TCP or UDP explicitly")
		}
		if *p.Protocol != corev1.ProtocolTCP && *p.Protocol != corev1.ProtocolUDP {
			return c06Err(fmt.Sprintf("%s.ports[%d] has unsupported protocol %q", path, i, *p.Protocol), "use protocol TCP or UDP")
		}
	}
	return nil
}

// isSelectorConstraining reports whether sel actually narrows the selected set.
// nil, {} and selectors built only from DoesNotExist/NotIn expressions (which
// match every pod/namespace lacking a label) are treated as match-all.
func isSelectorConstraining(sel *metav1.LabelSelector) bool {
	if sel == nil {
		return false
	}
	for k, v := range sel.MatchLabels {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			return true
		}
	}
	for _, expr := range sel.MatchExpressions {
		switch expr.Operator {
		case metav1.LabelSelectorOpIn:
			if strings.TrimSpace(expr.Key) != "" && len(expr.Values) > 0 {
				return true
			}
		case metav1.LabelSelectorOpExists:
			if strings.TrimSpace(expr.Key) != "" {
				return true
			}
		}
	}
	return false
}

// podSelectorEquals reports whether sel is exactly MatchLabels == want with no
// matchExpressions (want must be non-empty).
func podSelectorEquals(sel *metav1.LabelSelector, want map[string]string) bool {
	return sel != nil && len(want) > 0 && len(sel.MatchExpressions) == 0 && maps.Equal(sel.MatchLabels, want)
}

// exactNamespaceTarget returns the namespace named by a selector that is exactly
// {kubernetes.io/metadata.name: <ns>} with no matchExpressions.
func exactNamespaceTarget(sel *metav1.LabelSelector) (string, bool) {
	if sel == nil || len(sel.MatchExpressions) > 0 || len(sel.MatchLabels) != 1 {
		return "", false
	}
	ns, ok := sel.MatchLabels[namespaceNameLabel]
	if !ok || strings.TrimSpace(ns) == "" || strings.TrimSpace(ns) != ns {
		return "", false
	}
	return ns, true
}

// isStrictSubPrefix reports whether sub is strictly contained in sup.
func isStrictSubPrefix(sub, sup netip.Prefix) bool {
	sub, sup = sub.Masked(), sup.Masked()
	return sub.Addr().Is4() == sup.Addr().Is4() && sub.Bits() > sup.Bits() && sup.Contains(sub.Addr())
}

func endpointProtocol(ep SubstrateEndpoint) corev1.Protocol {
	if ep.Protocol == "" {
		return corev1.ProtocolTCP
	}
	return ep.Protocol
}

func resolveSubstrateNamespace(cfg Config) string {
	if ns := strings.TrimSpace(cfg.SubstrateNamespace); ns != "" {
		return ns
	}
	return SubstrateNamespace
}

// validateCNIConfig fails closed on configuration that would emit an
// under-constrained or invalid C-06 NetworkPolicy.
func validateCNIConfig(cfg Config) error {
	checkLabels := func(field string, labels map[string]string) error {
		for k, v := range labels {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" || strings.TrimSpace(k) != k || strings.TrimSpace(v) != v {
				return c06Err(fmt.Sprintf("config.%s has blank or untrimmed label %q=%q", field, k, v), "use non-empty, trimmed label keys and values")
			}
		}
		return nil
	}
	if err := checkLabels("dnsPodLabels", cfg.DNSPodLabels); err != nil {
		return err
	}
	if err := checkLabels("modelGatewayPodLabels", cfg.ModelGatewayPodLabels); err != nil {
		return err
	}
	if err := checkLabels("atenetEgressPodLabels", cfg.AtenetEgressPodLabels); err != nil {
		return err
	}
	if cfg.ModelGatewayPort < 0 || cfg.ModelGatewayPort > 65535 {
		return c06Err(fmt.Sprintf("config.modelGatewayPort %d out of range", cfg.ModelGatewayPort), "use a TCP port in [1, 65535]")
	}
	for i, ep := range cfg.WorkerSubstrateEndpoints {
		field := fmt.Sprintf("workerSubstrateEndpoints[%d]", i)
		if len(ep.PodLabels) == 0 {
			return c06Err("config."+field+".podLabels must not be empty (would select every ate-system pod)", "select the endpoint pods explicitly")
		}
		if err := checkLabels(field+".podLabels", ep.PodLabels); err != nil {
			return err
		}
		if ep.Port < 1 || ep.Port > 65535 {
			return c06Err(fmt.Sprintf("config.%s.port %d out of range", field, ep.Port), "use a port in [1, 65535]")
		}
		if p := endpointProtocol(ep); p != corev1.ProtocolTCP && p != corev1.ProtocolUDP {
			return c06Err(fmt.Sprintf("config.%s.protocol %q unsupported", field, ep.Protocol), "use TCP or UDP")
		}
	}
	if h := strings.TrimSpace(cfg.ModelGatewayServiceHost); h != "" && strings.Contains(h, "*") {
		return c06Err(fmt.Sprintf("config.modelGatewayServiceHost %q must be an exact service host (wildcards forbidden)", cfg.ModelGatewayServiceHost), "set the exact Model Gateway Service DNS name")
	}
	if _, _, err := parseAPIServerCIDRs(cfg.APIServerCIDRs); err != nil {
		return err
	}
	if _, _, err := parseClusterCIDRs(cfg.ClusterCIDRs); err != nil {
		return err
	}
	return nil
}

func resolveDNSSelector(cfg Config) (string, map[string]string) {
	ns := strings.TrimSpace(cfg.DNSNamespace)
	if ns == "" {
		ns = DefaultDNSNamespace
	}
	labels := cfg.DNSPodLabels
	if len(labels) == 0 {
		labels = map[string]string{DefaultDNSPodLabelKey: DefaultDNSPodLabelVal}
	}
	return ns, labels
}

func resolveModelGatewaySelector(cfg Config) (string, map[string]string, int32) {
	ns := strings.TrimSpace(cfg.ModelGatewayNamespace)
	if ns == "" {
		ns = DefaultModelGatewayNamespace
	}
	labels := cfg.ModelGatewayPodLabels
	if len(labels) == 0 {
		labels = map[string]string{DefaultModelGatewayPodLabelKey: DefaultModelGatewayPodLabelVal}
	}
	port := cfg.ModelGatewayPort
	if port <= 0 {
		port = DefaultModelGatewayPort
	}
	return ns, labels, port
}

func resolveAtenetEgressSelector(cfg Config) map[string]string {
	if len(cfg.AtenetEgressPodLabels) > 0 {
		return cfg.AtenetEgressPodLabels
	}
	return map[string]string{DefaultAtenetEgressPodLabelKey: DefaultAtenetEgressPodLabelVal}
}

func resolveWorkerSubstrateEndpoints(cfg Config) []SubstrateEndpoint {
	if len(cfg.WorkerSubstrateEndpoints) > 0 {
		out := make([]SubstrateEndpoint, len(cfg.WorkerSubstrateEndpoints))
		for i, ep := range cfg.WorkerSubstrateEndpoints {
			out[i] = ep.Clone()
		}
		return out
	}
	return []SubstrateEndpoint{
		{
			Name:      "atenet-egress",
			PodLabels: map[string]string{DefaultAtenetEgressPodLabelKey: DefaultAtenetEgressPodLabelVal},
			Port:      DefaultAtenetEgressPort,
			Protocol:  corev1.ProtocolTCP,
		},
		{
			Name:      "ate-api-server",
			PodLabels: map[string]string{DefaultAteAPIServerPodLabelKey: DefaultAteAPIServerPodLabelVal},
			Port:      DefaultAteAPIServerPort,
			Protocol:  corev1.ProtocolTCP,
		},
	}
}

func buildNetworkLabels(compiled *CompiledPolicy, extra map[string]string) map[string]string {
	labels := make(map[string]string, len(extra)+7)
	for k, v := range extra {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			labels[k] = v
		}
	}
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[ownership.LabelComponent] = string(backend.ComponentNetworkPolicy)
	labels[substrate.LabelTenant] = compiled.TenantID
	labels[substrate.LabelWorkloadKey] = compiled.WorkloadLabel
	ns, name := canonicalRefParts(compiled.Ref)
	if v := labelValueFor(name); v != "" {
		labels[ownership.LabelOwnerName] = v
		labels[ownership.LabelAppInstance] = v
	}
	if v := labelValueFor(ns); v != "" {
		labels[ownership.LabelOwnerNamespace] = v
	}
	return labels
}

func c06Err(msg, remediation string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodePolicyViolation,
		"C-06 violation: "+msg,
		remediation,
		intent.ErrValidation,
	)
}

// verifyAtenetEgressPublicPortsMatch checks that ipBlock (public internet) rules
// expose exactly wantPorts over TCP with no endPort and no other protocol.
func verifyAtenetEgressPublicPortsMatch(np *networkingv1.NetworkPolicy, wantPorts []int32) error {
	observedSet := make(map[int32]struct{})
	for ei, rule := range np.Spec.Egress {
		hasIPBlock := false
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				hasIPBlock = true
				break
			}
		}
		if !hasIPBlock {
			continue
		}
		for pi, p := range rule.Ports {
			if p.Port == nil || p.Port.Type != intstr.Int || p.EndPort != nil || p.Protocol == nil || *p.Protocol != corev1.ProtocolTCP {
				return c06Err(
					fmt.Sprintf("atenet-egress CNI NetworkPolicy public egress[%d].ports[%d] drifted (must be exact TCP port without endPort)", ei, pi),
					"re-run ApplyPolicy to reconcile atenet-egress CNI NetworkPolicy ports",
				)
			}
			observedSet[p.Port.IntVal] = struct{}{}
		}
	}
	observed := make([]int32, 0, len(observedSet))
	for p := range observedSet {
		observed = append(observed, p)
	}
	slices.Sort(observed)
	want := slices.Clone(wantPorts)
	slices.Sort(want)
	want = slices.Compact(want)
	if !slices.Equal(observed, want) {
		return c06Err(
			fmt.Sprintf("atenet-egress CNI NetworkPolicy public internet ports drifted (observed=%v, want=%v)", observed, want),
			"re-run ApplyPolicy to reconcile atenet-egress CNI NetworkPolicy ports",
		)
	}
	return nil
}

// verifyNetworkPolicyMatches fails closed unless live has the same identity and a
// semantically identical spec to the policy KubeClaw applied (detects drift on
// podSelector tenant/workload labels, ate-system endpoints, Model Gateway
// selector/port, DNS selector, ipBlocks, ports, endPort and protocol).
func verifyNetworkPolicyMatches(kind string, live, want *networkingv1.NetworkPolicy) error {
	if live == nil || want == nil {
		return c06Err(kind+" NetworkPolicy missing for drift verification", "re-run ApplyPolicy to reconcile CNI NetworkPolicies")
	}
	if live.Namespace != want.Namespace || live.Name != want.Name {
		return c06Err(
			fmt.Sprintf("%s NetworkPolicy identity drifted (live=%s/%s, want=%s/%s)", kind, live.Namespace, live.Name, want.Namespace, want.Name),
			"re-run ApplyPolicy to reconcile CNI NetworkPolicies",
		)
	}
	if !apiequality.Semantic.DeepEqual(live.Spec, want.Spec) {
		return c06Err(
			fmt.Sprintf("%s NetworkPolicy %s/%s spec drifted from the applied policy", kind, live.Namespace, live.Name),
			"re-run ApplyPolicy to reconcile CNI NetworkPolicies",
		)
	}
	return nil
}
