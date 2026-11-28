package network

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ClusterNetwork is the result of live cluster network discovery.
type ClusterNetwork struct {
	// APIServerCIDRs: default/kubernetes Service ClusterIPs plus its EndpointSlice
	// addresses (the real control-plane endpoints), as host prefixes.
	APIServerCIDRs []string
	// PodCIDRs: node spec.podCIDRs plus authoritative supernets (kubeadm podSubnet, explicit ClusterCIDRs).
	PodCIDRs []string
	// ServiceCIDRs: networking.k8s.io/v1 ServiceCIDR objects plus kubeadm networking.serviceSubnet.
	ServiceCIDRs []string
	// ClusterCIDRs = PodCIDRs + ServiceCIDRs (deduplicated, sorted).
	ClusterCIDRs []string
	// APIServerPorts: every default/kubernetes Service port and EndpointSlice port.
	APIServerPorts []int32
	// Sources lists which discovery sources contributed (for diagnostics).
	Sources []string
}

func discoveryError(msg string, cause error) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeBackendUnavailable,
		"cluster network discovery incomplete: "+msg,
		"grant read access to services/endpointslices in default, nodes, servicecidrs and kube-system/kubeadm-config, or set APIServerCIDRs/ClusterCIDRs explicitly",
		cause,
	)
}

// DiscoveryOptions tunes DiscoverClusterNetwork.
type DiscoveryOptions struct {
	// ExplicitClusterCIDRs are operator-supplied authoritative cluster ranges.
	// They act as the pod supernet when kubeadm podSubnet is unavailable, and
	// allow nodes without spec.podCIDRs (e.g. CNI-managed IPAM).
	ExplicitClusterCIDRs []string
}

// discoveryListPageSize bounds each paginated List call.
const discoveryListPageSize = 500

// DiscoverClusterNetwork is DiscoverClusterNetworkWithOptions with no explicit CIDRs.
func DiscoverClusterNetwork(ctx context.Context, cs kubernetes.Interface) (ClusterNetwork, error) {
	return DiscoverClusterNetworkWithOptions(ctx, cs, DiscoveryOptions{})
}

// DiscoverClusterNetworkWithOptions discovers API server and cluster CIDRs from the
// live cluster and fails closed on any partial result:
//   - every default/kubernetes Service ClusterIP (all families) and port is used;
//   - for every IP family present in those ClusterIPs there must be at least one
//     pod CIDR and one service CIDR of that family;
//   - every node must have spec.podCIDRs unless ExplicitClusterCIDRs is set;
//   - every node podCIDR must lie inside an authoritative pod supernet (kubeadm
//     podSubnet or ExplicitClusterCIDRs); otherwise explicit ClusterCIDRs are required;
//   - every ClusterIP must lie inside a service CIDR (or an explicit CIDR);
//   - a Forbidden/NotFound from ServiceCIDRs or kubeadm-config is reported in the
//     error whenever that source was needed to satisfy the checks above.
//
// Node and EndpointSlice lists are paginated.
func DiscoverClusterNetworkWithOptions(ctx context.Context, cs kubernetes.Interface, opts DiscoveryOptions) (ClusterNetwork, error) {
	var out ClusterNetwork
	if cs == nil || isNilInterface(cs) {
		return out, discoveryError("kubernetes clientset is nil", backend.ErrBackendUnavailable)
	}
	explicit := map[netip.Prefix]struct{}{}
	for _, c := range opts.ExplicitClusterCIDRs {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if err := addPrefix(explicit, c); err != nil {
			return out, discoveryError(fmt.Sprintf("explicit ClusterCIDR %q", c), err)
		}
	}
	api := map[netip.Prefix]struct{}{}
	pods := map[netip.Prefix]struct{}{}
	nodePods := map[netip.Prefix]struct{}{}
	supernets := map[netip.Prefix]struct{}{}
	svcs := map[netip.Prefix]struct{}{}
	ports := map[int32]struct{}{}
	var svcIPs []netip.Addr

	svc, err := cs.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return out, discoveryError("get default/kubernetes Service", err)
	}
	ips := slices.Clone(svc.Spec.ClusterIPs)
	if svc.Spec.ClusterIP != "" && !slices.Contains(ips, svc.Spec.ClusterIP) {
		ips = append(ips, svc.Spec.ClusterIP)
	}
	for _, s := range ips {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return out, discoveryError(fmt.Sprintf("kubernetes Service ClusterIP %q", s), err)
		}
		a = a.Unmap()
		svcIPs = append(svcIPs, a)
		api[netip.PrefixFrom(a, a.BitLen())] = struct{}{}
	}
	if len(svcIPs) == 0 {
		return out, discoveryError("default/kubernetes Service has no ClusterIP", nil)
	}
	for _, sp := range svc.Spec.Ports {
		if sp.Port <= 0 || sp.Port > 65535 {
			return out, discoveryError(fmt.Sprintf("kubernetes Service port %d invalid", sp.Port), nil)
		}
		ports[sp.Port] = struct{}{}
	}
	if len(ports) == 0 {
		return out, discoveryError("default/kubernetes Service has no ports", nil)
	}
	out.Sources = append(out.Sources, "service/default/kubernetes")

	epCount := 0
	cont := ""
	for {
		epSlices, err := cs.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
			LabelSelector: "kubernetes.io/service-name=kubernetes", Limit: discoveryListPageSize, Continue: cont,
		})
		if err != nil {
			return out, discoveryError("list default/kubernetes EndpointSlices", err)
		}
		for _, es := range epSlices.Items {
			for _, ep := range es.Endpoints {
				for _, s := range ep.Addresses {
					a, err := netip.ParseAddr(strings.TrimSpace(s))
					if err != nil {
						return out, discoveryError(fmt.Sprintf("EndpointSlice address %q", s), err)
					}
					a = a.Unmap()
					api[netip.PrefixFrom(a, a.BitLen())] = struct{}{}
					epCount++
				}
			}
			for _, ep := range es.Ports {
				if ep.Port != nil {
					if *ep.Port <= 0 || *ep.Port > 65535 {
						return out, discoveryError(fmt.Sprintf("EndpointSlice port %d invalid", *ep.Port), nil)
					}
					ports[*ep.Port] = struct{}{}
				}
			}
		}
		if cont = epSlices.Continue; cont == "" {
			break
		}
	}
	if epCount == 0 {
		return out, discoveryError("default/kubernetes EndpointSlices have no addresses (real API server endpoints unknown)", nil)
	}
	out.Sources = append(out.Sources, "endpointslices/default/kubernetes")

	var nodesMissing []string
	nodeCount := 0
	cont = ""
	for {
		nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{Limit: discoveryListPageSize, Continue: cont})
		if err != nil {
			return out, discoveryError("list nodes", err)
		}
		for _, n := range nodes.Items {
			nodeCount++
			cidrs := slices.Clone(n.Spec.PodCIDRs)
			if n.Spec.PodCIDR != "" && !slices.Contains(cidrs, n.Spec.PodCIDR) {
				cidrs = append(cidrs, n.Spec.PodCIDR)
			}
			if len(cidrs) == 0 {
				nodesMissing = append(nodesMissing, n.Name)
			}
			for _, c := range cidrs {
				if err := addPrefix(nodePods, c); err != nil {
					return out, discoveryError(fmt.Sprintf("node %s podCIDR", n.Name), err)
				}
			}
		}
		if cont = nodes.Continue; cont == "" {
			break
		}
	}
	if nodeCount == 0 {
		return out, discoveryError("no nodes listed", nil)
	}
	if len(nodePods) > 0 {
		out.Sources = append(out.Sources, "nodes.spec.podCIDRs")
	}

	var svcCIDRErr error
	cont = ""
	for {
		scs, err := cs.NetworkingV1().ServiceCIDRs().List(ctx, metav1.ListOptions{Limit: discoveryListPageSize, Continue: cont})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
				svcCIDRErr = err
				break
			}
			return out, discoveryError("list ServiceCIDRs", err)
		}
		for _, sc := range scs.Items {
			for _, c := range sc.Spec.CIDRs {
				if err := addPrefix(svcs, c); err != nil {
					return out, discoveryError(fmt.Sprintf("ServiceCIDR %s", sc.Name), err)
				}
			}
		}
		if len(scs.Items) > 0 && !slices.Contains(out.Sources, "servicecidrs.networking.k8s.io") {
			out.Sources = append(out.Sources, "servicecidrs.networking.k8s.io")
		}
		if cont = scs.Continue; cont == "" {
			break
		}
	}

	var kubeadmErr error
	cm, err := cs.CoreV1().ConfigMaps("kube-system").Get(ctx, "kubeadm-config", metav1.GetOptions{})
	switch {
	case err == nil:
		podSub, svcSub, perr := parseKubeadmNetworking(cm.Data["ClusterConfiguration"])
		if perr != nil {
			return out, discoveryError("parse kube-system/kubeadm-config", perr)
		}
		for _, c := range podSub {
			if err := addPrefix(supernets, c); err != nil {
				return out, discoveryError("kubeadm podSubnet", err)
			}
		}
		for _, c := range svcSub {
			if err := addPrefix(svcs, c); err != nil {
				return out, discoveryError("kubeadm serviceSubnet", err)
			}
		}
		out.Sources = append(out.Sources, "configmap/kube-system/kubeadm-config")
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err):
		kubeadmErr = err
	default:
		return out, discoveryError("get kube-system/kubeadm-config", err)
	}
	if len(explicit) > 0 {
		out.Sources = append(out.Sources, "explicit ClusterCIDRs")
	}
	for p := range explicit {
		supernets[p] = struct{}{}
	}
	// sourceNote names an unavailable source so a Forbidden/NotFound that left a
	// gap is never silent.
	sourceNote := func(errs ...error) string {
		var notes []string
		for _, e := range errs {
			if e == nil {
				continue
			}
			switch {
			case e == svcCIDRErr:
				notes = append(notes, "ServiceCIDRs unavailable ("+string(apierrors.ReasonForError(e))+")")
			case e == kubeadmErr:
				notes = append(notes, "kube-system/kubeadm-config unavailable ("+string(apierrors.ReasonForError(e))+")")
			}
		}
		if len(notes) == 0 {
			return ""
		}
		return "; " + strings.Join(notes, ", ")
	}

	if len(nodesMissing) > 0 && len(explicit) == 0 {
		slices.Sort(nodesMissing)
		return out, discoveryError(fmt.Sprintf("nodes without spec.podCIDRs: %s (set explicit ClusterCIDRs)", strings.Join(nodesMissing, ",")), nil)
	}
	if len(supernets) == 0 {
		return out, discoveryError("no authoritative pod supernet (kubeadm podSubnet absent; set explicit ClusterCIDRs)"+sourceNote(kubeadmErr), kubeadmErr)
	}
	for p := range nodePods {
		if !prefixCovered(p, supernets) {
			return out, discoveryError(fmt.Sprintf("node podCIDR %s is outside every authoritative pod supernet (set explicit ClusterCIDRs)", p)+sourceNote(kubeadmErr), kubeadmErr)
		}
	}
	for p := range nodePods {
		pods[p] = struct{}{}
	}
	for p := range supernets {
		pods[p] = struct{}{}
	}
	for _, ip := range svcIPs {
		fam := "IPv4"
		if ip.Is6() {
			fam = "IPv6"
		}
		if !familyPresent(pods, ip.Is6()) {
			return out, discoveryError(fmt.Sprintf("no %s pod CIDR for dual-stack ClusterIP %s (set explicit ClusterCIDRs)", fam, ip)+sourceNote(kubeadmErr), kubeadmErr)
		}
		if !familyPresent(svcs, ip.Is6()) && !addrCovered(ip, explicit) {
			cause := svcCIDRErr
			if cause == nil {
				cause = kubeadmErr
			}
			return out, discoveryError(fmt.Sprintf("no %s service CIDR for ClusterIP %s", fam, ip)+sourceNote(svcCIDRErr, kubeadmErr), cause)
		}
		if !addrCovered(ip, svcs) && !addrCovered(ip, explicit) {
			return out, discoveryError(fmt.Sprintf("kubernetes Service ClusterIP %s is outside every discovered service CIDR (inconsistent discovery)", ip)+sourceNote(svcCIDRErr, kubeadmErr), nil)
		}
	}

	out.APIServerCIDRs = prefixStrings(api)
	out.PodCIDRs = prefixStrings(pods)
	out.ServiceCIDRs = prefixStrings(svcs)
	for p := range ports {
		out.APIServerPorts = append(out.APIServerPorts, p)
	}
	slices.Sort(out.APIServerPorts)
	all := map[netip.Prefix]struct{}{}
	for _, set := range []map[netip.Prefix]struct{}{pods, svcs, explicit} {
		for p := range set {
			all[p] = struct{}{}
		}
	}
	out.ClusterCIDRs = prefixStrings(all)
	return out, nil
}

func prefixCovered(p netip.Prefix, set map[netip.Prefix]struct{}) bool {
	for s := range set {
		if s.Addr().Is6() == p.Addr().Is6() && s.Bits() <= p.Bits() && s.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func addrCovered(a netip.Addr, set map[netip.Prefix]struct{}) bool {
	for s := range set {
		if s.Contains(a) {
			return true
		}
	}
	return false
}

func familyPresent(set map[netip.Prefix]struct{}, v6 bool) bool {
	for s := range set {
		if s.Addr().Is6() == v6 {
			return true
		}
	}
	return false
}

func addPrefix(set map[netip.Prefix]struct{}, raw string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	set[p.Masked()] = struct{}{}
	return nil
}

func prefixStrings(set map[netip.Prefix]struct{}) []string {
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// parseKubeadmNetworking extracts networking.podSubnet / serviceSubnet (comma-separated
// for dual-stack) from a kubeadm ClusterConfiguration document.
func parseKubeadmNetworking(doc string) (pod, svc []string, err error) {
	if strings.TrimSpace(doc) == "" {
		return nil, nil, nil
	}
	var cc struct {
		Networking struct {
			PodSubnet     string `json:"podSubnet"`
			ServiceSubnet string `json:"serviceSubnet"`
		} `json:"networking"`
	}
	if err := yaml.Unmarshal([]byte(doc), &cc); err != nil {
		return nil, nil, err
	}
	split := func(s string) []string {
		var r []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				r = append(r, p)
			}
		}
		return r
	}
	return split(cc.Networking.PodSubnet), split(cc.Networking.ServiceSubnet), nil
}
