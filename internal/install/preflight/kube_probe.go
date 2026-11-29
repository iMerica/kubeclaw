package preflight

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultStorageClassAnnotation     = "storageclass.kubernetes.io/is-default-class"
	betaDefaultStorageClassAnnotation = "storageclass.beta.kubernetes.io/is-default-class"
)

// KubeProbe implements Probe using read-only Kubernetes API calls.
// It never creates workloads, namespaces, or mutates cluster state.
type KubeProbe struct {
	client    kubernetes.Interface
	discovery discovery.DiscoveryInterface
}

// NewKubeProbe constructs a read-only KubeProbe.
// If disc is nil, client.Discovery() is used.
func NewKubeProbe(client kubernetes.Interface, disc discovery.DiscoveryInterface) *KubeProbe {
	if disc == nil && client != nil {
		disc = client.Discovery()
	}
	return &KubeProbe{
		client:    client,
		discovery: disc,
	}
}

func (p *KubeProbe) ServerVersion(_ context.Context) (ServerVersionInfo, error) {
	if p == nil || p.discovery == nil {
		return ServerVersionInfo{}, fmt.Errorf("kubernetes discovery client is nil")
	}
	v, err := p.discovery.ServerVersion()
	if err != nil {
		return ServerVersionInfo{}, fmt.Errorf("discover server version: %w", err)
	}
	major, err := parseLeadingInt(v.Major)
	if err != nil {
		return ServerVersionInfo{}, fmt.Errorf("parse major version %q: %w", v.Major, err)
	}
	minor, err := parseLeadingInt(v.Minor)
	if err != nil {
		return ServerVersionInfo{}, fmt.Errorf("parse minor version %q: %w", v.Minor, err)
	}
	return ServerVersionInfo{
		Major:      major,
		Minor:      minor,
		GitVersion: v.GitVersion,
	}, nil
}

func (p *KubeProbe) Nodes(ctx context.Context) ([]NodeSummary, error) {
	if p == nil || p.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	list, err := p.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	out := make([]NodeSummary, 0, len(list.Items))
	for _, n := range list.Items {
		ready := false
		for _, cond := range n.Status.Conditions {
			if cond.Type == corev1.NodeReady && cond.Status == corev1.ConditionTrue {
				ready = true
				break
			}
		}
		out = append(out, NodeSummary{
			Name:         n.Name,
			Architecture: n.Status.NodeInfo.Architecture,
			OS:           n.Status.NodeInfo.OperatingSystem,
			Ready:        ready,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (p *KubeProbe) APIResources(_ context.Context) (APICapabilities, error) {
	if p == nil || p.discovery == nil {
		return APICapabilities{}, fmt.Errorf("kubernetes discovery client is nil")
	}
	_, lists, err := p.discovery.ServerGroupsAndResources()
	if err != nil && !discovery.IsGroupDiscoveryFailedError(err) {
		return APICapabilities{}, fmt.Errorf("discover server API resources: %w", err)
	}
	var caps APICapabilities
	for _, list := range lists {
		if list == nil {
			continue
		}
		gv := list.GroupVersion
		for _, r := range list.APIResources {
			switch {
			case (gv == "certificates.k8s.io/v1beta1" || gv == "certificates.k8s.io/v1") && r.Kind == "PodCertificateRequest":
				caps.HasPodCertificateRequest = true
			case (gv == "certificates.k8s.io/v1beta1" || gv == "certificates.k8s.io/v1") && r.Kind == "ClusterTrustBundle":
				caps.HasClusterTrustBundle = true
			case gv == "networking.k8s.io/v1" && r.Kind == "NetworkPolicy":
				caps.HasNetworkPolicy = true
			case gv == "gateway.networking.k8s.io/v1" && r.Kind == "Gateway":
				caps.HasGatewayAPI = true
			case gv == "ate.dev/v1" && r.Kind == "SandboxConfig":
				caps.HasSubstrateSandboxCfg = true
			}
		}
	}
	return caps, nil
}

func (p *KubeProbe) RuntimeClasses(ctx context.Context) ([]RuntimeClassSummary, error) {
	if p == nil || p.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	list, err := p.client.NodeV1().RuntimeClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list runtimeclasses: %w", err)
	}
	out := make([]RuntimeClassSummary, 0, len(list.Items))
	for _, rc := range list.Items {
		out = append(out, RuntimeClassSummary{
			Name:    rc.Name,
			Handler: rc.Handler,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// knownCNI maps DaemonSet name substrings in kube-system to CNI identity and
// whether that CNI enforces Kubernetes NetworkPolicy.
var knownCNIs = []struct {
	match          string
	name           string
	enforcesPolicy bool
}{
	{match: "cilium", name: "cilium", enforcesPolicy: true},
	{match: "calico-node", name: "calico", enforcesPolicy: true},
	{match: "anetd", name: "gke-dataplane-v2", enforcesPolicy: true},
	{match: "kindnet", name: "kindnetd", enforcesPolicy: true},
	{match: "antrea-agent", name: "antrea", enforcesPolicy: true},
	{match: "weave-net", name: "weave", enforcesPolicy: true},
	{match: "kube-flannel", name: "flannel", enforcesPolicy: false},
	{match: "flannel", name: "flannel", enforcesPolicy: false},
}

func (p *KubeProbe) CNI(ctx context.Context) (CNIStatus, error) {
	if p == nil || p.client == nil {
		return CNIStatus{}, fmt.Errorf("kubernetes client is nil")
	}
	dsList, err := p.client.AppsV1().DaemonSets("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return CNIStatus{}, fmt.Errorf("list kube-system daemonsets: %w", err)
	}
	for _, ds := range dsList.Items {
		lower := strings.ToLower(ds.Name)
		for _, k := range knownCNIs {
			if strings.Contains(lower, k.match) {
				return CNIStatus{
					Name:           k.name,
					EnforcesPolicy: k.enforcesPolicy,
					Known:          true,
					Details:        fmt.Sprintf("detected DaemonSet kube-system/%s", ds.Name),
				}, nil
			}
		}
	}
	return CNIStatus{
		Name:           "unknown",
		EnforcesPolicy: false,
		Known:          false,
		Details:        "no recognized NetworkPolicy-enforcing CNI DaemonSet found in kube-system",
	}, nil
}

func (p *KubeProbe) StorageClasses(ctx context.Context) ([]StorageClassSummary, error) {
	if p == nil || p.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	list, err := p.client.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list storageclasses: %w", err)
	}
	out := make([]StorageClassSummary, 0, len(list.Items))
	for _, sc := range list.Items {
		isDef := sc.Annotations[defaultStorageClassAnnotation] == "true" ||
			sc.Annotations[betaDefaultStorageClassAnnotation] == "true"
		out = append(out, StorageClassSummary{
			Name:      sc.Name,
			IsDefault: isDef,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

var requiredInstallPrivileges = []struct {
	group    string
	resource string
	verb     string
}{
	{group: "apiextensions.k8s.io", resource: "customresourcedefinitions", verb: "create"},
	{group: "rbac.authorization.k8s.io", resource: "clusterroles", verb: "create"},
	{group: "apps", resource: "daemonsets", verb: "create"},
	{group: "", resource: "namespaces", verb: "create"},
}

func (p *KubeProbe) PrivilegedInstallAccess(ctx context.Context) (PrivilegeStatus, error) {
	if p == nil || p.client == nil {
		return PrivilegeStatus{}, fmt.Errorf("kubernetes client is nil")
	}
	status := PrivilegeStatus{AllAllowed: true}
	for _, req := range requiredInstallPrivileges {
		ssar := &authv1.SelfSubjectAccessReview{
			Spec: authv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authv1.ResourceAttributes{
					Group:    req.group,
					Resource: req.resource,
					Verb:     req.verb,
				},
			},
		}
		res, err := p.client.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, ssar, metav1.CreateOptions{})
		if err != nil {
			return PrivilegeStatus{}, fmt.Errorf("selfsubjectaccessreview %s %s/%s: %w", req.verb, req.group, req.resource, err)
		}
		if !res.Status.Allowed {
			status.AllAllowed = false
			status.Missing = append(status.Missing, PrivilegeRequirement{
				Group:    req.group,
				Resource: req.resource,
				Verb:     req.verb,
				Allowed:  false,
			})
		}
	}
	return status, nil
}

func parseLeadingInt(s string) (int, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("no leading digits in %q", s)
	}
	return strconv.Atoi(s[:i])
}
