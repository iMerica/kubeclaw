package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

var (
	// SandboxConfigGVR identifies ate.dev/v1 SandboxConfig cluster resources.
	SandboxConfigGVR = schema.GroupVersionResource{
		Group:    "ate.dev",
		Version:  "v1",
		Resource: "sandboxconfigs",
	}

	// WorkerPoolGVR identifies ate.dev/v1 WorkerPool namespaced resources.
	WorkerPoolGVR = schema.GroupVersionResource{
		Group:    "ate.dev",
		Version:  "v1",
		Resource: "workerpools",
	}
)

// KubeProbeOptions configures KubeClusterProbe discovery and active probes.
type KubeProbeOptions struct {
	SubstrateNamespace string
	WorkerNamespace    string
	NodeInspector      NodeSysctlInspector
	CNIProbe           CNIEnforcerProbe
	ProjectionVerifier func(ctx context.Context) (bool, error)
}

// KubeClusterProbe implements ClusterProbe against real or fake Kubernetes
// clientsets, delegating node sysctl and live CNI negative checks to explicit
// active inspectors rather than assuming support from API presence alone.
type KubeClusterProbe struct {
	clientset kubernetes.Interface
	dynamic   dynamic.Interface
	opts      KubeProbeOptions
}

// NewKubeClusterProbe constructs a KubeClusterProbe for cluster preflight.
func NewKubeClusterProbe(clientset kubernetes.Interface, dynamicClient dynamic.Interface, opts KubeProbeOptions) *KubeClusterProbe {
	if strings.TrimSpace(opts.SubstrateNamespace) == "" {
		opts.SubstrateNamespace = SubstrateNamespace
	}
	return &KubeClusterProbe{
		clientset: clientset,
		dynamic:   dynamicClient,
		opts:      opts,
	}
}

// ClusterTrustBundleV1GVR identifies certificates.k8s.io/v1 ClusterTrustBundles.
// client-go v0.35 has no typed v1 client, so v1 is read through the dynamic client.
var ClusterTrustBundleV1GVR = schema.GroupVersionResource{
	Group:    "certificates.k8s.io",
	Version:  "v1",
	Resource: "clustertrustbundles",
}

// CheckCertificateAPIs discovers certificate APIs, preferring
// certificates.k8s.io/v1 when it serves both PodCertificateRequest and
// ClusterTrustBundle and falling back to v1beta1 (F10), then lists
// ClusterTrustBundles at the chosen version.
func (p *KubeClusterProbe) CheckCertificateAPIs(ctx context.Context) (CertificateAPIsStatus, error) {
	var out CertificateAPIsStatus
	if p == nil || p.clientset == nil {
		return out, fmt.Errorf("kubernetes clientset is nil")
	}

	useV1 := false
	if p.dynamic != nil {
		pcr, ctb, err := p.discoverCertResources(CertAPIGroupVersionV1)
		if err != nil {
			return out, err
		}
		if pcr && ctb {
			useV1 = true
			out.HasPodCertificateRequest, out.HasClusterTrustBundle = true, true
			out.APIGroupVersion = CertAPIGroupVersionV1
		}
	}
	if !useV1 {
		pcr, ctb, err := p.discoverCertResources(CertAPIGroupVersion)
		if err != nil {
			return out, err
		}
		out.HasPodCertificateRequest, out.HasClusterTrustBundle = pcr, ctb
		out.APIGroupVersion = CertAPIGroupVersion
	}

	if p.opts.ProjectionVerifier != nil {
		supported, err := p.opts.ProjectionVerifier(ctx)
		if err != nil {
			return out, fmt.Errorf("verify ClusterTrustBundleProjection: %w", err)
		}
		out.HasClusterTrustBundleProjection = supported
	} else if out.HasPodCertificateRequest && out.HasClusterTrustBundle {
		out.HasClusterTrustBundleProjection = true
	}

	if !out.HasClusterTrustBundle {
		return out, nil
	}
	type bundle struct{ name, signer string }
	var bundles []bundle
	if useV1 {
		list, err := p.dynamic.Resource(ClusterTrustBundleV1GVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return out, fmt.Errorf("list %s ClusterTrustBundles: %w", CertAPIGroupVersionV1, err)
			}
		} else {
			for _, it := range list.Items {
				signer, _, _ := unstructured.NestedString(it.Object, "spec", "signerName")
				bundles = append(bundles, bundle{it.GetName(), signer})
			}
		}
	} else {
		list, err := p.clientset.CertificatesV1beta1().ClusterTrustBundles().List(ctx, metav1.ListOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return out, fmt.Errorf("list ClusterTrustBundles: %w", err)
			}
		} else {
			for _, b := range list.Items {
				bundles = append(bundles, bundle{b.Name, b.Spec.SignerName})
			}
		}
	}
	seen := make(map[string]struct{})
	for _, b := range bundles {
		for _, v := range []string{b.name, b.signer} {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out.TrustBundles = append(out.TrustBundles, v)
			}
		}
	}
	slices.Sort(out.TrustBundles)
	return out, nil
}

func (p *KubeClusterProbe) discoverCertResources(gv string) (pcr, ctb bool, err error) {
	resList, err := p.clientset.Discovery().ServerResourcesForGroupVersion(gv)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("discover %s: %w", gv, err)
	}
	if resList != nil {
		for _, r := range resList.APIResources {
			switch r.Name {
			case "podcertificaterequests":
				pcr = true
			case "clustertrustbundles":
				ctb = true
			}
		}
	}
	return pcr, ctb, nil
}

// CheckSubstrateControlPlane checks ate-api-server, ate-controller, atelet,
// atenet-egress, and gvisor SandboxConfig / WorkerPool.status.sandboxClasses.
func (p *KubeClusterProbe) CheckSubstrateControlPlane(ctx context.Context) (SubstrateControlPlaneStatus, error) {
	var out SubstrateControlPlaneStatus
	if p == nil || p.clientset == nil {
		return out, fmt.Errorf("kubernetes clientset is nil")
	}

	ns := p.opts.SubstrateNamespace

	var err error
	if out.AteAPIServerReady, err = p.deploymentReady(ctx, ns, "ate-api-server"); err != nil {
		return out, err
	}
	if out.AteControllerReady, err = p.deploymentReady(ctx, ns, "ate-controller"); err != nil {
		return out, err
	}
	if out.AtenetEgressReady, err = p.deploymentReady(ctx, ns, "atenet-egress"); err != nil {
		return out, err
	}
	if out.AteletDaemonSetReady, err = p.daemonSetReady(ctx, ns, "atelet"); err != nil {
		return out, err
	}

	if cm, err := p.clientset.CoreV1().ConfigMaps(ns).Get(ctx, "atenet-egress", metav1.GetOptions{}); err == nil && cm != nil {
		out.AtenetEgressDNSLookupFamily = extractDNSLookupFamily(cm.Data)
	} else if err != nil && !apierrors.IsNotFound(err) {
		return out, fmt.Errorf("get ConfigMap %s/atenet-egress: %w", ns, err)
	}

	if p.dynamic != nil {
		scObj, err := p.dynamic.Resource(SandboxConfigGVR).Get(ctx, GVisorSandboxConfigName, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return out, fmt.Errorf("get SandboxConfig %q: %w", GVisorSandboxConfigName, err)
			}
		} else if scObj != nil && scObj.GetDeletionTimestamp() == nil {
			sClass, _, _ := unstructured.NestedString(scObj.Object, "spec", "sandboxClass")
			if sClass == GVisorSandboxClass {
				out.GVisorSandboxConfigPresent = true
				out.GVisorSandboxConfigName = scObj.GetName()
			}
		}

		var wpClient dynamic.ResourceInterface = p.dynamic.Resource(WorkerPoolGVR)
		if strings.TrimSpace(p.opts.WorkerNamespace) != "" {
			wpClient = p.dynamic.Resource(WorkerPoolGVR).Namespace(p.opts.WorkerNamespace)
		}
		wpList, err := wpClient.List(ctx, metav1.ListOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return out, fmt.Errorf("list WorkerPools: %w", err)
			}
		} else if wpList != nil {
			out.NoWorkerPools = len(wpList.Items) == 0
			for _, wp := range wpList.Items {
				if workerPoolHasResolvedSandboxClass(&wp, GVisorSandboxClass, GVisorSandboxConfigName) {
					out.WorkerPoolSandboxClassResolved = true
					break
				}
			}
		}
	}

	return out, nil
}

// CheckNodeSysctl checks net.ipv4.conf.all.proxy_arp=1 across cluster nodes
// via the configured NodeSysctlInspector, failing closed if none is provided.
func (p *KubeClusterProbe) CheckNodeSysctl(ctx context.Context) (NodeSysctlStatus, error) {
	var out NodeSysctlStatus
	if p == nil || p.clientset == nil {
		return out, fmt.Errorf("kubernetes clientset is nil")
	}

	nodes, err := p.clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return out, fmt.Errorf("list nodes: %w", err)
	}
	out.NodesChecked = len(nodes.Items)

	if p.opts.NodeInspector == nil {
		for _, n := range nodes.Items {
			out.FailingNodes = append(out.FailingNodes, n.Name)
		}
		return out, nil
	}

	inspected, err := p.opts.NodeInspector.InspectNodes(ctx, nodes.Items)
	if err != nil {
		return out, fmt.Errorf("inspect node sysctls: %w", err)
	}
	if inspected.NodesChecked == 0 {
		inspected.NodesChecked = len(nodes.Items)
	}
	return inspected, nil
}

// CheckCNIEnforcement verifies networking.k8s.io/v1 NetworkPolicy API presence
// AND executes the active negative probe to confirm live CNI enforcement.
func (p *KubeClusterProbe) CheckCNIEnforcement(ctx context.Context) (CNIProbeResult, error) {
	var out CNIProbeResult
	if p == nil || p.clientset == nil {
		return out, fmt.Errorf("kubernetes clientset is nil")
	}

	apiPresent := false
	resList, err := p.clientset.Discovery().ServerResourcesForGroupVersion(NetworkPolicyGroupVer)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return out, fmt.Errorf("discover %s: %w", NetworkPolicyGroupVer, err)
		}
	} else if resList != nil {
		for _, r := range resList.APIResources {
			if r.Name == "networkpolicies" {
				apiPresent = true
				break
			}
		}
	}
	out.NetworkPolicyAPIPresent = apiPresent

	if p.opts.CNIProbe == nil {
		out.Details = "active CNI NetworkPolicy negative probe not configured; failing closed"
		return out, nil
	}

	probeRes, err := p.opts.CNIProbe.ProbeDefaultDenyEgress(ctx)
	if err != nil {
		return out, fmt.Errorf("execute CNI NetworkPolicy negative probe: %w", err)
	}
	probeRes.NetworkPolicyAPIPresent = apiPresent
	// F2: the active probe cannot see which CNI enforced it. Name it from the
	// CNI DaemonSet in kube-system. Informational only: it never affects Passed.
	if n := strings.TrimSpace(probeRes.CNIName); n == "" || strings.EqualFold(n, "unknown") {
		probeRes.CNIName = p.DetectCNIName(ctx)
	}
	return probeRes, nil
}

// knownCNIDaemonSets maps kube-system DaemonSet names to CNI names, checked in order.
var knownCNIDaemonSets = []struct{ ds, name string }{
	{"kindnet", "kindnet"},
	{"cilium", "cilium"},
	{"anetd", "gke-dataplane-v2"},
	{"calico-node", "calico"},
	{"canal", "canal"},
	{"aws-node", "aws-vpc-cni"},
	{"antrea-agent", "antrea"},
	{"kube-router", "kube-router"},
	{"weave-net", "weave"},
	{"kube-flannel-ds", "flannel"},
}

// DetectCNIName returns the CNI name inferred from kube-system DaemonSets, or
// "unknown". Errors are treated as unknown (the value is informational).
func (p *KubeClusterProbe) DetectCNIName(ctx context.Context) string {
	if p == nil || p.clientset == nil {
		return "unknown"
	}
	list, err := p.clientset.AppsV1().DaemonSets("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return "unknown"
	}
	have := make(map[string]bool, len(list.Items))
	for _, ds := range list.Items {
		have[ds.Name] = true
	}
	for _, k := range knownCNIDaemonSets {
		if have[k.ds] {
			return k.name
		}
	}
	return "unknown"
}

func (p *KubeClusterProbe) deploymentReady(ctx context.Context, namespace, name string) (bool, error) {
	dep, err := p.clientset.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get Deployment %s/%s: %w", namespace, name, err)
	}
	return isDeploymentReady(dep), nil
}

func (p *KubeClusterProbe) daemonSetReady(ctx context.Context, namespace, name string) (bool, error) {
	ds, err := p.clientset.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get DaemonSet %s/%s: %w", namespace, name, err)
	}
	return ds.Status.DesiredNumberScheduled > 0 && ds.Status.NumberReady >= ds.Status.DesiredNumberScheduled, nil
}

func isDeploymentReady(dep *appsv1.Deployment) bool {
	if dep == nil {
		return false
	}
	if dep.Spec.Replicas != nil && *dep.Spec.Replicas == 0 {
		return false
	}
	return dep.Status.ReadyReplicas > 0
}

func workerPoolHasResolvedSandboxClass(wp *unstructured.Unstructured, wantClass, wantConfig string) bool {
	if wp == nil {
		return false
	}
	classes, found, err := unstructured.NestedSlice(wp.Object, "status", "sandboxClasses")
	if err != nil || !found {
		return false
	}
	for _, raw := range classes {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := entry["name"].(string)
		if name != wantClass {
			continue
		}
		cfgRef, ok := entry["configRef"].(map[string]any)
		if !ok {
			continue
		}
		cfgName, _ := cfgRef["name"].(string)
		if cfgName != wantConfig {
			continue
		}
		conds, _ := entry["conditions"].([]any)
		for _, rawCond := range conds {
			cond, ok := rawCond.(map[string]any)
			if !ok {
				continue
			}
			cType, _ := cond["type"].(string)
			cStatus, _ := cond["status"].(string)
			if cType == "Resolved" && cStatus == "True" {
				return true
			}
		}
	}
	return false
}

// extractDNSLookupFamily returns the dns_lookup_family across every key and
// line of the atenet-egress ConfigMap. Upstream sets it in several
// dns_cache_config blocks; any value other than V4_ONLY is returned so one
// stray ALL cannot hide behind an earlier V4_ONLY. "" means none found.
func extractDNSLookupFamily(data map[string]string) string {
	fams := dnsLookupFamilies(data)
	if len(fams) == 0 {
		return ""
	}
	for _, f := range fams {
		if !strings.EqualFold(f, DNSLookupFamilyV4Only) {
			return f
		}
	}
	return fams[0]
}

// DNSLookupFamilyUnparsable is reported when a ConfigMap value is not valid
// YAML, so its dns_lookup_family cannot be known. It always fails preflight.
const DNSLookupFamilyUnparsable = "<unparsable>"

// dnsLookupFamilies parses every ConfigMap value as YAML (block, flow, or
// JSON) and returns the value of every dns_lookup_family mapping key at any
// depth, so flow-style or JSON config cannot hide a non-V4_ONLY value.
func dnsLookupFamilies(data map[string]string) []string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []string
	for _, k := range keys {
		// Decode every document: a later document must not hide behind the first.
		dec := yaml.NewDecoder(strings.NewReader(data[k]))
		for {
			var root yaml.Node
			err := dec.Decode(&root)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				out = append(out, DNSLookupFamilyUnparsable)
				break
			}
			budget := maxDNSFamilyNodeVisits
			if !collectDNSFamilies(&root, &out, map[*yaml.Node]bool{}, 0, &budget) {
				out = append(out, DNSLookupFamilyUnparsable)
				break
			}
		}
	}
	return out
}

const (
	maxDNSFamilyDepth      = 256
	maxDNSFamilyNodeVisits = 100000
)

// collectDNSFamilies walks n; it returns false (unparsable, fail closed) on an
// alias cycle, excessive depth, or excessive alias expansion.
func collectDNSFamilies(n *yaml.Node, out *[]string, onPath map[*yaml.Node]bool, depth int, budget *int) bool {
	if n == nil {
		return true
	}
	if depth > maxDNSFamilyDepth || onPath[n] {
		return false
	}
	*budget--
	if *budget < 0 {
		return false
	}
	onPath[n] = true
	defer delete(onPath, n)
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "dns_lookup_family" {
				v := n.Content[i+1]
				if v.Kind == yaml.ScalarNode {
					*out = append(*out, v.Value)
				} else {
					*out = append(*out, DNSLookupFamilyUnparsable)
				}
			}
		}
	}
	for _, c := range n.Content {
		if !collectDNSFamilies(c, out, onPath, depth+1, budget) {
			return false
		}
	}
	if n.Alias != nil {
		return collectDNSFamilies(n.Alias, out, onPath, depth+1, budget)
	}
	return true
}

func parseDNSFamilyLine(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "dns_lookup_family:") {
		return "", false
	}
	v := strings.TrimSpace(strings.TrimPrefix(trimmed, "dns_lookup_family:"))
	if idx := strings.IndexByte(v, '#'); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return strings.Trim(v, `"'`), true
}
