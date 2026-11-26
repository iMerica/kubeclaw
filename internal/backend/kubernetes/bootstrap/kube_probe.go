package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"strings"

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

// CheckCertificateAPIs discovers certificates.k8s.io/v1beta1 resources and
// lists ClusterTrustBundles in the cluster.
func (p *KubeClusterProbe) CheckCertificateAPIs(ctx context.Context) (CertificateAPIsStatus, error) {
	var out CertificateAPIsStatus
	if p == nil || p.clientset == nil {
		return out, fmt.Errorf("kubernetes clientset is nil")
	}

	resList, err := p.clientset.Discovery().ServerResourcesForGroupVersion(CertAPIGroupVersion)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return out, nil
		}
		return out, fmt.Errorf("discover %s: %w", CertAPIGroupVersion, err)
	}
	if resList != nil {
		for _, r := range resList.APIResources {
			switch r.Name {
			case "podcertificaterequests":
				out.HasPodCertificateRequest = true
			case "clustertrustbundles":
				out.HasClusterTrustBundle = true
			}
		}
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

	if out.HasClusterTrustBundle {
		bundles, err := p.clientset.CertificatesV1beta1().ClusterTrustBundles().List(ctx, metav1.ListOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return out, fmt.Errorf("list ClusterTrustBundles: %w", err)
			}
		} else {
			seen := make(map[string]struct{})
			for _, b := range bundles.Items {
				if b.Name != "" {
					if _, ok := seen[b.Name]; !ok {
						seen[b.Name] = struct{}{}
						out.TrustBundles = append(out.TrustBundles, b.Name)
					}
				}
				if b.Spec.SignerName != "" {
					if _, ok := seen[b.Spec.SignerName]; !ok {
						seen[b.Spec.SignerName] = struct{}{}
						out.TrustBundles = append(out.TrustBundles, b.Spec.SignerName)
					}
				}
			}
			slices.Sort(out.TrustBundles)
		}
	}

	return out, nil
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
	return probeRes, nil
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

func extractDNSLookupFamily(data map[string]string) string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		val := data[k]
		for _, line := range strings.Split(val, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "dns_lookup_family:") {
				v := strings.TrimSpace(strings.TrimPrefix(trimmed, "dns_lookup_family:"))
				if idx := strings.IndexByte(v, '#'); idx >= 0 {
					v = strings.TrimSpace(v[:idx])
				}
				return strings.Trim(v, `"'`)
			}
		}
	}
	return ""
}
