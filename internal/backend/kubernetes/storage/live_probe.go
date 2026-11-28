package storage

import (
	"context"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// CSIDriverConfigGVR is the Agent Substrate v1.0.1 cluster-scoped CSIDriverConfig.
var CSIDriverConfigGVR = schema.GroupVersionResource{Group: "ate.dev", Version: "v1", Resource: "csidriverconfigs"}

// ObjectStoreProber checks object-store reachability with credentials.
type ObjectStoreProber interface {
	HeadBucket(ctx context.Context) error
}

// NodeSocketVerifier proves the atelet node CSI socket is reachable. The
// Kubernetes API cannot show this; without a verifier NodeSocketReady stays
// false and ExternalVolumes is never reported ready.
type NodeSocketVerifier func(ctx context.Context, socketPath string) error

// LiveCapabilityProbeConfig configures LiveCapabilityProbe.
type LiveCapabilityProbeConfig struct {
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	// AteapiNamespace/AteapiDeployment locate ate-api-server (defaults
	// ate-system/ate-api-server) to read its --preview gate.
	AteapiNamespace  string
	AteapiDeployment string
	// CSIDriverConfigName selects a CSIDriverConfig; empty requires exactly one.
	CSIDriverConfigName string
	// StorageClassName selects the StorageClass; empty requires exactly one
	// whose provisioner equals the CSIDriverConfig driverName.
	StorageClassName string
	ObjectStore      ObjectStoreProber
	NodeSocket       NodeSocketVerifier
}

// LiveCapabilityProbe implements StorageCapabilityProbe against the live
// cluster. Read-only. API read failures return errors (fail closed); a
// missing or unverifiable prerequisite leaves its capability false.
type LiveCapabilityProbe struct{ cfg LiveCapabilityProbeConfig }

var _ StorageCapabilityProbe = (*LiveCapabilityProbe)(nil)

// NewLiveCapabilityProbe validates cfg.
func NewLiveCapabilityProbe(cfg LiveCapabilityProbeConfig) (*LiveCapabilityProbe, error) {
	if cfg.Kube == nil || cfg.Dynamic == nil {
		return nil, storageUnavailable("live storage probe requires Kubernetes and dynamic clients")
	}
	if cfg.ObjectStore == nil {
		return nil, storageUnavailable("live storage probe requires an object-store prober")
	}
	if cfg.AteapiNamespace == "" {
		cfg.AteapiNamespace = "ate-system"
	}
	if cfg.AteapiDeployment == "" {
		cfg.AteapiDeployment = "ate-api-server"
	}
	return &LiveCapabilityProbe{cfg: cfg}, nil
}

// previewFeatures parses --preview flags from container args. Repeated flags
// are merged; "--preview" followed by a separate value is supported.
func previewFeatures(args []string) map[string]bool {
	out := map[string]bool{}
	add := func(v string) {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out[f] = true
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--preview="):
			add(strings.TrimPrefix(a, "--preview="))
		case a == "--preview" && i+1 < len(args):
			add(args[i+1])
			i++
		}
	}
	return out
}

// ProbeStorageCapabilities implements StorageCapabilityProbe.
func (p *LiveCapabilityProbe) ProbeStorageCapabilities(ctx context.Context) (ClusterStorageCapabilities, error) {
	var caps ClusterStorageCapabilities
	var notes []string

	dep, err := p.cfg.Kube.AppsV1().Deployments(p.cfg.AteapiNamespace).Get(ctx, p.cfg.AteapiDeployment, metav1.GetOptions{})
	if err != nil {
		return ClusterStorageCapabilities{}, storageUnavailable("cannot read the ate-api-server Deployment to probe preview gates")
	}
	var args []string
	for _, c := range dep.Spec.Template.Spec.Containers {
		args = append(args, c.Command...)
		args = append(args, c.Args...)
	}
	caps.PreviewGateEnabled = previewFeatures(args)["ExternalVolumes"]
	if !caps.PreviewGateEnabled {
		notes = append(notes, "ExternalVolumes preview gate off")
	}

	if caps.PreviewGateEnabled {
		if err := p.probeCSI(ctx, &caps, &notes); err != nil {
			return ClusterStorageCapabilities{}, err
		}
	}

	if err := p.cfg.ObjectStore.HeadBucket(ctx); err != nil {
		notes = append(notes, "object store unavailable")
	} else {
		caps.ObjectStoreAvailable = true
	}

	caps.ExternalVolumesAvailable = caps.PreviewGateEnabled && caps.CSIDriverConfigReady && caps.UsePodIdentity && caps.NodeSocketReady
	caps.Details = strings.Join(notes, "; ")
	return caps, nil
}

func (p *LiveCapabilityProbe) probeCSI(ctx context.Context, caps *ClusterStorageCapabilities, notes *[]string) error {
	list, err := p.cfg.Dynamic.Resource(CSIDriverConfigGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return storageUnavailable("cannot list CSIDriverConfigs")
	}
	var sel *unstructured.Unstructured
	for i := range list.Items {
		it := &list.Items[i]
		if p.cfg.CSIDriverConfigName == "" || it.GetName() == p.cfg.CSIDriverConfigName {
			if sel != nil {
				*notes = append(*notes, "CSIDriverConfig ambiguous")
				return nil
			}
			sel = it
		}
	}
	if sel == nil {
		*notes = append(*notes, "no CSIDriverConfig")
		return nil
	}
	driver, _, _ := unstructured.NestedString(sel.Object, "spec", "driverName")
	endpoint, _, _ := unstructured.NestedString(sel.Object, "spec", "controllerEndpoint")
	tlsOn, _, _ := unstructured.NestedBool(sel.Object, "spec", "tls", "enabled")
	podID, _, _ := unstructured.NestedBool(sel.Object, "spec", "tls", "usePodIdentity")
	sock, _, _ := unstructured.NestedString(sel.Object, "spec", "nodeSocketOverride")
	if driver == "" || endpoint == "" {
		*notes = append(*notes, "CSIDriverConfig incomplete")
		return nil
	}
	caps.CSIDriverConfigName = sel.GetName()
	caps.ControllerEndpoint = endpoint
	caps.UsePodIdentity = tlsOn && podID
	if !caps.UsePodIdentity {
		*notes = append(*notes, "CSIDriverConfig without TLS pod identity")
	}

	scs, err := p.cfg.Kube.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return storageUnavailable("cannot list StorageClasses")
	}
	matches := 0
	for _, sc := range scs.Items {
		if sc.Provisioner != driver {
			continue
		}
		if p.cfg.StorageClassName == "" || sc.Name == p.cfg.StorageClassName {
			matches++
			caps.StorageClassName = sc.Name
		}
	}
	if matches != 1 {
		caps.StorageClassName = ""
		*notes = append(*notes, fmt.Sprintf("%d StorageClasses match the CSI driver", matches))
		return nil
	}
	caps.CSIDriverConfigReady = true

	if sock == "" {
		sock = "unix:///var/lib/kubelet/plugins/" + driver + "/csi.sock"
	}
	caps.NodeSocketPath = sock
	if p.cfg.NodeSocket == nil {
		*notes = append(*notes, "node CSI socket unverified")
		return nil
	}
	if err := p.cfg.NodeSocket(ctx, sock); err != nil {
		*notes = append(*notes, "node CSI socket unreachable")
		return nil
	}
	caps.NodeSocketReady = true
	return nil
}
