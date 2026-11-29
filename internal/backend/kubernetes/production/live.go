package production

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Agent Substrate v1.0.1 control-plane identity (see test/e2e/production live gate).
const (
	SubstrateNamespace = "ate-system"
	ateapiDeployment   = "ate-api-server"
	ateapiServerName   = "api.ate-system.svc"
	ateapiBundle       = "servicedns.podcert.ate.dev:identity:primary-bundle"
	ateapiClientSA     = "ate-client"
	// ProbeImage is busybox 1.37.0 (linux/arm64+amd64 index digest): /bin/sh and nc for the CNI probe.
	ProbeImage = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
)

// ErrUnreachable marks a cluster or control plane that could not be reached.
var ErrUnreachable = errors.New("cluster unreachable")

// LiveConfig selects the cluster and the namespaces a workload uses.
type LiveConfig struct {
	Kubeconfig string // empty: $KUBECONFIG or ~/.kube/config
	Context    string // empty: current context
	// Namespace is the workload namespace; the model gateway and probe namespaces derive from it.
	Namespace string
}

// GatewayNamespace and ProbeNamespace derive the per-workload support namespaces.
func GatewayNamespace(ns string) string { return ns + "-gw" }
func ProbeNamespace(ns string) string   { return ns + "-probe" }

// Live is a connected production backend.
type Live struct {
	Stack     *Stack
	Clientset kubernetes.Interface
	Env       bootstrap.EnvironmentOptions
	cfg       LiveConfig
	closers   []func()

	rest *rest.Config
	dyn  dynamic.Interface
	sub  substrate.SubstrateClient
}

// Close releases the control-plane tunnel and clients.
func (l *Live) Close() {
	for i := len(l.closers) - 1; i >= 0; i-- {
		l.closers[i]()
	}
	l.closers = nil
}

// RestConfig loads the kubeconfig for cfg.
func RestConfig(cfg LiveConfig) (*rest.Config, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if cfg.Kubeconfig != "" {
		rules.ExplicitPath = cfg.Kubeconfig
	}
	rc, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: cfg.Context}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("%w: kubeconfig: %v", ErrUnreachable, err)
	}
	rc.Timeout = 30 * time.Second
	rc.WarningHandler = rest.NoWarnings{}
	return rc, nil
}

// Connect builds every live client and the composed stack. It only reads the cluster and opens
// a tunnel to the control plane; it creates nothing.
func Connect(ctx context.Context, cfg LiveConfig) (*Live, error) {
	rc, err := RestConfig(cfg)
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if _, err := cs.Discovery().ServerVersion(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	l := &Live{Clientset: cs, cfg: cfg, rest: rc, dyn: dyn}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()

	port, stop, err := forwardAteapi(ctx, rc, cs)
	if err != nil {
		return nil, err
	}
	l.closers = append(l.closers, stop)
	roots, err := ateapiRoots(ctx, dyn)
	if err != nil {
		return nil, err
	}
	tok := func(c context.Context) (string, error) { return ateapiToken(c, cs) }
	target := fmt.Sprintf("passthrough:///127.0.0.1:%d", port)

	subClient, err := substrate.NewGRPCSubstrateClient(substrate.GRPCSubstrateClientConfig{
		Target: target, ServerName: ateapiServerName, RootCAs: roots, Token: tok, Dynamic: dyn,
	})
	if err != nil {
		return nil, err
	}
	l.closers = append(l.closers, func() { _ = subClient.Close() })
	l.sub = subClient
	// Persistence is the durableDir volume; snapshot fidelity keeps the runtime default
	// (ADR-016.1 rejects NONE on Kubernetes), as in the W4-P10 gate.
	subCfg := substrate.Config{
		Client:             subClient,
		SubstrateNamespace: SubstrateNamespace,
		VolumeKind:         substrate.VolumeKindDurableDir,
	}
	dir := NewActorDirectory(subCfg)
	egress, err := network.NewGRPCEgressPolicyClient(network.GRPCEgressPolicyClientConfig{
		Target: target, ServerName: ateapiServerName, RootCAs: roots, Token: tok, ResolveActor: dir.Resolve,
	})
	if err != nil {
		return nil, err
	}
	l.closers = append(l.closers, func() { _ = egress.Close() })

	inspector := nodeInspector(ctx, cs)
	gwNS := GatewayNamespace(cfg.Namespace)
	reg := network.NewContributionRegistry()
	netCfg, err := network.NewLiveConfig(ctx, network.LiveOptions{
		Clientset: cs, Dynamic: dyn, EgressClient: egress, CredentialContributions: reg,
		ProbeNamespace: ProbeNamespace(cfg.Namespace), ProbeImage: ProbeImage, ProbeTimeout: 120 * time.Second,
		NodeInspector: inspector,
		Base:          network.Config{ModelGatewayNamespace: gwNS},
	})
	if err != nil {
		return nil, err
	}
	subCfg.ClusterProbe = netCfg.ClusterProbe
	credClient, err := credential.NewLiveClient(credential.LiveClientConfig{
		Kube: cs, GatewayNamespace: gwNS, TenantSecretNamespaces: []string{cfg.Namespace},
	})
	if err != nil {
		return nil, err
	}
	modelApplier, err := model.NewClientSetApplier(cs)
	if err != nil {
		return nil, err
	}
	telApplier, err := telemetry.NewClientSetApplier(cs)
	if err != nil {
		return nil, err
	}
	l.Stack, err = NewStack(StackConfig{
		Registry: reg, Directory: dir, Network: netCfg,
		Cred:        credential.Config{Client: credClient, GatewayNamespace: gwNS},
		Substrate:   subCfg,
		SkipStorage: true,
		Model:       model.Options{Applier: modelApplier, GatewayNamespace: gwNS},
		Telemetry:   telemetry.Options{Applier: telApplier},
	})
	if err != nil {
		return nil, err
	}
	l.Env = bootstrap.EnvironmentOptions{NodeInspector: inspector, DryRun: true}
	ok = true
	return l, nil
}

// PlanEnvironment reports the cluster preparation the runtime needs. It never applies it.
func (l *Live) PlanEnvironment(ctx context.Context) (*bootstrap.EnvironmentPlan, error) {
	opts := l.Env
	opts.DryRun = true
	return bootstrap.ReconcileEnvironment(ctx, l.Clientset, opts)
}

// EnsureNamespaces creates the workload, model gateway and probe namespaces (idempotent).
func (l *Live) EnsureNamespaces(ctx context.Context) error {
	ns := l.cfg.Namespace
	for _, n := range []string{ns, GatewayNamespace(ns), ProbeNamespace(ns)} {
		_, err := l.Clientset.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: n, Labels: map[string]string{"app.kubernetes.io/managed-by": "kubeclaw"},
		}}, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create namespace %s: %w", n, err)
		}
	}
	return nil
}

// DeleteProbeNamespace removes the probe namespace. The workload and gateway namespaces hold
// user-created Secrets and are kept.
func (l *Live) DeleteProbeNamespace(ctx context.Context) error {
	err := l.Clientset.CoreV1().Namespaces().Delete(ctx, ProbeNamespace(l.cfg.Namespace), metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// WaitActorGone waits until the runtime reports the workload gone.
func (l *Live) WaitActorGone(ctx context.Context, in *intent.OpenClawIntent) error {
	ref := backend.WorkloadRefFromIntent(in)
	for {
		st, err := l.Stack.Runtime.Status(ctx, ref)
		if errors.Is(err, backend.ErrNotFound) || (err == nil && st.State == backend.WorkloadStateNotFound) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// forwardAteapi opens an in-process port-forward to a running ate-api-server pod.
func forwardAteapi(ctx context.Context, rc *rest.Config, cs kubernetes.Interface) (int, func(), error) {
	dep, err := cs.AppsV1().Deployments(SubstrateNamespace).Get(ctx, ateapiDeployment, metav1.GetOptions{})
	if err != nil {
		return 0, nil, fmt.Errorf("%w: control plane: %v", ErrUnreachable, err)
	}
	sel := metav1.FormatLabelSelector(dep.Spec.Selector)
	pod, err := runningPod(ctx, cs, SubstrateNamespace, sel)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: control plane: %v", ErrUnreachable, err)
	}
	port, stop, err := forwardPod(rc, SubstrateNamespace, pod, 443)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: control plane tunnel: %v", ErrUnreachable, err)
	}
	return port, stop, nil
}

// runningPod returns a running, non-terminating pod matching sel.
func runningPod(ctx context.Context, cs kubernetes.Interface, ns, sel string) (string, error) {
	pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: sel})
	if err != nil {
		return "", err
	}
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
			return p.Name, nil
		}
	}
	return "", errors.New("no running pod")
}

// forwardPod opens an in-process port-forward from a free loopback port to pod:remote.
func forwardPod(rc *rest.Config, ns, pod string, remote int) (int, func(), error) {
	tr, up, err := spdy.RoundTripperFor(rc)
	if err != nil {
		return 0, nil, err
	}
	u, err := url.Parse(strings.TrimRight(rc.Host, "/") + fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/portforward", ns, pod))
	if err != nil {
		return 0, nil, err
	}
	dialer := spdy.NewDialer(up, &http.Client{Transport: tr}, http.MethodPost, u)
	stopCh, readyCh := make(chan struct{}), make(chan struct{})
	fw, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, []string{fmt.Sprintf("0:%d", remote)}, stopCh, readyCh, io.Discard, io.Discard)
	if err != nil {
		return 0, nil, err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- fw.ForwardPorts() }()
	var once sync.Once
	stop := func() { once.Do(func() { close(stopCh) }) }
	select {
	case <-readyCh:
	case err := <-errCh:
		return 0, nil, err
	case <-time.After(30 * time.Second):
		stop()
		return 0, nil, errors.New("tunnel timed out")
	}
	ports, err := fw.GetPorts()
	if err != nil || len(ports) == 0 {
		stop()
		return 0, nil, fmt.Errorf("tunnel ports: %v", err)
	}
	return int(ports[0].Local), stop, nil
}

var ctbGVRs = []schema.GroupVersionResource{
	{Group: "certificates.k8s.io", Version: "v1", Resource: "clustertrustbundles"},
	{Group: "certificates.k8s.io", Version: "v1beta1", Resource: "clustertrustbundles"},
	{Group: "certificates.k8s.io", Version: "v1alpha1", Resource: "clustertrustbundles"},
}

func ateapiRoots(ctx context.Context, dyn dynamic.Interface) (*x509.CertPool, error) {
	var lastErr error
	for _, gvr := range ctbGVRs {
		o, err := dyn.Resource(gvr).Get(ctx, ateapiBundle, metav1.GetOptions{})
		if err != nil {
			lastErr = err
			continue
		}
		spec, _ := o.Object["spec"].(map[string]any)
		pem, _ := spec["trustBundle"].(string)
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, fmt.Errorf("%w: control plane trust bundle has no certificates", ErrUnreachable)
		}
		return pool, nil
	}
	return nil, fmt.Errorf("%w: control plane trust bundle: %v", ErrUnreachable, lastErr)
}

// ateapiToken requests a short-lived control-plane client token (audience api.ate-system.svc).
func ateapiToken(ctx context.Context, cs kubernetes.Interface) (string, error) {
	exp := int64(3600)
	tr, err := cs.CoreV1().ServiceAccounts(SubstrateNamespace).CreateToken(ctx, ateapiClientSA, &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{Audiences: []string{ateapiServerName}, ExpirationSeconds: &exp},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	return tr.Status.Token, nil
}

// nodeInspector returns a read-only node sysctl inspector when one exists for the cluster
// (kind nodes, read through docker exec). Otherwise nil: the node check then fails closed.
func nodeInspector(ctx context.Context, cs kubernetes.Interface) bootstrap.NodeSysctlInspector {
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || len(nodes.Items) == 0 {
		return nil
	}
	for _, n := range nodes.Items {
		if !strings.HasPrefix(n.Spec.ProviderID, "kind://") {
			return nil
		}
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil
	}
	return kindNodeInspector{}
}

type kindNodeInspector struct{}

func (kindNodeInspector) InspectNodes(ctx context.Context, nodes []corev1.Node) (bootstrap.NodeSysctlStatus, error) {
	st := bootstrap.NodeSysctlStatus{NodesChecked: len(nodes), AllProxyARPEnabled: true}
	for _, n := range nodes {
		out, err := exec.CommandContext(ctx, "docker", "exec", n.Name, "sysctl", "-n", "net.ipv4.conf.all.proxy_arp").Output()
		if err != nil {
			return st, fmt.Errorf("docker exec %s: %v", n.Name, err)
		}
		if strings.TrimSpace(string(out)) != "1" {
			st.AllProxyARPEnabled = false
			st.FailingNodes = append(st.FailingNodes, n.Name)
		}
	}
	return st, nil
}
