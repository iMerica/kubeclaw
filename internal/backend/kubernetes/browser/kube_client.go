package browser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// KubeBrowserClient is the live BrowserClient for the ADR-016.2 standalone gVisor Pod topology.
// It applies the audited ServiceAccount, NetworkPolicy (before the Pod, so default deny is in
// place first), Service and Pod with client-go, and holds each broker pod's ADR-015 capability in
// memory only. A capability is never written to the API server: the Pod carries its SHA-256.
//
// Rotation: a capability is bound to one Pod UID. When the Pod is recreated (spec change, broker or
// Chromium exit, controller restart with no in-memory capability), a new capability is generated.
type KubeBrowserClient struct {
	client kubernetes.Interface

	// DeleteTimeout bounds waiting for an old broker Pod to disappear before recreating it.
	DeleteTimeout time.Duration
	// PollInterval is the delete-wait poll interval.
	PollInterval time.Duration

	mu   sync.Mutex
	live map[string]liveBroker
}

type liveBroker struct {
	podUID     string
	specSHA256 string
	brokerHost string
	capability *brokerCapability
}

var _ BrowserClient = (*KubeBrowserClient)(nil)

// NewKubeBrowserClient returns a live client. A nil clientset fails closed.
func NewKubeBrowserClient(c kubernetes.Interface) (*KubeBrowserClient, error) {
	if c == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"browser client requires a Kubernetes clientset", "provide a kubernetes.Interface", nil,
		)
	}
	return &KubeBrowserClient{
		client:        c,
		DeleteTimeout: 90 * time.Second,
		PollInterval:  500 * time.Millisecond,
		live:          map[string]liveBroker{},
	}, nil
}

func kubeErr(code backend.ErrorCode, op string, err error) error {
	// Only the operation and the API reason are kept; server messages are not echoed.
	reason := string(apierrors.ReasonForError(err))
	if reason == "" {
		reason = "request failed"
	}
	return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, code,
		fmt.Sprintf("browser %s: %s", op, reason), "check cluster connectivity and RBAC for the browser namespace", nil)
}

// ownerSelector selects every browser resource of one workload, in any namespace.
func ownerSelector(ref backend.WorkloadRef) string {
	ns := strings.TrimSpace(ref.Namespace)
	if ns == "" {
		ns = "default"
	}
	tenant := sanitizeDNSLabel(ns)
	if tenant == "" {
		tenant = "default"
	}
	return labels.SelectorFromSet(labels.Set{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelComponent:           ComponentBrowserValue,
		LabelOwningNamespace:     tenant,
		LabelOwningWorkload:      hashedDNSLabel(sanitizeDNSLabel(ref.Name), ref.Name, 63),
	}).String()
}

// ApplyBrowser audits spec and reconciles it. Only the runtimeclass-pod topology is accepted.
func (k *KubeBrowserClient) ApplyBrowser(ctx context.Context, spec *CompiledBrowser) (BrowserStatus, error) {
	if spec == nil || !spec.Enabled {
		return BrowserStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cannot apply disabled or nil browser spec", "skip ApplyBrowser when tools.browser=false", intent.ErrValidation)
	}
	if spec.Topology != TopologyRuntimeClassPod {
		return BrowserStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"live browser client supports only the runtimeclass-pod topology (ADR-016.2)", "use the default topology", nil)
	}
	if err := AuditCompiledBrowser(spec); err != nil {
		return BrowserStatus{}, err
	}
	capability := spec.Capability()
	if !validCapability(capability) || CapabilityDigest(capability) != spec.Session.CapabilitySHA256 {
		return BrowserStatus{}, auditViolation("compiled browser spec carries no valid broker capability (compile it with Compile)")
	}
	ns := spec.Pod.Namespace
	if err := k.ensureNamespace(ctx, ns); err != nil {
		return BrowserStatus{}, err
	}
	if err := k.applyServiceAccount(ctx, spec.ServiceAccount); err != nil {
		return BrowserStatus{}, err
	}
	if err := k.applyNetworkPolicy(ctx, spec.BrowserNetworkPolicy); err != nil {
		return BrowserStatus{}, err
	}
	if err := k.applyService(ctx, spec.Service); err != nil {
		return BrowserStatus{}, err
	}
	pod, err := k.applyPod(ctx, spec)
	if err != nil {
		return BrowserStatus{}, err
	}
	return podStatus(spec.Ref, pod, spec.Session.BrokerEndpoint, spec.Session.SessionID), nil
}

func (k *KubeBrowserClient) ensureNamespace(ctx context.Context, name string) error {
	got, err := k.client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		if got.Labels[ownership.LabelManagedBy] != ownership.ManagedByValue || got.Labels[LabelComponent] != ComponentBrowserValue {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
				fmt.Sprintf("browser namespace %q exists and is not managed by kubeclaw (refusing to adopt)", name),
				"choose another PodNamespacePrefix or remove the namespace", nil)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "get namespace", err)
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelComponent:           ComponentBrowserValue,
		// Pod Security Admission: the browser Pod satisfies "restricted".
		"pod-security.kubernetes.io/enforce": "restricted",
	}}}
	if _, err := k.client.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "create namespace", err)
	}
	return nil
}

func (k *KubeBrowserClient) applyServiceAccount(ctx context.Context, sa *corev1.ServiceAccount) error {
	api := k.client.CoreV1().ServiceAccounts(sa.Namespace)
	got, err := api.Get(ctx, sa.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, sa.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return kubeErr(backend.ErrorCodeBackendUnavailable, "create serviceaccount", err)
		}
		return nil
	}
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "get serviceaccount", err)
	}
	got.Labels = sa.Labels
	got.AutomountServiceAccountToken = sa.AutomountServiceAccountToken
	got.Secrets, got.ImagePullSecrets = nil, nil
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "update serviceaccount", err)
	}
	return nil
}

func (k *KubeBrowserClient) applyNetworkPolicy(ctx context.Context, np *networkingv1.NetworkPolicy) error {
	api := k.client.NetworkingV1().NetworkPolicies(np.Namespace)
	got, err := api.Get(ctx, np.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, np.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return kubeErr(backend.ErrorCodeBackendUnavailable, "create networkpolicy", err)
		}
		return nil
	}
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "get networkpolicy", err)
	}
	got.Labels, got.Annotations = np.Labels, np.Annotations
	got.Spec = *np.Spec.DeepCopy()
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "update networkpolicy", err)
	}
	return nil
}

func (k *KubeBrowserClient) applyService(ctx context.Context, svc *corev1.Service) error {
	api := k.client.CoreV1().Services(svc.Namespace)
	got, err := api.Get(ctx, svc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, svc.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return kubeErr(backend.ErrorCodeBackendUnavailable, "create service", err)
		}
		return nil
	}
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "get service", err)
	}
	got.Labels = svc.Labels
	got.Spec.Type = svc.Spec.Type
	got.Spec.Selector = svc.Spec.Selector
	got.Spec.Ports = svc.Spec.Ports
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "update service", err)
	}
	return nil
}

func (k *KubeBrowserClient) applyPod(ctx context.Context, spec *CompiledBrowser) (*corev1.Pod, error) {
	key := spec.Ref.Key()
	api := k.client.CoreV1().Pods(spec.Pod.Namespace)
	existing, err := api.Get(ctx, spec.Pod.Name, metav1.GetOptions{})
	switch {
	case err == nil:
		k.mu.Lock()
		cur, known := k.live[key]
		k.mu.Unlock()
		reusable := known && cur.podUID == string(existing.UID) && cur.specSHA256 == spec.SpecSHA256 &&
			existing.Annotations[AnnotationBrowserDigest] == spec.SpecSHA256 && existing.DeletionTimestamp == nil &&
			existing.Status.Phase != corev1.PodFailed && existing.Status.Phase != corev1.PodSucceeded
		if reusable {
			return existing, nil
		}
		// Spec changed, pod exited, or the capability is unknown (controller restart): rotate.
		if err := k.deletePodAndWait(ctx, spec.Pod.Namespace, spec.Pod.Name); err != nil {
			return nil, err
		}
	case apierrors.IsNotFound(err):
	default:
		return nil, kubeErr(backend.ErrorCodeBackendUnavailable, "get pod", err)
	}
	created, err := api.Create(ctx, spec.Pod.DeepCopy(), metav1.CreateOptions{})
	if err != nil {
		return nil, kubeErr(backend.ErrorCodeBackendUnavailable, "create pod", err)
	}
	k.mu.Lock()
	k.live[key] = liveBroker{
		podUID:     string(created.UID),
		specSHA256: spec.SpecSHA256,
		brokerHost: spec.Session.BrokerHost,
		capability: spec.capability,
	}
	k.mu.Unlock()
	return created, nil
}

func (k *KubeBrowserClient) deletePodAndWait(ctx context.Context, ns, name string) error {
	k.forgetPod(ns, name)
	zero := int64(0)
	err := k.client.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{GracePeriodSeconds: &zero})
	if err != nil && !apierrors.IsNotFound(err) {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "delete pod", err)
	}
	deadline := time.Now().Add(k.DeleteTimeout)
	for {
		_, err := k.client.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
				"old browser pod still terminating", "retry reconcile", nil)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(k.PollInterval):
		}
	}
}

// forgetPod drops any capability bound to a pod that is going away (rotation on restart).
func (k *KubeBrowserClient) forgetPod(ns, name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, lb := range k.live {
		if strings.HasPrefix(lb.brokerHost, name+"."+ns+".") {
			delete(k.live, key)
		}
	}
}

// DeleteBrowser removes every browser resource of ref (Pod first, so the capability dies first).
func (k *KubeBrowserClient) DeleteBrowser(ctx context.Context, ref backend.WorkloadRef) error {
	k.mu.Lock()
	delete(k.live, ref.Key())
	k.mu.Unlock()
	sel := metav1.ListOptions{LabelSelector: ownerSelector(ref)}
	zero := int64(0)
	del := metav1.DeleteOptions{GracePeriodSeconds: &zero}
	core, netv1 := k.client.CoreV1(), k.client.NetworkingV1()

	pods, err := core.Pods(metav1.NamespaceAll).List(ctx, sel)
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "list pods", err)
	}
	var errs []error
	for _, p := range pods.Items {
		if err := core.Pods(p.Namespace).Delete(ctx, p.Name, del); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, kubeErr(backend.ErrorCodeBackendUnavailable, "delete pod", err))
		}
	}
	svcs, err := core.Services(metav1.NamespaceAll).List(ctx, sel)
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "list services", err)
	}
	for _, s := range svcs.Items {
		if err := core.Services(s.Namespace).Delete(ctx, s.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, kubeErr(backend.ErrorCodeBackendUnavailable, "delete service", err))
		}
	}
	sas, err := core.ServiceAccounts(metav1.NamespaceAll).List(ctx, sel)
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "list serviceaccounts", err)
	}
	for _, s := range sas.Items {
		if err := core.ServiceAccounts(s.Namespace).Delete(ctx, s.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, kubeErr(backend.ErrorCodeBackendUnavailable, "delete serviceaccount", err))
		}
	}
	// NetworkPolicies go last so the default-deny guard outlives the Pod.
	nps, err := netv1.NetworkPolicies(metav1.NamespaceAll).List(ctx, sel)
	if err != nil {
		return kubeErr(backend.ErrorCodeBackendUnavailable, "list networkpolicies", err)
	}
	for _, n := range nps.Items {
		if err := netv1.NetworkPolicies(n.Namespace).Delete(ctx, n.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, kubeErr(backend.ErrorCodeBackendUnavailable, "delete networkpolicy", err))
		}
	}
	return errors.Join(errs...)
}

// GetBrowserStatus reports the observed broker Pod state, or ErrNotFound.
func (k *KubeBrowserClient) GetBrowserStatus(ctx context.Context, ref backend.WorkloadRef) (BrowserStatus, error) {
	pods, err := k.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{LabelSelector: ownerSelector(ref)})
	if err != nil {
		return BrowserStatus{}, kubeErr(backend.ErrorCodeBackendUnavailable, "list pods", err)
	}
	if len(pods.Items) == 0 {
		return BrowserStatus{Ref: ref}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("browser sandbox for %q not found", ref.Key()), "reconcile workload with tools.browser=true", nil)
	}
	p := &pods.Items[0]
	k.mu.Lock()
	lb := k.live[ref.Key()]
	k.mu.Unlock()
	endpoint := ""
	if lb.brokerHost != "" {
		endpoint = BrokerCDPURLScheme + "://" + lb.brokerHost
	}
	return podStatus(ref, p, endpoint, p.Annotations[AnnotationSessionID]), nil
}

// BrowserCDPURL returns the capability cdpUrl for the workload's running broker Pod. It fails when
// the capability is unknown (for example after a controller restart); reconcile rotates it.
func (k *KubeBrowserClient) BrowserCDPURL(ctx context.Context, ref backend.WorkloadRef) (string, error) {
	k.mu.Lock()
	lb, ok := k.live[ref.Key()]
	k.mu.Unlock()
	if !ok || lb.capability == nil {
		return "", backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			"browser broker capability is not known for this workload", "reconcile the workload (the broker pod is recreated with a new capability)", nil)
	}
	pods, err := k.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{LabelSelector: ownerSelector(ref)})
	if err != nil {
		return "", kubeErr(backend.ErrorCodeBackendUnavailable, "list pods", err)
	}
	for _, p := range pods.Items {
		if string(p.UID) == lb.podUID && p.DeletionTimestamp == nil {
			return BuildCDPURL(BrokerCDPURLScheme, lb.brokerHost, lb.capability.value)
		}
	}
	k.mu.Lock()
	delete(k.live, ref.Key())
	k.mu.Unlock()
	return "", backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
		"browser broker pod was replaced; capability rotated", "reconcile the workload", nil)
}

func podStatus(ref backend.WorkloadRef, p *corev1.Pod, endpoint, sessionID string) BrowserStatus {
	ready := p.Status.Phase == corev1.PodRunning && len(p.Status.ContainerStatuses) == 2
	for _, cs := range p.Status.ContainerStatuses {
		ready = ready && cs.Ready
	}
	msg := fmt.Sprintf("browser pod phase %s", p.Status.Phase)
	return BrowserStatus{
		Ref:                ref,
		Enabled:            true,
		Ready:              ready,
		Topology:           TopologyRuntimeClassPod,
		SandboxVerified:    p.Spec.RuntimeClassName != nil && *p.Spec.RuntimeClassName == GVisorRuntimeClassName,
		BrokerEndpoint:     endpoint,
		SessionID:          sessionID,
		ObservedGeneration: ref.Generation,
		LiveC08ProofStatus: LiveC08ProofStatusDeferred,
		Message:            msg,
	}
}

// KubeRuntimeProbe is the live BrowserRuntimeProbe: it reads RuntimeClass "gvisor" and checks that
// the atenet-egress Service exists in ate-system. A missing RuntimeClass is reported as not present
// (Capabilities then fails closed), never as an error that could be retried into a runc fallback.
type KubeRuntimeProbe struct {
	Client kubernetes.Interface
}

// CheckGVisorRuntimeClass implements BrowserRuntimeProbe.
func (p KubeRuntimeProbe) CheckGVisorRuntimeClass(ctx context.Context) (RuntimeClassStatus, error) {
	if p.Client == nil {
		return RuntimeClassStatus{}, errors.New("runtime probe has no clientset")
	}
	st := RuntimeClassStatus{RuntimeClassName: GVisorRuntimeClassName}
	rc, err := p.Client.NodeV1().RuntimeClasses().Get(ctx, GVisorRuntimeClassName, metav1.GetOptions{})
	switch {
	case err == nil:
		st.RuntimeClassPresent = true
		st.RuntimeClassHandler = rc.Handler
	case apierrors.IsNotFound(err):
		st.Details = "RuntimeClass gvisor not found"
	default:
		return RuntimeClassStatus{}, kubeErr(backend.ErrorCodeBackendUnavailable, "get runtimeclass", err)
	}
	_, err = p.Client.CoreV1().Services(SubstrateNamespace).Get(ctx, "atenet-egress", metav1.GetOptions{})
	switch {
	case err == nil:
		st.AtenetEgressRoutingActive = true
	case apierrors.IsNotFound(err):
		st.Details = strings.TrimSpace(st.Details + "; atenet-egress service not found")
	default:
		return RuntimeClassStatus{}, kubeErr(backend.ErrorCodeBackendUnavailable, "get atenet-egress", err)
	}
	return st, nil
}
