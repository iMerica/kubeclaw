package model

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// StoredGateway represents the persisted state of a reconciled model gateway.
type StoredGateway struct {
	Ref       backend.WorkloadRef
	Bundle    *ManifestBundle
	Status    backend.GatewayStatus
	UpdatedAt time.Time
}

// Applier abstracts persistence/reconciliation of generated Kubernetes model
// gateway manifests so unit/conformance tests use MemoryApplier while cluster
// deployments use ClientSetApplier.
type Applier interface {
	Apply(ctx context.Context, ref backend.WorkloadRef, bundle *ManifestBundle, status backend.GatewayStatus) error
	Delete(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) error
	Get(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) (*StoredGateway, error)
}

// MemoryApplier is a thread-safe in-memory Applier implementation for unit and
// conformance testing.
type MemoryApplier struct {
	mu      sync.RWMutex
	entries map[string]*StoredGateway

	// Optional fault-injection hooks for tests.
	ApplyErr  error
	DeleteErr error
	GetErr    error
}

// NewMemoryApplier constructs an empty MemoryApplier.
func NewMemoryApplier() *MemoryApplier {
	return &MemoryApplier{
		entries: make(map[string]*StoredGateway),
	}
}

// Apply stores a deep copy of bundle and status idempotently.
func (m *MemoryApplier) Apply(_ context.Context, ref backend.WorkloadRef, bundle *ManifestBundle, status backend.GatewayStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.ApplyErr != nil {
		return m.ApplyErr
	}
	m.entries[ref.Key()] = &StoredGateway{
		Ref:       ref,
		Bundle:    cloneBundle(bundle),
		Status:    cloneGatewayStatus(status),
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

// Delete removes ref idempotently (no-op if already absent).
func (m *MemoryApplier) Delete(_ context.Context, ref backend.WorkloadRef, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DeleteErr != nil {
		return m.DeleteErr
	}
	delete(m.entries, ref.Key())
	return nil
}

// Get retrieves the stored gateway state or returns backend.ErrNotFound.
func (m *MemoryApplier) Get(_ context.Context, ref backend.WorkloadRef, _ string) (*StoredGateway, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.GetErr != nil {
		return nil, m.GetErr
	}
	entry, ok := m.entries[ref.Key()]
	if !ok {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("model gateway for %q not found", ref.Key()),
			"reconcile the model gateway with ReconcileGateway first",
			backend.ErrNotFound,
		)
	}
	return &StoredGateway{
		Ref:       entry.Ref,
		Bundle:    cloneBundle(entry.Bundle),
		Status:    cloneGatewayStatus(entry.Status),
		UpdatedAt: entry.UpdatedAt,
	}, nil
}

// Count returns the number of currently stored workload gateways.
func (m *MemoryApplier) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

// ClientSetApplier reconciles ManifestBundles against a Kubernetes API server
// via k8s.io/client-go/kubernetes.Interface.
type ClientSetApplier struct {
	client kubernetes.Interface
	mu     sync.RWMutex
	cache  map[string]backend.GatewayStatus
}

// NewClientSetApplier constructs a ClientSetApplier backed by client.
func NewClientSetApplier(client kubernetes.Interface) (*ClientSetApplier, error) {
	if client == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodeBackendUnavailable,
			"kubernetes clientset must not be nil",
			"provide an initialized kubernetes.Interface",
			backend.ErrBackendUnavailable,
		)
	}
	return &ClientSetApplier{
		client: client,
		cache:  make(map[string]backend.GatewayStatus),
	}, nil
}

// Apply creates or updates the isolated Namespace, ServiceAccount, ConfigMap,
// Deployment, Service, and NetworkPolicy idempotently.
func (a *ClientSetApplier) Apply(ctx context.Context, ref backend.WorkloadRef, bundle *ManifestBundle, status backend.GatewayStatus) error {
	if bundle == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"manifest bundle must not be nil",
			"build manifests before applying",
			intent.ErrValidation,
		)
	}
	gwNS := bundle.Namespace.Name

	// 1. Namespace (create or update labels).
	if existing, err := a.client.CoreV1().Namespaces().Get(ctx, gwNS, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.CoreV1().Namespaces().Create(ctx, bundle.Namespace.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create namespace", err)
		}
	} else if err != nil {
		return wrapTransient("get namespace", err)
	} else {
		updated := existing.DeepCopy()
		if updated.Labels == nil {
			updated.Labels = make(map[string]string)
		}
		for k, v := range bundle.Namespace.Labels {
			updated.Labels[k] = v
		}
		if _, err := a.client.CoreV1().Namespaces().Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update namespace", err)
		}
	}

	// 2. ServiceAccount.
	if existing, err := a.client.CoreV1().ServiceAccounts(gwNS).Get(ctx, bundle.ServiceAccount.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.CoreV1().ServiceAccounts(gwNS).Create(ctx, bundle.ServiceAccount.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create serviceaccount", err)
		}
	} else if err != nil {
		return wrapTransient("get serviceaccount", err)
	} else {
		desired := bundle.ServiceAccount.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		if _, err := a.client.CoreV1().ServiceAccounts(gwNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update serviceaccount", err)
		}
	}

	// 3. ConfigMap.
	if existing, err := a.client.CoreV1().ConfigMaps(gwNS).Get(ctx, bundle.ConfigMap.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.CoreV1().ConfigMaps(gwNS).Create(ctx, bundle.ConfigMap.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create configmap", err)
		}
	} else if err != nil {
		return wrapTransient("get configmap", err)
	} else {
		desired := bundle.ConfigMap.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		if _, err := a.client.CoreV1().ConfigMaps(gwNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update configmap", err)
		}
	}

	// 3b. Per-workload client key Secret (F3). Created before the Deployment
	// so the pod never sits in CreateContainerConfigError.
	if err := a.ensureClientKeySecret(ctx, ref, gwNS, bundle); err != nil {
		return err
	}

	// 4. Deployment.
	if existing, err := a.client.AppsV1().Deployments(gwNS).Get(ctx, bundle.Deployment.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.AppsV1().Deployments(gwNS).Create(ctx, bundle.Deployment.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create deployment", err)
		}
	} else if err != nil {
		return wrapTransient("get deployment", err)
	} else {
		desired := bundle.Deployment.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		if _, err := a.client.AppsV1().Deployments(gwNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update deployment", err)
		}
	}

	// 5. Service.
	if existing, err := a.client.CoreV1().Services(gwNS).Get(ctx, bundle.Service.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.CoreV1().Services(gwNS).Create(ctx, bundle.Service.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create service", err)
		}
	} else if err != nil {
		return wrapTransient("get service", err)
	} else {
		desired := bundle.Service.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		desired.Spec.ClusterIP = existing.Spec.ClusterIP
		desired.Spec.ClusterIPs = existing.Spec.ClusterIPs
		if _, err := a.client.CoreV1().Services(gwNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update service", err)
		}
	}

	// 6. NetworkPolicy.
	if existing, err := a.client.NetworkingV1().NetworkPolicies(gwNS).Get(ctx, bundle.NetworkPolicy.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.NetworkingV1().NetworkPolicies(gwNS).Create(ctx, bundle.NetworkPolicy.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create networkpolicy", err)
		}
	} else if err != nil {
		return wrapTransient("get networkpolicy", err)
	} else {
		desired := bundle.NetworkPolicy.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		if _, err := a.client.NetworkingV1().NetworkPolicies(gwNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update networkpolicy", err)
		}
	}

	a.mu.Lock()
	a.cache[ref.Key()] = cloneGatewayStatus(status)
	a.mu.Unlock()
	return nil
}

// Delete removes all workload-scoped resources from gatewayNamespace idempotently.
// The shared isolated gateway Namespace itself is preserved.
func (a *ClientSetApplier) Delete(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) error {
	resName := ResourceName(ref)
	gwNS := gatewayNamespace
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}

	deleteIgnoreNotFound := func(op string, err error) error {
		if err == nil || apierrors.IsNotFound(err) {
			return nil
		}
		return wrapTransient(op, err)
	}

	if err := deleteIgnoreNotFound("delete networkpolicy", a.client.NetworkingV1().NetworkPolicies(gwNS).Delete(ctx, resName, metav1.DeleteOptions{})); err != nil {
		return err
	}
	if err := deleteIgnoreNotFound("delete service", a.client.CoreV1().Services(gwNS).Delete(ctx, resName, metav1.DeleteOptions{})); err != nil {
		return err
	}
	if err := deleteIgnoreNotFound("delete deployment", a.client.AppsV1().Deployments(gwNS).Delete(ctx, resName, metav1.DeleteOptions{})); err != nil {
		return err
	}
	if err := deleteIgnoreNotFound("delete configmap", a.client.CoreV1().ConfigMaps(gwNS).Delete(ctx, resName+"-config", metav1.DeleteOptions{})); err != nil {
		return err
	}
	if err := a.deleteClientKeySecret(ctx, ref, gwNS); err != nil {
		return err
	}
	if err := deleteIgnoreNotFound("delete serviceaccount", a.client.CoreV1().ServiceAccounts(gwNS).Delete(ctx, resName, metav1.DeleteOptions{})); err != nil {
		return err
	}

	a.mu.Lock()
	delete(a.cache, ref.Key())
	a.mu.Unlock()
	return nil
}

// Get reconstructs the live ManifestBundle and status from the cluster API server.
func (a *ClientSetApplier) Get(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) (*StoredGateway, error) {
	resName := ResourceName(ref)
	gwNS := gatewayNamespace
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}

	deploy, err := a.client.AppsV1().Deployments(gwNS).Get(ctx, resName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("model gateway deployment %s/%s not found", gwNS, resName),
			"reconcile the model gateway with ReconcileGateway first",
			backend.ErrNotFound,
		)
	}
	if err != nil {
		return nil, wrapTransient("get deployment", err)
	}

	ns, err := a.client.CoreV1().Namespaces().Get(ctx, gwNS, metav1.GetOptions{})
	if err != nil {
		return nil, wrapTransient("get namespace", err)
	}
	sa, err := a.client.CoreV1().ServiceAccounts(gwNS).Get(ctx, resName, metav1.GetOptions{})
	if err != nil {
		return nil, wrapTransient("get serviceaccount", err)
	}
	cm, err := a.client.CoreV1().ConfigMaps(gwNS).Get(ctx, resName+"-config", metav1.GetOptions{})
	if err != nil {
		return nil, wrapTransient("get configmap", err)
	}
	svc, err := a.client.CoreV1().Services(gwNS).Get(ctx, resName, metav1.GetOptions{})
	if err != nil {
		return nil, wrapTransient("get service", err)
	}
	np, err := a.client.NetworkingV1().NetworkPolicies(gwNS).Get(ctx, resName, metav1.GetOptions{})
	if err != nil {
		return nil, wrapTransient("get networkpolicy", err)
	}

	rawCfg := []byte(cm.Data[ConfigFileName])
	cfg, _ := ParseConfigYAML(rawCfg)

	var port int32 = DefaultGatewayPort
	if len(svc.Spec.Ports) > 0 {
		port = svc.Spec.Ports[0].Port
	}
	endpoint := fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", svc.Name, gwNS, port)

	bundle := &ManifestBundle{
		Namespace:      ns,
		ServiceAccount: sa,
		ConfigMap:      cm,
		Deployment:     deploy,
		Service:        svc,
		NetworkPolicy:  np,
		Config:         cfg,
		ConfigYAML:     rawCfg,
		ConfigSHA256:   cm.Annotations[AnnotationConfigSHA256],
		Endpoint:       endpoint,
	}

	a.mu.RLock()
	cached, hasCached := a.cache[ref.Key()]
	a.mu.RUnlock()

	st := cloneGatewayStatus(cached)
	if !hasCached {
		st = backend.GatewayStatus{
			Ref:                ref,
			Endpoint:           endpoint,
			ObservedGeneration: ref.Generation,
		}
	} else {
		st.Endpoint = endpoint
	}
	// F4: Ready derives only from live pod state, never from the cached
	// reconcile result or the static audit.
	live, reason, err := a.liveReadiness(ctx, deploy)
	if err != nil {
		return nil, err
	}
	st.Ready = live
	if !live {
		st.Message = "Model gateway not ready: " + reason
	}

	return &StoredGateway{
		Ref:       ref,
		Bundle:    bundle,
		Status:    st,
		UpdatedAt: time.Now().UTC(),
	}, nil
}

// LiveReady reports whether the workload's gateway Deployment has at least one
// pod Running with Ready=True and no container waiting (F4).
func (a *ClientSetApplier) LiveReady(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) (bool, string, error) {
	gwNS := gatewayNamespace
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}
	dep, err := a.client.AppsV1().Deployments(gwNS).Get(ctx, ResourceName(ref), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, "deployment not found", nil
	}
	if err != nil {
		return false, "", wrapTransient("get deployment", err)
	}
	return a.liveReadiness(ctx, dep)
}

func (a *ClientSetApplier) liveReadiness(ctx context.Context, dep *appsv1.Deployment) (bool, string, error) {
	if dep == nil || dep.Spec.Selector == nil || len(dep.Spec.Selector.MatchLabels) == 0 {
		return false, "deployment has no pod selector", nil
	}
	if dep.Status.ObservedGeneration < dep.Generation {
		return false, "rollout not observed yet", nil
	}
	want := int32(1)
	if dep.Spec.Replicas != nil {
		want = *dep.Spec.Replicas
	}
	if dep.Status.UpdatedReplicas != want || dep.Status.Replicas != want {
		return false, "rollout in progress", nil
	}
	if dep.Status.AvailableReplicas < 1 || dep.Status.ReadyReplicas < 1 {
		return false, "no available replicas", nil
	}
	selector := labels.SelectorFromSet(dep.Spec.Selector.MatchLabels).String()
	hash, err := a.currentPodTemplateHash(ctx, dep, selector)
	if err != nil {
		return false, "", err
	}
	if hash == "" {
		return false, "current ReplicaSet not found", nil
	}
	pods, err := a.client.CoreV1().Pods(dep.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return false, "", wrapTransient("list gateway pods", err)
	}
	readyPods := 0
	var reasons []string
	for i := range pods.Items {
		if pods.Items[i].Labels[appsv1.DefaultDeploymentUniqueLabelKey] != hash {
			continue // old ReplicaSet pod; never counts toward readiness
		}
		ok, why := podReady(&pods.Items[i])
		if ok {
			readyPods++
		} else {
			reasons = append(reasons, pods.Items[i].Name+": "+why)
		}
	}
	if readyPods == 0 {
		if len(reasons) == 0 {
			return false, "no gateway pods", nil
		}
		return false, strings.Join(reasons, "; "), nil
	}
	return true, "", nil
}

const deploymentRevisionAnnotation = "deployment.kubernetes.io/revision"

// currentPodTemplateHash returns the pod-template-hash of the ReplicaSet that
// the Deployment owns at its current revision, or "" if none matches.
func (a *ClientSetApplier) currentPodTemplateHash(ctx context.Context, dep *appsv1.Deployment, selector string) (string, error) {
	rev := dep.Annotations[deploymentRevisionAnnotation]
	if rev == "" {
		return "", nil
	}
	rss, err := a.client.AppsV1().ReplicaSets(dep.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return "", wrapTransient("list gateway replicasets", err)
	}
	for i := range rss.Items {
		rs := &rss.Items[i]
		owned := false
		for _, o := range rs.OwnerReferences {
			if o.Kind == "Deployment" && o.UID == dep.UID && o.Controller != nil && *o.Controller {
				owned = true
			}
		}
		if owned && rs.Annotations[deploymentRevisionAnnotation] == rev {
			return rs.Labels[appsv1.DefaultDeploymentUniqueLabelKey], nil
		}
	}
	return "", nil
}

func podReady(p *corev1.Pod) (bool, string) {
	if p.DeletionTimestamp != nil {
		return false, "terminating"
	}
	if p.Status.Phase != corev1.PodRunning {
		return false, "phase " + string(p.Status.Phase) + containerWaitReason(p)
	}
	condReady := false
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			condReady = true
		}
	}
	if !condReady {
		return false, "Ready condition not True" + containerWaitReason(p)
	}
	if len(p.Status.ContainerStatuses) == 0 {
		return false, "no container statuses"
	}
	for _, cs := range p.Status.ContainerStatuses {
		if !cs.Ready || cs.State.Running == nil || cs.State.Waiting != nil {
			return false, "container " + cs.Name + " not running" + containerWaitReason(p)
		}
	}
	return true, ""
}

func containerWaitReason(p *corev1.Pod) string {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			return " (" + cs.State.Waiting.Reason + ")"
		}
	}
	return ""
}

func (a *ClientSetApplier) ensureClientKeySecret(ctx context.Context, ref backend.WorkloadRef, gwNS string, bundle *ManifestBundle) error {
	name := ClientKeySecretNameFor(ref)
	existing, err := a.client.CoreV1().Secrets(gwNS).Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		if existing.Labels[LabelClientKeyManaged] != "true" {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("client key Secret %s/%s exists but is not managed by KubeClaw; refusing to adopt it", gwNS, name),
				"delete the foreign Secret so the model backend can generate a fresh client key",
				intent.ErrValidation,
			)
		}
		if len(existing.Data[ClientAPIKeySecretKey]) >= 32 {
			return nil
		}
		updated := existing.DeepCopy()
		key, kerr := generateClientKey()
		if kerr != nil {
			return kerr
		}
		if updated.Data == nil {
			updated.Data = map[string][]byte{}
		}
		updated.Data[ClientAPIKeySecretKey] = key
		if _, err := a.client.CoreV1().Secrets(gwNS).Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update client key secret", err)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return wrapTransient("get client key secret", err)
	}
	key, err := generateClientKey()
	if err != nil {
		return err
	}
	lbls := map[string]string{}
	if bundle.Deployment != nil {
		for k, v := range bundle.Deployment.Labels {
			lbls[k] = v
		}
	}
	lbls[LabelClientKeyManaged] = "true"
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: gwNS, Labels: lbls},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{ClientAPIKeySecretKey: key},
	}
	if _, err := a.client.CoreV1().Secrets(gwNS).Create(ctx, sec, metav1.CreateOptions{}); err != nil {
		return wrapTransient("create client key secret", err)
	}
	return nil
}

func (a *ClientSetApplier) deleteClientKeySecret(ctx context.Context, ref backend.WorkloadRef, gwNS string) error {
	name := ClientKeySecretNameFor(ref)
	existing, err := a.client.CoreV1().Secrets(gwNS).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return wrapTransient("get client key secret", err)
	}
	if existing.Labels[LabelClientKeyManaged] != "true" {
		return nil // never delete a Secret we do not own
	}
	if err := a.client.CoreV1().Secrets(gwNS).Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return wrapTransient("delete client key secret", err)
	}
	return nil
}

// generateClientKey returns 32 random bytes, base64url encoded. The value is
// never logged or placed in status or errors.
func generateClientKey() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentModelGateway, backend.ErrorCodeBackendUnavailable,
			"failed to generate client key", "retry; the system random source is unavailable", backend.ErrBackendUnavailable)
	}
	return []byte(base64.RawURLEncoding.EncodeToString(raw)), nil
}

func wrapTransient(op string, err error) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentModelGateway,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed: %v", op, err),
		"retry once cluster connectivity is healthy",
		backend.ErrTransient,
	)
}

func cloneBundle(in *ManifestBundle) *ManifestBundle {
	if in == nil {
		return nil
	}
	out := &ManifestBundle{
		Config:       in.Config,
		ConfigYAML:   slices.Clone(in.ConfigYAML),
		ConfigSHA256: in.ConfigSHA256,
		Endpoint:     in.Endpoint,
	}
	if in.Namespace != nil {
		out.Namespace = in.Namespace.DeepCopy()
	}
	if in.ServiceAccount != nil {
		out.ServiceAccount = in.ServiceAccount.DeepCopy()
	}
	if in.ConfigMap != nil {
		out.ConfigMap = in.ConfigMap.DeepCopy()
	}
	if in.Deployment != nil {
		out.Deployment = in.Deployment.DeepCopy()
	}
	if in.Service != nil {
		out.Service = in.Service.DeepCopy()
	}
	if in.NetworkPolicy != nil {
		out.NetworkPolicy = in.NetworkPolicy.DeepCopy()
	}
	return out
}

func cloneGatewayStatus(in backend.GatewayStatus) backend.GatewayStatus {
	out := in
	out.AllowedModels = slices.Clone(in.AllowedModels)
	out.Warnings = slices.Clone(in.Warnings)
	return out
}
