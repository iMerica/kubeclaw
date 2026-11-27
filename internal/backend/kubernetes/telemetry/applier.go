package telemetry

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// StoredTelemetry represents the persisted state of a workload's OTLP telemetry wiring.
type StoredTelemetry struct {
	Ref       backend.WorkloadRef
	Config    *WorkloadTelemetryConfig
	Status    backend.TelemetryStatus
	UpdatedAt time.Time
}

// Applier abstracts persistence/reconciliation of workload telemetry ConfigMaps
// so unit/conformance tests use MemoryApplier while cluster controllers use ClientSetApplier.
type Applier interface {
	Apply(ctx context.Context, ref backend.WorkloadRef, cfg *WorkloadTelemetryConfig, status backend.TelemetryStatus) error
	Delete(ctx context.Context, ref backend.WorkloadRef) error
	Get(ctx context.Context, ref backend.WorkloadRef) (*StoredTelemetry, error)
}

// MemoryApplier is a thread-safe in-memory Applier for unit and conformance tests.
type MemoryApplier struct {
	mu      sync.RWMutex
	entries map[string]*StoredTelemetry

	// Optional fault-injection hooks for tests.
	ApplyErr  error
	DeleteErr error
	GetErr    error
}

// NewMemoryApplier constructs an empty MemoryApplier.
func NewMemoryApplier() *MemoryApplier {
	return &MemoryApplier{
		entries: make(map[string]*StoredTelemetry),
	}
}

// Apply stores a deep copy of workload telemetry configuration and status idempotently.
func (m *MemoryApplier) Apply(_ context.Context, ref backend.WorkloadRef, cfg *WorkloadTelemetryConfig, status backend.TelemetryStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.ApplyErr != nil {
		return m.ApplyErr
	}
	m.entries[ref.Key()] = &StoredTelemetry{
		Ref:       ref,
		Config:    cloneWorkloadConfig(cfg),
		Status:    cloneTelemetryStatus(status),
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

// Delete removes ref idempotently (no-op if already absent).
func (m *MemoryApplier) Delete(_ context.Context, ref backend.WorkloadRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DeleteErr != nil {
		return m.DeleteErr
	}
	delete(m.entries, ref.Key())
	return nil
}

// Get retrieves the stored telemetry state or returns backend.ErrNotFound.
func (m *MemoryApplier) Get(_ context.Context, ref backend.WorkloadRef) (*StoredTelemetry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.GetErr != nil {
		return nil, m.GetErr
	}
	entry, ok := m.entries[ref.Key()]
	if !ok {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentTelemetry,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("telemetry configuration for %q not found", ref.Key()),
			"configure telemetry with ConfigureTelemetry first",
			backend.ErrNotFound,
		)
	}
	return &StoredTelemetry{
		Ref:       entry.Ref,
		Config:    cloneWorkloadConfig(entry.Config),
		Status:    cloneTelemetryStatus(entry.Status),
		UpdatedAt: entry.UpdatedAt,
	}, nil
}

// Count returns the number of currently stored workload telemetry entries.
func (m *MemoryApplier) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

// ClientSetApplier reconciles workload telemetry ConfigMaps against a Kubernetes
// API server via k8s.io/client-go/kubernetes.Interface.
type ClientSetApplier struct {
	client kubernetes.Interface
}

// NewClientSetApplier constructs a ClientSetApplier backed by client.
func NewClientSetApplier(client kubernetes.Interface) (*ClientSetApplier, error) {
	if client == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentTelemetry,
			backend.ErrorCodeBackendUnavailable,
			"kubernetes clientset must not be nil",
			"provide an initialized kubernetes.Interface",
			backend.ErrBackendUnavailable,
		)
	}
	return &ClientSetApplier{client: client}, nil
}

// Apply creates or updates the workload-scoped telemetry ConfigMap idempotently.
func (a *ClientSetApplier) Apply(ctx context.Context, ref backend.WorkloadRef, cfg *WorkloadTelemetryConfig, _ backend.TelemetryStatus) error {
	if cfg == nil || cfg.ConfigMap == nil {
		return policyErr("workload telemetry ConfigMap must not be nil", "build telemetry config before applying")
	}
	cm := cfg.ConfigMap
	if cm.Name != ResourceName(ref) || cm.Namespace != ref.Namespace || !isKubeClawTelemetryConfigMap(cm, ref) {
		return policyErr("telemetry ConfigMap identity does not match the workload", "build telemetry config for the referenced workload")
	}
	ns := cm.Namespace
	if ns == "" {
		ns = "default"
	}

	if existing, err := a.client.CoreV1().ConfigMaps(ns).Get(ctx, cm.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, err := a.client.CoreV1().ConfigMaps(ns).Create(ctx, cm.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create telemetry configmap", err)
		}
	} else if err != nil {
		return wrapTransient("get telemetry configmap", err)
	} else {
		if !isKubeClawTelemetryConfigMap(existing, ref) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentTelemetry,
				backend.ErrorCodeConflict,
				fmt.Sprintf("ConfigMap %s/%s exists and is not managed by KubeClaw telemetry", ns, cm.Name),
				"rename or remove the conflicting ConfigMap; KubeClaw never overwrites foreign objects",
				backend.ErrConflict,
			)
		}
		desired := cm.DeepCopy()
		desired.ResourceVersion = existing.ResourceVersion
		if _, err := a.client.CoreV1().ConfigMaps(ns).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
			return wrapTransient("update telemetry configmap", err)
		}
	}

	return nil
}

// Delete removes the workload-scoped telemetry ConfigMap idempotently.
func (a *ClientSetApplier) Delete(ctx context.Context, ref backend.WorkloadRef) error {
	ns := ref.Namespace
	if ns == "" {
		ns = "default"
	}
	resName := ResourceName(ref)
	existing, err := a.client.CoreV1().ConfigMaps(ns).Get(ctx, resName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return wrapTransient("get telemetry configmap", err)
	case !isKubeClawTelemetryConfigMap(existing, ref):
		// Never delete an object KubeClaw does not own; deletion is a no-op.
	default:
		deleteOpts := metav1.DeleteOptions{Preconditions: &metav1.Preconditions{
			UID: &existing.UID, ResourceVersion: &existing.ResourceVersion,
		}}
		if err := a.client.CoreV1().ConfigMaps(ns).Delete(ctx, resName, deleteOpts); err != nil && !apierrors.IsNotFound(err) {
			return wrapTransient("delete telemetry configmap", err)
		}
	}

	return nil
}

// Get reads the live workload telemetry ConfigMap from the cluster API server.
func (a *ClientSetApplier) Get(ctx context.Context, ref backend.WorkloadRef) (*StoredTelemetry, error) {
	ns := ref.Namespace
	if ns == "" {
		ns = "default"
	}
	resName := ResourceName(ref)
	cm, err := a.client.CoreV1().ConfigMaps(ns).Get(ctx, resName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentTelemetry,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("telemetry configmap %s/%s not found", ns, resName),
			"configure telemetry with ConfigureTelemetry first",
			backend.ErrNotFound,
		)
	}
	if err != nil {
		return nil, wrapTransient("get telemetry configmap", err)
	}
	if !isKubeClawTelemetryConfigMap(cm, ref) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentTelemetry,
			backend.ErrorCodeConflict,
			fmt.Sprintf("ConfigMap %s/%s is not managed by KubeClaw telemetry", ns, resName),
			"rename or remove the conflicting ConfigMap",
			backend.ErrConflict,
		)
	}

	rawYAML := []byte(cm.Data[WorkloadConfigFileName])
	var config struct {
		Enabled       bool              `json:"enabled"`
		Endpoint      string            `json:"endpoint"`
		Protocol      string            `json:"protocol"`
		ServiceName   string            `json:"serviceName"`
		ResourceAttrs map[string]string `json:"resourceAttributes"`
		Signals       map[string]bool   `json:"signals"`
	}
	if err := yaml.Unmarshal(rawYAML, &config); err != nil || !config.Enabled || config.Endpoint == "" || config.Protocol == "" {
		return nil, policyErr("invalid persisted telemetry configuration", "reconcile the workload telemetry ConfigMap")
	}
	st := backend.TelemetryStatus{
		Ref: ref, Configured: true, Endpoint: config.Endpoint, Protocol: config.Protocol,
		TracesEnabled: config.Signals["traces"], MetricsEnabled: config.Signals["metrics"],
		LogsEnabled: config.Signals["logs"], Message: "OpenTelemetry OTLP export configured.",
	}
	return &StoredTelemetry{
		Ref: ref,
		Config: &WorkloadTelemetryConfig{
			Enabled:       st.Configured,
			Endpoint:      st.Endpoint,
			Protocol:      st.Protocol,
			ServiceName:   config.ServiceName,
			ResourceAttrs: config.ResourceAttrs,
			ConfigYAML:    rawYAML,
			ConfigSHA256:  cm.Annotations[AnnotationConfigSHA256],
			ConfigMap:     cm.DeepCopy(),
		},
		Status:    st,
		UpdatedAt: time.Now().UTC(),
	}, nil
}

func isKubeClawTelemetryConfigMap(cm *corev1.ConfigMap, ref backend.WorkloadRef) bool {
	ownerLabels := ownership.Labels(ownership.OwnerRef{Name: ref.Name, Namespace: ref.Namespace}, backend.ComponentTelemetry)
	return cm != nil &&
		cm.Labels[ownership.LabelManagedBy] == ownership.ManagedByValue &&
		cm.Labels[ownership.LabelTarget] == string(intent.TargetKubernetes) &&
		cm.Labels[ownership.LabelOwnerName] == ownerLabels[ownership.LabelOwnerName] &&
		cm.Labels[ownership.LabelOwnerNamespace] == ownerLabels[ownership.LabelOwnerNamespace] &&
		cm.Labels[ownership.LabelComponent] == string(backend.ComponentTelemetry)
}

func wrapTransient(op string, err error) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentTelemetry,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed: %v", op, err),
		"retry once cluster connectivity is healthy",
		backend.ErrTransient,
	)
}

func cloneWorkloadConfig(in *WorkloadTelemetryConfig) *WorkloadTelemetryConfig {
	if in == nil {
		return nil
	}
	out := &WorkloadTelemetryConfig{
		Enabled:       in.Enabled,
		Endpoint:      in.Endpoint,
		Protocol:      in.Protocol,
		ServiceName:   in.ServiceName,
		ResourceAttrs: maps.Clone(in.ResourceAttrs),
		ConfigYAML:    slices.Clone(in.ConfigYAML),
		ConfigSHA256:  in.ConfigSHA256,
	}
	for _, e := range in.Env {
		out.Env = append(out.Env, *e.DeepCopy())
	}
	if in.ConfigMap != nil {
		out.ConfigMap = in.ConfigMap.DeepCopy()
	}
	return out
}

func cloneTelemetryStatus(in backend.TelemetryStatus) backend.TelemetryStatus {
	out := in
	out.Warnings = slices.Clone(in.Warnings)
	return out
}
