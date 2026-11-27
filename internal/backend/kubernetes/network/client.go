package network

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// StoredEgressPolicy represents a persisted ateapi/v1 EgressPolicy along with
// revision and atenet-egress cache convergence metadata (C-09).
type StoredEgressPolicy struct {
	Atespace    string
	Name        string
	Policy      EgressPolicy
	Revision    int64
	Generation  int64
	Digest      string
	UpdatedAt   time.Time
	ConvergesAt time.Time
	Labels      map[string]string
	Annotations map[string]string
}

// Clone returns a deep copy of StoredEgressPolicy.
func (s StoredEgressPolicy) Clone() StoredEgressPolicy {
	out := s
	out.Policy = s.Policy.Clone()
	out.Labels = maps.Clone(s.Labels)
	out.Annotations = maps.Clone(s.Annotations)
	return out
}

// EgressPolicyClient abstracts Agent Substrate v1.0.1 ateapi/v1 EgressPolicy
// CRUD and convergence checks so unit/conformance tests use FakeEgressPolicyClient
// while cluster deployments plug in the live ateapi gRPC client.
type EgressPolicyClient interface {
	PutEgressPolicy(ctx context.Context, policy StoredEgressPolicy) (StoredEgressPolicy, error)
	GetEgressPolicy(ctx context.Context, atespace, name string) (StoredEgressPolicy, error)
	DeleteEgressPolicy(ctx context.Context, atespace, name string) error
	ListEgressPolicies(ctx context.Context, atespace string) ([]StoredEgressPolicy, error)
	IsPolicyConverged(ctx context.Context, atespace, name string, revision int64) (bool, error)
}

// FakeEgressPolicyClient is a thread-safe in-memory implementation of EgressPolicyClient
// that enforces real Agent Substrate ateapi/v1 admission checks and models the
// atenet-egress 10s policy cache TTL (C-09).
type FakeEgressPolicyClient struct {
	mu       sync.RWMutex
	policies map[string]StoredEgressPolicy
	now      func() time.Time
	cacheTTL time.Duration

	// Optional fault-injection / verification hooks for tests.
	PutErr           error
	GetErr           error
	DeleteErr        error
	ListErr          error
	ConvergeErr      error
	ForceUnconverged bool
}

var _ EgressPolicyClient = (*FakeEgressPolicyClient)(nil)

// FakeEgressPolicyClientOptions configures FakeEgressPolicyClient.
type FakeEgressPolicyClientOptions struct {
	Now      func() time.Time
	CacheTTL time.Duration
}

// NewFakeEgressPolicyClient constructs a FakeEgressPolicyClient with the default
// 10s atenet-egress policy cache TTL.
func NewFakeEgressPolicyClient(opts ...FakeEgressPolicyClientOptions) *FakeEgressPolicyClient {
	nowFn := time.Now
	ttl := DefaultPolicyCacheTTL
	if len(opts) > 0 {
		if opts[0].Now != nil {
			nowFn = opts[0].Now
		}
		if opts[0].CacheTTL > 0 {
			ttl = opts[0].CacheTTL
		}
	}
	return &FakeEgressPolicyClient{
		policies: make(map[string]StoredEgressPolicy),
		now:      nowFn,
		cacheTTL: ttl,
	}
}

func egressPolicyKey(atespace, name string) string {
	return atespace + "/" + name
}

// PutEgressPolicy validates policy against ateapi/v1 admission invariants and
// persists it. If the compiled policy digest changed (including rule additions or
// revocations), revision increments and ConvergesAt advances by CacheTTL (10s).
func (f *FakeEgressPolicyClient) PutEgressPolicy(ctx context.Context, policy StoredEgressPolicy) (StoredEgressPolicy, error) {
	if err := ctx.Err(); err != nil {
		return StoredEgressPolicy{}, wrapTransient("put egress policy", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.PutErr != nil {
		return StoredEgressPolicy{}, f.PutErr
	}
	if strings.TrimSpace(policy.Atespace) == "" || strings.TrimSpace(policy.Name) == "" {
		return StoredEgressPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"EgressPolicy atespace and name must not be empty",
			"specify non-empty atespace and policy name",
			intent.ErrValidation,
		)
	}
	if err := ValidateEgressPolicy(&policy.Policy); err != nil {
		return StoredEgressPolicy{}, err
	}

	now := f.now().UTC()
	key := egressPolicyKey(policy.Atespace, policy.Name)
	stored := policy.Clone()

	existing, exists := f.policies[key]
	if exists && existing.Digest != "" && existing.Digest == stored.Digest && policiesEqual(existing.Policy, stored.Policy) {
		// Unchanged rule set: preserve revision and existing convergence deadline
		// so idempotent re-applies do not spuriously reset the 10s TTL window.
		stored.Revision = existing.Revision
		stored.UpdatedAt = existing.UpdatedAt
		stored.ConvergesAt = existing.ConvergesAt
	} else {
		stored.Revision = existing.Revision + 1
		stored.UpdatedAt = now
		stored.ConvergesAt = now.Add(f.cacheTTL)
	}

	f.policies[key] = stored.Clone()
	return stored, nil
}

// GetEgressPolicy returns the stored EgressPolicy or backend.ErrNotFound.
func (f *FakeEgressPolicyClient) GetEgressPolicy(ctx context.Context, atespace, name string) (StoredEgressPolicy, error) {
	if err := ctx.Err(); err != nil {
		return StoredEgressPolicy{}, wrapTransient("get egress policy", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.GetErr != nil {
		return StoredEgressPolicy{}, f.GetErr
	}
	stored, ok := f.policies[egressPolicyKey(atespace, name)]
	if !ok {
		return StoredEgressPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("EgressPolicy %s/%s not found", atespace, name),
			"apply network policy with ApplyPolicy first",
			backend.ErrNotFound,
		)
	}
	return stored.Clone(), nil
}

// DeleteEgressPolicy removes the named EgressPolicy idempotently.
func (f *FakeEgressPolicyClient) DeleteEgressPolicy(ctx context.Context, atespace, name string) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("delete egress policy", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.DeleteErr != nil {
		return f.DeleteErr
	}
	delete(f.policies, egressPolicyKey(atespace, name))
	return nil
}

// ListEgressPolicies returns all stored EgressPolicies in atespace sorted by name.
func (f *FakeEgressPolicyClient) ListEgressPolicies(ctx context.Context, atespace string) ([]StoredEgressPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, wrapTransient("list egress policies", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.ListErr != nil {
		return nil, f.ListErr
	}
	var out []StoredEgressPolicy
	for _, p := range f.policies {
		if atespace == "" || p.Atespace == atespace {
			out = append(out, p.Clone())
		}
	}
	slices.SortFunc(out, func(a, b StoredEgressPolicy) int {
		if c := strings.Compare(a.Atespace, b.Atespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// IsPolicyConverged reports whether the stored revision's 10s atenet-egress cache
// TTL has elapsed according to the client's clock.
func (f *FakeEgressPolicyClient) IsPolicyConverged(ctx context.Context, atespace, name string, revision int64) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, wrapTransient("check egress policy convergence", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.ConvergeErr != nil {
		return false, f.ConvergeErr
	}
	if f.ForceUnconverged {
		return false, nil
	}
	stored, ok := f.policies[egressPolicyKey(atespace, name)]
	if !ok {
		return false, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("EgressPolicy %s/%s not found", atespace, name),
			"apply network policy with ApplyPolicy first",
			backend.ErrNotFound,
		)
	}
	if revision > 0 && stored.Revision != revision {
		return false, nil
	}
	return !f.now().UTC().Before(stored.ConvergesAt), nil
}

// Count returns the total number of stored EgressPolicies (test helper).
func (f *FakeEgressPolicyClient) Count() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.policies)
}

// TamperPolicy directly mutates a stored EgressPolicy in tests to simulate drift.
func (f *FakeEgressPolicyClient) TamperPolicy(atespace, name string, mutate func(*StoredEgressPolicy)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := egressPolicyKey(atespace, name)
	stored, ok := f.policies[key]
	if !ok {
		return false
	}
	mutate(&stored)
	f.policies[key] = stored
	return true
}

// NetworkPolicyApplier abstracts CRUD for Kubernetes networking.k8s.io/v1 NetworkPolicy objects.
type NetworkPolicyApplier interface {
	Apply(ctx context.Context, np *networkingv1.NetworkPolicy) error
	Delete(ctx context.Context, namespace, name string) error
	Get(ctx context.Context, namespace, name string) (*networkingv1.NetworkPolicy, error)
	List(ctx context.Context, namespace string) ([]*networkingv1.NetworkPolicy, error)
}

// MemoryNetworkPolicyApplier is a thread-safe in-memory NetworkPolicyApplier for unit and conformance tests.
type MemoryNetworkPolicyApplier struct {
	mu       sync.RWMutex
	policies map[string]*networkingv1.NetworkPolicy

	ApplyErr  error
	DeleteErr error
	GetErr    error
	ListErr   error
}

var _ NetworkPolicyApplier = (*MemoryNetworkPolicyApplier)(nil)

// NewMemoryNetworkPolicyApplier constructs an empty MemoryNetworkPolicyApplier.
func NewMemoryNetworkPolicyApplier() *MemoryNetworkPolicyApplier {
	return &MemoryNetworkPolicyApplier{
		policies: make(map[string]*networkingv1.NetworkPolicy),
	}
}

func netPolKey(namespace, name string) string {
	return namespace + "/" + name
}

// Apply stores a deep copy of np idempotently.
func (m *MemoryNetworkPolicyApplier) Apply(ctx context.Context, np *networkingv1.NetworkPolicy) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("apply networkpolicy", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.ApplyErr != nil {
		return m.ApplyErr
	}
	if np == nil || strings.TrimSpace(np.Namespace) == "" || strings.TrimSpace(np.Name) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"NetworkPolicy namespace and name must not be empty",
			"provide a valid namespaced NetworkPolicy",
			intent.ErrValidation,
		)
	}
	m.policies[netPolKey(np.Namespace, np.Name)] = np.DeepCopy()
	return nil
}

// Delete removes namespace/name idempotently.
func (m *MemoryNetworkPolicyApplier) Delete(ctx context.Context, namespace, name string) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("delete networkpolicy", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DeleteErr != nil {
		return m.DeleteErr
	}
	delete(m.policies, netPolKey(namespace, name))
	return nil
}

// Get retrieves a deep copy of namespace/name or returns backend.ErrNotFound.
func (m *MemoryNetworkPolicyApplier) Get(ctx context.Context, namespace, name string) (*networkingv1.NetworkPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, wrapTransient("get networkpolicy", err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.GetErr != nil {
		return nil, m.GetErr
	}
	np, ok := m.policies[netPolKey(namespace, name)]
	if !ok {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("NetworkPolicy %s/%s not found", namespace, name),
			"reconcile CNI NetworkPolicies with ApplyPolicy first",
			backend.ErrNotFound,
		)
	}
	return np.DeepCopy(), nil
}

// List returns all stored NetworkPolicies in namespace (or all namespaces when empty) sorted deterministically.
func (m *MemoryNetworkPolicyApplier) List(ctx context.Context, namespace string) ([]*networkingv1.NetworkPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, wrapTransient("list networkpolicies", err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.ListErr != nil {
		return nil, m.ListErr
	}
	var out []*networkingv1.NetworkPolicy
	for _, np := range m.policies {
		if namespace == "" || np.Namespace == namespace {
			out = append(out, np.DeepCopy())
		}
	}
	slices.SortFunc(out, func(a, b *networkingv1.NetworkPolicy) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// Count returns the total number of stored NetworkPolicies (test helper).
func (m *MemoryNetworkPolicyApplier) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.policies)
}

// ClientSetNetworkPolicyApplier reconciles networking.k8s.io/v1 NetworkPolicies
// against a Kubernetes API server via k8s.io/client-go/kubernetes.Interface.
type ClientSetNetworkPolicyApplier struct {
	client kubernetes.Interface
}

var _ NetworkPolicyApplier = (*ClientSetNetworkPolicyApplier)(nil)

// NewClientSetNetworkPolicyApplier constructs a ClientSetNetworkPolicyApplier.
func NewClientSetNetworkPolicyApplier(client kubernetes.Interface) (*ClientSetNetworkPolicyApplier, error) {
	if client == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			"kubernetes clientset must not be nil",
			"provide an initialized kubernetes.Interface",
			backend.ErrBackendUnavailable,
		)
	}
	return &ClientSetNetworkPolicyApplier{client: client}, nil
}

// Apply creates or updates np in the Kubernetes API server idempotently.
func (a *ClientSetNetworkPolicyApplier) Apply(ctx context.Context, np *networkingv1.NetworkPolicy) error {
	if np == nil || strings.TrimSpace(np.Namespace) == "" || strings.TrimSpace(np.Name) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"NetworkPolicy namespace and name must not be empty",
			"provide a valid namespaced NetworkPolicy",
			intent.ErrValidation,
		)
	}
	existing, err := a.client.NetworkingV1().NetworkPolicies(np.Namespace).Get(ctx, np.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := a.client.NetworkingV1().NetworkPolicies(np.Namespace).Create(ctx, np.DeepCopy(), metav1.CreateOptions{}); err != nil {
			return wrapTransient("create networkpolicy", err)
		}
		return nil
	}
	if err != nil {
		return wrapTransient("get networkpolicy", err)
	}
	desired := np.DeepCopy()
	desired.ResourceVersion = existing.ResourceVersion
	if _, err := a.client.NetworkingV1().NetworkPolicies(np.Namespace).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
		return wrapTransient("update networkpolicy", err)
	}
	return nil
}

// Delete deletes namespace/name idempotently (ignoring NotFound).
func (a *ClientSetNetworkPolicyApplier) Delete(ctx context.Context, namespace, name string) error {
	err := a.client.NetworkingV1().NetworkPolicies(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err == nil || apierrors.IsNotFound(err) {
		return nil
	}
	return wrapTransient("delete networkpolicy", err)
}

// Get fetches namespace/name from the Kubernetes API server.
func (a *ClientSetNetworkPolicyApplier) Get(ctx context.Context, namespace, name string) (*networkingv1.NetworkPolicy, error) {
	np, err := a.client.NetworkingV1().NetworkPolicies(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("NetworkPolicy %s/%s not found", namespace, name),
			"reconcile CNI NetworkPolicies with ApplyPolicy first",
			backend.ErrNotFound,
		)
	}
	if err != nil {
		return nil, wrapTransient("get networkpolicy", err)
	}
	return np.DeepCopy(), nil
}

// List lists NetworkPolicies in namespace from the Kubernetes API server.
func (a *ClientSetNetworkPolicyApplier) List(ctx context.Context, namespace string) ([]*networkingv1.NetworkPolicy, error) {
	list, err := a.client.NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, wrapTransient("list networkpolicies", err)
	}
	out := make([]*networkingv1.NetworkPolicy, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, list.Items[i].DeepCopy())
	}
	slices.SortFunc(out, func(x, y *networkingv1.NetworkPolicy) int {
		if c := strings.Compare(x.Namespace, y.Namespace); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
	return out, nil
}

func wrapTransient(op string, err error) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed: %v", op, err),
		"retry once cluster and Agent Substrate control-plane connectivity is healthy",
		err,
	)
}
