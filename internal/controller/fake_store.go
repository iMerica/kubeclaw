package controller

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

// FakeStore is an in-memory Store and Watcher implementation for fast,
// deterministic unit tests without requiring a Kubernetes cluster.
type FakeStore struct {
	mu              sync.RWMutex
	items           map[string]*v1alpha1.OpenClaw
	nextRV          int64
	synced          atomic.Bool
	subscribers     []func(WatchEvent)
	GetErr          error
	UpdateErr       error
	UpdateStatusErr error
}

// NewFakeStore initializes an empty FakeStore seeded with optional resources.
func NewFakeStore(initial ...*v1alpha1.OpenClaw) *FakeStore {
	fs := &FakeStore{
		items: make(map[string]*v1alpha1.OpenClaw, len(initial)),
	}
	for _, oc := range initial {
		if oc == nil {
			continue
		}
		cp := oc.DeepCopy()
		if cp.Generation == 0 {
			cp.Generation = 1
		}
		fs.nextRV++
		cp.ResourceVersion = strconv.FormatInt(fs.nextRV, 10)
		fs.items[storeKey(cp.Namespace, cp.Name)] = cp
	}
	return fs
}

// Get returns a deep copy of the stored OpenClaw resource or a NotFound error.
func (s *FakeStore) Get(_ context.Context, namespace, name string) (*v1alpha1.OpenClaw, error) {
	s.mu.RLock()
	err := s.GetErr
	oc, ok := s.items[storeKey(namespace, name)]
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, name)
	}
	return oc.DeepCopy(), nil
}

// Update persists metadata/finalizer updates. If an object marked for deletion
// no longer carries finalizers, FakeStore removes it like the Kubernetes API server.
func (s *FakeStore) Update(_ context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error) {
	s.mu.Lock()
	if s.UpdateErr != nil {
		err := s.UpdateErr
		s.mu.Unlock()
		return nil, err
	}
	key := storeKey(oc.Namespace, oc.Name)
	existing, ok := s.items[key]
	if !ok {
		s.mu.Unlock()
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, oc.Name)
	}

	updated := existing.DeepCopy()
	updated.Finalizers = append([]string(nil), oc.Finalizers...)
	updated.Labels = cloneStringMap(oc.Labels)
	updated.Annotations = cloneStringMap(oc.Annotations)
	if !updated.DeletionTimestamp.IsZero() && len(updated.Finalizers) == 0 {
		delete(s.items, key)
		subs := slices.Clone(s.subscribers)
		s.mu.Unlock()
		for _, sub := range subs {
			sub(WatchEvent{Type: WatchDeleted, Object: updated.DeepCopy()})
		}
		return updated.DeepCopy(), nil
	}

	s.nextRV++
	updated.ResourceVersion = strconv.FormatInt(s.nextRV, 10)
	s.items[key] = updated
	subs := slices.Clone(s.subscribers)
	s.mu.Unlock()

	for _, sub := range subs {
		sub(WatchEvent{Type: WatchModified, Object: updated.DeepCopy()})
	}
	return updated.DeepCopy(), nil
}

// UpdateStatus persists only the status subresource without bumping generation.
func (s *FakeStore) UpdateStatus(_ context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error) {
	s.mu.Lock()
	if s.UpdateStatusErr != nil {
		err := s.UpdateStatusErr
		s.mu.Unlock()
		return nil, err
	}
	key := storeKey(oc.Namespace, oc.Name)
	existing, ok := s.items[key]
	if !ok {
		s.mu.Unlock()
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, oc.Name)
	}
	updated := existing.DeepCopy()
	updated.Status = *oc.Status.DeepCopy()
	s.nextRV++
	updated.ResourceVersion = strconv.FormatInt(s.nextRV, 10)
	s.items[key] = updated
	subs := slices.Clone(s.subscribers)
	s.mu.Unlock()

	for _, sub := range subs {
		sub(WatchEvent{Type: WatchModified, Object: updated.DeepCopy()})
	}
	return updated.DeepCopy(), nil
}

// Create inserts a new OpenClaw resource and emits WatchAdded.
func (s *FakeStore) Create(oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error) {
	s.mu.Lock()
	key := storeKey(oc.Namespace, oc.Name)
	if _, exists := s.items[key]; exists {
		s.mu.Unlock()
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, oc.Name)
	}
	cp := oc.DeepCopy()
	if cp.Generation == 0 {
		cp.Generation = 1
	}
	s.nextRV++
	cp.ResourceVersion = strconv.FormatInt(s.nextRV, 10)
	s.items[key] = cp
	subs := slices.Clone(s.subscribers)
	s.mu.Unlock()

	for _, sub := range subs {
		sub(WatchEvent{Type: WatchAdded, Object: cp.DeepCopy()})
	}
	return cp.DeepCopy(), nil
}

// UpdateSpec replaces Spec, increments Generation, and emits WatchModified.
func (s *FakeStore) UpdateSpec(namespace, name string, spec v1alpha1.OpenClawSpec) (*v1alpha1.OpenClaw, error) {
	s.mu.Lock()
	key := storeKey(namespace, name)
	existing, ok := s.items[key]
	if !ok {
		s.mu.Unlock()
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, name)
	}
	updated := existing.DeepCopy()
	updated.Spec = *spec.DeepCopy()
	updated.Generation++
	s.nextRV++
	updated.ResourceVersion = strconv.FormatInt(s.nextRV, 10)
	s.items[key] = updated
	subs := slices.Clone(s.subscribers)
	s.mu.Unlock()

	for _, sub := range subs {
		sub(WatchEvent{Type: WatchModified, Object: updated.DeepCopy()})
	}
	return updated.DeepCopy(), nil
}

// Delete triggers deletion of the named OpenClaw resource. When finalizers are
// present, DeletionTimestamp is set and WatchModified is emitted; otherwise the
// object is removed immediately and WatchDeleted is emitted.
func (s *FakeStore) Delete(namespace, name string) error {
	s.mu.Lock()
	key := storeKey(namespace, name)
	existing, ok := s.items[key]
	if !ok {
		s.mu.Unlock()
		return apierrors.NewNotFound(schema.GroupResource{
			Group:    v1alpha1.GroupName,
			Resource: v1alpha1.OpenClawPlural,
		}, name)
	}
	updated := existing.DeepCopy()
	if len(updated.Finalizers) > 0 {
		if updated.DeletionTimestamp.IsZero() {
			now := metav1.Now()
			updated.DeletionTimestamp = &now
		}
		s.nextRV++
		updated.ResourceVersion = strconv.FormatInt(s.nextRV, 10)
		s.items[key] = updated
		subs := slices.Clone(s.subscribers)
		s.mu.Unlock()
		for _, sub := range subs {
			sub(WatchEvent{Type: WatchModified, Object: updated.DeepCopy()})
		}
		return nil
	}

	delete(s.items, key)
	subs := slices.Clone(s.subscribers)
	s.mu.Unlock()
	for _, sub := range subs {
		sub(WatchEvent{Type: WatchDeleted, Object: updated.DeepCopy()})
	}
	return nil
}

// Start replays existing objects as WatchAdded, marks the store synced, and
// streams subsequent mutations until ctx is cancelled.
func (s *FakeStore) Start(ctx context.Context, onEvent func(WatchEvent)) error {
	s.mu.Lock()
	initial := make([]*v1alpha1.OpenClaw, 0, len(s.items))
	for _, item := range s.items {
		initial = append(initial, item.DeepCopy())
	}
	if onEvent != nil {
		s.subscribers = append(s.subscribers, onEvent)
	}
	s.mu.Unlock()

	if onEvent != nil {
		for _, item := range initial {
			onEvent(WatchEvent{Type: WatchAdded, Object: item})
		}
	}
	s.synced.Store(true)

	<-ctx.Done()
	return nil
}

// HasSynced reports whether Start has completed its initial replay.
func (s *FakeStore) HasSynced() bool {
	return s.synced.Load()
}

// Snapshot returns deep copies of all stored resources for assertions.
func (s *FakeStore) Snapshot() map[string]*v1alpha1.OpenClaw {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*v1alpha1.OpenClaw, len(s.items))
	for k, v := range s.items {
		out[k] = v.DeepCopy()
	}
	return out
}

// RecordedEvent captures an event emitted during reconciliation.
type RecordedEvent struct {
	Namespace string
	Name      string
	Type      string
	Reason    string
	Message   string
}

// FakeEventRecorder records emitted events in memory for unit tests.
type FakeEventRecorder struct {
	mu     sync.Mutex
	Events []RecordedEvent
}

// Event appends a RecordedEvent.
func (r *FakeEventRecorder) Event(oc *v1alpha1.OpenClaw, eventType, reason, message string) {
	if r == nil || oc == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Events = append(r.Events, RecordedEvent{
		Namespace: oc.Namespace,
		Name:      oc.Name,
		Type:      eventType,
		Reason:    reason,
		Message:   message,
	})
}

// List returns a copy of all recorded events.
func (r *FakeEventRecorder) List() []RecordedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RecordedEvent(nil), r.Events...)
}

func storeKey(namespace, name string) string {
	return fmt.Sprintf("%s/%s", namespace, name)
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
