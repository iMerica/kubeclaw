package controller

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

const (
	defaultResyncPeriod   = 30 * time.Second
	watchReconnectBackoff = 500 * time.Millisecond
)

// DynamicStore implements Store and Watcher for OpenClaw resources using
// k8s.io/client-go/dynamic.
type DynamicStore struct {
	client    dynamic.Interface
	namespace string
	resync    time.Duration
	synced    atomic.Bool
	resource  schema.GroupVersionResource
	peer      *DynamicStore
}

// NewDynamicStore creates a DynamicStore backed by the provided dynamic client.
// When namespace is empty, the store watches all namespaces.
func NewDynamicStore(client dynamic.Interface, namespace string, resync time.Duration) (*DynamicStore, error) {
	if client == nil {
		return nil, errors.New("dynamic client is required")
	}
	if resync <= 0 {
		resync = defaultResyncPeriod
	}
	store := &DynamicStore{
		resource:  OpenClawGVR,
		client:    client,
		namespace: namespace,
		resync:    resync,
	}
	store.peer = &DynamicStore{client: client, namespace: namespace, resync: resync, resource: v1alpha1.GroupVersion.WithResource("kubeclawworkloads")}
	return store, nil
}

// NewDynamicStoreFromConfig builds a DynamicStore from a Kubernetes REST config.
func NewDynamicStoreFromConfig(cfg *rest.Config, namespace string, resync time.Duration) (*DynamicStore, error) {
	if cfg == nil {
		return nil, errors.New("rest config is required")
	}
	dynClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create dynamic client: %w", err)
	}
	return NewDynamicStore(dynClient, namespace, resync)
}

// Get fetches an OpenClaw resource by namespace and name.
func (s *DynamicStore) Get(ctx context.Context, namespace, name string) (*v1alpha1.OpenClaw, error) {
	u, err := s.resourceClient(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	other, otherErr := s.peer.resourceClient(namespace).Get(ctx, name, metav1.GetOptions{})
	if otherErr != nil && !apierrors.IsNotFound(otherErr) {
		return nil, otherErr
	}
	if err == nil && otherErr == nil {
		return nil, fmt.Errorf("conflicting OpenClaw and KubeClawWorkload resources at %s/%s", namespace, name)
	}
	if otherErr == nil {
		return fromUnstructured(other)
	}
	if err != nil {
		return nil, err
	}
	return fromUnstructured(u)
}

// Update persists metadata/spec updates (such as finalizers) to the OpenClaw resource.
func (s *DynamicStore) Update(ctx context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error) {
	u, err := toUnstructured(oc)
	if err != nil {
		return nil, err
	}
	updated, err := s.forObject(oc).resourceClient(oc.Namespace).Update(ctx, u, metav1.UpdateOptions{})
	if err != nil {
		return nil, err
	}
	return fromUnstructured(updated)
}

// UpdateStatus persists status subresource updates on the OpenClaw resource.
func (s *DynamicStore) UpdateStatus(ctx context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error) {
	u, err := toUnstructured(oc)
	if err != nil {
		return nil, err
	}
	updated, err := s.forObject(oc).resourceClient(oc.Namespace).UpdateStatus(ctx, u, metav1.UpdateOptions{})
	if err != nil {
		return nil, err
	}
	return fromUnstructured(updated)
}

// HasSynced reports whether the initial OpenClaw list has completed.
func (s *DynamicStore) HasSynced() bool {
	return s.synced.Load() && s.peer.synced.Load()
}

// Start runs a list-and-watch loop for OpenClaw resources until ctx is cancelled.
func (s *DynamicStore) Start(ctx context.Context, onEvent func(WatchEvent)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	for _, store := range []*DynamicStore{s, s.peer} {
		go func(store *DynamicStore) { results <- store.watchResource(ctx, onEvent) }(store)
	}
	err := <-results
	cancel()
	<-results
	return err
}

func (s *DynamicStore) forObject(oc *v1alpha1.OpenClaw) *DynamicStore {
	if oc.Kind == v1alpha1.WorkloadKind {
		return s.peer
	}
	return s
}

func (s *DynamicStore) watchResource(ctx context.Context, onEvent func(WatchEvent)) error {
	resourceVersion, err := s.listAndEmit(ctx, WatchAdded, onEvent)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("initial OpenClaw list: %w", err)
	}
	s.synced.Store(true)

	resyncTicker := time.NewTicker(s.resync)
	defer resyncTicker.Stop()

	for {
		if ctx.Err() != nil {
			return nil
		}

		watcher, err := s.resourceClient(s.namespace).Watch(ctx, metav1.ListOptions{
			ResourceVersion:     resourceVersion,
			AllowWatchBookmarks: true,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if apierrors.IsResourceExpired(err) {
				if rv, relistErr := s.listAndEmit(ctx, WatchModified, onEvent); relistErr == nil {
					resourceVersion = rv
					continue
				}
			}
			if !sleepWithContext(ctx, watchReconnectBackoff) {
				return nil
			}
			continue
		}

		nextRV, needRelist := s.consumeWatch(ctx, watcher, resourceVersion, resyncTicker.C, onEvent)
		watcher.Stop()
		if ctx.Err() != nil {
			return nil
		}
		if needRelist {
			if rv, relistErr := s.listAndEmit(ctx, WatchModified, onEvent); relistErr == nil {
				resourceVersion = rv
				continue
			}
			if !sleepWithContext(ctx, watchReconnectBackoff) {
				return nil
			}
			continue
		}
		resourceVersion = nextRV
	}
}

func (s *DynamicStore) listAndEmit(ctx context.Context, eventType WatchEventType, onEvent func(WatchEvent)) (string, error) {
	list, err := s.resourceClient(s.namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", err
	}
	if onEvent != nil {
		for i := range list.Items {
			oc, err := fromUnstructured(&list.Items[i])
			if err != nil {
				continue
			}
			onEvent(WatchEvent{Type: eventType, Object: oc})
		}
	}
	return list.GetResourceVersion(), nil
}

func (s *DynamicStore) consumeWatch(
	ctx context.Context,
	watcher watch.Interface,
	resourceVersion string,
	resyncCh <-chan time.Time,
	onEvent func(WatchEvent),
) (string, bool) {
	ch := watcher.ResultChan()
	for {
		select {
		case <-ctx.Done():
			return resourceVersion, false
		case <-resyncCh:
			return resourceVersion, true
		case ev, ok := <-ch:
			if !ok {
				return resourceVersion, false
			}
			switch ev.Type {
			case watch.Added, watch.Modified, watch.Deleted:
				u, ok := ev.Object.(*unstructured.Unstructured)
				if !ok || u == nil {
					continue
				}
				if rv := u.GetResourceVersion(); rv != "" {
					resourceVersion = rv
				}
				if onEvent != nil {
					if oc, err := fromUnstructured(u); err == nil {
						onEvent(WatchEvent{
							Type:   mapWatchType(ev.Type),
							Object: oc,
						})
					}
				}
			case watch.Bookmark:
				if u, ok := ev.Object.(*unstructured.Unstructured); ok && u != nil {
					if rv := u.GetResourceVersion(); rv != "" {
						resourceVersion = rv
					}
				}
			case watch.Error:
				return resourceVersion, true
			}
		}
	}
}

func mapWatchType(t watch.EventType) WatchEventType {
	switch t {
	case watch.Added:
		return WatchAdded
	case watch.Deleted:
		return WatchDeleted
	default:
		return WatchModified
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *DynamicStore) resourceClient(namespace string) dynamic.ResourceInterface {
	if namespace != "" {
		return s.client.Resource(s.resource).Namespace(namespace)
	}
	return s.client.Resource(s.resource)
}

func fromUnstructured(u *unstructured.Unstructured) (*v1alpha1.OpenClaw, error) {
	if u == nil {
		return nil, errors.New("unstructured object is nil")
	}
	var oc v1alpha1.OpenClaw
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &oc); err != nil {
		return nil, fmt.Errorf("convert unstructured to OpenClaw: %w", err)
	}
	return &oc, nil
}

func toUnstructured(oc *v1alpha1.OpenClaw) (*unstructured.Unstructured, error) {
	if oc == nil {
		return nil, errors.New("OpenClaw object is nil")
	}
	copyObj := oc.DeepCopy()
	if copyObj.APIVersion == "" {
		copyObj.APIVersion = v1alpha1.GroupVersion.String()
	}
	if copyObj.Kind == "" {
		copyObj.Kind = v1alpha1.OpenClawKind
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(copyObj)
	if err != nil {
		return nil, fmt.Errorf("convert OpenClaw to unstructured: %w", err)
	}
	return &unstructured.Unstructured{Object: raw}, nil
}

// KubeEventRecorder records Kubernetes CoreV1 Events for OpenClaw resources.
type KubeEventRecorder struct {
	client kubernetes.Interface
	source string
}

// NewKubeEventRecorder creates an EventRecorder backed by a typed Kubernetes client.
func NewKubeEventRecorder(client kubernetes.Interface, component string) *KubeEventRecorder {
	if component == "" {
		component = "kubeclaw-controller"
	}
	return &KubeEventRecorder{
		client: client,
		source: component,
	}
}

// Event emits a best-effort CoreV1 Event for the target OpenClaw resource.
func (r *KubeEventRecorder) Event(oc *v1alpha1.OpenClaw, eventType, reason, message string) {
	if r == nil || r.client == nil || oc == nil || oc.Namespace == "" {
		return
	}
	now := metav1.Now()
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: oc.Name + "-",
			Namespace:    oc.Namespace,
		},
		InvolvedObject: corev1.ObjectReference{
			APIVersion: v1alpha1.GroupVersion.String(),
			Kind:       oc.Kind,
			Name:       oc.Name,
			Namespace:  oc.Namespace,
			UID:        oc.UID,
		},
		Reason:         reason,
		Message:        message,
		Type:           eventType,
		FirstTimestamp: now,
		LastTimestamp:  now,
		Count:          1,
		Source:         corev1.EventSource{Component: r.source},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = r.client.CoreV1().Events(oc.Namespace).Create(ctx, ev, metav1.CreateOptions{})
}
