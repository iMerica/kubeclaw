package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// FinalizerName is attached to OpenClaw resources to guarantee backend
	// cleanup completes before the Kubernetes resource is removed.
	FinalizerName = "kubeclaw.ai/finalizer"
)

// OpenClawGVR identifies the kubeclaw.ai/v1alpha1 OpenClaw resource.
var OpenClawGVR = schema.GroupVersionResource{
	Group:    v1alpha1.GroupName,
	Version:  v1alpha1.Version,
	Resource: v1alpha1.OpenClawPlural,
}

// Request identifies a single OpenClaw resource queued for reconciliation.
type Request struct {
	Namespace string
	Name      string
}

// String returns the canonical namespace/name key for this Request.
func (r Request) String() string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

// ParseRequest parses a canonical "namespace/name" or "name" key into a Request.
func ParseRequest(key string) (Request, error) {
	if key == "" {
		return Request{}, fmt.Errorf("empty request key")
	}
	ns, name, hasSep := strings.Cut(key, "/")
	if !hasSep {
		return Request{Name: key}, nil
	}
	if name == "" {
		return Request{}, fmt.Errorf("invalid request key %q: missing name", key)
	}
	return Request{Namespace: ns, Name: name}, nil
}

// Result controls optional requeue behavior after a Reconcile invocation.
type Result struct {
	Requeue      bool
	RequeueAfter time.Duration
}

// ApplyResult captures backend-neutral status observations produced by a Handler.
type ApplyResult struct {
	DurabilityTier v1alpha1.DurabilityTier
	Endpoint       string
	Conditions     []metav1.Condition
	Warnings       []string
	RequeueAfter   time.Duration
}

// Handler is the pluggable orchestration hook invoked by the reconciler after
// intent normalization and validation succeed. Implementations translate
// normalized OpenClawIntent into target resources without leaking target types
// into the reconciliation core.
type Handler interface {
	Apply(ctx context.Context, desired *intent.OpenClawIntent) (ApplyResult, error)
	Delete(ctx context.Context, oc *v1alpha1.OpenClaw, desired *intent.OpenClawIntent) error
}

// Applier is an alias for Handler for callers modeling target application hooks.
type Applier = Handler

// NoopHandler is a default Handler that performs no external mutations and
// leaves component readiness conditions unset until a target handler is wired.
type NoopHandler struct{}

// Apply returns an empty ApplyResult with no error.
func (NoopHandler) Apply(_ context.Context, _ *intent.OpenClawIntent) (ApplyResult, error) {
	return ApplyResult{}, nil
}

// Delete succeeds immediately without external mutations.
func (NoopHandler) Delete(_ context.Context, _ *v1alpha1.OpenClaw, _ *intent.OpenClawIntent) error {
	return nil
}

// Store abstracts Kubernetes persistence for OpenClaw resources and their status.
type Store interface {
	Get(ctx context.Context, namespace, name string) (*v1alpha1.OpenClaw, error)
	Update(ctx context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error)
	UpdateStatus(ctx context.Context, oc *v1alpha1.OpenClaw) (*v1alpha1.OpenClaw, error)
}

// WatchEventType classifies resource watch notifications.
type WatchEventType string

const (
	WatchAdded    WatchEventType = "Added"
	WatchModified WatchEventType = "Modified"
	WatchDeleted  WatchEventType = "Deleted"
)

// WatchEvent represents an observed OpenClaw create, update, or delete event.
type WatchEvent struct {
	Type   WatchEventType
	Object *v1alpha1.OpenClaw
}

// Watcher streams OpenClaw watch events to the controller workqueue and reports
// whether initial list/watch cache synchronization has completed.
type Watcher interface {
	Start(ctx context.Context, onEvent func(WatchEvent)) error
	HasSynced() bool
}

// EventRecorder emits Kubernetes-style operational events for an OpenClaw resource.
type EventRecorder interface {
	Event(oc *v1alpha1.OpenClaw, eventType, reason, message string)
}
