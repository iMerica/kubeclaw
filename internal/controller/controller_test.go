package controller

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/workqueue"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func TestControllerStartsWatchesCreateUpdateDelete(t *testing.T) {
	store := NewFakeStore()
	handler := &stubHandler{
		applyFn: func(_ context.Context, desired *intent.OpenClawIntent) (ApplyResult, error) {
			return ApplyResult{
				DurabilityTier: v1alpha1.DurabilityTierExternalStorage,
				Endpoint:       "https://" + desired.Name + ".internal",
				Conditions:     readyConditions(desired.Generation),
			}, nil
		},
	}
	reconciler := &Reconciler{
		Store:   store,
		Handler: handler,
		Clock:   fixedClock(),
	}
	ctrl, err := NewController(ControllerConfig{
		Workers:    2,
		Reconciler: reconciler,
		Watcher:    store,
	})
	if err != nil {
		t.Fatalf("NewController failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	waitUntil(t, 3*time.Second, "controller cache sync", ctrl.Ready)

	// Create
	oc := validOpenClaw("default", "watched", v1alpha1.RuntimeTargetKubernetes)
	if _, err := store.Create(oc); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	waitUntil(t, 3*time.Second, "create reconciled to Ready", func() bool {
		got, err := store.Get(context.Background(), "default", "watched")
		if err != nil {
			return false
		}
		return got.Status.Phase == v1alpha1.OpenClawPhaseReady && got.Status.ObservedGeneration == 1
	})

	// Update
	updatedSpec := oc.Spec
	updatedSpec.Model.Model = "claude-opus"
	if _, err := store.UpdateSpec("default", "watched", updatedSpec); err != nil {
		t.Fatalf("UpdateSpec failed: %v", err)
	}

	waitUntil(t, 3*time.Second, "update reconciled to generation 2", func() bool {
		got, err := store.Get(context.Background(), "default", "watched")
		if err != nil {
			return false
		}
		return got.Status.ObservedGeneration == 2 && got.Status.Phase == v1alpha1.OpenClawPhaseReady
	})

	// Delete (with finalizer cleanup)
	if err := store.Delete("default", "watched"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	waitUntil(t, 3*time.Second, "delete finalizer cleanup", func() bool {
		_, err := store.Get(context.Background(), "default", "watched")
		return apierrors.IsNotFound(err)
	})
	if handler.deleteCalls == 0 {
		t.Fatalf("expected handler.Delete to be invoked on resource deletion")
	}

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected clean shutdown, got %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("controller did not shut down within timeout")
	}
}

func TestControllerRetriesTransientErrors(t *testing.T) {
	oc := validOpenClaw("default", "retry-me", v1alpha1.RuntimeTargetLocal)
	store := NewFakeStore(oc)

	var attempts atomic.Int32
	handler := &stubHandler{
		applyFn: func(_ context.Context, desired *intent.OpenClawIntent) (ApplyResult, error) {
			if attempts.Add(1) < 3 {
				return ApplyResult{}, errors.New("transient error")
			}
			return ApplyResult{
				DurabilityTier: v1alpha1.DurabilityTierSyncCheckpoint,
				Conditions:     readyConditions(desired.Generation),
			}, nil
		},
	}
	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.NewTypedItemExponentialFailureRateLimiter[Request](5*time.Millisecond, 50*time.Millisecond),
		workqueue.TypedRateLimitingQueueConfig[Request]{Name: "retry-test"},
	)
	ctrl, err := NewController(ControllerConfig{
		Workers:    1,
		Reconciler: &Reconciler{Store: store, Handler: handler, Clock: fixedClock()},
		Watcher:    store,
		Queue:      queue,
	})
	if err != nil {
		t.Fatalf("NewController failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	waitUntil(t, 3*time.Second, "reconcile recovers after transient retries", func() bool {
		got, err := store.Get(context.Background(), "default", "retry-me")
		if err != nil {
			return false
		}
		return got.Status.Phase == v1alpha1.OpenClawPhaseReady
	})

	if attempts.Load() < 3 {
		t.Fatalf("expected >= 3 attempts, got %d", attempts.Load())
	}

	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("unexpected shutdown error: %v", runErr)
	}
}
