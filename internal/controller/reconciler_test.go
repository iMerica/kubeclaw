package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/status"
)

type stubHandler struct {
	applyCalls  int
	deleteCalls int
	lastIntent  *intent.OpenClawIntent
	applyFn     func(ctx context.Context, desired *intent.OpenClawIntent) (ApplyResult, error)
	deleteFn    func(ctx context.Context, oc *v1alpha1.OpenClaw, desired *intent.OpenClawIntent) error
}

func (s *stubHandler) Apply(ctx context.Context, desired *intent.OpenClawIntent) (ApplyResult, error) {
	s.applyCalls++
	s.lastIntent = desired
	if s.applyFn != nil {
		return s.applyFn(ctx, desired)
	}
	return ApplyResult{}, nil
}

func (s *stubHandler) Delete(ctx context.Context, oc *v1alpha1.OpenClaw, desired *intent.OpenClawIntent) error {
	s.deleteCalls++
	if s.deleteFn != nil {
		return s.deleteFn(ctx, oc, desired)
	}
	return nil
}

func validOpenClaw(namespace, name string, target v1alpha1.RuntimeTarget) *v1alpha1.OpenClaw {
	return &v1alpha1.OpenClaw{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  namespace,
			Generation: 1,
		},
		Spec: v1alpha1.OpenClawSpec{
			Runtime: v1alpha1.RuntimeSpec{
				Target: target,
			},
			Model: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet",
			},
			Network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow: []v1alpha1.NetworkAllowRule{
					{Host: "api.github.com"},
				},
			},
		},
	}
}

func readyConditions(gen int64) []metav1.Condition {
	return []metav1.Condition{
		{
			Type:               status.ConditionSandboxVerified,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: gen,
			Reason:             status.ReasonReady,
			Message:            "Isolation posture verified.",
		},
		{
			Type:               status.ConditionPolicyEnforced,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: gen,
			Reason:             status.ReasonReady,
			Message:            "Outbound policy enforced.",
		},
		{
			Type:               status.ConditionStorageReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: gen,
			Reason:             status.ReasonReady,
			Message:            "Persistent storage ready.",
		},
		{
			Type:               status.ConditionModelGatewayReady,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: gen,
			Reason:             status.ReasonReady,
			Message:            "Model governance ready.",
		},
	}
}

func fixedClock() func() metav1.Time {
	t := metav1.NewTime(time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC))
	return func() metav1.Time { return t }
}

func TestReconcileNotFoundReturnsCleanly(t *testing.T) {
	store := NewFakeStore()
	r := &Reconciler{Store: store, Clock: fixedClock()}

	res, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "missing"})
	if err != nil {
		t.Fatalf("expected nil error for missing resource, got %v", err)
	}
	if res != (Result{}) {
		t.Fatalf("expected empty Result, got %+v", res)
	}
}

func TestReconcileAddsFinalizerAndProvisioningStatusWithNoopHandler(t *testing.T) {
	oc := validOpenClaw("default", "personal", "")
	store := NewFakeStore(oc)
	r := &Reconciler{
		Store: store,
		Clock: fixedClock(),
	}

	res, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "personal"})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if res != (Result{}) {
		t.Fatalf("expected empty Result, got %+v", res)
	}

	got, err := store.Get(context.Background(), "default", "personal")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if !slices.Contains(got.Finalizers, FinalizerName) {
		t.Fatalf("expected finalizer %q, got %v", FinalizerName, got.Finalizers)
	}
	if got.Status.ObservedGeneration != 1 {
		t.Fatalf("expected ObservedGeneration 1, got %d", got.Status.ObservedGeneration)
	}
	if got.Status.Target != v1alpha1.RuntimeTargetLocal {
		t.Fatalf("expected default target local, got %q", got.Status.Target)
	}
	if got.Status.Phase != v1alpha1.OpenClawPhaseProvisioning {
		t.Fatalf("expected phase Provisioning, got %q", got.Status.Phase)
	}
	capCond, ok := status.GetCondition(&got.Status, status.ConditionCapabilitiesSatisfied)
	if !ok || capCond.Status != metav1.ConditionTrue {
		t.Fatalf("expected CapabilitiesSatisfied=True, got %+v (ok=%v)", capCond, ok)
	}
	readyCond, ok := status.GetCondition(&got.Status, status.ConditionReady)
	if !ok || readyCond.Status != metav1.ConditionFalse || readyCond.Reason != status.ReasonReconciling {
		t.Fatalf("expected Ready=False(Reconciling), got %+v (ok=%v)", readyCond, ok)
	}
}

func TestReconcileWithPluggableHandlerReadyAndDegraded(t *testing.T) {
	oc := validOpenClaw("prod", "agent-a", v1alpha1.RuntimeTargetKubernetes)
	store := NewFakeStore(oc)
	handler := &stubHandler{
		applyFn: func(_ context.Context, desired *intent.OpenClawIntent) (ApplyResult, error) {
			return ApplyResult{
				DurabilityTier: v1alpha1.DurabilityTierExternalStorage,
				Endpoint:       "https://agent-a.example.internal",
				Conditions:     readyConditions(desired.Generation),
				Warnings:       []string{"advisory notice"},
				RequeueAfter:   time.Minute,
			}, nil
		},
	}
	r := &Reconciler{
		Store:   store,
		Handler: handler,
		Clock:   fixedClock(),
	}

	res, err := r.Reconcile(context.Background(), Request{Namespace: "prod", Name: "agent-a"})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if res.RequeueAfter != time.Minute {
		t.Fatalf("expected RequeueAfter 1m, got %v", res.RequeueAfter)
	}
	if handler.applyCalls != 1 {
		t.Fatalf("expected 1 Apply call, got %d", handler.applyCalls)
	}

	got, err := store.Get(context.Background(), "prod", "agent-a")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got.Status.Phase != v1alpha1.OpenClawPhaseReady {
		t.Fatalf("expected Ready phase, got %q", got.Status.Phase)
	}
	if got.Status.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("expected ExternalStorage tier, got %q", got.Status.DurabilityTier)
	}
	if got.Status.Endpoint != "https://agent-a.example.internal" {
		t.Fatalf("unexpected endpoint %q", got.Status.Endpoint)
	}
	if got.Status.Diagnostics == nil || len(got.Status.Diagnostics.Warnings) != 1 {
		t.Fatalf("expected 1 warning, got %+v", got.Status.Diagnostics)
	}

	// Switch to unsafe env credentials (C-03): Ready condition stays True while Phase degrades.
	oc2 := got.DeepCopy()
	oc2.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
		"github": {
			Source: v1alpha1.CredentialSource{
				SecretRef: &v1alpha1.SecretKeyRef{Name: "gh-secret", Key: "token"},
			},
			Expose:         v1alpha1.CredentialExposeEnv,
			Env:            "GITHUB_TOKEN",
			UnsafeAllowEnv: true,
		},
	}
	if _, err := store.UpdateSpec("prod", "agent-a", oc2.Spec); err != nil {
		t.Fatalf("UpdateSpec failed: %v", err)
	}
	if _, err := r.Reconcile(context.Background(), Request{Namespace: "prod", Name: "agent-a"}); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	got2, err := store.Get(context.Background(), "prod", "agent-a")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got2.Status.Phase != v1alpha1.OpenClawPhaseDegraded {
		t.Fatalf("expected Degraded phase for C-03 unsafe env credential, got %q", got2.Status.Phase)
	}
	credCond, ok := status.GetCondition(&got2.Status, status.ConditionCredentialsMediated)
	if !ok || credCond.Status != metav1.ConditionFalse || credCond.Reason != status.ReasonUnsafeEnvCredentialsActive {
		t.Fatalf("expected CredentialsMediated=False(UnsafeEnvCredentialsActive), got %+v", credCond)
	}
}

func TestReconcileCapabilityErrorFailClosed(t *testing.T) {
	oc := validOpenClaw("prod", "cap-fail", v1alpha1.RuntimeTargetKubernetes)
	oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{
		CIDRs: []string{"10.0.0.0/8"},
	}

	store := NewFakeStore(oc)
	handler := &stubHandler{}
	recorder := &FakeEventRecorder{}
	r := &Reconciler{
		Store:    store,
		Handler:  handler,
		Recorder: recorder,
		Clock:    fixedClock(),
	}

	res, err := r.Reconcile(context.Background(), Request{Namespace: "prod", Name: "cap-fail"})
	if err != nil {
		t.Fatalf("expected nil error for terminal capability failure, got %v", err)
	}
	if res != (Result{}) {
		t.Fatalf("expected empty Result, got %+v", res)
	}
	if handler.applyCalls != 0 {
		t.Fatalf("handler.Apply must NOT be called on capability error, got %d calls", handler.applyCalls)
	}

	got, err := store.Get(context.Background(), "prod", "cap-fail")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got.Status.Phase != v1alpha1.OpenClawPhaseFailed {
		t.Fatalf("expected Failed phase, got %q", got.Status.Phase)
	}
	if got.Status.Diagnostics == nil || got.Status.Diagnostics.LastCapabilityError == "" {
		t.Fatalf("expected LastCapabilityError populated, got %+v", got.Status.Diagnostics)
	}
	capCond, ok := status.GetCondition(&got.Status, status.ConditionCapabilitiesSatisfied)
	if !ok || capCond.Status != metav1.ConditionFalse || capCond.Reason != status.ReasonCapabilityUnsupported {
		t.Fatalf("expected CapabilitiesSatisfied=False(CapabilityUnsupported), got %+v", capCond)
	}
	if len(recorder.List()) == 0 || recorder.List()[0].Type != "Warning" {
		t.Fatalf("expected Warning event recorded, got %+v", recorder.List())
	}
}

func TestReconcileValidationErrorFailClosed(t *testing.T) {
	oc := validOpenClaw("default", "bad-host", v1alpha1.RuntimeTargetLocal)
	oc.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{
		{Host: "*"},
	}

	store := NewFakeStore(oc)
	handler := &stubHandler{}
	recorder := &FakeEventRecorder{}
	r := &Reconciler{
		Store:    store,
		Handler:  handler,
		Recorder: recorder,
		Clock:    fixedClock(),
	}

	res, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "bad-host"})
	if err != nil {
		t.Fatalf("expected nil error on validation failure, got %v", err)
	}
	if res != (Result{}) {
		t.Fatalf("expected empty Result, got %+v", res)
	}
	if handler.applyCalls != 0 {
		t.Fatalf("handler.Apply must NOT be called on validation error, got %d calls", handler.applyCalls)
	}

	got, err := store.Get(context.Background(), "default", "bad-host")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got.Status.Phase != v1alpha1.OpenClawPhaseFailed {
		t.Fatalf("expected Failed phase, got %q", got.Status.Phase)
	}
	polCond, ok := status.GetCondition(&got.Status, status.ConditionPolicyEnforced)
	if !ok || polCond.Status != metav1.ConditionFalse || polCond.Reason != status.ReasonPolicyViolation {
		t.Fatalf("expected PolicyEnforced=False(PolicyViolation), got %+v", polCond)
	}
	readyCond, ok := status.GetCondition(&got.Status, status.ConditionReady)
	if !ok || readyCond.Status != metav1.ConditionFalse || readyCond.Reason != status.ReasonPolicyViolation {
		t.Fatalf("expected Ready=False(PolicyViolation), got %+v", readyCond)
	}
}

func TestReconcileHandlerCapabilityAndTransientErrors(t *testing.T) {
	oc := validOpenClaw("default", "handler-err", v1alpha1.RuntimeTargetKubernetes)
	store := NewFakeStore(oc)

	handler := &stubHandler{
		applyFn: func(_ context.Context, _ *intent.OpenClawIntent) (ApplyResult, error) {
			return ApplyResult{}, &intent.CapabilityError{
				Target:  intent.TargetKubernetes,
				Field:   "spec.isolation.level",
				Message: "strict isolation capability unavailable",
			}
		},
	}
	r := &Reconciler{
		Store:   store,
		Handler: handler,
		Clock:   fixedClock(),
	}

	if _, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "handler-err"}); err != nil {
		t.Fatalf("expected nil error for handler capability failure, got %v", err)
	}
	got, _ := store.Get(context.Background(), "default", "handler-err")
	if got.Status.Phase != v1alpha1.OpenClawPhaseFailed {
		t.Fatalf("expected Failed phase, got %q", got.Status.Phase)
	}
	if got.Status.Diagnostics == nil || got.Status.Diagnostics.LastCapabilityError == "" {
		t.Fatalf("expected LastCapabilityError recorded")
	}

	// Transient error should be returned so the controller workqueue retries with backoff.
	transientErr := errors.New("temporary upstream timeout")
	handler.applyFn = func(_ context.Context, _ *intent.OpenClawIntent) (ApplyResult, error) {
		return ApplyResult{}, transientErr
	}
	_, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "handler-err"})
	if !errors.Is(err, transientErr) {
		t.Fatalf("expected transient error returned, got %v", err)
	}
}

func TestReconcileDeletionFinalizerCleanup(t *testing.T) {
	oc := validOpenClaw("default", "to-delete", v1alpha1.RuntimeTargetLocal)
	store := NewFakeStore(oc)
	handler := &stubHandler{}
	recorder := &FakeEventRecorder{}
	r := &Reconciler{
		Store:    store,
		Handler:  handler,
		Recorder: recorder,
		Clock:    fixedClock(),
	}

	if _, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "to-delete"}); err != nil {
		t.Fatalf("initial reconcile failed: %v", err)
	}
	if err := store.Delete("default", "to-delete"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	// Simulate delete handler failure first: finalizer must remain.
	deleteErr := errors.New("cleanup failed")
	handler.deleteFn = func(_ context.Context, _ *v1alpha1.OpenClaw, _ *intent.OpenClawIntent) error {
		return deleteErr
	}
	if _, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "to-delete"}); !errors.Is(err, deleteErr) {
		t.Fatalf("expected delete error, got %v", err)
	}
	stillThere, err := store.Get(context.Background(), "default", "to-delete")
	if err != nil {
		t.Fatalf("expected resource retained while finalizer remains, got %v", err)
	}
	if !slices.Contains(stillThere.Finalizers, FinalizerName) {
		t.Fatalf("expected finalizer retained after failed delete")
	}

	// Even if spec is invalid during delete, cleanup must still succeed and remove the finalizer.
	stillThere.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: "*"}}
	if _, err := store.UpdateSpec("default", "to-delete", stillThere.Spec); err != nil {
		t.Fatalf("UpdateSpec failed: %v", err)
	}
	var gotDesired *intent.OpenClawIntent
	handler.deleteFn = func(_ context.Context, _ *v1alpha1.OpenClaw, desired *intent.OpenClawIntent) error {
		gotDesired = desired
		return nil
	}
	if _, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "to-delete"}); err != nil {
		t.Fatalf("delete reconcile failed: %v", err)
	}
	if gotDesired != nil {
		t.Fatalf("expected nil desired intent for invalid spec during delete, got %+v", gotDesired)
	}
	if _, err := store.Get(context.Background(), "default", "to-delete"); err == nil {
		t.Fatalf("expected resource removed after finalizer cleanup")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func jsonResponse(status int, v any) *http.Response {
	body, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func TestDynamicStoreRoundTrip(t *testing.T) {
	var mu sync.Mutex
	stored := validOpenClaw("default", "dyn-test", v1alpha1.RuntimeTargetKubernetes)
	stored.APIVersion = v1alpha1.GroupVersion.String()
	stored.Kind = v1alpha1.OpenClawKind
	stored.ResourceVersion = "1"

	transport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/apis/kubeclaw.ai/v1alpha1/namespaces/default/openclaws/dyn-test":
			return jsonResponse(http.StatusOK, stored.DeepCopy()), nil
		case req.Method == http.MethodPut && req.URL.Path == "/apis/kubeclaw.ai/v1alpha1/namespaces/default/openclaws/dyn-test":
			var updated v1alpha1.OpenClaw
			if err := json.NewDecoder(req.Body).Decode(&updated); err != nil {
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
			}
			stored.Finalizers = updated.Finalizers
			stored.ResourceVersion = "2"
			return jsonResponse(http.StatusOK, stored.DeepCopy()), nil
		case req.Method == http.MethodPut && req.URL.Path == "/apis/kubeclaw.ai/v1alpha1/namespaces/default/openclaws/dyn-test/status":
			var updated v1alpha1.OpenClaw
			if err := json.NewDecoder(req.Body).Decode(&updated); err != nil {
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
			}
			stored.Status = updated.Status
			stored.ResourceVersion = "3"
			return jsonResponse(http.StatusOK, stored.DeepCopy()), nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}), nil
		}
	})

	store, err := NewDynamicStoreFromConfig(&rest.Config{
		Host:      "https://kubernetes.default.svc",
		Transport: transport,
	}, "default", time.Second)
	if err != nil {
		t.Fatalf("NewDynamicStoreFromConfig failed: %v", err)
	}

	r := &Reconciler{
		Store: store,
		Handler: &stubHandler{
			applyFn: func(_ context.Context, desired *intent.OpenClawIntent) (ApplyResult, error) {
				return ApplyResult{
					DurabilityTier: v1alpha1.DurabilityTierExternalStorage,
					Conditions:     readyConditions(desired.Generation),
				}, nil
			},
		},
		Clock: fixedClock(),
	}

	if _, err := r.Reconcile(context.Background(), Request{Namespace: "default", Name: "dyn-test"}); err != nil {
		t.Fatalf("reconcile via DynamicStore failed: %v", err)
	}

	got, err := store.Get(context.Background(), "default", "dyn-test")
	if err != nil {
		t.Fatalf("DynamicStore.Get failed: %v", err)
	}
	if !slices.Contains(got.Finalizers, FinalizerName) {
		t.Fatalf("expected finalizer persisted in dynamic store, got %v", got.Finalizers)
	}
	if got.Status.Phase != v1alpha1.OpenClawPhaseReady {
		t.Fatalf("expected Ready phase in dynamic store, got %q", got.Status.Phase)
	}
}
