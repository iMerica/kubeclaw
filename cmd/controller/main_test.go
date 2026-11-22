package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/controller"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/status"
)

func TestParseFlagsDefaultsAndOverrides(t *testing.T) {
	cfg, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags defaults failed: %v", err)
	}
	if cfg.HealthAddr != defaultHealthAddr || cfg.MetricsAddr != defaultMetricsAddr || cfg.Workers != defaultWorkers {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg, err = parseFlags([]string{
		"--kubeconfig=/tmp/kc",
		"--namespace=prod",
		"--health-addr=:9081",
		"--metrics-addr=:9080",
		"--workers=4",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags overrides failed: %v", err)
	}
	if cfg.Kubeconfig != "/tmp/kc" || cfg.Namespace != "prod" || cfg.HealthAddr != ":9081" || cfg.MetricsAddr != ":9080" || cfg.Workers != 4 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	if _, err := parseFlags([]string{"--workers=0"}, io.Discard); err == nil {
		t.Fatalf("expected error for --workers=0")
	}
}

func TestHealthAndMetricsHandlers(t *testing.T) {
	var ready atomic.Bool
	health := newHealthMux(ready.Load)
	metrics := newMetricsMux(ready.Load)

	// /healthz always returns 200
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	health.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rec.Code)
	}

	// /readyz returns 503 before sync
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	health.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 before sync, got %d", rec.Code)
	}

	// /metrics returns gauge 0 before sync
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	metrics.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "kubeclaw_controller_ready 0") {
		t.Fatalf("unexpected /metrics before sync: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Flip ready to true
	ready.Store(true)

	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	health.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /readyz 200 after sync, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	metrics.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "kubeclaw_controller_ready 1") {
		t.Fatalf("unexpected /metrics after sync: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

type readyHandler struct{}

func (readyHandler) Apply(_ context.Context, desired *intent.OpenClawIntent) (controller.ApplyResult, error) {
	return controller.ApplyResult{
		DurabilityTier: v1alpha1.DurabilityTierExternalStorage,
		Conditions: []metav1.Condition{
			{Type: status.ConditionSandboxVerified, Status: metav1.ConditionTrue, ObservedGeneration: desired.Generation, Reason: status.ReasonReady},
			{Type: status.ConditionPolicyEnforced, Status: metav1.ConditionTrue, ObservedGeneration: desired.Generation, Reason: status.ReasonReady},
			{Type: status.ConditionStorageReady, Status: metav1.ConditionTrue, ObservedGeneration: desired.Generation, Reason: status.ReasonReady},
			{Type: status.ConditionModelGatewayReady, Status: metav1.ConditionTrue, ObservedGeneration: desired.Generation, Reason: status.ReasonReady},
		},
	}, nil
}

func (readyHandler) Delete(_ context.Context, _ *v1alpha1.OpenClaw, _ *intent.OpenClawIntent) error {
	return nil
}

func TestRunStartsReconcilesAndShutsDownGracefully(t *testing.T) {
	oc := &v1alpha1.OpenClaw{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "smoke",
			Namespace:  "default",
			Generation: 1,
		},
		Spec: v1alpha1.OpenClawSpec{
			Runtime: v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetKubernetes},
			Model: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet",
			},
		},
	}
	store := controller.NewFakeStore(oc)

	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{"--health-addr=", "--metrics-addr=", "--workers=1"}, Options{
			Stdout:  &out,
			Stderr:  &out,
			Store:   store,
			Watcher: store,
			Handler: readyHandler{},
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	reconciled := false
	for time.Now().Before(deadline) {
		got, err := store.Get(context.Background(), "default", "smoke")
		if err == nil && got.Status.Phase == v1alpha1.OpenClawPhaseReady {
			reconciled = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !reconciled {
		cancel()
		t.Fatalf("expected OpenClaw resource to reconcile to Ready")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean shutdown, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("controller did not shut down within timeout")
	}
}
