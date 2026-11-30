package production

import (
	"context"
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestSubstrateComputeDriverLifecycleAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	drv, err := NewSubstrateComputeDriver(fb)
	if err != nil {
		t.Fatalf("NewSubstrateComputeDriver: %v", err)
	}

	// Unsupported driver composition fails closed (ADR-023).
	if err := ValidateDriverComposition("openshell"); !errors.Is(err, ErrUnsupportedDriverComposition) {
		t.Fatalf("expected ErrUnsupportedDriverComposition for openshell, got %v", err)
	}
	if err := ValidateDriverComposition("kubeclaw-gvisor"); err != nil {
		t.Fatalf("expected kubeclaw-gvisor composition valid, got %v", err)
	}

	inA := &intent.OpenClawIntent{
		Namespace:   "tenant-a",
		Name:        "agent-1",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	gA, err := oce.TranslateIntent("inst-1", inA)
	if err != nil {
		t.Fatalf("TranslateIntent A: %v", err)
	}

	// Unprovisioned namespace fails closed.
	if _, _, err := drv.PrepareRevision(ctx, gA, inA, "idem-1", 1); !errors.Is(err, ErrNamespaceNotReady) {
		t.Fatalf("expected ErrNamespaceNotReady, got %v", err)
	}

	// Provision namespace and prepare revision.
	if err := drv.EnsureNamespace(ctx, "inst-1", "tenant-a"); err != nil {
		t.Fatalf("EnsureNamespace: %v", err)
	}
	rec, placeA, err := drv.PrepareRevision(ctx, gA, inA, "idem-1", 1)
	if err != nil || rec.Phase != oce.RevisionPhaseActive {
		t.Fatalf("PrepareRevision A: rec=%+v err=%v", rec, err)
	}

	// Tenant B with same agent name gets distinct Atespace.
	inB := *inA
	inB.Namespace = "tenant-b"
	gB, _ := oce.TranslateIntent("inst-1", &inB)
	placeB, err := DerivePlacement(gB.Revision.Identity)
	if err != nil {
		t.Fatalf("DerivePlacement B: %v", err)
	}
	if placeA.Atespace == placeB.Atespace {
		t.Fatalf("tenant collision: both got atespace %q", placeA.Atespace)
	}

	// Suspend, resume, and retire cleanly.
	if _, err := drv.SuspendRevision(ctx, gA.Revision.Identity); err != nil {
		t.Fatalf("SuspendRevision: %v", err)
	}
	if _, err := drv.ResumeRevision(ctx, gA.Revision.Identity); err != nil {
		t.Fatalf("ResumeRevision: %v", err)
	}
	if err := drv.RetireRevision(ctx, gA.Revision.Identity, true); err != nil {
		t.Fatalf("RetireRevision: %v", err)
	}
}
