package local

import (
	"context"
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestDockerSandboxComputeDriverLifecycle(t *testing.T) {
	ctx := context.Background()
	fb := conformance.NewFakeBackend(intent.TargetLocal)
	drv, err := NewDockerSandboxComputeDriver(DefaultTopology(""), fb)
	if err != nil {
		t.Fatalf("NewDockerSandboxComputeDriver: %v", err)
	}

	desired := &intent.OpenClawIntent{
		Namespace:   "dev",
		Name:        "personal",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	graph, err := oce.TranslateIntent("inst-local", desired)
	if err != nil {
		t.Fatalf("TranslateIntent: %v", err)
	}

	rec1, sbxName, err := drv.PrepareRevision(ctx, graph, desired, "dev-1", 1)
	if err != nil || rec1.Phase != oce.RevisionPhaseActive || sbxName == "" {
		t.Fatalf("PrepareRevision: rec=%+v name=%q err=%v", rec1, sbxName, err)
	}

	// Idempotent repeat.
	rec1Repeat, sbxName2, err := drv.PrepareRevision(ctx, graph, desired, "dev-1", 1)
	if err != nil || sbxName != sbxName2 || rec1Repeat.ActiveRevision != rec1.ActiveRevision {
		t.Fatalf("idempotent repeat mismatch: %+v vs %+v", rec1Repeat, rec1)
	}

	// Retire cleanly.
	if err := drv.RetireRevision(ctx, graph.Revision.Identity, true); err != nil {
		t.Fatalf("RetireRevision: %v", err)
	}
	if _, _, err := drv.PrepareRevision(ctx, graph, desired, "dev-1-stale", 1); !errors.Is(err, oce.ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision after retire, got %v", err)
	}
}
