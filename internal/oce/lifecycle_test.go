package oce

import (
	"context"
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestLifecycleCoordinatorSingleOwnerStaleFenceAndRetire(t *testing.T) {
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	coord, err := NewLifecycleCoordinator(fb)
	if err != nil {
		t.Fatalf("NewLifecycleCoordinator: %v", err)
	}

	ctx := context.Background()
	in1 := &intent.OpenClawIntent{
		Namespace:   "team-alpha",
		Name:        "agent-1",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	g1, err := TranslateIntent("inst-1", in1)
	if err != nil {
		t.Fatalf("TranslateIntent 1: %v", err)
	}

	// 1. Prepare and activate rev1 at epoch 1.
	rec1, err := coord.PrepareAndActivate(ctx, g1, in1, "idem-1", 1)
	if err != nil || rec1.Phase != RevisionPhaseActive {
		t.Fatalf("PrepareAndActivate rev1 failed: rec=%+v err=%v", rec1, err)
	}

	// 2. Idempotent retry with same key succeeds without error.
	rec1Retry, err := coord.PrepareAndActivate(ctx, g1, in1, "idem-1", 1)
	if err != nil || rec1Retry.ActiveRevision != g1.Revision.Identity.RevisionID {
		t.Fatalf("idempotent retry failed: rec=%+v err=%v", rec1Retry, err)
	}

	// 3. Suspend and resume rev1.
	if _, err := coord.Suspend(ctx, g1.Revision.Identity, intent.TargetKubernetes); err != nil {
		t.Fatalf("Suspend rev1: %v", err)
	}
	if _, err := coord.Resume(ctx, g1.Revision.Identity, intent.TargetKubernetes); err != nil {
		t.Fatalf("Resume rev1: %v", err)
	}

	// 4. Advance to rev2 at epoch 2.
	in2 := *in1
	in2.Scale.MinReady = 2
	g2, err := TranslateIntent("inst-1", &in2)
	if err != nil {
		t.Fatalf("TranslateIntent 2: %v", err)
	}
	rec2, err := coord.PrepareAndActivate(ctx, g2, &in2, "idem-2", 2)
	if err != nil || rec2.ActiveRevision != g2.Revision.Identity.RevisionID {
		t.Fatalf("PrepareAndActivate rev2 failed: rec=%+v err=%v", rec2, err)
	}

	// 5. Stale rev1 at epoch 1 MUST fail closed and cannot reactivate.
	if _, err := coord.PrepareAndActivate(ctx, g1, in1, "idem-1-stale", 1); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision for stale rev1, got %v", err)
	}
	if _, err := coord.Resume(ctx, g1.Revision.Identity, intent.TargetKubernetes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision on stale resume, got %v", err)
	}

	// 6. Rollback to rev1 under a NEW monotonic epoch 3 succeeds cleanly.
	rec3, err := coord.PrepareAndActivate(ctx, g1, in1, "idem-rollback-3", 3)
	if err != nil || rec3.ActiveRevision != g1.Revision.Identity.RevisionID || rec3.Epoch != 3 {
		t.Fatalf("rollback at epoch 3 failed: rec=%+v err=%v", rec3, err)
	}

	// 7. Retire rev1 cleanly without orphans.
	if err := coord.RetireRevision(ctx, g1.Revision.Identity, intent.TargetKubernetes, false); err != nil {
		t.Fatalf("RetireRevision: %v", err)
	}
	if _, err := coord.Resume(ctx, g1.Revision.Identity, intent.TargetKubernetes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision after retire, got %v", err)
	}
}
