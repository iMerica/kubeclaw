package production

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestW12P06ProductionSecurityAndFailureGate(t *testing.T) {
	ctx := context.Background()
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	drv, err := NewSubstrateComputeDriver(fb)
	if err != nil {
		t.Fatalf("NewSubstrateComputeDriver: %v", err)
	}
	if err := drv.EnsureNamespace(ctx, "inst-prod", "tenant-a"); err != nil {
		t.Fatalf("EnsureNamespace: %v", err)
	}

	desired := &intent.OpenClawIntent{
		Namespace:   "tenant-a",
		Name:        "agent-1",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny", Allow: []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}}},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	graph, err := oce.TranslateIntent("inst-prod", desired)
	if err != nil {
		t.Fatalf("TranslateIntent: %v", err)
	}
	id := graph.Revision.Identity

	// 1. Sandbox boundary + identity-bound policy pass on hardened defaults.
	preflight, err := fb.Runtime().Preflight(ctx)
	if err != nil || !preflight.Ready {
		t.Fatalf("Preflight: %+v err=%v", preflight, err)
	}
	if err := ValidateSandboxBoundary(DefaultProductionSandboxBoundary(), preflight); err != nil {
		t.Fatalf("ValidateSandboxBoundary: %v", err)
	}
	if _, err := CompileIdentityBoundPolicy(id, id, desired, nil); err != nil {
		t.Fatalf("CompileIdentityBoundPolicy: %v", err)
	}

	// 2. Activate rev1 and verify snapshot bound to rev1.
	rec1, _, err := drv.PrepareRevision(ctx, graph, desired, "gate-1", 1)
	if err != nil || rec1.Phase != oce.RevisionPhaseActive {
		t.Fatalf("PrepareRevision rev1: rec=%+v err=%v", rec1, err)
	}
	snap := SnapshotMetadata{
		SnapshotID:           "snap-rev1",
		RevisionID:           id.RevisionID,
		CredentialGeneration: 1,
		ImageDigest:          "sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1",
		CreatedAt:            time.Now().UTC(),
	}

	// 3. Inject Substrate failure on rev2 -> must fail closed (RevisionPhaseFailed), never optimistic Active.
	in2 := *desired
	in2.Scale.MinReady = 2
	g2, _ := oce.TranslateIntent("inst-prod", &in2)
	fb.SetFaults(conformance.FakeFaults{
		EnsureRuntimeErr: backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable, "substrate unavailable", "check ate-api-server", nil),
	})
	rec2, _, err := drv.PrepareRevision(ctx, g2, &in2, "gate-2", 2)
	if err == nil || rec2.Phase != oce.RevisionPhaseFailed {
		t.Fatalf("expected fail-closed RevisionPhaseFailed on Substrate outage, got rec=%+v err=%v", rec2, err)
	}

	// 4. Stale rev1 cannot reactivate at epoch 1 and its snapshot cannot restore under rev2.
	fb.SetFaults(conformance.FakeFaults{})
	if _, _, err := drv.PrepareRevision(ctx, graph, desired, "gate-1-stale", 1); !errors.Is(err, oce.ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision, got %v", err)
	}
	if err := ValidateSnapshotRestore(snap, g2.Revision.Identity, 1, snap.ImageDigest); !errors.Is(err, ErrSnapshotInvalidated) {
		t.Fatalf("expected ErrSnapshotInvalidated, got %v", err)
	}

	// 5. Clean retirement leaves no active revision.
	if err := drv.RetireRevision(ctx, g2.Revision.Identity, false); err != nil {
		t.Fatalf("RetireRevision: %v", err)
	}
}
