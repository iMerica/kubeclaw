package load

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
	oceprod "github.com/iMerica/kubeclaw/internal/oce/production"
)

func TestW14P04OCEVersionSkewAndUpgradeRollback(t *testing.T) {
	ctx := context.Background()
	manifestPath := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := dependencies.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	// 1. Version skew outside pinned commit or contract fails preflight before mutation.
	if err := m.Spec.OpenClawEnterprise.CheckVersionSkew("0000000000000000000000000000000000000000", "v1"); !errors.Is(err, dependencies.ErrVersionSkew) {
		t.Fatalf("expected ErrVersionSkew on commit mismatch, got %v", err)
	}
	if err := m.Spec.OpenClawEnterprise.CheckVersionSkew(m.Spec.OpenClawEnterprise.Commit, "v2"); !errors.Is(err, dependencies.ErrVersionSkew) {
		t.Fatalf("expected ErrVersionSkew on contract mismatch, got %v", err)
	}

	// 2. Supported upgrade and rollback preserve active/suspended semantics.
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	drv, err := oceprod.NewSubstrateComputeDriver(fb)
	if err != nil {
		t.Fatalf("NewSubstrateComputeDriver: %v", err)
	}
	_ = drv.EnsureNamespace(ctx, "inst-upg", "team-a")

	in1 := &intent.OpenClawIntent{
		Namespace: "team-a", Name: "agent-1",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	g1, _ := oce.TranslateIntent("inst-upg", in1)
	if _, _, err := drv.PrepareRevision(ctx, g1, in1, "upg-1", 1); err != nil {
		t.Fatalf("activate rev1: %v", err)
	}
	if _, err := drv.SuspendRevision(ctx, g1.Revision.Identity); err != nil {
		t.Fatalf("suspend rev1: %v", err)
	}

	// Coordinated upgrade to rev2 while rev1 is suspended.
	in2 := *in1
	in2.Scale.MinReady = 2
	g2, _ := oce.TranslateIntent("inst-upg", &in2)
	rec2, _, err := drv.PrepareRevision(ctx, g2, &in2, "upg-2", 2)
	if err != nil || rec2.Phase != oce.RevisionPhaseActive {
		t.Fatalf("upgrade to rev2 failed: rec=%+v err=%v", rec2, err)
	}

	// Rollback to rev1 under monotonic epoch 3.
	rec3, _, err := drv.PrepareRevision(ctx, g1, in1, "rollback-3", 3)
	if err != nil || rec3.ActiveRevision != g1.Revision.Identity.RevisionID {
		t.Fatalf("rollback to rev1 failed: rec=%+v err=%v", rec3, err)
	}
}
