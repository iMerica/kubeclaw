package oce

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestW11P06ControlPlaneFusionEndToEndGate(t *testing.T) {
	ctx := context.Background()

	// 1. Pinned OCE manifest validation & skew check.
	manifestPath := filepath.Join("..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := dependencies.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if err := m.Spec.OpenClawEnterprise.CheckVersionSkew(
		"139c81c2b30a4f5aa157afec986947cc7e58ec85",
		"v1",
	); err != nil {
		t.Fatalf("CheckVersionSkew: %v", err)
	}

	// 2. Translate representative intent into deterministic OCE ResourceGraph.
	desired := &intent.OpenClawIntent{
		Namespace:   "team-alpha",
		Name:        "personal",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}
	graph, err := TranslateIntent("inst-prod-1", desired)
	if err != nil {
		t.Fatalf("TranslateIntent: %v", err)
	}
	trusted := graph.Revision.Identity

	// 3. Verify workload identity claim and credential bindings.
	if err := VerifyWorkloadClaim(trusted, trusted); err != nil {
		t.Fatalf("VerifyWorkloadClaim: %v", err)
	}
	bindings := []SecretBinding{
		{
			Name:        "github",
			SourceKind:  "secret",
			NamespaceID: trusted.NamespaceID,
			SecretID:    "sec-github",
			Delivery:    SecretDeliveryMediated,
			Hosts:       []string{"api.github.com"},
			Header:      "Authorization",
			Prefix:      "Bearer ",
		},
	}
	if err := ValidateBindings(trusted, intent.TargetKubernetes, bindings); err != nil {
		t.Fatalf("ValidateBindings: %v", err)
	}

	// 4. Execute single-owner revision lifecycle through KubeClaw backend.
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	coord, err := NewLifecycleCoordinator(fb)
	if err != nil {
		t.Fatalf("NewLifecycleCoordinator: %v", err)
	}
	rec, err := coord.PrepareAndActivate(ctx, graph, desired, "gate-idem-1", 1)
	if err != nil || rec.Phase != RevisionPhaseActive {
		t.Fatalf("PrepareAndActivate: rec=%+v err=%v", rec, err)
	}

	// 5. Reconcile unified status & emit correlated audit event.
	now := time.Date(2026, 11, 29, 21, 5, 0, 0, time.UTC)
	unified, err := ReconcileStatus(
		trusted,
		rec.Phase,
		rec.RuntimeStatus,
		backend.PolicyStatus{Enforced: true},
		backend.CredentialStatus{Mediated: true},
		now,
	)
	if err != nil || !unified.Ready {
		t.Fatalf("ReconcileStatus: unified=%+v err=%v", unified, err)
	}
	ev, err := NewCorrelatedAuditEvent(trusted, "user:operator@example.com", "lifecycle", "activate", "allow", "revision active", now)
	if err != nil || ev.CorrelationID != unified.CorrelationID {
		t.Fatalf("NewCorrelatedAuditEvent: ev=%+v err=%v", ev, err)
	}

	// 6. Revoke credentials without recreating workload, then retire cleanly.
	cb, err := NewCredentialBridge(fb.Credentials())
	if err != nil {
		t.Fatalf("NewCredentialBridge: %v", err)
	}
	if err := cb.Revoke(ctx, trusted, intent.TargetKubernetes); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := coord.RetireRevision(ctx, trusted, intent.TargetKubernetes, false); err != nil {
		t.Fatalf("RetireRevision: %v", err)
	}
	if _, err := coord.Resume(ctx, trusted, intent.TargetKubernetes); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision after retire, got %v", err)
	}
}
