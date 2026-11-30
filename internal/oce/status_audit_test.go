package oce

import (
	"errors"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
)

func TestReconcileStatusAndConflictDetection(t *testing.T) {
	id := Identity{
		InstallationID: "inst-1",
		NamespaceID:    "team-alpha",
		AgentID:        "agent-1",
		RevisionID:     "rev-0123456789abcdef",
	}
	now := time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

	// Consistent active status.
	st, err := ReconcileStatus(
		id,
		RevisionPhaseActive,
		backend.RuntimeStatus{State: backend.WorkloadStateRunning, Ready: true, Endpoint: "https://agent.internal"},
		backend.PolicyStatus{Enforced: true},
		backend.CredentialStatus{Mediated: true},
		now,
	)
	if err != nil {
		t.Fatalf("ReconcileStatus consistent: %v", err)
	}
	if !st.Ready || st.CorrelationID != "oce:inst-1/team-alpha/agent-1@rev-0123456789abcdef" {
		t.Fatalf("unexpected unified status: %+v", st)
	}

	// Conflicting: OCE Active vs Runtime Failed.
	if _, err := ReconcileStatus(
		id,
		RevisionPhaseActive,
		backend.RuntimeStatus{State: backend.WorkloadStateFailed, Ready: false},
		backend.PolicyStatus{Enforced: true},
		backend.CredentialStatus{Mediated: true},
		now,
	); !errors.Is(err, ErrStatusConflict) {
		t.Fatalf("expected ErrStatusConflict for Active/Failed, got %v", err)
	}

	// Conflicting: OCE Retired vs Runtime Running.
	if _, err := ReconcileStatus(
		id,
		RevisionPhaseRetired,
		backend.RuntimeStatus{State: backend.WorkloadStateRunning, Ready: true},
		backend.PolicyStatus{Enforced: true},
		backend.CredentialStatus{Mediated: true},
		now,
	); !errors.Is(err, ErrStatusConflict) {
		t.Fatalf("expected ErrStatusConflict for Retired/Running, got %v", err)
	}
}

func TestCorrelatedAuditEventProvenance(t *testing.T) {
	id := Identity{
		InstallationID: "inst-1",
		NamespaceID:    "team-alpha",
		AgentID:        "agent-1",
		RevisionID:     "rev-0123456789abcdef",
	}
	now := time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

	ev, err := NewCorrelatedAuditEvent(id, "user:alice@example.com", "network", "egress", "deny", "unlisted host", now)
	if err != nil {
		t.Fatalf("NewCorrelatedAuditEvent: %v", err)
	}
	if ev.NamespaceID != "team-alpha" || ev.ActorPrincipalID != "user:alice@example.com" || ev.CorrelationID == "" {
		t.Fatalf("missing provenance in audit event: %+v", ev)
	}

	if _, err := NewCorrelatedAuditEvent(id, "", "network", "egress", "deny", "unlisted host", now); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("expected ErrInvalidIdentity for empty actorPrincipalId, got %v", err)
	}
}
