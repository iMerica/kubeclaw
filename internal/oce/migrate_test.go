package oce

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestPlanMigrationIdempotentAndPreservesTenantPolicy(t *testing.T) {
	legacy := &intent.OpenClawIntent{
		Namespace:   "team-alpha",
		Name:        "personal",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}

	p1, err := PlanMigration("inst-prod-1", legacy)
	if err != nil {
		t.Fatalf("PlanMigration 1: %v", err)
	}
	p2, err := PlanMigration("inst-prod-1", legacy)
	if err != nil {
		t.Fatalf("PlanMigration 2 (resume): %v", err)
	}
	if p1.TargetGraph.Revision.Identity != p2.TargetGraph.Revision.Identity || !p1.PreserveStorage {
		t.Fatalf("migration not deterministic or dropped storage: %+v vs %+v", p1, p2)
	}

	// Non-deny legacy intent fails closed.
	bad := *legacy
	bad.Network.Default = "allow"
	if _, err := PlanMigration("inst-prod-1", &bad); !errors.Is(err, ErrMigrationRejected) {
		t.Fatalf("expected ErrMigrationRejected, got %v", err)
	}
}
