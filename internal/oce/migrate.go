package oce

import (
	"errors"
	"fmt"

	"github.com/iMerica/kubeclaw/internal/intent"
)

// ErrMigrationRejected is returned when a legacy KubeClaw resource cannot be
// migrated into OCE ownership without violating tenant or policy invariants.
var ErrMigrationRejected = errors.New("OCE migration rejected")

// MigrationPlan captures a deterministic, resumable migration from a legacy
// KubeClaw OpenClawIntent into OCE ownership.
type MigrationPlan struct {
	LegacyNamespace string        `json:"legacyNamespace"`
	LegacyName      string        `json:"legacyName"`
	TargetGraph     ResourceGraph `json:"targetGraph"`
	PreserveStorage bool          `json:"preserveStorage"`
	Committed       bool          `json:"committed"`
}

// PlanMigration builds a deterministic, idempotent migration plan from a legacy
// OpenClawIntent into OCE ownership without silently reassigning tenant, policy,
// or durable storage.
func PlanMigration(installationID string, legacy *intent.OpenClawIntent) (MigrationPlan, error) {
	if legacy == nil {
		return MigrationPlan{}, fmt.Errorf("%w: legacy intent is nil", ErrMigrationRejected)
	}
	if legacy.Network.Default != "deny" {
		return MigrationPlan{}, fmt.Errorf("%w: legacy network.default must be \"deny\", got %q", ErrMigrationRejected, legacy.Network.Default)
	}
	graph, err := TranslateIntent(installationID, legacy)
	if err != nil {
		return MigrationPlan{}, fmt.Errorf("%w: %v", ErrMigrationRejected, err)
	}
	if legacy.Namespace != "" && graph.Namespace.ID != legacy.Namespace {
		return MigrationPlan{}, fmt.Errorf("%w: tenant reassignment %q -> %q forbidden", ErrMigrationRejected, legacy.Namespace, graph.Namespace.ID)
	}
	return MigrationPlan{
		LegacyNamespace: graph.Namespace.ID,
		LegacyName:      graph.Agent.Name,
		TargetGraph:     graph,
		PreserveStorage: legacy.Persistence.Enabled,
	}, nil
}
