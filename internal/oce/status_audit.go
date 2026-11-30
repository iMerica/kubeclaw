package oce

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// ErrStatusConflict is returned when OCE revision state and KubeClaw runtime
// state contradict each other (detected explicitly rather than silently merged).
var ErrStatusConflict = errors.New("conflicting OCE and runtime status")

// UnifiedStatus correlates OCE control-plane revision state with KubeClaw
// runtime, policy, and credential observations under one stable CorrelationID.
type UnifiedStatus struct {
	Identity      Identity                 `json:"identity"`
	CorrelationID string                   `json:"correlationId"`
	OCEPhase      RevisionPhase            `json:"ocePhase"`
	RuntimeState  backend.WorkloadState    `json:"runtimeState"`
	Ready         bool                     `json:"ready"`
	PolicyOK      bool                     `json:"policyEnforced"`
	CredentialsOK bool                     `json:"credentialsMediated"`
	Endpoint      string                   `json:"endpoint,omitempty"`
	ObservedAt    time.Time                `json:"observedAt"`
}

// ReconcileStatus builds a UnifiedStatus from OCE and KubeClaw observations,
// failing closed with ErrStatusConflict on contradictory states.
func ReconcileStatus(
	id Identity,
	ocePhase RevisionPhase,
	rt backend.RuntimeStatus,
	pol backend.PolicyStatus,
	cred backend.CredentialStatus,
	now time.Time,
) (UnifiedStatus, error) {
	corrID, err := id.ResourceKey()
	if err != nil {
		return UnifiedStatus{}, err
	}

	// Detect explicit contradictions instead of silently merging.
	if ocePhase == RevisionPhaseActive && (rt.State == backend.WorkloadStateFailed || rt.State == backend.WorkloadStateNotFound) {
		return UnifiedStatus{}, fmt.Errorf("%w: OCE phase is %s but runtime state is %s (%s)", ErrStatusConflict, ocePhase, rt.State, corrID)
	}
	if ocePhase == RevisionPhaseRetired && rt.State == backend.WorkloadStateRunning {
		return UnifiedStatus{}, fmt.Errorf("%w: OCE phase is Retired but runtime is still Running (%s)", ErrStatusConflict, corrID)
	}

	ready := ocePhase == RevisionPhaseActive && rt.Ready && pol.Enforced && cred.Mediated && !cred.UnsafeEnvActive
	return UnifiedStatus{
		Identity:      id,
		CorrelationID: corrID,
		OCEPhase:      ocePhase,
		RuntimeState:  rt.State,
		Ready:         ready,
		PolicyOK:      pol.Enforced,
		CredentialsOK: cred.Mediated && !cred.UnsafeEnvActive,
		Endpoint:      rt.Endpoint,
		ObservedAt:    now.UTC(),
	}, nil
}

// CorrelatedAuditEvent attaches immutable OCE tenant and actor provenance to a
// KubeClaw runtime/policy audit event without carrying sensitive secret payloads.
type CorrelatedAuditEvent struct {
	CorrelationID    string    `json:"correlationId"`
	InstallationID   string    `json:"installationId"`
	NamespaceID      string    `json:"namespaceId"`
	AgentID          string    `json:"agentId"`
	RevisionID       string    `json:"revisionId"`
	ActorPrincipalID string    `json:"actorPrincipalId"`
	Component        string    `json:"component"`
	Action           string    `json:"action"`
	Decision         string    `json:"decision"` // "allow" | "deny" | "error"
	Reason           string    `json:"reason,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
}

// NewCorrelatedAuditEvent constructs a provenance-preserving audit event.
func NewCorrelatedAuditEvent(
	id Identity,
	actorPrincipalID string,
	component, action, decision, reason string,
	now time.Time,
) (CorrelatedAuditEvent, error) {
	corrID, err := id.ResourceKey()
	if err != nil {
		return CorrelatedAuditEvent{}, err
	}
	if strings.TrimSpace(actorPrincipalID) == "" {
		return CorrelatedAuditEvent{}, fmt.Errorf("%w: actorPrincipalId is required for audit provenance", ErrInvalidIdentity)
	}
	return CorrelatedAuditEvent{
		CorrelationID:    corrID,
		InstallationID:   id.InstallationID,
		NamespaceID:      id.NamespaceID,
		AgentID:          id.AgentID,
		RevisionID:       id.RevisionID,
		ActorPrincipalID: actorPrincipalID,
		Component:        component,
		Action:           action,
		Decision:         decision,
		Reason:           reason,
		Timestamp:        now.UTC(),
	}, nil
}
