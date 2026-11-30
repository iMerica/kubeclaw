package oce

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	// ErrStaleRevision is returned when a superseded or retired revision attempts
	// to activate, resume, or mutate runtime state.
	ErrStaleRevision = errors.New("stale OCE revision cannot reactivate superseded workload")
)

// RevisionPhase models the deterministic OCE-driven lifecycle state of a revision.
type RevisionPhase string

const (
	RevisionPhasePrepared  RevisionPhase = "Prepared"
	RevisionPhaseActive    RevisionPhase = "Active"
	RevisionPhaseSuspended RevisionPhase = "Suspended"
	RevisionPhaseRetired   RevisionPhase = "Retired"
	RevisionPhaseFailed    RevisionPhase = "Failed"
)

// LifecycleRecord tracks the single authoritative active revision and monotonic
// epoch per OCE agent to prevent stale-revision reactivation and delete/recreate races.
type LifecycleRecord struct {
	Epoch          uint64
	ActiveRevision string
	Phase          RevisionPhase
	IdempotencyKey string
	RuntimeStatus  backend.RuntimeStatus
}

// LifecycleCoordinator is the single-owner bridge from OCE revision transitions
// (prepare, activate, suspend, resume, retire, delete) to a KubeClaw Backend.
type LifecycleCoordinator struct {
	mu      sync.Mutex
	backend backend.Backend
	agents  map[string]*LifecycleRecord
	retired map[string]uint64 // "agentKey@revisionId" -> epoch at retirement
}

// NewLifecycleCoordinator creates a LifecycleCoordinator backed by b.
func NewLifecycleCoordinator(b backend.Backend) (*LifecycleCoordinator, error) {
	if b == nil {
		return nil, errors.New("backend must not be nil")
	}
	return &LifecycleCoordinator{
		backend: b,
		agents:  make(map[string]*LifecycleRecord),
		retired: make(map[string]uint64),
	}, nil
}

func agentKey(id Identity) string {
	return id.InstallationID + "/" + id.NamespaceID + "/" + id.AgentID
}

func revisionKey(id Identity) string {
	return agentKey(id) + "@" + id.RevisionID
}

// PrepareAndActivate executes OCE's prepareRevision -> activate transition on the
// KubeClaw backend with idempotency, exclusive predecessor retirement, and stale-revision fencing.
func (c *LifecycleCoordinator) PrepareAndActivate(
	ctx context.Context,
	graph ResourceGraph,
	desired *intent.OpenClawIntent,
	idempotencyKey string,
	epoch uint64,
) (LifecycleRecord, error) {
	if err := graph.Revision.Identity.Validate(); err != nil {
		return LifecycleRecord{}, err
	}
	if desired == nil {
		return LifecycleRecord{}, fmt.Errorf("%w: desired intent is nil", ErrInvalidIdentity)
	}

	id := graph.Revision.Identity
	aKey := agentKey(id)
	rKey := revisionKey(id)

	c.mu.Lock()
	defer c.mu.Unlock()

	if rec, ok := c.agents[aKey]; ok {
		if epoch < rec.Epoch {
			return *rec, fmt.Errorf("%w: epoch %d < current %d for %s", ErrStaleRevision, epoch, rec.Epoch, aKey)
		}
		if rec.ActiveRevision == id.RevisionID && rec.Phase == RevisionPhaseActive && idempotencyKey != "" && rec.IdempotencyKey == idempotencyKey {
			return *rec, nil
		}
		// Exclusive predecessor retirement before activating a different revision.
		if rec.ActiveRevision != "" && rec.ActiveRevision != id.RevisionID && rec.Phase != RevisionPhaseRetired {
			prevRef := backend.WorkloadRef{
				Namespace: id.NamespaceID,
				Name:      id.AgentID,
				Target:    desired.Runtime.Target,
			}
			retain := true
			_ = c.retireRuntimeLocked(ctx, prevRef, backend.DeleteOptions{Force: true, RetainStorage: &retain})
			c.retired[aKey+"@"+rec.ActiveRevision] = rec.Epoch
		}
	}

	if retiredEpoch, wasRetired := c.retired[rKey]; wasRetired && epoch <= retiredEpoch {
		return LifecycleRecord{}, fmt.Errorf("%w: revision %s was retired at epoch %d", ErrStaleRevision, id.RevisionID, retiredEpoch)
	}

	opts := backend.ApplyOptions{
		OwnershipLabels: id.Labels(),
	}

	if err := c.backend.Credentials().ValidateSources(ctx, desired); err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}
	if _, err := c.backend.Storage().EnsureStorage(ctx, desired, opts); err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}
	if _, err := c.backend.NetworkPolicy().ApplyPolicy(ctx, desired, opts); err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}
	if _, err := c.backend.Credentials().BindCredentials(ctx, desired, opts); err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}
	if _, err := c.backend.ModelGateway().ReconcileGateway(ctx, desired, opts); err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}
	rtStatus, err := c.backend.Runtime().Ensure(ctx, desired, opts)
	if err != nil {
		return c.recordFailureLocked(aKey, id.RevisionID, epoch, idempotencyKey), err
	}

	rec := &LifecycleRecord{
		Epoch:          epoch,
		ActiveRevision: id.RevisionID,
		Phase:          RevisionPhaseActive,
		IdempotencyKey: idempotencyKey,
		RuntimeStatus:  rtStatus,
	}
	c.agents[aKey] = rec
	return *rec, nil
}

// Suspend pauses the active revision if and only if it is still the current active revision.
func (c *LifecycleCoordinator) Suspend(ctx context.Context, id Identity, target intent.RuntimeTarget) (LifecycleRecord, error) {
	if err := id.Validate(); err != nil {
		return LifecycleRecord{}, err
	}
	aKey := agentKey(id)

	c.mu.Lock()
	defer c.mu.Unlock()

	rec, ok := c.agents[aKey]
	if !ok || rec.ActiveRevision != id.RevisionID || rec.Phase == RevisionPhaseRetired {
		return LifecycleRecord{}, fmt.Errorf("%w: revision %s is not active", ErrStaleRevision, id.RevisionID)
	}
	rtStatus, err := c.backend.Runtime().Suspend(ctx, backend.WorkloadRef{
		Namespace: id.NamespaceID,
		Name:      id.AgentID,
		Target:    target,
	})
	if err != nil {
		return *rec, err
	}
	rec.Phase = RevisionPhaseSuspended
	rec.RuntimeStatus = rtStatus
	return *rec, nil
}

// Resume reactivates a suspended revision if and only if it has not been superseded.
func (c *LifecycleCoordinator) Resume(ctx context.Context, id Identity, target intent.RuntimeTarget) (LifecycleRecord, error) {
	if err := id.Validate(); err != nil {
		return LifecycleRecord{}, err
	}
	aKey := agentKey(id)

	c.mu.Lock()
	defer c.mu.Unlock()

	rec, ok := c.agents[aKey]
	if !ok || rec.ActiveRevision != id.RevisionID || rec.Phase == RevisionPhaseRetired {
		return LifecycleRecord{}, fmt.Errorf("%w: revision %s is superseded or retired", ErrStaleRevision, id.RevisionID)
	}
	rtStatus, err := c.backend.Runtime().Resume(ctx, backend.WorkloadRef{
		Namespace: id.NamespaceID,
		Name:      id.AgentID,
		Target:    target,
	})
	if err != nil {
		return *rec, err
	}
	rec.Phase = RevisionPhaseActive
	rec.RuntimeStatus = rtStatus
	return *rec, nil
}

// RetireRevision cleanly retires an active revision and removes runtime/policy/credential/gateway
// resources without leaving orphans, preserving storage when retainStorage is true.
func (c *LifecycleCoordinator) RetireRevision(ctx context.Context, id Identity, target intent.RuntimeTarget, retainStorage bool) error {
	if err := id.Validate(); err != nil {
		return err
	}
	aKey := agentKey(id)
	rKey := revisionKey(id)

	c.mu.Lock()
	defer c.mu.Unlock()

	ref := backend.WorkloadRef{
		Namespace: id.NamespaceID,
		Name:      id.AgentID,
		Target:    target,
	}
	if err := c.retireRuntimeLocked(ctx, ref, backend.DeleteOptions{
		Force:         true,
		RetainStorage: &retainStorage,
	}); err != nil {
		return err
	}
	if !retainStorage {
		if err := c.backend.Storage().DeleteStorage(ctx, ref, backend.DeleteOptions{Force: true, RetainStorage: &retainStorage}); err != nil {
			return err
		}
	}

	if rec, ok := c.agents[aKey]; ok && rec.ActiveRevision == id.RevisionID {
		rec.Phase = RevisionPhaseRetired
		c.retired[rKey] = rec.Epoch
	}
	return nil
}

func (c *LifecycleCoordinator) retireRuntimeLocked(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	var firstErr error
	recordErr := func(err error) {
		if err != nil && !errors.Is(err, backend.ErrNotFound) && firstErr == nil {
			firstErr = err
		}
	}
	recordErr(c.backend.Runtime().Delete(ctx, ref, opts))
	recordErr(c.backend.NetworkPolicy().DeletePolicy(ctx, ref, opts))
	recordErr(c.backend.Credentials().UnbindCredentials(ctx, ref, opts))
	recordErr(c.backend.ModelGateway().DeleteGateway(ctx, ref, opts))
	return firstErr
}

func (c *LifecycleCoordinator) recordFailureLocked(aKey, revID string, epoch uint64, idemKey string) LifecycleRecord {
	rec := &LifecycleRecord{
		Epoch:          epoch,
		ActiveRevision: revID,
		Phase:          RevisionPhaseFailed,
		IdempotencyKey: idemKey,
	}
	c.agents[aKey] = rec
	return *rec
}
