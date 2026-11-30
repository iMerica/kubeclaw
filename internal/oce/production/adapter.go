package production

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

const (
	// ComputeDriverID is the canonical OCE ComputeDriver identifier (ADR-023).
	ComputeDriverID = "kubeclaw-agent-substrate"
)

var (
	// ErrUnsupportedDriverComposition is returned when an incompatible external
	// SandboxDriver (e.g., openshell) is stacked with kubeclaw-agent-substrate.
	ErrUnsupportedDriverComposition = errors.New("unsupported OCE driver composition")

	// ErrNamespaceNotReady is returned when a revision is prepared in an
	// unprovisioned OCE namespace.
	ErrNamespaceNotReady = errors.New("OCE namespace not provisioned")
)

// SubstratePlacement maps an immutable OCE Identity to a unique, non-colliding
// Agent Substrate Atespace and Actor identity.
type SubstratePlacement struct {
	Atespace  string            `json:"atespace"`
	ActorName string            `json:"actorName"`
	Labels    map[string]string `json:"labels"`
}

// DerivePlacement deterministically maps a verified OCE Identity to a tenant-
// and revision-isolated Agent Substrate placement.
func DerivePlacement(id oce.Identity) (SubstratePlacement, error) {
	if err := id.Validate(); err != nil {
		return SubstratePlacement{}, err
	}
	return SubstratePlacement{
		Atespace:  fmt.Sprintf("oce-%s-%s", id.InstallationID, id.NamespaceID),
		ActorName: fmt.Sprintf("%s-%s", id.AgentID, id.RevisionID),
		Labels:    id.Labels(),
	}, nil
}

// ValidateDriverComposition fails closed if an unsupported external SandboxDriver
// is configured alongside kubeclaw-agent-substrate (ADR-023).
func ValidateDriverComposition(sandboxDriver string) error {
	trimmed := strings.TrimSpace(sandboxDriver)
	if trimmed == "" || trimmed == "kubeclaw-gvisor" {
		return nil
	}
	return fmt.Errorf("%w: %s cannot be paired with external sandbox driver %q (ADR-023)", ErrUnsupportedDriverComposition, ComputeDriverID, sandboxDriver)
}

// SubstrateComputeDriver implements the OCE ComputeDriver seam for production
// Kubernetes + Agent Substrate execution.
type SubstrateComputeDriver struct {
	mu         sync.Mutex
	backend    backend.Backend
	coord      *oce.LifecycleCoordinator
	namespaces map[string]bool
}

// NewSubstrateComputeDriver creates a production OCE ComputeDriver adapter.
func NewSubstrateComputeDriver(b backend.Backend) (*SubstrateComputeDriver, error) {
	if b == nil {
		return nil, errors.New("backend must not be nil")
	}
	if b.Target() != intent.TargetKubernetes {
		return nil, fmt.Errorf("expected kubernetes backend, got %q", b.Target())
	}
	coord, err := oce.NewLifecycleCoordinator(b)
	if err != nil {
		return nil, err
	}
	return &SubstrateComputeDriver{
		backend:    b,
		coord:      coord,
		namespaces: make(map[string]bool),
	}, nil
}

// EnsureNamespace provisions the OCE namespace boundary idempotently.
func (d *SubstrateComputeDriver) EnsureNamespace(_ context.Context, installationID, namespaceID string) error {
	probe := oce.Identity{
		InstallationID: installationID,
		NamespaceID:    namespaceID,
		AgentID:        "ns-probe",
		RevisionID:     "rev-0000000000000000",
	}
	if err := probe.Validate(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.namespaces[installationID+"/"+namespaceID] = true
	return nil
}

// DeleteNamespace removes the OCE namespace boundary idempotently.
func (d *SubstrateComputeDriver) DeleteNamespace(_ context.Context, installationID, namespaceID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.namespaces, installationID+"/"+namespaceID)
	return nil
}

// PrepareRevision executes OCE prepareRevision -> activate on Agent Substrate.
func (d *SubstrateComputeDriver) PrepareRevision(
	ctx context.Context,
	graph oce.ResourceGraph,
	desired *intent.OpenClawIntent,
	idempotencyKey string,
	epoch uint64,
) (oce.LifecycleRecord, SubstratePlacement, error) {
	id := graph.Revision.Identity
	placement, err := DerivePlacement(id)
	if err != nil {
		return oce.LifecycleRecord{}, SubstratePlacement{}, err
	}
	d.mu.Lock()
	nsReady := d.namespaces[id.InstallationID+"/"+id.NamespaceID]
	d.mu.Unlock()
	if !nsReady {
		return oce.LifecycleRecord{}, SubstratePlacement{}, fmt.Errorf("%w: %s/%s", ErrNamespaceNotReady, id.InstallationID, id.NamespaceID)
	}
	rec, err := d.coord.PrepareAndActivate(ctx, graph, desired, idempotencyKey, epoch)
	if err != nil {
		return rec, placement, err
	}
	return rec, placement, nil
}

// SuspendRevision suspends the active Agent Substrate actor for this revision.
func (d *SubstrateComputeDriver) SuspendRevision(ctx context.Context, id oce.Identity) (oce.LifecycleRecord, error) {
	return d.coord.Suspend(ctx, id, intent.TargetKubernetes)
}

// ResumeRevision resumes the suspended Agent Substrate actor for this revision.
func (d *SubstrateComputeDriver) ResumeRevision(ctx context.Context, id oce.Identity) (oce.LifecycleRecord, error) {
	return d.coord.Resume(ctx, id, intent.TargetKubernetes)
}

// RetireRevision cleanly retires the revision and releases runtime resources.
func (d *SubstrateComputeDriver) RetireRevision(ctx context.Context, id oce.Identity, retainStorage bool) error {
	return d.coord.RetireRevision(ctx, id, intent.TargetKubernetes, retainStorage)
}
