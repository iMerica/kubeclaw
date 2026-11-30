package local

import (
	"context"
	"errors"
	"fmt"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

// DeriveSandboxName produces a deterministic, collision-free local Docker
// Sandbox name from a verified OCE Identity.
func DeriveSandboxName(id oce.Identity) (string, error) {
	if err := id.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("kc-%s-%s-%s", id.NamespaceID, id.AgentID, id.RevisionID), nil
}

// DockerSandboxComputeDriver drives the local Docker Sandbox backend from OCE
// revisions without a separate vanilla OpenClaw launcher.
type DockerSandboxComputeDriver struct {
	topology Topology
	backend  backend.Backend
	coord    *oce.LifecycleCoordinator
}

// NewDockerSandboxComputeDriver creates a local OCE ComputeDriver backed by b.
func NewDockerSandboxComputeDriver(top Topology, b backend.Backend) (*DockerSandboxComputeDriver, error) {
	if err := top.Validate(); err != nil {
		return nil, err
	}
	if b == nil {
		return nil, errors.New("backend must not be nil")
	}
	if b.Target() != intent.TargetLocal {
		return nil, fmt.Errorf("expected local backend, got %q", b.Target())
	}
	coord, err := oce.NewLifecycleCoordinator(b)
	if err != nil {
		return nil, err
	}
	return &DockerSandboxComputeDriver{
		topology: top,
		backend:  b,
		coord:    coord,
	}, nil
}

// PrepareRevision executes OCE prepareRevision -> activate on Docker Sandbox.
func (d *DockerSandboxComputeDriver) PrepareRevision(
	ctx context.Context,
	graph oce.ResourceGraph,
	desired *intent.OpenClawIntent,
	idempotencyKey string,
	epoch uint64,
) (oce.LifecycleRecord, string, error) {
	sandboxName, err := DeriveSandboxName(graph.Revision.Identity)
	if err != nil {
		return oce.LifecycleRecord{}, "", err
	}
	rec, err := d.coord.PrepareAndActivate(ctx, graph, desired, idempotencyKey, epoch)
	if err != nil {
		return rec, sandboxName, err
	}
	return rec, sandboxName, nil
}

// RetireRevision stops and removes the Docker Sandbox runtime cleanly.
func (d *DockerSandboxComputeDriver) RetireRevision(ctx context.Context, id oce.Identity, retainStorage bool) error {
	return d.coord.RetireRevision(ctx, id, intent.TargetLocal, retainStorage)
}
