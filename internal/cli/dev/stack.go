package dev

import (
	"context"
	"errors"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerlocal "github.com/iMerica/kubeclaw/internal/backend/docker/local"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// localStack adapts the composed Docker Sandboxes stack. Secrets resolve from host env vars
// (credential backend default resolver); nothing is read from key files.
type localStack struct{ s *dockerlocal.Stack }

func newLocalStack(c StackConfig) (Stack, error) {
	return &localStack{s: dockerlocal.NewStack(dockerlocal.StackConfig{
		BaseDir:              c.BaseDir,
		ModelGatewayEndpoint: c.ModelEndpoint,
	})}, nil
}

func (l *localStack) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	return l.s.Runtime.Preflight(ctx)
}

func (l *localStack) Start(ctx context.Context, in *intent.OpenClawIntent) (Started, error) {
	r, err := l.s.Up(ctx, in, backend.ApplyOptions{})
	if err != nil {
		return Started{}, err
	}
	return Started{URL: r.Gateway.Endpoint, Healthy: r.Gateway.Healthy}, nil
}

// Stop stops the gateway and the sandboxes; storage, policy and sandboxes are kept for a fast
// rerun.
func (l *localStack) Stop(ctx context.Context, in *intent.OpenClawIntent) error {
	ref := backend.WorkloadRefFromIntent(in)
	var errs []error
	if _, err := l.s.Launcher.Stop(ctx, ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, err)
	}
	if _, err := l.s.Runtime.Stop(ctx, ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Down deletes the sandboxes, policy and credential bindings but retains state.
func (l *localStack) Down(ctx context.Context, in *intent.OpenClawIntent) error {
	keep := true
	err := l.s.Down(ctx, in, backend.DeleteOptions{Force: true, RetainStorage: &keep})
	if errors.Is(err, backend.ErrNotFound) {
		return nil
	}
	return err
}

func (l *localStack) Close() { l.s.Close() }
