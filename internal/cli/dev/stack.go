package dev

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerlocal "github.com/iMerica/kubeclaw/internal/backend/docker/local"
	dockeropenclaw "github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// localStack adapts the composed Docker Sandboxes stack. Secrets resolve from host env vars
// (credential backend default resolver); nothing is read from key files.
type localStack struct {
	s               *dockerlocal.Stack
	base            string
	logs            *logStarter
	stopDiagnostics func()
}

func newLocalStack(c StackConfig) (Stack, error) {
	ls := &logStarter{errOut: c.ErrOut}
	return &localStack{base: c.BaseDir, logs: ls, s: dockerlocal.NewStack(dockerlocal.StackConfig{
		BaseDir:              c.BaseDir,
		ModelGatewayEndpoint: c.ModelEndpoint,
		GatewayStarter:       ls,
	})}, nil
}

// GatewayLogPath is where kubeclaw dev writes the workload's OpenClaw Gateway output.
func GatewayLogPath(baseDir string, ref backend.WorkloadRef) (string, error) {
	sb, _, _, err := dockerlocal.WorkloadDirs(baseDir, ref)
	if err != nil {
		return "", err
	}
	return filepath.Join(baseDir, sb, GatewayLogName), nil
}

func (l *localStack) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	return l.s.Runtime.Preflight(ctx)
}

func (l *localStack) Start(ctx context.Context, in *intent.OpenClawIntent) (Started, error) {
	if _, err := ensureOCEControlPlane(ctx, l.base, l.logs.errOut); err != nil {
		return Started{}, err
	}
	ref := backend.WorkloadRefFromIntent(in)
	p, err := GatewayLogPath(l.base, ref)
	if err != nil {
		return Started{}, err
	}
	l.logs.setPath(p)
	r, err := l.s.Up(ctx, in, backend.ApplyOptions{})
	if err != nil {
		return Started{}, err
	}
	sb, _, _, err := dockerlocal.WorkloadDirs(l.base, backend.WorkloadRefFromIntent(in))
	if err != nil {
		return Started{}, err
	}
	tok := filepath.Join(l.base, sb, dockeropenclaw.GatewaySecretsDirName, dockeropenclaw.GatewayEnvFileName)
	if err := l.serveDiagnostics(ref); err != nil {
		return Started{}, err
	}
	return Started{URL: r.Gateway.Endpoint, Healthy: r.Gateway.Healthy, TokenFile: tok}, nil
}

// Stop stops the gateway and the sandboxes; storage, policy and sandboxes are kept for a fast
// rerun.
func (l *localStack) Stop(ctx context.Context, in *intent.OpenClawIntent) error {
	l.closeDiagnostics()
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

// Down deletes the sandboxes, policy, credential bindings, and stops local OCE while retaining state.
func (l *localStack) Down(ctx context.Context, in *intent.OpenClawIntent) error {
	oceErr := downOCEControlPlane(ctx, l.base, l.logs.errOut)
	keep := true
	err := l.s.Down(ctx, in, backend.DeleteOptions{Force: true, RetainStorage: &keep})
	if errors.Is(err, backend.ErrNotFound) {
		err = nil
	}
	return errors.Join(oceErr, err)
}

func (l *localStack) closeDiagnostics() {
	if l.stopDiagnostics != nil {
		l.stopDiagnostics()
		l.stopDiagnostics = nil
	}
}
func (l *localStack) Close() { l.closeDiagnostics(); l.s.Close() }
