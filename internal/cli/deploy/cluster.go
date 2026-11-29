package deploy

import (
	"context"
	"errors"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/production"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// liveCluster adapts the composed production backend. Credentials resolve from Kubernetes
// Secrets the user created; the CLI never reads key files.
type liveCluster struct{ l *production.Live }

func newLiveCluster(c ClusterConfig) (Cluster, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l, err := production.Connect(ctx, production.LiveConfig{Kubeconfig: c.Kubeconfig, Context: c.Context, Namespace: c.Namespace})
	if err != nil {
		return nil, unreachable(err)
	}
	return &liveCluster{l: l}, nil
}

func unreachable(err error) error {
	if errors.Is(err, production.ErrUnreachable) {
		return errors.Join(ErrUnavailable, err)
	}
	return err
}

func (c *liveCluster) Plan(ctx context.Context, in *intent.OpenClawIntent) (Plan, error) {
	var p Plan
	st, err := c.l.Stack.Runtime.Status(ctx, backend.WorkloadRefFromIntent(in))
	switch {
	case err == nil:
		p.Exists = st.State != backend.WorkloadStateNotFound
	case !errors.Is(err, backend.ErrNotFound):
		return p, unreachable(err)
	}
	env, err := c.l.PlanEnvironment(ctx)
	if err != nil {
		if errors.Is(err, backend.ErrCapabilityUnsupported) || errors.Is(err, intent.ErrCapability) {
			p.Prep = append(p.Prep, PrepUnverifiable)
			return p, nil
		}
		return p, unreachable(err)
	}
	for _, ch := range env.Changes {
		p.Prep = append(p.Prep, PrepChange(ch.Kind, ch.Target, ch.Field, ch.To))
	}
	return p, nil
}

func (c *liveCluster) Preflight(ctx context.Context, in *intent.OpenClawIntent) (backend.PreflightResult, error) {
	if err := c.l.EnsureNamespaces(ctx); err != nil {
		return backend.PreflightResult{}, err
	}
	return c.l.Stack.Runtime.Preflight(ctx)
}

func (c *liveCluster) Apply(ctx context.Context, in *intent.OpenClawIntent) error {
	_, err := c.l.Stack.Up(ctx, in, backend.ApplyOptions{})
	return err
}

func (c *liveCluster) Ready(ctx context.Context, in *intent.OpenClawIntent) (bool, error) {
	st, err := c.l.Stack.Runtime.Status(ctx, backend.WorkloadRefFromIntent(in))
	if err != nil {
		return false, err
	}
	return st.Ready && st.SandboxVerified, nil
}

func (c *liveCluster) Delete(ctx context.Context, in *intent.OpenClawIntent) error {
	ref := backend.WorkloadRefFromIntent(in)
	// A fresh process has no name mapping yet; teardown addresses the same names Up used.
	if _, _, err := c.l.Stack.Directory.Register(in); err != nil {
		return err
	}
	if err := c.l.Stack.Down(ctx, ref, backend.DeleteOptions{Force: true}); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := c.l.WaitActorGone(wctx, in); err != nil {
		return err
	}
	return c.l.DeleteProbeNamespace(ctx)
}

func (c *liveCluster) Close() { c.l.Close() }
