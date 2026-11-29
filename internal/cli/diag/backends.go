package diag

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerlocal "github.com/iMerica/kubeclaw/internal/backend/docker/local"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/production"
	clidev "github.com/iMerica/kubeclaw/internal/cli/dev"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
	doctorprod "github.com/iMerica/kubeclaw/internal/doctor/production"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// localBackend adapts the composed local stack. It only reads state.
type localBackend struct {
	s        *dockerlocal.Stack
	base     string
	secrets  []string
	rendered string
}

func newLocal(base string) (Local, error) {
	return &localBackend{base: base, s: dockerlocal.NewStack(dockerlocal.StackConfig{BaseDir: base})}, nil
}

func (l *localBackend) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	return l.s.Runtime.Preflight(ctx)
}

func (l *localBackend) Diagnose(ctx context.Context, in *intent.OpenClawIntent, advanced bool) doctordocker.Report {
	ref := backend.WorkloadRefFromIntent(in)
	if d, err := clidev.ReadDiagnosis(ctx, l.base, ref, advanced); err == nil {
		l.rendered = d.Text
		return d.Report
	}
	l.rendered = ""
	d := l.s.Doctor(ref)
	l.secrets = d.Secrets
	return d.Diagnose(ctx, ref, doctordocker.Options{Advanced: advanced})
}

func (l *localBackend) Render(w io.Writer, rep doctordocker.Report) {
	if l.rendered != "" {
		_, _ = io.WriteString(w, l.rendered)
		return
	}
	_ = doctordocker.Render(w, rep, l.secrets...)
}

func (l *localBackend) Gateway(ctx context.Context, in *intent.OpenClawIntent) (GatewayState, error) {
	st, err := l.s.Launcher.Status(ctx, backend.WorkloadRefFromIntent(in))
	if errors.Is(err, backend.ErrNotFound) {
		return GatewayState{}, nil
	}
	if err != nil {
		return GatewayState{}, err
	}
	running := st.State == backend.WorkloadStateRunning || st.State == backend.WorkloadStateDegraded
	return GatewayState{Running: running, Healthy: st.Healthy, URL: st.Endpoint}, nil
}

func (l *localBackend) LogPath(in *intent.OpenClawIntent) (string, error) {
	return clidev.GatewayLogPath(l.base, backend.WorkloadRefFromIntent(in))
}

func (l *localBackend) Close() { l.s.Close() }

// clusterBackend adapts the composed production backend. It only reads the cluster, except
// that connect and the gateway health check request a short-lived router certificate.
type clusterBackend struct{ l *production.Live }

func newCluster(c ClusterConfig) (Cluster, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l, err := production.Connect(ctx, production.LiveConfig{Kubeconfig: c.Kubeconfig, Context: c.Context, Namespace: c.Namespace})
	if err != nil {
		return nil, mapProd(err)
	}
	return &clusterBackend{l: l}, nil
}

func mapProd(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, production.ErrUnreachable):
		return errors.Join(ErrUnavailable, err)
	case errors.Is(err, backend.ErrNotFound):
		return errors.Join(ErrNotDeployed, err)
	case errors.Is(err, production.ErrNotRunning):
		return errors.Join(ErrNotRunning, err)
	}
	return err
}

func (c *clusterBackend) Diagnose(ctx context.Context, in *intent.OpenClawIntent, advanced bool) doctorprod.Report {
	st := c.l.Stack
	_, _, regErr := st.Directory.Register(in)
	pr := doctorprod.Probes{
		Prep: func(ctx context.Context) ([]string, error) {
			plan, err := c.l.PlanEnvironment(ctx)
			if err != nil {
				return nil, err
			}
			var out []string
			for _, ch := range plan.Changes {
				out = append(out, ch.String())
			}
			return out, nil
		},
		Policy:     st.Net.CheckInstalledPolicy,
		Credential: st.Cred.ValidateSources,
		Model:      st.Model.GatewayStatus,
		OpenClaw: func(ctx context.Context) error {
			t, err := c.Tunnel(ctx, in)
			if err != nil {
				return err
			}
			defer t.Close()
			return health(ctx, t)
		},
		Placement: func(ctx context.Context) (map[string]string, error) {
			p, err := c.l.Placement(ctx, in)
			return placementIDs(p), err
		},
	}
	if regErr == nil {
		pr.Runtime = st.Runtime.Status
	}
	return (&doctorprod.Doctor{Probes: pr}).Diagnose(ctx, in, advanced)
}

func placementIDs(p production.Placement) map[string]string {
	m := map[string]string{}
	for k, v := range map[string]string{"atespace": p.Atespace, "actor": p.Actor, "workerNamespace": p.WorkerNamespace, "workerPod": p.WorkerPod, "state": p.State} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func (c *clusterBackend) Logs(ctx context.Context, in *intent.OpenClawIntent, w io.Writer, follow bool) error {
	return mapProd(c.l.GatewayLogs(ctx, in, w, follow))
}

func (c *clusterBackend) Tunnel(ctx context.Context, in *intent.OpenClawIntent) (Tunnel, error) {
	p, err := c.l.Placement(ctx, in)
	if err != nil {
		return nil, mapProd(err)
	}
	if p.State != "ACTOR_STATE_RUNNING" && p.State != "ACTOR_STATE_SUSPENDED" {
		return nil, ErrNotRunning
	}
	t, err := c.l.OpenGatewayTunnel(ctx, in)
	if err != nil {
		return nil, mapProd(err)
	}
	return gatewayTunnel{t}, nil
}

type gatewayTunnel struct{ t *production.GatewayTunnel }

func (g gatewayTunnel) Dial(ctx context.Context) (net.Conn, error)        { return g.t.Dial(ctx) }
func (g gatewayTunnel) Serve(ctx context.Context, lis net.Listener) error { return g.t.Serve(ctx, lis) }
func (g gatewayTunnel) IDs() map[string]string                            { return placementIDs(g.t.Placement()) }
func (g gatewayTunnel) Close()                                            { g.t.Close() }

func (c *clusterBackend) Close() { c.l.Close() }
