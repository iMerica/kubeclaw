package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/iMerica/kubeclaw/internal/cli/keycheck"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
	doctorprod "github.com/iMerica/kubeclaw/internal/doctor/production"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// HealthPath is the OpenClaw Gateway's unauthenticated health endpoint.
const HealthPath = "/healthz"

// Status prints the summary for the selected target. It exits 0 whenever it could report.
func Status(ctx context.Context, out, errw io.Writer, o Options) error {
	in, err := load(&o)
	if err != nil {
		return err
	}
	if o.Deployed {
		c, err := o.cluster(errw, in.Namespace)
		if err != nil {
			return err
		}
		defer c.Close()
		rep := c.Diagnose(ctx, in, o.Advanced)
		var issues []string
		for _, ch := range rep.Checks {
			if ch.Health != doctorprod.HealthHealthy && ch.ID != "placement" {
				issues = append(issues, Issue(ch.Title, ch.Message))
			}
		}
		fmt.Fprintln(out, StatusBlock(in.Name, TargetDeployed, string(rep.Overall), DeployedURL, allowList(in), len(in.Credentials), in.HasUnsafeEnvCredentials(), modelRoute(in), issues))
		if o.Advanced {
			doctorprod.Render(out, onlyPlacement(rep))
		}
		hint(out, len(issues) > 0, DoctorHintDeployed)
		return nil
	}
	l, err := o.local()
	if err != nil {
		return err
	}
	defer l.Close()
	if err := preflight(ctx, errw, o.Verbose, l); err != nil {
		return err
	}
	gs, err := l.Gateway(ctx, in)
	if err != nil {
		return fail(ExitFailure, MsgLocalInspect, err)
	}
	health, url := doctordocker.StatusHealthy, gs.URL
	var issues []string
	var rep doctordocker.Report
	switch {
	case !gs.Running:
		health, url = NotRunningLocal, LocalURLNone
	default:
		rep = l.Diagnose(ctx, in, o.Advanced)
		health = string(rep.Overall)
		for _, ch := range rep.Checks {
			if ch.Health != doctordocker.HealthHealthy {
				issues = append(issues, Issue(ch.Title, ch.Message))
			}
		}
	}
	fmt.Fprintln(out, StatusBlock(in.Name, TargetLocal, health, url, allowList(in), len(in.Credentials), in.HasUnsafeEnvCredentials(), modelRoute(in), issues))
	if o.Advanced && gs.Running {
		l.Render(out, rep)
	}
	hint(out, len(issues) > 0, DoctorHint)
	return nil
}

func hint(out io.Writer, bad bool, msg string) {
	if bad {
		fmt.Fprintln(out, msg)
	}
}

func onlyPlacement(rep doctorprod.Report) doctorprod.Report {
	r := doctorprod.Report{Workload: rep.Workload, Overall: rep.Overall, Advanced: true}
	for _, c := range rep.Checks {
		if c.ID == "placement" {
			r.Checks = append(r.Checks, c)
		}
	}
	return r
}

// Doctor runs every check and explains each failure. Exit 0 healthy or degraded, 1 failed or
// unknown, 3 runtime or cluster unavailable.
func Doctor(ctx context.Context, out, errw io.Writer, o Options) error {
	in, err := load(&o)
	if err != nil {
		return err
	}
	if o.Deployed {
		c, err := o.cluster(errw, in.Namespace)
		if err != nil {
			return err
		}
		defer c.Close()
		rep := c.Diagnose(ctx, in, o.Advanced)
		doctorprod.Render(out, rep)
		if rep.Overall == doctorprod.HealthHealthy || rep.Overall == doctorprod.HealthDegraded {
			return nil
		}
		return fail(ExitFailure, ErrUnhealthy(TargetDeployed), nil)
	}
	l, err := o.local()
	if err != nil {
		return err
	}
	defer l.Close()
	rep := l.Diagnose(ctx, in, o.Advanced)
	if kc := runDoctorKeyCheck(ctx, o, in); kc != nil {
		rep.Checks = append(rep.Checks, *kc)
		if kc.Health == doctordocker.HealthUnhealthy {
			rep.Overall = doctordocker.HealthUnhealthy
		} else if kc.Health == doctordocker.HealthDegraded && rep.Overall == doctordocker.HealthHealthy {
			rep.Overall = doctordocker.HealthDegraded
		}
	}
	l.Render(out, rep)
	if err := preflight(ctx, errw, o.Verbose, l); err != nil {
		return err
	}
	if rep.Overall == doctordocker.HealthHealthy || rep.Overall == doctordocker.HealthDegraded {
		return nil
	}
	return fail(ExitFailure, ErrUnhealthy(TargetLocal), nil)
}

func runDoctorKeyCheck(ctx context.Context, o Options, in *intent.OpenClawIntent) *doctordocker.Check {
	var fn func(context.Context, *intent.OpenClawIntent) keycheck.Result
	switch {
	case o.KeyCheck != nil:
		fn = o.KeyCheck
	case o.NewLocal == nil:
		fn = func(ctx context.Context, in *intent.OpenClawIntent) keycheck.Result {
			return keycheck.Check(ctx, in, keycheck.Options{})
		}
	default:
		return nil
	}
	res := fn(ctx, in)
	switch res.Status {
	case keycheck.StatusSkipped:
		return nil
	case keycheck.StatusValid:
		return &doctordocker.Check{
			ID:      "model-key",
			Title:   "Model API key",
			Health:  doctordocker.HealthHealthy,
			Message: res.Message,
		}
	case keycheck.StatusRateLimited:
		return &doctordocker.Check{
			ID:          "model-key",
			Title:       "Model API key",
			Health:      doctordocker.HealthDegraded,
			Message:     res.Message,
			Remediation: res.Remediation,
		}
	case keycheck.StatusUnreachable:
		return &doctordocker.Check{
			ID:          "model-key",
			Title:       "Model API key",
			Health:      doctordocker.HealthUnknown,
			Message:     res.Message,
			Remediation: res.Remediation,
		}
	default: // StatusMissing, StatusInvalid
		return &doctordocker.Check{
			ID:          "model-key",
			Title:       "Model API key",
			Health:      doctordocker.HealthUnhealthy,
			Message:     res.Message,
			Remediation: res.Remediation,
		}
	}
}

// Logs prints (and with Follow, streams) the OpenClaw Gateway output.
func Logs(ctx context.Context, out, errw io.Writer, o Options) error {
	in, err := load(&o)
	if err != nil {
		return err
	}
	if o.Deployed {
		c, err := o.cluster(errw, in.Namespace)
		if err != nil {
			return err
		}
		defer c.Close()
		return deployedErr(errw, o, c.Logs(ctx, in, out, o.Follow))
	}
	l, err := o.local()
	if err != nil {
		return err
	}
	defer l.Close()
	p, err := l.LogPath(in)
	if err != nil {
		return fail(ExitFailure, ErrLogs(err), err)
	}
	return tail(ctx, out, p, o.Follow, 500*time.Millisecond)
}

func deployedErr(errw io.Writer, o Options, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrUnavailable):
		return unavailable(errw, o.Verbose, o.Context, err)
	case errors.Is(err, ErrNotDeployed):
		return fail(ExitFailure, MsgNotDeployed, err)
	case errors.Is(err, ErrNotRunning):
		return fail(ExitFailure, MsgNotRunning, err)
	case isCapability(err):
		return fail(ExitCapability, ErrCapability(err), err)
	default:
		return fail(ExitFailure, ErrLogs(err), err)
	}
}

// tail copies path to out; with follow it keeps reading new data and survives rotation.
func tail(ctx context.Context, out io.Writer, path string, follow bool, poll time.Duration) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fail(ExitFailure, MsgNoLocalLogs, err)
	}
	if err != nil {
		return fail(ExitFailure, ErrLogs(err), err)
	}
	defer func() { _ = f.Close() }()
	var off int64
	for {
		n, err := io.Copy(out, f)
		off += n
		if err != nil {
			return fail(ExitFailure, ErrLogs(err), err)
		}
		if !follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
		current, err := f.Stat()
		if err != nil {
			return fail(ExitFailure, ErrLogs(err), err)
		}
		if st, err := os.Stat(path); err == nil && (!os.SameFile(st, current) || st.Size() < off) {
			nf, err := os.Open(path) // rotated
			if err != nil {
				continue
			}
			_ = f.Close()
			f, off = nf, 0
		}
	}
}

// Connect opens a localhost tunnel to the deployed OpenClaw Gateway and checks its health.
func Connect(ctx context.Context, out, errw io.Writer, o Options) error {
	o.Deployed = true
	in, err := load(&o)
	if err != nil {
		return err
	}
	c, err := o.cluster(errw, in.Namespace)
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Fprintln(out, StepConnecting)
	t, err := c.Tunnel(ctx, in)
	if err != nil {
		if errors.Is(err, ErrNotDeployed) || errors.Is(err, ErrNotRunning) || errors.Is(err, ErrUnavailable) {
			return deployedErr(errw, o, err)
		}
		return fail(ExitFailure, ErrTunnel(err), err)
	}
	defer t.Close()
	listen := o.Listen
	if listen == nil {
		listen = func(p int) (net.Listener, error) { return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)) }
	}
	lis, err := listen(o.Port)
	if err != nil {
		return fail(ExitFailure, ErrPortBusy(o.Port, err), err)
	}
	defer lis.Close()
	if err := health(ctx, t); err != nil {
		return fail(ExitFailure, ErrGatewayUnhealthy(err), err)
	}
	url := "http://" + lis.Addr().String()
	fmt.Fprintln(out, Connected(in.Name, url))
	fmt.Fprintln(out, ConnectNoAuth)
	if o.Advanced {
		for k, v := range t.IDs() {
			fmt.Fprintf(out, "  %s: %s\n", k, v)
		}
	}
	if !o.Wait {
		return nil
	}
	fmt.Fprintln(out, ConnectCtrlC)
	if err := t.Serve(ctx, lis); err != nil {
		return fail(ExitFailure, ErrTunnel(err), err)
	}
	fmt.Fprintln(out, Disconnected)
	return nil
}

// health GETs the gateway health endpoint through the tunnel, retrying briefly.
func health(ctx context.Context, t Tunnel) error {
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return t.Dial(ctx) },
		DisableKeepAlives: true,
	}}
	var last error
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://openclaw"+HealthPath, nil)
		resp, err := hc.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("status %s", resp.Status)
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return last
}
