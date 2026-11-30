// Package diag implements kubeclaw status, doctor, logs and connect. The local run is the
// default target; --deployed selects the production cluster. Normal output uses KubeClaw terms
// only; implementation IDs appear only with --advanced.
package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/cli/keycheck"
	"github.com/iMerica/kubeclaw/internal/configfile"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
	doctorprod "github.com/iMerica/kubeclaw/internal/doctor/production"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
)

// Exit codes (ADR-013).
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitCapability  = 2
	ExitUnavailable = 3
)

// Default namespaces match kubeclaw dev and kubeclaw deploy.
const (
	LocalNamespace    = "dev"
	DeployedNamespace = "kubeclaw"
)

// ExitError carries the process exit code for a failed command.
type ExitError struct {
	Code int
	Msg  string
	Err  error
}

func (e *ExitError) Error() string { return e.Msg }
func (e *ExitError) Unwrap() error { return e.Err }
func (e *ExitError) ExitCode() int { return e.Code }

func fail(code int, msg string, err error) error { return &ExitError{Code: code, Msg: msg, Err: err} }

// ErrUnavailable marks a local runtime or cluster that cannot be reached.
var ErrUnavailable = errors.New("unavailable")

// ErrNotDeployed and ErrNotRunning mark a deployed workload that is missing or stopped.
var (
	ErrNotDeployed = errors.New("not deployed")
	ErrNotRunning  = errors.New("not running")
)

// GatewayState is the local OpenClaw Gateway as status sees it.
type GatewayState struct {
	Running, Healthy bool
	URL              string
}

// Local is the local backend as diag uses it. Tests inject a fake.
type Local interface {
	Preflight(ctx context.Context) (backend.PreflightResult, error)
	Diagnose(ctx context.Context, in *intent.OpenClawIntent, advanced bool) doctordocker.Report
	Render(w io.Writer, rep doctordocker.Report)
	Gateway(ctx context.Context, in *intent.OpenClawIntent) (GatewayState, error)
	LogPath(in *intent.OpenClawIntent) (string, error)
	Close()
}

// Tunnel forwards connections to the deployed OpenClaw Gateway.
type Tunnel interface {
	Dial(ctx context.Context) (net.Conn, error)
	Serve(ctx context.Context, lis net.Listener) error
	IDs() map[string]string
	Close()
}

// Cluster is the production backend as diag uses it. Errors wrap ErrUnavailable,
// ErrNotDeployed or ErrNotRunning where they apply.
type Cluster interface {
	Diagnose(ctx context.Context, in *intent.OpenClawIntent, advanced bool) doctorprod.Report
	Logs(ctx context.Context, in *intent.OpenClawIntent, w io.Writer, follow bool) error
	Tunnel(ctx context.Context, in *intent.OpenClawIntent) (Tunnel, error)
	Close()
}

// ClusterConfig selects the cluster.
type ClusterConfig struct{ Kubeconfig, Context, Namespace string }

// Options are the shared flags and injected dependencies.
type Options struct {
	File       string
	Deployed   bool
	Context    string
	Namespace  string // --namespace override (deployed only)
	Kubeconfig string
	Advanced   bool
	Follow     bool
	Port       int
	Wait       bool
	Verbose    bool

	BaseDir    string // default ~/.kubeclaw/dev
	NewLocal   func(baseDir string) (Local, error)
	NewCluster func(ClusterConfig) (Cluster, error)
	// Listen opens the connect listener (default: 127.0.0.1:Port).
	Listen func(port int) (net.Listener, error)
	// KeyCheck overrides provider API key verification in local doctor (nil uses live check when NewLocal is nil).
	KeyCheck func(context.Context, *intent.OpenClawIntent) keycheck.Result
}

func (o *Options) target() string {
	if o.Deployed {
		return TargetDeployed
	}
	return TargetLocal
}

func (o *Options) local() (Local, error) {
	if o.BaseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fail(ExitFailure, ErrLogs(err), err)
		}
		o.BaseDir = home + "/.kubeclaw/dev"
	}
	nl := o.NewLocal
	if nl == nil {
		nl = newLocal
	}
	l, err := nl(o.BaseDir)
	if err != nil {
		return nil, fail(ExitUnavailable, ErrLocalUnavailable(CheckGuidance("")), err)
	}
	return l, nil
}

func (o *Options) cluster(errw io.Writer, ns string) (Cluster, error) {
	nc := o.NewCluster
	if nc == nil {
		nc = newCluster
	}
	c, err := nc(ClusterConfig{Kubeconfig: o.Kubeconfig, Context: o.Context, Namespace: ns})
	if err != nil {
		return nil, unavailable(errw, o.Verbose, o.Context, err)
	}
	return c, nil
}

func unavailable(errw io.Writer, verbose bool, ctxName string, err error) error {
	if verbose {
		fmt.Fprintf(errw, "debug: %v\n", err)
	}
	label := ""
	if ctxName != "" {
		label = fmt.Sprintf(" (context %q)", ctxName)
	}
	return fail(ExitUnavailable, ErrClusterUnavailable(label), errors.Join(ErrUnavailable, err))
}

// load reads, validates and normalizes the config for the selected target.
func load(o *Options) (*intent.OpenClawIntent, error) {
	if _, err := os.Stat(o.File); errors.Is(err, os.ErrNotExist) {
		return nil, fail(ExitFailure, ErrNoConfig(o.File), err)
	}
	oc, err := configfile.LoadFile(o.File)
	if err != nil {
		return nil, classifyConfig(err, ErrLoad(o.File, err))
	}
	if o.Deployed {
		oc.Spec.Runtime.Target = v1alpha1.RuntimeTarget(intent.TargetKubernetes)
		switch {
		case o.Namespace != "":
			oc.Namespace = o.Namespace
		case oc.Namespace == "":
			oc.Namespace = DeployedNamespace
		}
	} else {
		if t := oc.Spec.Runtime.Target; t != "" && t != v1alpha1.RuntimeTargetLocal {
			return nil, fail(ExitFailure, ErrNotLocal(string(t)), nil)
		}
		if oc.Namespace == "" {
			oc.Namespace = LocalNamespace
		}
	}
	if oc.Generation == 0 {
		oc.Generation = 1
	}
	if err := configfile.Validate(oc); err != nil {
		return nil, classifyConfig(err, ErrInvalid(err))
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		return nil, classifyConfig(err, ErrInvalid(err))
	}
	return in, nil
}

func classifyConfig(err error, msg string) error {
	if isCapability(err) {
		return fail(ExitCapability, ErrCapability(err), err)
	}
	return fail(ExitFailure, msg, err)
}

func isCapability(err error) bool {
	var ve *v1alpha1.CapabilityError
	return errors.Is(err, intent.ErrCapability) || errors.Is(err, schema.ErrCapability) || errors.As(err, &ve)
}

// preflight returns an exit-3 error when the local runtime is not ready.
func preflight(ctx context.Context, errw io.Writer, verbose bool, l Local) error {
	res, err := l.Preflight(ctx)
	if err == nil && res.Ready {
		return nil
	}
	detail := CheckGuidance("")
	if failed := res.FailedRequired(); len(failed) > 0 {
		detail = CheckGuidance(failed[0].Name)
		if verbose {
			for _, c := range failed {
				fmt.Fprintf(errw, "debug: %s: %s (%s)\n", c.Name, c.Message, c.Remediation)
			}
		}
	} else if verbose && err != nil {
		fmt.Fprintf(errw, "debug: %v\n", err)
	}
	if err == nil {
		err = backend.ErrBackendUnavailable
	}
	return fail(ExitUnavailable, ErrLocalUnavailable(detail), err)
}

func allowList(in *intent.OpenClawIntent) []string {
	var hs []string
	for _, r := range in.Network.Allow {
		hs = append(hs, fmt.Sprintf("%s:%d", r.Host, r.Port))
	}
	return hs
}

func modelRoute(in *intent.OpenClawIntent) string {
	return ModelRoute(string(in.Model.Provider), policy.GatewayMediated(in), in.Model.Gateway.UnsafeAllowDirectEgress)
}
