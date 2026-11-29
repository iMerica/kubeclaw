// Package deploy implements kubeclaw deploy: load the same KubeClaw config dev uses, place it on
// Kubernetes, check that the cluster can enforce it (before any change), then apply it
// idempotently and wait for readiness.
package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
	"github.com/iMerica/kubeclaw/internal/promotion"
)

// Exit codes (ADR-013; aligned with kubeclaw dev).
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitCapability  = 2
	ExitUnavailable = 3
)

// DefaultNamespace is used when neither the flag nor the config sets one.
const DefaultNamespace = "kubeclaw"

// ExitError carries the process exit code for a failed command.
type ExitError struct {
	Code int
	Msg  string
	Err  error
}

func (e *ExitError) Error() string { return e.Msg }
func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode implements the exit-code contract read by main.
func (e *ExitError) ExitCode() int { return e.Code }

func fail(code int, msg string, err error) error { return &ExitError{Code: code, Msg: msg, Err: err} }

// ErrUnavailable marks a cluster that cannot be reached (exit 3).
var ErrUnavailable = errors.New("cluster unavailable")

// Plan is the read-only view of a deploy.
type Plan struct {
	Exists bool     // the workload is already deployed
	Prep   []string // cluster preparation the user must apply (user-facing lines)
}

// Cluster is the production backend as kubeclaw deploy uses it. The real one wraps
// internal/backend/kubernetes/production; tests inject a fake.
type Cluster interface {
	// Plan reads the cluster; it never changes it.
	Plan(ctx context.Context, in *intent.OpenClawIntent) (Plan, error)
	// Preflight verifies the cluster can enforce isolation and default-deny egress. It may
	// start short-lived test pods in a KubeClaw-owned namespace; it changes nothing else.
	Preflight(ctx context.Context, in *intent.OpenClawIntent) (backend.PreflightResult, error)
	// Apply reconciles the workload (idempotent).
	Apply(ctx context.Context, in *intent.OpenClawIntent) error
	// Ready reports whether the workload runs in a verified sandbox.
	Ready(ctx context.Context, in *intent.OpenClawIntent) (bool, error)
	Delete(ctx context.Context, in *intent.OpenClawIntent) error
	Close()
}

// ClusterConfig selects the cluster.
type ClusterConfig struct {
	Kubeconfig string
	Context    string
	Namespace  string
}

// Options are the command flags and injected dependencies.
type Options struct {
	File       string
	Namespace  string // flag value; empty uses the config's
	Kubeconfig string
	Context    string
	DryRun     bool
	Wait       bool
	Delete     bool
	Timeout    time.Duration
	Verbose    bool

	BaseDir    string                               // default ~/.kubeclaw/deploy
	NewCluster func(ClusterConfig) (Cluster, error) // default: live cluster
	Sink       audit.Sink                           // default: JSON lines under BaseDir
	Poll       time.Duration                        // readiness poll interval (default 5s)
}

// Run executes kubeclaw deploy.
func Run(ctx context.Context, out, errw io.Writer, o Options) error {
	if o.Delete && o.DryRun {
		return fail(ExitFailure, ErrDeleteDryRun, nil)
	}
	if o.Timeout <= 0 {
		return fail(ExitFailure, ErrBadTimeout(o.Timeout.String()), nil)
	}
	if _, err := os.Stat(o.File); errors.Is(err, os.ErrNotExist) {
		return fail(ExitFailure, ErrNoConfig(o.File), err)
	}
	fmt.Fprintln(out, StepCheckConfig)
	in, err := load(o.File, o.Namespace)
	if err != nil {
		return err
	}
	if err := modelPolicy(errw, in, &o); err != nil {
		return err
	}
	if o.DryRun {
		if rep := promotion.Compare(in, nil); !rep.Portable() {
			fmt.Fprintln(out, promotion.Format(rep))
			return fail(ExitCapability, ErrNotPortable, backend.ErrCapabilityUnsupported)
		}
	}
	cluster := o.Context
	if cluster == "" {
		cluster = CurrentContext
	}

	fmt.Fprintln(out, StepConnect)
	newCluster := o.NewCluster
	if newCluster == nil {
		newCluster = newLiveCluster
	}
	cl, err := newCluster(ClusterConfig{Kubeconfig: o.Kubeconfig, Context: o.Context, Namespace: in.Namespace})
	if err != nil {
		return classify(errw, o.Verbose, cluster, err)
	}
	defer cl.Close()

	if o.Delete {
		fmt.Fprintln(out, StepDeleting)
		if err := cl.Delete(context.WithoutCancel(ctx), in); err != nil {
			return fail(ExitFailure, ErrDelete(err), err)
		}
		fmt.Fprintln(out, StepDeleted)
		return nil
	}

	p, err := cl.Plan(ctx, in)
	if err != nil {
		return classify(errw, o.Verbose, cluster, err)
	}
	if o.DryRun {
		fmt.Fprintln(out, PlanText(in.Name, in.Namespace, cluster, p.Exists, allowList(in), len(in.Credentials), p.Prep))
		fmt.Fprintln(out)
		fmt.Fprintln(out, promotion.Format(promotion.Compare(in, nil)))
		fmt.Fprintln(out)
		fmt.Fprintln(out, DryRunFooter)
		return nil
	}
	if len(p.Prep) > 0 {
		return fail(ExitCapability, ErrPrep(p.Prep), backend.ErrCapabilityUnsupported)
	}

	fmt.Fprintln(out, StepCheckCluster)
	res, err := cl.Preflight(ctx, in)
	if failed := res.FailedRequired(); len(failed) > 0 || (err == nil && !res.Ready) {
		if o.Verbose {
			for _, c := range failed {
				fmt.Fprintf(errw, "debug: %s: %s (%s)\n", c.Name, c.Message, c.Remediation)
			}
		}
		var c backend.PreflightCheck
		if len(failed) > 0 {
			c = failed[0]
		}
		return fail(ExitCapability, ErrPreflight(c.Name, c.Message, c.Remediation), backend.ErrCapabilityUnsupported)
	}
	if err != nil {
		return classify(errw, o.Verbose, cluster, err)
	}

	fmt.Fprintln(out, StepApply)
	if err := cl.Apply(ctx, in); err != nil {
		return classify(errw, o.Verbose, cluster, err)
	}
	if !o.Wait {
		fmt.Fprintln(out, StepNotWaiting)
		return nil
	}
	fmt.Fprintln(out, StepWait)
	if err := waitReady(ctx, cl, in, o); err != nil {
		return err
	}
	fmt.Fprintln(out, Ready(in.Name, in.Namespace, cluster, allowList(in), len(in.Credentials)))
	fmt.Fprintln(out, NextSteps)
	return nil
}

func waitReady(ctx context.Context, cl Cluster, in *intent.OpenClawIntent, o Options) error {
	poll := o.Poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	for {
		ok, err := cl.Ready(wctx, in)
		if err == nil && ok {
			return nil
		}
		select {
		case <-wctx.Done():
			return fail(ExitFailure, ErrNotReady(o.Timeout.String()), err)
		case <-time.After(poll):
		}
	}
}

// load reads and validates the config, then places it on Kubernetes. Placement is the only
// change: everything else is exactly what kubeclaw dev runs.
func load(path, nsFlag string) (*intent.OpenClawIntent, error) {
	oc, err := configfile.LoadFile(path)
	if err != nil {
		if isCapability(err) {
			return nil, fail(ExitCapability, ErrCapability(err), err)
		}
		return nil, fail(ExitFailure, ErrLoad(path, err), err)
	}
	oc.Spec.Runtime.Target = v1alpha1.RuntimeTarget(intent.TargetKubernetes)
	switch {
	case nsFlag != "":
		oc.Namespace = nsFlag
	case oc.Namespace == "":
		oc.Namespace = DefaultNamespace
	}
	if oc.Generation == 0 {
		oc.Generation = 1
	}
	if err := configfile.Validate(oc); err != nil {
		if isCapability(err) {
			return nil, fail(ExitCapability, ErrCapability(err), err)
		}
		return nil, fail(ExitFailure, ErrInvalid(err), err)
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		if isCapability(err) {
			return nil, fail(ExitCapability, ErrCapability(err), err)
		}
		return nil, fail(ExitFailure, ErrInvalid(err), err)
	}
	return in, nil
}

// modelPolicy enforces the model policy (ADR-021) and records the unsafe hatch when set.
func modelPolicy(errw io.Writer, in *intent.OpenClawIntent, o *Options) error {
	if o.Sink == nil {
		if o.BaseDir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return fail(ExitFailure, ErrAudit(err), err)
			}
			o.BaseDir = home + "/.kubeclaw/deploy"
		}
		if err := os.MkdirAll(o.BaseDir, 0o700); err != nil {
			return fail(ExitFailure, ErrAudit(err), err)
		}
		o.Sink = &fileSink{path: o.BaseDir + "/audit.jsonl"}
	}
	w := audit.Workload{Namespace: in.Namespace, Name: in.Name}
	if _, err := policy.CheckDirectProviderEgressAudited(o.Sink, w, string(intent.TargetKubernetes), in); err != nil {
		return mapPolicyErr(err)
	}
	if in.Model.Gateway.UnsafeAllowDirectEgress {
		fmt.Fprintln(errw, UnsafeAudit(in.Name))
	}
	return nil
}

func mapPolicyErr(err error) error {
	switch {
	case err == nil:
		return nil
	case isCapability(err):
		return fail(ExitCapability, ErrCapability(err), err)
	default:
		return fail(ExitFailure, ErrInvalid(err), err)
	}
}

// classify maps a cluster error to the exit-code contract.
func classify(errw io.Writer, verbose bool, cluster string, err error) error {
	if verbose {
		fmt.Fprintf(errw, "debug: %v\n", err)
	}
	switch {
	case isCapability(err):
		return fail(ExitCapability, ErrCapability(err), err)
	case errors.Is(err, ErrUnavailable), errors.Is(err, backend.ErrBackendUnavailable):
		return fail(ExitUnavailable, ErrClusterUnavailable(cluster, err), err)
	default:
		return fail(ExitFailure, ErrApply(err), err)
	}
}

func isCapability(err error) bool {
	var ve *v1alpha1.CapabilityError
	return errors.Is(err, intent.ErrCapability) || errors.Is(err, schema.ErrCapability) || errors.As(err, &ve)
}

func allowList(in *intent.OpenClawIntent) []string {
	var hs []string
	for _, r := range in.Network.Allow {
		hs = append(hs, fmt.Sprintf("%s:%d", r.Host, r.Port))
	}
	return hs
}
