// Package dev implements kubeclaw dev: load and validate the KubeClaw config, select the local
// backend, start OpenClaw in an isolated sandbox and supervise it in the foreground.
package dev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/cli/keycheck"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
	"github.com/iMerica/kubeclaw/internal/tui"
)

// Exit codes (ADR-013, W6-P02 design).
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitCapability  = 2
	ExitUnavailable = 3
)

// DefaultNamespace scopes local workloads whose config has no namespace.
const DefaultNamespace = "dev"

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

// Started is what a successful start reports.
type Started struct {
	URL       string
	Healthy   bool
	TokenFile string // host-only file holding the per-boot gateway token (never printed)
}

// Stack is the local backend as kubeclaw dev uses it. The real one wraps
// internal/backend/docker/local; tests inject a fake.
type Stack interface {
	Preflight(ctx context.Context) (backend.PreflightResult, error)
	Start(ctx context.Context, in *intent.OpenClawIntent) (Started, error)
	Stop(ctx context.Context, in *intent.OpenClawIntent) error
	Down(ctx context.Context, in *intent.OpenClawIntent) error
	Close()
}

// StackConfig is what the stack factory gets from the command.
type StackConfig struct {
	BaseDir       string
	ModelEndpoint string
	ErrOut        io.Writer
}

// Options are the command flags and injected dependencies.
type Options struct {
	File          string
	Init          bool
	Wait          bool
	Down          bool
	Timeout       time.Duration
	ModelEndpoint string
	Verbose       bool

	BaseDir  string                                                            // default ~/.kubeclaw/dev
	NewStack func(StackConfig) (Stack, error)                                  // default: real local stack
	Sink     audit.Sink                                                        // default: JSON lines under BaseDir
	KeyCheck func(context.Context, *intent.OpenClawIntent, string) keycheck.Result
}

// defaultEndpoints are the provider APIs for the direct local route.
var defaultEndpoints = map[v1alpha1.ModelProvider]string{
	v1alpha1.ModelProviderOpenAI: "https://api.openai.com/v1",
}

// Run executes kubeclaw dev.
func Run(ctx context.Context, out, errw io.Writer, o Options) error {
	if o.Init {
		return writeInit(out, errw, o.File)
	}
	if _, err := os.Stat(o.File); errors.Is(err, os.ErrNotExist) {
		return fail(ExitFailure, ErrNoConfig(o.File), err)
	}
	in, err := load(o.File)
	if err != nil {
		return err
	}
	if o.BaseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fail(ExitFailure, ErrLock(err), err)
		}
		o.BaseDir = home + "/.kubeclaw/dev"
	}
	if err := os.MkdirAll(o.BaseDir, 0o700); err != nil {
		return fail(ExitFailure, ErrLock(err), err)
	}
	if o.Sink == nil {
		o.Sink = &fileSink{path: o.BaseDir + "/audit.jsonl"}
	}

	endpoint, err := modelEndpoint(errw, in, o)
	if err != nil {
		return err
	}

	lock, err := acquire(o.BaseDir, in)
	if err != nil {
		return err
	}
	defer lock.release()

	newStack := o.NewStack
	if newStack == nil {
		newStack = newLocalStack
	}
	st, err := newStack(StackConfig{BaseDir: o.BaseDir, ModelEndpoint: endpoint, ErrOut: errw})
	if err != nil {
		return fail(ExitFailure, ErrStart(err), err)
	}
	defer st.Close()

	if o.Down {
		fmt.Fprintln(out, Step(StepStopping))
		if err := st.Down(context.WithoutCancel(ctx), in); err != nil {
			return fail(ExitFailure, ErrStop(err), err)
		}
		fmt.Fprintf(out, "  %s %s\n", tui.BadgePass, StepDown)
		return nil
	}

	fmt.Fprintln(out, tui.RenderLogo())
	fmt.Fprintln(out, Step(StepCheck))
	if res, err := st.Preflight(ctx); err != nil || !res.Ready {
		return unavailable(errw, o.Verbose, res, err)
	}

	if checkFn := resolveKeyCheck(o); checkFn != nil {
		kr := checkFn(ctx, in, endpoint)
		switch kr.Status {
		case keycheck.StatusMissing, keycheck.StatusInvalid:
			msg := kr.Message
			if kr.Remediation != "" {
				msg += " " + kr.Remediation
			}
			return fail(ExitFailure, msg, nil)
		case keycheck.StatusRateLimited:
			fmt.Fprintf(errw, "  %s %s %s\n", tui.BadgeWarn, kr.Message, kr.Remediation)
		}
	}

	fmt.Fprintln(out, Step(StepStart))
	sctx, cancel := context.WithTimeout(ctx, o.Timeout)
	s, err := st.Start(sctx, in)
	cancel()
	if err != nil {
		stopQuietly(ctx, st, in)
		return classify(errw, o.Verbose, err)
	}
	if !s.Healthy {
		stopQuietly(ctx, st, in)
		return fail(ExitFailure, ErrUnhealthy(o.Timeout.String()), nil)
	}

	displayURL := s.URL
	if s.URL != oceDefaultURL {
		if tok := readGatewayToken(s.TokenFile); tok != "" {
			displayURL = strings.TrimRight(s.URL, "/") + "/#token=" + tok
		}
	}
	fmt.Fprintln(out, Running(in.Name, displayURL, s.TokenFile, allowList(in), len(in.Credentials), in.Tools.Browser))
	if !o.Wait {
		if err := st.Stop(context.WithoutCancel(ctx), in); err != nil {
			return fail(ExitFailure, ErrStop(err), err)
		}
		fmt.Fprintf(out, "\n  %s %s\n", tui.BadgePass, StepSmokeOK)
		return nil
	}
	fmt.Fprintln(out, RenderNextSteps())

	<-ctx.Done() // Ctrl-C or SIGTERM
	fmt.Fprintln(out, "\n"+Step(StepStopping))
	stopCtx, c := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer c()
	if err := st.Stop(stopCtx, in); err != nil {
		return fail(ExitFailure, ErrStop(err), err)
	}
	fmt.Fprintf(out, "  %s %s\n", tui.BadgePass, StepStopped)
	return nil
}

func stopQuietly(ctx context.Context, st Stack, in *intent.OpenClawIntent) {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	_ = st.Stop(c, in)
}

func resolveKeyCheck(o Options) func(context.Context, *intent.OpenClawIntent, string) keycheck.Result {
	if o.KeyCheck != nil {
		return o.KeyCheck
	}
	if o.NewStack != nil {
		return nil // unit tests inject a fake stack and stay offline
	}
	return func(ctx context.Context, in *intent.OpenClawIntent, endpoint string) keycheck.Result {
		return keycheck.Check(ctx, in, keycheck.Options{Endpoint: endpoint})
	}
}

func readGatewayToken(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "OPENCLAW_GATEWAY_TOKEN="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// load reads, validates and normalizes the config for the local target.
func load(path string) (*intent.OpenClawIntent, error) {
	oc, err := configfile.LoadFile(path)
	if err != nil {
		if isCapability(err) {
			return nil, fail(ExitCapability, ErrCapability(err), err)
		}
		return nil, fail(ExitFailure, ErrLoad(path, err), err)
	}
	if t := oc.Spec.Runtime.Target; t != "" && t != v1alpha1.RuntimeTargetLocal {
		return nil, fail(ExitFailure, ErrNotLocal(string(t)), nil)
	}
	if err := configfile.Validate(oc); err != nil {
		if isCapability(err) {
			return nil, fail(ExitCapability, ErrCapability(err), err)
		}
		return nil, fail(ExitFailure, ErrInvalid(err), err)
	}
	if oc.Namespace == "" {
		oc.Namespace = DefaultNamespace
	}
	if oc.Generation == 0 {
		oc.Generation = 1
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

// modelEndpoint enforces the model policy (ADR-021.3) and resolves the endpoint rendered into
// openclaw.json. Local has no Model Gateway: a gateway-mediated config needs the audited unsafe
// direct route, else it fails with a capability error.
func modelEndpoint(errw io.Writer, in *intent.OpenClawIntent, o Options) (string, error) {
	w := audit.Workload{Namespace: in.Namespace, Name: in.Name}
	_, err := policy.CheckDirectProviderEgressAudited(o.Sink, w, string(intent.TargetLocal), in)
	if err != nil {
		if errors.Is(err, intent.ErrCapability) {
			return "", fail(ExitCapability, ErrCapability(err), err)
		}
		return "", fail(ExitFailure, ErrInvalid(err), err)
	}
	unsafe := in.Model.Gateway.UnsafeAllowDirectEgress
	if unsafe {
		fmt.Fprintln(errw, UnsafeAudit(in.Name))
	}
	if !policy.GatewayMediated(in) {
		return "", nil
	}
	if !unsafe {
		return "", fail(ExitCapability, ErrNoLocalGateway, intent.ErrCapability)
	}
	ep := o.ModelEndpoint
	if ep == "" {
		ep = defaultEndpoints[v1alpha1.ModelProvider(in.Model.Provider)]
	}
	if ep == "" {
		return "", fail(ExitFailure, ErrNoModelEndpoint(string(in.Model.Provider)), nil)
	}
	if u, err := url.Parse(ep); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fail(ExitFailure, ErrBadModelEndpoint(ep), err)
	}
	return ep, nil
}

func unavailable(errw io.Writer, verbose bool, res backend.PreflightResult, err error) error {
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
	return fail(ExitUnavailable, ErrRuntimeUnavailable(detail), err)
}

// classify maps a start error to the exit-code contract.
func classify(errw io.Writer, verbose bool, err error) error {
	switch {
	case isCapability(err):
		return fail(ExitCapability, ErrCapability(err), err)
	case errors.Is(err, backend.ErrBackendUnavailable):
		if verbose {
			fmt.Fprintf(errw, "debug: %v\n", err)
		}
		return fail(ExitUnavailable, ErrRuntimeUnavailable(CheckGuidance("")), err)
	default:
		return fail(ExitFailure, ErrStart(err), err)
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
