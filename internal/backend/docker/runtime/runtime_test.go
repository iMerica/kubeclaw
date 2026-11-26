package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

type recordedCall struct {
	Bin   string
	Args  []string
	Stdin string
}

type fakeSandboxState struct {
	Name   string
	Image  string
	Kit    string
	State  string
	Mounts []string
	Ports  []sandboxPortInfo
}

type fakeProber struct {
	osName    string
	arch      string
	lookErr   error
	virtOK    bool
	virtDet   string
	virtErr   error
	binaryLoc string
}

func (p *fakeProber) OS() string {
	if p.osName == "" {
		return "darwin"
	}
	return p.osName
}

func (p *fakeProber) Arch() string {
	if p.arch == "" {
		return "arm64"
	}
	return p.arch
}

func (p *fakeProber) LookPath(bin string) (string, error) {
	if p.lookErr != nil {
		return "", p.lookErr
	}
	if p.binaryLoc != "" {
		return p.binaryLoc, nil
	}
	return "/opt/homebrew/bin/" + bin, nil
}

func (p *fakeProber) CheckVirtualization(_ context.Context) (bool, string, error) {
	return p.virtOK, p.virtDet, p.virtErr
}

type fakeRunner struct {
	mu sync.Mutex

	calls []recordedCall

	versionOut string
	versionErr error

	daemonStatus  string
	authStatus    string
	diagPolicy    string
	diagnoseErr   error
	policyListOut string
	policyListErr error

	createErr  error
	inspectErr error
	execErr    error
	stopErr    error
	rmErr      error
	publishErr error

	sandboxes map[string]*fakeSandboxState
}

func newHealthyFakeRunner() *fakeRunner {
	return &fakeRunner{
		versionOut:   "sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09\n",
		daemonStatus: "pass",
		authStatus:   "pass",
		diagPolicy:   "pass",
		policyListOut: `[
			{"name":"local-policy","type":"filesystem","decision":"allow","resource":"**"},
			{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"}
		]`,
		sandboxes: make(map[string]*fakeSandboxState),
	}
}

func (f *fakeRunner) Run(_ context.Context, spec CommandSpec) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, recordedCall{
		Bin:   spec.Bin,
		Args:  slices.Clone(spec.Args),
		Stdin: string(spec.Stdin),
	})

	// Enforce C-01 in the fake runner too: fail loudly if any caller ever tries a shell.
	if _, err := validateCommandSpec(spec); err != nil {
		return CommandResult{Stderr: []byte(err.Error()), ExitCode: 125}, err
	}

	if len(spec.Args) == 0 {
		return CommandResult{ExitCode: 1}, errors.New("no arguments")
	}

	switch spec.Args[0] {
	case "--version":
		if f.versionErr != nil {
			return CommandResult{Stderr: []byte(f.versionOut), ExitCode: 1}, f.versionErr
		}
		return CommandResult{Stdout: []byte(f.versionOut)}, nil

	case "diagnose":
		if f.diagnoseErr != nil {
			return CommandResult{Stderr: []byte("diagnose failed"), ExitCode: 1}, f.diagnoseErr
		}
		rep := diagnoseReport{
			Version: "1.1",
			Checks: []diagnoseCheck{
				{ID: "daemon", Name: "Daemon", Status: f.daemonStatus, Message: "daemon=" + f.daemonStatus},
				{ID: "authentication", Name: "Authentication", Status: f.authStatus, Message: "auth=" + f.authStatus},
				{ID: "global-network-policy", Name: "Global network policy", Status: f.diagPolicy, Message: "policy=" + f.diagPolicy},
			},
		}
		b, _ := json.Marshal(rep)
		return CommandResult{Stdout: b}, nil

	case "policy":
		if len(spec.Args) >= 2 && spec.Args[1] == "ls" {
			if f.policyListErr != nil {
				return CommandResult{Stderr: []byte(f.policyListOut), ExitCode: 1}, f.policyListErr
			}
			return CommandResult{Stdout: []byte(f.policyListOut)}, nil
		}

	case "inspect":
		if f.inspectErr != nil {
			return CommandResult{Stderr: []byte("inspect failed"), ExitCode: 1}, f.inspectErr
		}
		name := spec.Args[len(spec.Args)-1]
		sb, ok := f.sandboxes[name]
		if !ok {
			return CommandResult{Stderr: []byte(fmt.Sprintf("sandbox %q not found", name)), ExitCode: 1}, errors.New("exit status 1")
		}
		payload := map[string]any{
			"name":  sb.Name,
			"state": sb.State,
			"image": sb.Image,
			"kit":   sb.Kit,
		}
		var ports []map[string]any
		for _, p := range sb.Ports {
			ports = append(ports, map[string]any{
				"hostIP":      p.HostIP,
				"hostPort":    p.HostPort,
				"sandboxPort": p.ContainerPort,
				"protocol":    p.Protocol,
			})
		}
		payload["ports"] = ports
		b, _ := json.Marshal(payload)
		return CommandResult{Stdout: b}, nil

	case "create":
		if f.createErr != nil {
			return CommandResult{Stderr: []byte("create failed"), ExitCode: 1}, f.createErr
		}
		sb := parseFakeCreateArgs(spec.Args[1:])
		f.sandboxes[sb.Name] = sb
		return CommandResult{Stdout: []byte("created " + sb.Name)}, nil

	case "exec":
		if f.execErr != nil {
			return CommandResult{Stderr: []byte("exec failed"), ExitCode: 1}, f.execErr
		}
		// Find sandbox name (first non-flag arg after "exec").
		name := firstPositional(spec.Args[1:], map[string]bool{})
		sb, ok := f.sandboxes[name]
		if !ok {
			return CommandResult{Stderr: []byte("sandbox not found"), ExitCode: 125}, errors.New("exit status 125")
		}
		sb.State = "running"
		return CommandResult{}, nil

	case "port":
		if len(spec.Args) >= 2 && spec.Args[1] == "publish" {
			if f.publishErr != nil {
				return CommandResult{Stderr: []byte("publish failed"), ExitCode: 1}, f.publishErr
			}
			name := spec.Args[len(spec.Args)-2]
			portSpec := spec.Args[len(spec.Args)-1]
			sb, ok := f.sandboxes[name]
			if !ok {
				return CommandResult{Stderr: []byte("sandbox not found"), ExitCode: 1}, errors.New("exit status 1")
			}
			if p, ok := parsePortString(portSpec); ok {
				sb.Ports = append(sb.Ports, p)
			}
			return CommandResult{}, nil
		}

	case "stop":
		if f.stopErr != nil {
			return CommandResult{Stderr: []byte("stop failed"), ExitCode: 1}, f.stopErr
		}
		name := spec.Args[len(spec.Args)-1]
		sb, ok := f.sandboxes[name]
		if !ok {
			return CommandResult{Stderr: []byte("sandbox not found"), ExitCode: 1}, errors.New("exit status 1")
		}
		sb.State = "stopped"
		return CommandResult{}, nil

	case "rm":
		if f.rmErr != nil {
			return CommandResult{Stderr: []byte("rm failed"), ExitCode: 1}, f.rmErr
		}
		name := spec.Args[len(spec.Args)-1]
		if _, ok := f.sandboxes[name]; !ok {
			return CommandResult{Stderr: []byte(fmt.Sprintf("sandbox %q not found", name)), ExitCode: 1}, errors.New("exit status 1")
		}
		delete(f.sandboxes, name)
		return CommandResult{}, nil
	}

	return CommandResult{}, fmt.Errorf("unexpected sbx args: %v", spec.Args)
}

func parseFakeCreateArgs(args []string) *fakeSandboxState {
	sb := &fakeSandboxState{State: "running"}
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--no-input":
		case "--name":
			i++
			sb.Name = args[i]
		case "-t", "--template":
			i++
			sb.Image = args[i]
		case "-p", "--publish":
			i++
			if p, ok := parsePortString(args[i]); ok {
				sb.Ports = append(sb.Ports, p)
			}
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) > 0 {
		sb.Kit = pos[0]
	}
	if len(pos) > 1 {
		sb.Mounts = pos[1:]
	}
	return sb
}

func firstPositional(args []string, valueFlags map[string]bool) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if valueFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func (f *fakeRunner) assertZeroShellAndClone(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		base := filepath.Base(c.Bin)
		if base == "sh" || base == "bash" || base == "zsh" || base == "dash" {
			t.Fatalf("call[%d] invoked shell binary %q (violates C-01): %+v", i, c.Bin, c)
		}
		for _, a := range c.Args {
			if a == "-c" && (base == "sh" || base == "bash") {
				t.Fatalf("call[%d] invoked sh -c (violates C-01): %+v", i, c)
			}
			if a == "--clone" {
				t.Fatalf("call[%d] passed forbidden --clone flag (ADR-005): %+v", i, c)
			}
		}
	}
}

func newTestBackend(t *testing.T, runner *fakeRunner, prober *fakeProber, opts ...func(*Config)) *Backend {
	t.Helper()
	tmp := t.TempDir()
	cfg := Config{
		BaseDir: tmp,
		Runner:  runner,
		Prober:  prober,
	}
	for _, o := range opts {
		o(&cfg)
	}
	return New(cfg)
}

func TestPreflightFailClosedScenarios(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		setup       func(*fakeRunner, *fakeProber)
		wantErrIs   error
		wantCode    backend.ErrorCode
		wantCheck   string
		wantRemSub  string
		wantDenyCap bool
	}{
		{
			name: "missing sbx binary",
			setup: func(_ *fakeRunner, p *fakeProber) {
				p.lookErr = errors.New("executable file not found in $PATH")
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantCode:   backend.ErrorCodeBackendUnavailable,
			wantCheck:  "sbx-binary",
			wantRemSub: "Install Docker Sandboxes",
		},
		{
			name: "incompatible sbx version below 0.54.0",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.versionOut = "sbx version v0.53.9 deadbeef\n"
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantCode:   backend.ErrorCodeCapabilityUnsupported,
			wantCheck:  "sbx-version",
			wantRemSub: "Upgrade Docker Sandboxes CLI",
		},
		{
			name: "missing darwin hardware virtualization",
			setup: func(_ *fakeRunner, p *fakeProber) {
				p.osName = "darwin"
				p.virtOK = false
				p.virtDet = "kern.hv_support=\"0\""
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantCode:   backend.ErrorCodeCapabilityUnsupported,
			wantCheck:  "hardware-virtualization",
			wantRemSub: "Apple Silicon",
		},
		{
			name: "missing linux /dev/kvm virtualization",
			setup: func(_ *fakeRunner, p *fakeProber) {
				p.osName = "linux"
				p.arch = "amd64"
				p.virtOK = false
				p.virtDet = "/dev/kvm unavailable"
				p.virtErr = os.ErrNotExist
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantCode:   backend.ErrorCodeCapabilityUnsupported,
			wantCheck:  "hardware-virtualization",
			wantRemSub: "/dev/kvm",
		},
		{
			name: "sandboxd daemon not running",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.daemonStatus = "fail"
				r.authStatus = "skip"
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantCode:   backend.ErrorCodeBackendUnavailable,
			wantCheck:  "sbx-daemon",
			wantRemSub: "sbx daemon start",
		},
		{
			name: "missing docker login",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.authStatus = "fail"
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantCode:   backend.ErrorCodeBackendUnavailable,
			wantCheck:  "docker-login",
			wantRemSub: "sbx login",
		},
		{
			name: "docker login service unavailable from policy ls",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.policyListOut = "error: docker login service unavailable (-50)"
				r.policyListErr = errors.New("exit status 1")
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantCode:   backend.ErrorCodeBackendUnavailable,
			wantCheck:  "default-deny-all",
			wantRemSub: "sbx login",
		},
		{
			name: "permissive allow-all policy fails closed",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.policyListOut = `[{"name":"allow-all","type":"network","decision":"allow","resource":"**"}]`
			},
			wantErrIs:  backend.ErrPolicyViolation,
			wantCode:   backend.ErrorCodePolicyViolation,
			wantCheck:  "default-deny-all",
			wantRemSub: "sbx policy init deny-all",
		},
		{
			name: "missing default-deny-all policy fails closed",
			setup: func(r *fakeRunner, _ *fakeProber) {
				r.policyListOut = `[{"name":"local-policy","type":"filesystem","decision":"allow","resource":"**"}]`
			},
			wantErrIs:  backend.ErrPolicyViolation,
			wantCode:   backend.ErrorCodePolicyViolation,
			wantCheck:  "default-deny-all",
			wantRemSub: "Locked Down",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runner := newHealthyFakeRunner()
			prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
			tc.setup(runner, prober)
			b := newTestBackend(t, runner, prober)

			// Before preflight runs, RuntimeCapabilities must not hardcode VerifiedSandboxRuntime=true.
			initialCaps := b.RuntimeCapabilities()
			if initialCaps.Isolation.VerifiedSandboxRuntime {
				t.Fatal("initial RuntimeCapabilities().Isolation.VerifiedSandboxRuntime = true before preflight")
			}

			res, err := b.Preflight(ctx)
			if err == nil {
				t.Fatalf("expected Preflight error, got nil (res=%+v)", res)
			}
			if res.Ready {
				t.Fatalf("expected PreflightResult.Ready=false, got true")
			}
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("Preflight error = %v, want errors.Is(%v)", err, tc.wantErrIs)
			}
			var bErr *backend.BackendError
			if !errors.As(err, &bErr) {
				t.Fatalf("expected *backend.BackendError, got %T", err)
			}
			if bErr.Code != tc.wantCode {
				t.Fatalf("BackendError.Code = %q, want %q", bErr.Code, tc.wantCode)
			}
			if !strings.Contains(bErr.Remediation, tc.wantRemSub) {
				t.Fatalf("BackendError.Remediation = %q, want substring %q", bErr.Remediation, tc.wantRemSub)
			}

			foundFailed := false
			for _, fc := range res.FailedRequired() {
				if fc.Name == tc.wantCheck {
					foundFailed = true
				}
			}
			if !foundFailed {
				t.Fatalf("expected required failed check %q in %+v", tc.wantCheck, res.FailedRequired())
			}

			// RuntimeCapabilities and Capabilities(ctx) must reflect failed preflight (never hardcoded true).
			capsAfter := b.RuntimeCapabilities()
			if capsAfter.Isolation.VerifiedSandboxRuntime {
				t.Fatal("RuntimeCapabilities().Isolation.VerifiedSandboxRuntime = true after failed preflight")
			}
			capsCtx, capErr := b.Capabilities(ctx)
			if capErr != nil {
				t.Fatalf("Capabilities(ctx) returned unexpected error: %v", capErr)
			}
			if capsCtx.Isolation.VerifiedSandboxRuntime {
				t.Fatal("Capabilities(ctx).Isolation.VerifiedSandboxRuntime = true after failed preflight")
			}

			// Ensure must fail closed and never create a sandbox or fall back to runc.
			_, desired := conformance.CanonicalPortableIntent(t, "fail-closed-test", intent.TargetLocal)
			if _, ensureErr := b.Ensure(ctx, desired, backend.ApplyOptions{}); ensureErr == nil {
				t.Fatal("expected Ensure to fail closed when preflight fails")
			}
			for _, c := range runner.calls {
				if len(c.Args) > 0 && c.Args[0] == "create" {
					t.Fatalf("sbx create must not be called when preflight fails: %+v", c)
				}
			}
			runner.assertZeroShellAndClone(t)
		})
	}
}

func TestEnsureLifecycleArgvInvariantsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyFakeRunner()
	prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
	b := newTestBackend(t, runner, prober)

	_, desired := conformance.CanonicalPortableIntent(t, "personal", intent.TargetLocal)
	ref := backend.WorkloadRefFromIntent(desired)

	// DryRun must succeed without calling sbx create.
	dryStatus, err := b.Ensure(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Ensure failed: %v", err)
	}
	if dryStatus.State != backend.WorkloadStateRunning || !dryStatus.Ready || !dryStatus.SandboxVerified {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	for _, c := range runner.calls {
		if len(c.Args) > 0 && c.Args[0] == "create" {
			t.Fatal("DryRun Ensure must not execute sbx create")
		}
	}

	// Real Ensure creates sandbox with exact pinned image, v3 shell kit, --no-input,
	// 127.0.0.1:18789 binding, zero --clone, and explicit workspace + state mounts.
	st, err := b.Ensure(ctx, desired, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRef{
			Namespace:  ref.Namespace,
			Name:       ref.Name,
			UID:        "uid-personal",
			Generation: ref.Generation,
			Target:     string(ref.Target),
		}, backend.ComponentRuntime),
	})
	if err != nil {
		t.Fatalf("Ensure failed: %v", err)
	}
	if st.State != backend.WorkloadStateRunning || !st.Ready || !st.SandboxVerified {
		t.Fatalf("unexpected Ensure status: %+v", st)
	}
	if st.Endpoint != "http://127.0.0.1:18789" {
		t.Fatalf("RuntimeStatus.Endpoint = %q, want http://127.0.0.1:18789", st.Endpoint)
	}
	if !st.BrowserReady {
		t.Fatal("RuntimeStatus.BrowserReady = false, want true")
	}
	if st.ObservedGeneration != desired.Generation {
		t.Fatalf("RuntimeStatus.ObservedGeneration = %d, want %d", st.ObservedGeneration, desired.Generation)
	}

	// Verify exact sbx create argv.
	var createCall *recordedCall
	for i := range runner.calls {
		if len(runner.calls[i].Args) > 0 && runner.calls[i].Args[0] == "create" {
			createCall = &runner.calls[i]
			break
		}
	}
	if createCall == nil {
		t.Fatal("expected sbx create invocation")
	}
	args := createCall.Args
	if !slices.Contains(args, "--no-input") {
		t.Fatalf("sbx create missing --no-input: %v", args)
	}
	if slices.Contains(args, "--clone") {
		t.Fatalf("sbx create must never use --clone: %v", args)
	}
	if !slices.Contains(args, DefaultOpenClawImage) {
		t.Fatalf("sbx create missing digest-pinned OpenClaw image %q: %v", DefaultOpenClawImage, args)
	}
	if !slices.Contains(args, DefaultSBXShellKit) {
		t.Fatalf("sbx create missing digest-pinned shell kit %q: %v", DefaultSBXShellKit, args)
	}
	if !slices.Contains(args, "127.0.0.1:18789:18789/tcp4") {
		t.Fatalf("sbx create missing loopback port bind 127.0.0.1:18789:18789/tcp4: %v", args)
	}
	hasStateMount := false
	for _, a := range args {
		if strings.HasSuffix(a, ":/home/node/.openclaw") {
			hasStateMount = true
			hostPart := strings.TrimSuffix(a, ":/home/node/.openclaw")
			if !filepath.IsAbs(hostPart) {
				t.Fatalf("state mount host path %q must be absolute", hostPart)
			}
		}
	}
	if !hasStateMount {
		t.Fatalf("sbx create missing explicit <STATE_DIR>:/home/node/.openclaw mount: %v", args)
	}

	// Idempotent re-Ensure must not fail or call create a second time.
	callsBefore := len(runner.calls)
	stAgain, err := b.Ensure(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("idempotent re-Ensure failed: %v", err)
	}
	if stAgain.State != backend.WorkloadStateRunning || !stAgain.Ready {
		t.Fatalf("unexpected re-Ensure status: %+v", stAgain)
	}
	for _, c := range runner.calls[callsBefore:] {
		if len(c.Args) > 0 && c.Args[0] == "create" {
			t.Fatal("idempotent re-Ensure should not recreate running sandbox")
		}
	}

	// Status reports Running.
	obs, err := b.Status(ctx, ref)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if obs.State != backend.WorkloadStateRunning || !obs.Ready || obs.Endpoint != "http://127.0.0.1:18789" {
		t.Fatalf("unexpected Status: %+v", obs)
	}

	// Suspend/Resume fail closed with ErrCapabilityUnsupported / intent.ErrCapability when SupportsIdleSuspend=false.
	_, suspErr := b.Suspend(ctx, ref)
	if !errors.Is(suspErr, backend.ErrCapabilityUnsupported) || !errors.Is(suspErr, intent.ErrCapability) {
		t.Fatalf("Suspend error = %v, want ErrCapabilityUnsupported + intent.ErrCapability", suspErr)
	}
	_, resErr := b.Resume(ctx, ref)
	if !errors.Is(resErr, backend.ErrCapabilityUnsupported) || !errors.Is(resErr, intent.ErrCapability) {
		t.Fatalf("Resume error = %v, want ErrCapabilityUnsupported + intent.ErrCapability", resErr)
	}

	// Explicit Stop/Start lifecycle works and re-Ensure recovers a stopped sandbox.
	stopped, err := b.Stop(ctx, ref)
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if stopped.State != backend.WorkloadStateSuspended || stopped.Ready {
		t.Fatalf("unexpected Stop status: %+v", stopped)
	}
	restarted, err := b.Ensure(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Ensure on stopped sandbox failed: %v", err)
	}
	if restarted.State != backend.WorkloadStateRunning || !restarted.Ready {
		t.Fatalf("unexpected Ensure-after-Stop status: %+v", restarted)
	}

	// Explicit idempotent Delete with --force.
	if err := b.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	var rmCall *recordedCall
	for i := len(runner.calls) - 1; i >= 0; i-- {
		if len(runner.calls[i].Args) > 0 && runner.calls[i].Args[0] == "rm" {
			rmCall = &runner.calls[i]
			break
		}
	}
	if rmCall == nil || !slices.Contains(rmCall.Args, "--force") || !slices.Contains(rmCall.Args, "--no-input") {
		t.Fatalf("sbx rm must pass --no-input and --force: %+v", rmCall)
	}

	// Status after Delete returns WorkloadStateNotFound + ErrNotFound.
	afterDel, statusErr := b.Status(ctx, ref)
	if afterDel.State != backend.WorkloadStateNotFound {
		t.Fatalf("Status after Delete State = %q, want %q", afterDel.State, backend.WorkloadStateNotFound)
	}
	if !errors.Is(statusErr, backend.ErrNotFound) {
		t.Fatalf("Status after Delete error = %v, want ErrNotFound", statusErr)
	}

	// Idempotent second Delete succeeds cleanly.
	if err := b.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent second Delete failed: %v", err)
	}

	runner.assertZeroShellAndClone(t)
}

func TestSuspendResumeWhenIdleSuspendSupported(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyFakeRunner()
	prober := &fakeProber{osName: "linux", arch: "amd64", virtOK: true, virtDet: "/dev/kvm accessible"}
	b := newTestBackend(t, runner, prober, func(c *Config) {
		c.SupportsIdleSuspend = true
	})

	_, desired := conformance.CanonicalPortableIntent(t, "suspendable", intent.TargetLocal)
	ref := backend.WorkloadRefFromIntent(desired)

	if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure failed: %v", err)
	}
	susp, err := b.Suspend(ctx, ref)
	if err != nil {
		t.Fatalf("Suspend failed: %v", err)
	}
	if susp.State != backend.WorkloadStateSuspended {
		t.Fatalf("Suspend state = %q, want %q", susp.State, backend.WorkloadStateSuspended)
	}
	resumed, err := b.Resume(ctx, ref)
	if err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	if resumed.State != backend.WorkloadStateRunning || !resumed.Ready {
		t.Fatalf("Resume status = %+v, want Running+Ready", resumed)
	}
	runner.assertZeroShellAndClone(t)
}

func TestValidationAndSecurityGuardrails(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyFakeRunner()
	prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}

	// Reject shell invocation directly in ExecCommandRunner (C-01).
	execRunner := &ExecCommandRunner{}
	for _, shellBin := range []string{"sh", "/bin/sh", "bash", "/usr/bin/bash", "zsh"} {
		_, err := execRunner.Run(ctx, CommandSpec{Bin: shellBin, Args: []string{"-c", "echo pwned"}})
		if !errors.Is(err, backend.ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("ExecCommandRunner.Run(%q) error = %v, want ErrPolicyViolation+ErrValidation", shellBin, err)
		}
	}

	// Reject shell metacharacters & invalid workload names (C-01).
	badRefNames := []string{
		"",
		"bad;rm -rf /",
		"bad$(whoami)",
		"bad`id`",
		"../escape",
		"-leading",
		"trailing-",
		"has space",
	}
	for _, name := range badRefNames {
		_, err := SandboxNameForRef(backend.WorkloadRef{Namespace: "dev", Name: name, Target: intent.TargetLocal})
		if err == nil {
			t.Fatalf("expected SandboxNameForRef(%q) to fail validation", name)
		}
	}
	for _, badSBXName := range []string{"", "default", "a", "-leading", "trailing-", "bad;name"} {
		if err := ValidateSandboxName(badSBXName); err == nil {
			t.Fatalf("expected ValidateSandboxName(%q) to fail validation", badSBXName)
		}
	}

	// Very long names are deterministically truncated with hash and remain valid <= 63 chars.
	longName, err := SandboxNameForRef(backend.WorkloadRef{
		Namespace: "very-long-namespace-identifier-for-testing",
		Name:      "very-long-workload-identifier-that-exceeds-sixty-three-chars",
		Target:    intent.TargetLocal,
	})
	if err != nil {
		t.Fatalf("SandboxNameForRef(long) failed: %v", err)
	}
	if len(longName) > 63 {
		t.Fatalf("truncated sandbox name %q exceeds 63 chars (%d)", longName, len(longName))
	}

	// Reject non-loopback BindIP, :latest images, unpinned kits, and invalid host mount dirs.
	_, desired := conformance.CanonicalPortableIntent(t, "guardrails", intent.TargetLocal)
	badConfigs := []struct {
		name   string
		mutate func(*Config)
	}{
		{"non-loopback bindIP", func(c *Config) { c.BindIP = "0.0.0.0" }},
		{"latest image tag", func(c *Config) { c.OpenClawImage = "ghcr.io/openclaw/openclaw:latest" }},
		{"unpinned image tag", func(c *Config) { c.OpenClawImage = "ghcr.io/openclaw/openclaw:2026.6.10" }},
		{"latest kit tag", func(c *Config) { c.KitRef = "docker.io/sbx/shell:latest" }},
		{"mount root dir", func(c *Config) { c.StateDir = "/" }},
		{"mount relative dir", func(c *Config) { c.WorkspaceDir = "relative/ws" }},
		{"mount colon in dir", func(c *Config) { c.StateDir = "/tmp/bad:dir" }},
		{"same ws and state dir", func(c *Config) {
			same := filepath.Join(c.BaseDir, "shared")
			c.WorkspaceDir = same
			c.StateDir = same
		}},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend(t, runner, prober, tc.mutate)
			if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("%s: Ensure error = %v, want intent.ErrValidation", tc.name, err)
			}
		})
	}
}

func TestV3KitManifestGenerationAndValidation(t *testing.T) {
	m := DefaultOpenClawKitManifest(18789)
	raw, err := RenderKitManifestYAML(m)
	if err != nil {
		t.Fatalf("RenderKitManifestYAML failed: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		"schema: 3",
		"kind: sandbox",
		DefaultOpenClawImage,
		DefaultSBXShellKit,
		"hostIp: 127.0.0.1",
		OpenClawStateContainerPath,
		"default-deny-all",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("rendered v3 kit manifest missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, ":latest") {
		t.Fatalf("rendered v3 kit manifest must not contain :latest:\n%s", s)
	}

	// Reject non-loopback kit port and missing state mount.
	badPort := m
	badPort.Ports = []KitPortSpec{{HostIP: "0.0.0.0", HostPort: 18789, ContainerPort: 18789}}
	if _, err := RenderKitManifestYAML(badPort); err == nil {
		t.Fatal("expected RenderKitManifestYAML to reject 0.0.0.0 hostIp")
	}

	missingState := m
	missingState.Mounts = nil
	if _, err := RenderKitManifestYAML(missingState); err == nil {
		t.Fatal("expected RenderKitManifestYAML to reject missing /home/node/.openclaw mount")
	}
}

// compositeLocalTestBackend composes the real Docker Sandbox RuntimeBackend with
// FakeBackend for the remaining 5 sub-backends (to be implemented in W3-P02..W3-P05)
// so we can execute conformance.RunPortableSuite end-to-end against our RuntimeBackend.
type compositeLocalTestBackend struct {
	*conformance.FakeBackend
	rt *Backend
}

func (c *compositeLocalTestBackend) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	return c.rt.Capabilities(ctx)
}

func (c *compositeLocalTestBackend) Runtime() backend.RuntimeBackend {
	return c.rt
}

func TestConformancePortableSuiteWithDockerRuntime(t *testing.T) {
	runner := newHealthyFakeRunner()
	prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
	rt := newTestBackend(t, runner, prober)

	fake := conformance.NewFakeBackend(intent.TargetLocal, conformance.WithIdleSuspendSupport(false))
	comp := &compositeLocalTestBackend{
		FakeBackend: fake,
		rt:          rt,
	}

	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: comp,
		Target:  intent.TargetLocal,
	})
	runner.assertZeroShellAndClone(t)
}

func TestEnsureCustomKitPathAndTargetValidation(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyFakeRunner()
	prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}

	m := DefaultOpenClawKitManifest(18789)
	kitDir := filepath.Join(t.TempDir(), "kubeclaw-kit")
	b := newTestBackend(t, runner, prober, func(c *Config) {
		c.CustomKitPath = kitDir
		c.CustomKitManifest = &m
	})

	// Reject kubernetes target on local docker runtime backend.
	_, k8sDesired := conformance.CanonicalPortableIntent(t, "wrong-target", intent.TargetKubernetes)
	if _, err := b.Ensure(ctx, k8sDesired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported for kubernetes target, got %v", err)
	}

	// Custom v3 kit path passes through to sbx create.
	_, localDesired := conformance.CanonicalPortableIntent(t, "custom-kit-app", intent.TargetLocal)
	st, err := b.Ensure(ctx, localDesired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Ensure with CustomKitPath failed: %v", err)
	}
	if !st.Ready || !st.SandboxVerified {
		t.Fatalf("unexpected status with CustomKitPath: %+v", st)
	}
	foundKit := false
	for _, c := range runner.calls {
		if len(c.Args) > 0 && c.Args[0] == "create" && slices.Contains(c.Args, kitDir) {
			foundKit = true
		}
	}
	if !foundKit {
		t.Fatalf("expected sbx create to receive CustomKitPath %q", kitDir)
	}
	runner.assertZeroShellAndClone(t)
}

func TestCapabilitiesReflectsPreflightTransition(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyFakeRunner()
	runner.authStatus = "fail"
	prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
	b := newTestBackend(t, runner, prober)

	capsFail, err := b.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities(ctx) returned unexpected error: %v", err)
	}
	if capsFail.Isolation.VerifiedSandboxRuntime {
		t.Fatal("VerifiedSandboxRuntime must be false when login check fails")
	}

	// Fix login and re-check: Capabilities(ctx) must now flip to true.
	runner.mu.Lock()
	runner.authStatus = "pass"
	runner.mu.Unlock()

	capsOK, err := b.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities(ctx) after recovery failed: %v", err)
	}
	if !capsOK.Isolation.VerifiedSandboxRuntime || !capsOK.Network.DefaultDeny {
		t.Fatalf("expected VerifiedSandboxRuntime=true and DefaultDeny=true after recovery, got %+v", capsOK)
	}
	if !b.RuntimeCapabilities().Isolation.VerifiedSandboxRuntime {
		t.Fatal("RuntimeCapabilities() did not reflect updated preflight state")
	}
}

func TestReviewSecurityAndFailClosedFixes(t *testing.T) {
	ctx := context.Background()

	t.Run("CustomKitPath rejects flag injection, remote refs, traversal, and control bytes", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
		_, desired := conformance.CanonicalPortableIntent(t, "kit-inject", intent.TargetLocal)

		badPaths := []string{
			"--clone",
			"-t",
			"docker.io/sbx/shell:latest",
			"git+https://github.com/org/repo.git",
			"../evil-kit",
			"./../../evil-kit",
			"bare-relative-kit",
			"/tmp/kit\x00evil",
			"/tmp/kit\nevil",
			"/",
		}
		for _, bad := range badPaths {
			b := newTestBackend(t, runner, prober, func(c *Config) {
				c.CustomKitPath = bad
			})
			if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("CustomKitPath %q: got err=%v, want intent.ErrValidation", bad, err)
			}
		}

		// Valid explicit ./ relative path preserves ./ prefix and cleans cleanly.
		cleaned, err := ValidateCustomKitPath(" ./kits/openclaw/ ")
		if err != nil || cleaned != "./kits/openclaw" {
			t.Fatalf("ValidateCustomKitPath(./kits/openclaw/) = (%q, %v), want (./kits/openclaw, nil)", cleaned, err)
		}
	})

	t.Run("ValidateDigestPinnedRef rejects leading hyphen and control chars", func(t *testing.T) {
		validDigest := "af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"
		for _, bad := range []string{
			"-ghcr.io/openclaw/openclaw@sha256:" + validDigest,
			"ghcr.io/openclaw/\x00openclaw@sha256:" + validDigest,
			"ghcr.io/openclaw/\x1fopenclaw@sha256:" + validDigest,
		} {
			if err := ValidateDigestPinnedRef("testRef", bad); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("ValidateDigestPinnedRef(%q) = %v, want intent.ErrValidation", bad, err)
			}
		}
	})

	t.Run("missing daemon check in sbx diagnose JSON fails closed", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
		customRunner := &diagnoseOverrideRunner{
			fakeRunner: runner,
			diagnoseStdout: `{
				"version": "1.1",
				"checks": [
					{"id":"authentication","status":"pass","message":"ok"}
				]
			}`,
		}
		b := New(Config{BaseDir: t.TempDir(), Runner: customRunner, Prober: prober})
		res, err := b.Preflight(ctx)
		if err == nil || res.Ready {
			t.Fatalf("expected fail-closed preflight when daemon check missing, got res.Ready=%v err=%v", res.Ready, err)
		}
		if !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatalf("expected ErrBackendUnavailable, got %v", err)
		}
	})

	t.Run("exec.ErrNotFound does not trigger ErrNotFound on Delete, Status, or Ensure", func(t *testing.T) {
		prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
		missingBinRunner := &errNotFoundRunner{}
		b := New(Config{BaseDir: t.TempDir(), Runner: missingBinRunner, Prober: prober})
		ref := backend.WorkloadRef{Namespace: "dev", Name: "missing-bin", Target: intent.TargetLocal}

		delErr := b.Delete(ctx, ref, backend.DeleteOptions{})
		if !errors.Is(delErr, backend.ErrBackendUnavailable) || errors.Is(delErr, backend.ErrNotFound) {
			t.Fatalf("Delete with exec.ErrNotFound = %v, want ErrBackendUnavailable (not ErrNotFound)", delErr)
		}

		st, stErr := b.Status(ctx, ref)
		if !errors.Is(stErr, backend.ErrBackendUnavailable) || errors.Is(stErr, backend.ErrNotFound) {
			t.Fatalf("Status with exec.ErrNotFound = %v, want ErrBackendUnavailable (not ErrNotFound)", stErr)
		}
		if st.State == backend.WorkloadStateNotFound {
			t.Fatalf("Status with exec.ErrNotFound must not report WorkloadStateNotFound")
		}
	})

	t.Run("nested permissive rules in sbx policy ls JSON fail closed", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
		runner.policyListOut = `[
			{
				"name": "default-deny-all",
				"type": "network",
				"decision": "deny",
				"rules": [
					{"decision": "allow", "resource": "**"}
				]
			}
		]`
		b := newTestBackend(t, runner, prober)
		res, err := b.Preflight(ctx)
		if err == nil || res.Ready {
			t.Fatalf("expected nested permissive network rule to fail closed, got res.Ready=%v err=%v", res.Ready, err)
		}
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation, got %v", err)
		}
	})

	t.Run("hasPort requires exact loopback HostIP and triggers publish when empty", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		prober := &fakeProber{osName: "darwin", arch: "arm64", virtOK: true, virtDet: "kern.hv_support=1"}
		b := newTestBackend(t, runner, prober)
		_, desired := conformance.CanonicalPortableIntent(t, "port-check", intent.TargetLocal)
		sbName, err := SandboxNameForRef(backend.WorkloadRefFromIntent(desired))
		if err != nil {
			t.Fatalf("SandboxNameForRef: %v", err)
		}
		// Pre-seed sandbox with empty HostIP port entry; hasPort must NOT treat "" as 127.0.0.1.
		runner.sandboxes[sbName] = &fakeSandboxState{
			Name:  sbName,
			State: "running",
			Ports: []sandboxPortInfo{{HostIP: "", HostPort: 18789, ContainerPort: 18789, Protocol: "tcp4"}},
		}

		if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("Ensure failed: %v", err)
		}
		published := false
		for _, c := range runner.calls {
			if len(c.Args) >= 2 && c.Args[0] == "port" && c.Args[1] == "publish" && slices.Contains(c.Args, "127.0.0.1:18789:18789/tcp4") {
				published = true
			}
		}
		if !published {
			t.Fatal("expected Ensure to explicitly publish 127.0.0.1:18789:18789/tcp4 when existing port has empty HostIP")
		}
	})
}

type diagnoseOverrideRunner struct {
	*fakeRunner
	diagnoseStdout string
}

func (d *diagnoseOverrideRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Args) > 0 && spec.Args[0] == "diagnose" {
		return CommandResult{Stdout: []byte(d.diagnoseStdout)}, nil
	}
	return d.fakeRunner.Run(ctx, spec)
}

type errNotFoundRunner struct{}

func (e *errNotFoundRunner) Run(_ context.Context, _ CommandSpec) (CommandResult, error) {
	return CommandResult{ExitCode: -1}, fmt.Errorf("exec: %w", exec.ErrNotFound)
}
