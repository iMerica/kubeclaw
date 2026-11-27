package openclaw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

// ProcessHandle represents a supervised long-lived background process launched without a shell.
type ProcessHandle interface {
	Wait() error
	Stop() error
}

// ProcessStarter starts long-lived argv-only processes for gateway supervision.
// When nil, Launcher uses ExecProcessStarter (os/exec.CommandContext without shell).
type ProcessStarter interface {
	Start(ctx context.Context, spec dockerruntime.CommandSpec) (ProcessHandle, error)
}

// Config configures the local Docker Sandbox OpenClaw Gateway launcher & supervisor.
type Config struct {
	// SBXBinary is the Docker Sandboxes CLI binary (defaults to "sbx").
	SBXBinary string

	// BindIP restricts published host ports; must remain "127.0.0.1".
	BindIP string

	// HostPort sets the loopback host port mapped to OpenClaw Gateway 18789 (defaults to 18789).
	HostPort int

	// BaseDir is the host root used to derive managed StateDir/KitDir when not pinned.
	BaseDir string

	// StateDir optionally pins the host /home/node/.openclaw directory.
	StateDir string

	// StateDirFunc optionally resolves the host /home/node/.openclaw directory per workload.
	StateDirFunc func(ref backend.WorkloadRef) (string, error)

	// AllowedOrigins configures explicit non-wildcard Control UI origins.
	AllowedOrigins []string

	// ModelGatewayEndpoint configures the local Model Gateway URL passed to openclaw.json.
	ModelGatewayEndpoint string

	// BrowserBrokerEndpointFunc returns the per-workload CDP Broker URL as seen from inside the
	// sandbox (tools.ToolsStatus.BrowserBrokerSandboxEndpoint from the tools Reconcile result, or
	// (*tools.Manager).BrowserBrokerSandboxEndpoint). Tools MUST reconcile before the launcher so
	// the URL carries the port the broker actually bound. There is no static default: when
	// tools.browser=true and this is nil, errors, or returns anything other than
	// http://host.docker.internal:<port>, rendering fails closed, so openclaw.json never names a
	// port the broker does not own (the sbx proxy substitutes the token per host, not per port).
	BrowserBrokerEndpointFunc func(ref backend.WorkloadRef) (string, error)

	// SupervisingKit enables generating/validating a Schema v3 supervising kit (ADR-005).
	SupervisingKit bool

	// KitDir optionally pins the directory where the supervising v3 kit spec.yaml is written.
	KitDir string

	// PackKitZip optionally writes a packed .zip kit archive via `sbx kit pack`.
	PackKitZip string

	// Runner executes short-lived sbx CLI commands strictly via argv slices (zero sh -c).
	Runner dockerruntime.CommandRunner

	// Starter launches long-lived `sbx exec ... node /app/dist/index.js gateway` sessions
	// when the sandbox is not supervised by a v3 kit entrypoint. If nil and Runner is custom,
	// Launcher falls back to running the argv CommandSpec via Runner in a supervised goroutine.
	Starter ProcessStarter

	// Prober checks OpenClaw Gateway readiness/health (defaults to ExecHealthProber).
	Prober HealthProber

	// EnsureDir creates host directories before writing openclaw.json (defaults to os.MkdirAll 0o700).
	EnsureDir func(path string) error

	// StartupTimeout bounds waiting for OpenClaw Gateway readiness after launch.
	StartupTimeout time.Duration

	// PollInterval sets the interval between readiness probes during startup.
	PollInterval time.Duration

	// Now optionally overrides clock time for deterministic status timestamps.
	Now func() time.Time
}

// GatewayStatus reports backend-neutral OpenClaw Gateway runtime & health state with zero secrets.
type GatewayStatus struct {
	Ref                backend.WorkloadRef
	State              backend.WorkloadState
	Ready              bool
	Healthy            bool
	SandboxVerified    bool
	Endpoint           string
	BindIP             string
	Port               int
	Protocol           int
	AuthMode           string
	ConfigPath         string
	ConfigSHA256       string
	KitSupervised      bool
	ActiveSessions     int32
	ObservedGeneration int64
	CheckedAt          time.Time
	Message            string
	Warnings           []string
}

type trackedGateway struct {
	ref          backend.WorkloadRef
	sandboxName  string
	stateDir     string
	configPath   string
	configSHA256 string
	hostPort     int
	generation   int64
	handle       ProcessHandle
}

// Launcher renders hardened OpenClaw config, launches/supervises `node /app/dist/index.js gateway`
// via strictly argv-only commands (zero sh -c, C-01) so it survives `sbx stop`/`start`, binds
// 127.0.0.1:18789 only, and returns structured health/status via a pluggable HealthProber.
type Launcher struct {
	cfg     Config
	runner  dockerruntime.CommandRunner
	starter ProcessStarter
	prober  HealthProber

	mu        sync.Mutex
	workloads map[string]*trackedGateway
	wg        sync.WaitGroup
}

// New constructs an OpenClaw Gateway Launcher with fail-closed defaults.
func New(cfg Config) *Launcher {
	if strings.TrimSpace(cfg.SBXBinary) == "" {
		cfg.SBXBinary = DefaultSBXBinary
	}
	if strings.TrimSpace(cfg.BindIP) == "" {
		cfg.BindIP = DefaultHostBindIP
	}
	if cfg.HostPort == 0 {
		cfg.HostPort = DefaultGatewayPort
	}
	if cfg.Runner == nil {
		cfg.Runner = &dockerruntime.ExecCommandRunner{}
	}
	if cfg.Prober == nil {
		cfg.Prober = &ExecHealthProber{
			SBXBinary: cfg.SBXBinary,
			Runner:    cfg.Runner,
		}
	}
	if cfg.EnsureDir == nil {
		cfg.EnsureDir = func(p string) error {
			return os.MkdirAll(p, 0o700)
		}
	}
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = 10 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 100 * time.Millisecond
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	l := &Launcher{
		cfg:       cfg,
		runner:    cfg.Runner,
		prober:    cfg.Prober,
		workloads: make(map[string]*trackedGateway),
	}
	if cfg.Starter != nil {
		l.starter = cfg.Starter
	} else if _, isExec := cfg.Runner.(*dockerruntime.ExecCommandRunner); isExec {
		l.starter = &execProcessStarter{}
	} else {
		l.starter = &runnerProcessStarter{runner: cfg.Runner, wg: &l.wg}
	}
	return l
}

// RenderConfig renders and validates hardened openclaw.json for desired via internal/openclaw.Render.
func (l *Launcher) RenderConfig(desired *intent.OpenClawIntent) (*coreopenclaw.RenderedConfig, error) {
	if err := l.validateDesired(desired); err != nil {
		return nil, err
	}
	if err := l.validateStaticConfig(); err != nil {
		return nil, err
	}

	opts := coreopenclaw.RenderOptions{
		ModelGatewayEndpoint: l.cfg.ModelGatewayEndpoint,
		AllowedOrigins:       l.cfg.AllowedOrigins,
		GatewayPort:          DefaultGatewayPort,
	}
	if desired.Tools.Browser {
		ep, err := l.resolveBrowserBrokerEndpoint(backend.WorkloadRefFromIntent(desired))
		if err != nil {
			return nil, err
		}
		opts.BrowserBrokerEndpoint = ep
	}

	rendered, err := coreopenclaw.Render(desired, opts)
	if err != nil {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("failed to render hardened openclaw config: %s", RedactSecrets(err.Error())),
			"fix invalid origins, endpoints, or embedded secrets in OpenClaw config",
			sanitizeError(err),
		)
	}
	if err := validateNoSecretOutput("rendered openclaw.json", string(rendered.JSON)); err != nil {
		return nil, err
	}
	return rendered, nil
}

// resolveBrowserBrokerEndpoint fetches the per-workload broker URL and fails closed unless it is
// exactly http://host.docker.internal:<port> for a valid non-raw-CDP port.
func (l *Launcher) resolveBrowserBrokerEndpoint(ref backend.WorkloadRef) (string, error) {
	fail := func(msg string) error {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"browser broker endpoint unavailable: "+msg,
			"reconcile tools (browser ready) before launching OpenClaw and wire BrowserBrokerEndpointFunc",
			backend.ErrPolicyViolation,
		)
	}
	if l.cfg.BrowserBrokerEndpointFunc == nil {
		return "", fail("no per-workload broker endpoint source configured")
	}
	raw, err := l.cfg.BrowserBrokerEndpointFunc(ref)
	if err != nil {
		return "", fail(RedactSecrets(err.Error()))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != BrowserBrokerSandboxHost || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fail(fmt.Sprintf("endpoint must be http://%s:<port>", BrowserBrokerSandboxHost))
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || port == RawCDPPort || strconv.Itoa(port) != u.Port() {
		return "", fail("endpoint port must be a valid broker port (never raw CDP 9222)")
	}
	return fmt.Sprintf("http://%s:%d", BrowserBrokerSandboxHost, port), nil
}

// Launch renders hardened openclaw.json, atomically persists it into the sandbox state mount,
// verifies 127.0.0.1:<port> publishing, prepares a supervising v3 kit if enabled, and ensures
// `node /app/dist/index.js gateway` is running and healthy inside the sandbox.
func (l *Launcher) Launch(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (GatewayStatus, error) {
	rendered, err := l.RenderConfig(desired)
	if err != nil {
		return GatewayStatus{}, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return GatewayStatus{}, err
	}

	stateDir, err := l.resolveStateDir(ref, sandboxName)
	if err != nil {
		return GatewayStatus{}, err
	}
	configPath := filepath.Join(stateDir, DefaultConfigFileName)
	endpoint := fmt.Sprintf("http://%s:%d", DefaultHostBindIP, l.cfg.HostPort)

	var kitManifest dockerruntime.KitManifest
	if l.cfg.SupervisingKit {
		kitManifest, err = BuildSupervisingKitManifest(KitOptions{
			HostPort: l.cfg.HostPort,
		})
		if err != nil {
			return GatewayStatus{}, err
		}
	}

	if opts.DryRun {
		return GatewayStatus{
			Ref:                ref,
			State:              backend.WorkloadStateRunning,
			Ready:              true,
			Healthy:            true,
			SandboxVerified:    true,
			Endpoint:           endpoint,
			BindIP:             DefaultHostBindIP,
			Port:               l.cfg.HostPort,
			Protocol:           coreopenclaw.RequiredGatewayProtocol,
			AuthMode:           coreopenclaw.RequiredDeviceAuthMode,
			ConfigPath:         configPath,
			ConfigSHA256:       rendered.SHA256,
			KitSupervised:      l.cfg.SupervisingKit,
			ObservedGeneration: desired.Generation,
			CheckedAt:          l.cfg.Now().UTC(),
			Message:            fmt.Sprintf("dry-run: verified hardened openclaw.json (%s) and gateway launch plan", rendered.SHA256[:12]),
		}, nil
	}

	if err := l.cfg.EnsureDir(stateDir); err != nil {
		return GatewayStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to create OpenClaw state directory %q: %s", stateDir, RedactSecrets(err.Error())),
			"verify host directory permissions",
			sanitizeError(err),
		)
	}
	if _, err := dockerstorage.ValidateHostPath("stateDir", stateDir, dockerstorage.PathValidationOptions{}); err != nil {
		return GatewayStatus{}, err
	}
	if err := dockerstorage.AtomicWriteFile(configPath, rendered.JSON, 0o600); err != nil {
		return GatewayStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to write %q atomically: %s", configPath, RedactSecrets(err.Error())),
			"verify host filesystem permissions",
			sanitizeError(err),
		)
	}

	if l.cfg.SupervisingKit {
		kitDir := l.resolveKitDir(sandboxName)
		if _, err := MaterializeSupervisingKit(ctx, l.runner, l.cfg.SBXBinary, kitDir, kitManifest, l.cfg.PackKitZip, l.cfg.EnsureDir); err != nil {
			return GatewayStatus{}, err
		}
	}

	return l.reconcileGatewayProcess(ctx, ref, sandboxName, stateDir, configPath, rendered.SHA256, desired.Generation)
}

// EnsureRunning supervises the OpenClaw Gateway across `sbx stop`/`start` transitions:
// if the sandbox was stopped, it starts the microVM via `sbx exec --no-input <name> true`,
// ensures loopback port 127.0.0.1:<port> is published, probes health, and re-launches
// `node /app/dist/index.js gateway` via argv-only commands if not running.
func (l *Launcher) EnsureRunning(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (GatewayStatus, error) {
	return l.Launch(ctx, desired, opts)
}

// Stop halts any tracked gateway supervisor handle and stops the microVM via `sbx stop --no-input`.
func (l *Launcher) Stop(ctx context.Context, ref backend.WorkloadRef) (GatewayStatus, error) {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return GatewayStatus{}, err
	}

	l.stopTrackedHandle(ref.Key())

	res, runErr := l.runSBX(ctx, "stop", "--no-input", sandboxName)
	if runErr != nil {
		return GatewayStatus{}, classifySBXError("stop openclaw sandbox", res, runErr)
	}

	l.mu.Lock()
	tr := l.workloads[ref.Key()]
	l.mu.Unlock()

	gen := ref.Generation
	port := l.cfg.HostPort
	var cfgPath, cfgSHA string
	if tr != nil {
		if tr.generation != 0 {
			gen = tr.generation
		}
		if tr.hostPort != 0 {
			port = tr.hostPort
		}
		cfgPath = tr.configPath
		cfgSHA = tr.configSHA256
	}

	return GatewayStatus{
		Ref:                ref,
		State:              backend.WorkloadStateSuspended,
		Ready:              false,
		Healthy:            false,
		SandboxVerified:    true,
		BindIP:             DefaultHostBindIP,
		Port:               port,
		Protocol:           coreopenclaw.RequiredGatewayProtocol,
		AuthMode:           coreopenclaw.RequiredDeviceAuthMode,
		ConfigPath:         cfgPath,
		ConfigSHA256:       cfgSHA,
		KitSupervised:      l.cfg.SupervisingKit,
		ObservedGeneration: gen,
		CheckedAt:          l.cfg.Now().UTC(),
		Message:            fmt.Sprintf("OpenClaw Gateway stopped cleanly for sandbox %q", sandboxName),
	}, nil
}

// Status inspects sandbox state, loopback port publishing, and OpenClaw Gateway health
// without returning any secrets.
func (l *Launcher) Status(ctx context.Context, ref backend.WorkloadRef) (GatewayStatus, error) {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return GatewayStatus{}, err
	}

	info, err := l.inspectSandbox(ctx, sandboxName)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return GatewayStatus{
				Ref:       ref,
				State:     backend.WorkloadStateNotFound,
				Ready:     false,
				Healthy:   false,
				BindIP:    DefaultHostBindIP,
				Port:      l.cfg.HostPort,
				Protocol:  coreopenclaw.RequiredGatewayProtocol,
				AuthMode:  coreopenclaw.RequiredDeviceAuthMode,
				CheckedAt: l.cfg.Now().UTC(),
				Message:   fmt.Sprintf("sandbox %q not found", sandboxName),
			}, err
		}
		return GatewayStatus{}, err
	}

	if err := info.validateLoopbackOnly(l.cfg.HostPort); err != nil {
		return GatewayStatus{}, err
	}

	l.mu.Lock()
	tr := l.workloads[ref.Key()]
	l.mu.Unlock()

	gen := ref.Generation
	port := l.cfg.HostPort
	var cfgPath, cfgSHA string
	if tr != nil {
		if tr.generation != 0 {
			gen = tr.generation
		}
		if tr.hostPort != 0 {
			port = tr.hostPort
		}
		cfgPath = tr.configPath
		cfgSHA = tr.configSHA256
	}

	state := mapSandboxState(info.State)
	status := GatewayStatus{
		Ref:                ref,
		State:              state,
		SandboxVerified:    true,
		BindIP:             DefaultHostBindIP,
		Port:               port,
		Protocol:           coreopenclaw.RequiredGatewayProtocol,
		AuthMode:           coreopenclaw.RequiredDeviceAuthMode,
		ConfigPath:         cfgPath,
		ConfigSHA256:       cfgSHA,
		KitSupervised:      l.cfg.SupervisingKit,
		ObservedGeneration: gen,
		CheckedAt:          l.cfg.Now().UTC(),
	}

	if state != backend.WorkloadStateRunning {
		status.Ready = false
		status.Healthy = false
		status.Message = fmt.Sprintf("sandbox %q is %s; OpenClaw Gateway inactive", sandboxName, state)
		return status, nil
	}

	probeRes, probeErr := l.prober.Probe(ctx, HealthProbeRequest{
		Ref:         ref,
		SandboxName: sandboxName,
		HostIP:      DefaultHostBindIP,
		HostPort:    port,
		ConfigSHA:   cfgSHA,
	})
	if probeErr != nil || !probeRes.Healthy {
		status.State = backend.WorkloadStateDegraded
		status.Ready = false
		status.Healthy = false
		msg := "OpenClaw Gateway health probe failed"
		if probeErr != nil {
			msg = RedactSecrets(probeErr.Error())
		} else if probeRes.Details != "" {
			msg = RedactSecrets(probeRes.Details)
		}
		status.Message = msg
		return status, nil
	}

	status.Ready = true
	status.Healthy = true
	status.Endpoint = fmt.Sprintf("http://%s:%d", DefaultHostBindIP, port)
	status.ActiveSessions = probeRes.ActiveSessions
	status.Message = RedactSecrets(firstNonEmpty(probeRes.Details, fmt.Sprintf("OpenClaw Gateway healthy on %s", status.Endpoint)))
	return status, nil
}

// Close stops all tracked supervisor handles and waits for background goroutines to exit.
func (l *Launcher) Close() {
	l.mu.Lock()
	handles := make([]ProcessHandle, 0, len(l.workloads))
	for _, tr := range l.workloads {
		if tr.handle != nil {
			handles = append(handles, tr.handle)
			tr.handle = nil
		}
	}
	l.mu.Unlock()

	for _, h := range handles {
		_ = h.Stop()
	}
	l.wg.Wait()
}

func (l *Launcher) reconcileGatewayProcess(
	ctx context.Context,
	ref backend.WorkloadRef,
	sandboxName string,
	stateDir string,
	configPath string,
	configSHA string,
	generation int64,
) (GatewayStatus, error) {
	info, err := l.inspectSandbox(ctx, sandboxName)
	if err != nil {
		return GatewayStatus{}, err
	}

	// Ensure microVM is running (sbx exec true starts a stopped sandbox per ADR-005).
	if mapSandboxState(info.State) != backend.WorkloadStateRunning {
		res, startErr := l.runSBX(ctx, "exec", "--no-input", sandboxName, "true")
		if startErr != nil {
			return GatewayStatus{}, classifySBXError("start stopped sandbox", res, startErr)
		}
		info, err = l.inspectSandbox(ctx, sandboxName)
		if err != nil {
			return GatewayStatus{}, err
		}
	}

	// Enforce 127.0.0.1-only port binding.
	if err := info.validateLoopbackOnly(l.cfg.HostPort); err != nil {
		return GatewayStatus{}, err
	}
	if !info.hasLoopbackPort(l.cfg.HostPort) {
		pubSpec := fmt.Sprintf("%s:%d:%d/tcp4", DefaultHostBindIP, l.cfg.HostPort, DefaultGatewayPort)
		pubRes, pubErr := l.runSBX(ctx, "port", "publish", "--no-input", sandboxName, pubSpec)
		if pubErr != nil {
			return GatewayStatus{}, classifySBXError("publish gateway loopback port", pubRes, pubErr)
		}
	}

	probeReq := HealthProbeRequest{
		Ref:         ref,
		SandboxName: sandboxName,
		HostIP:      DefaultHostBindIP,
		HostPort:    l.cfg.HostPort,
		ConfigSHA:   configSHA,
	}

	// Check if already running (e.g. supervised by v3 kit entrypoint across sbx start).
	probeRes, probeErr := l.prober.Probe(ctx, probeReq)
	if probeErr != nil || !probeRes.Healthy {
		// Launch `node /app/dist/index.js gateway` strictly via argv-only command (zero sh -c).
		l.stopTrackedHandle(ref.Key())
		bin, binErr := validateSBXBinary(l.cfg.SBXBinary)
		if binErr != nil {
			return GatewayStatus{}, binErr
		}
		args := append([]string{"exec", "--no-input", sandboxName}, GatewayArgv()...)
		handle, startErr := l.starter.Start(ctx, dockerruntime.CommandSpec{
			Bin:  bin,
			Args: args,
		})
		if startErr != nil {
			return GatewayStatus{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("failed to launch OpenClaw Gateway: %s", RedactSecrets(startErr.Error())),
				"verify OpenClaw image and sandbox runtime health",
				sanitizeError(startErr),
			)
		}

		l.mu.Lock()
		l.workloads[ref.Key()] = &trackedGateway{
			ref:          ref,
			sandboxName:  sandboxName,
			stateDir:     stateDir,
			configPath:   configPath,
			configSHA256: configSHA,
			hostPort:     l.cfg.HostPort,
			generation:   generation,
			handle:       handle,
		}
		l.mu.Unlock()

		probeRes, probeErr = l.waitForHealthy(ctx, probeReq)
		if probeErr != nil {
			l.stopTrackedHandle(ref.Key())
			return GatewayStatus{}, probeErr
		}
	} else {
		l.mu.Lock()
		existing := l.workloads[ref.Key()]
		var existingHandle ProcessHandle
		if existing != nil {
			existingHandle = existing.handle
		}
		l.workloads[ref.Key()] = &trackedGateway{
			ref:          ref,
			sandboxName:  sandboxName,
			stateDir:     stateDir,
			configPath:   configPath,
			configSHA256: configSHA,
			hostPort:     l.cfg.HostPort,
			generation:   generation,
			handle:       existingHandle,
		}
		l.mu.Unlock()
	}

	endpoint := fmt.Sprintf("http://%s:%d", DefaultHostBindIP, l.cfg.HostPort)
	return GatewayStatus{
		Ref:                ref,
		State:              backend.WorkloadStateRunning,
		Ready:              true,
		Healthy:            true,
		SandboxVerified:    true,
		Endpoint:           endpoint,
		BindIP:             DefaultHostBindIP,
		Port:               l.cfg.HostPort,
		Protocol:           coreopenclaw.RequiredGatewayProtocol,
		AuthMode:           coreopenclaw.RequiredDeviceAuthMode,
		ConfigPath:         configPath,
		ConfigSHA256:       configSHA,
		KitSupervised:      l.cfg.SupervisingKit,
		ActiveSessions:     probeRes.ActiveSessions,
		ObservedGeneration: generation,
		CheckedAt:          l.cfg.Now().UTC(),
		Message:            RedactSecrets(firstNonEmpty(probeRes.Details, fmt.Sprintf("OpenClaw Gateway running on %s", endpoint))),
	}, nil
}

func (l *Launcher) waitForHealthy(ctx context.Context, req HealthProbeRequest) (HealthProbeResult, error) {
	deadline := time.Now().Add(l.cfg.StartupTimeout)
	var lastErr error
	for {
		res, err := l.prober.Probe(ctx, req)
		if err == nil && res.Healthy {
			return res, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("gateway health probe returned unhealthy: %s", RedactSecrets(res.Details))
		}
		if time.Now().After(deadline) {
			break
		}
		timer := time.NewTimer(l.cfg.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return HealthProbeResult{}, ctx.Err()
		case <-timer.C:
		}
	}
	return HealthProbeResult{}, backend.NewError(
		intent.TargetLocal,
		backend.ComponentRuntime,
		backend.ErrorCodeTransient,
		fmt.Sprintf("OpenClaw Gateway did not become healthy within %s: %s", l.cfg.StartupTimeout, RedactSecrets(lastErr.Error())),
		"inspect sandbox gateway logs and verify openclaw.json configuration",
		sanitizeError(lastErr),
	)
}

func (l *Launcher) stopTrackedHandle(key string) {
	l.mu.Lock()
	tr := l.workloads[key]
	var h ProcessHandle
	if tr != nil && tr.handle != nil {
		h = tr.handle
		tr.handle = nil
	}
	l.mu.Unlock()
	if h != nil {
		_ = h.Stop()
	}
}

func (l *Launcher) validateDesired(desired *intent.OpenClawIntent) error {
	if desired == nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetLocal {
		return backend.NewError(
			desired.Runtime.Target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("local openclaw launcher only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes backend",
			backend.ErrCapabilityUnsupported,
		)
	}
	return nil
}

func (l *Launcher) validateStaticConfig() error {
	if l.cfg.BindIP != DefaultHostBindIP {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("host bind IP %q is forbidden; must bind strictly to %q", l.cfg.BindIP, DefaultHostBindIP),
			"set BindIP to 127.0.0.1",
			backend.ErrPolicyViolation,
		)
	}
	if l.cfg.HostPort < 1 || l.cfg.HostPort > 65535 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid host port %d: must be 1..65535", l.cfg.HostPort),
			"configure a valid TCP host port",
			intent.ErrValidation,
		)
	}
	return nil
}

func (l *Launcher) resolveStateDir(ref backend.WorkloadRef, sandboxName string) (string, error) {
	var stateDir string
	var err error
	switch {
	case l.cfg.StateDirFunc != nil:
		stateDir, err = l.cfg.StateDirFunc(ref)
		if err != nil {
			return "", err
		}
	case strings.TrimSpace(l.cfg.StateDir) != "":
		stateDir = l.cfg.StateDir
	default:
		base := l.resolveBaseDir()
		stateDir = filepath.Join(base, sandboxName, "openclaw-state")
	}
	if err := dockerruntime.ValidateHostDir("stateDir", stateDir); err != nil {
		return "", err
	}
	return filepath.Clean(stateDir), nil
}

func (l *Launcher) resolveKitDir(sandboxName string) string {
	if strings.TrimSpace(l.cfg.KitDir) != "" {
		return filepath.Clean(l.cfg.KitDir)
	}
	return filepath.Join(l.resolveBaseDir(), sandboxName, DefaultSupervisingKitDirName)
}

func (l *Launcher) resolveBaseDir() string {
	base := strings.TrimSpace(l.cfg.BaseDir)
	if base != "" {
		return base
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".kubeclaw", "sandboxes")
	}
	return filepath.Join(os.TempDir(), "kubeclaw", "sandboxes")
}

func (l *Launcher) runSBX(ctx context.Context, args ...string) (dockerruntime.CommandResult, error) {
	bin, err := validateSBXBinary(l.cfg.SBXBinary)
	if err != nil {
		return dockerruntime.CommandResult{}, err
	}
	return l.runner.Run(ctx, dockerruntime.CommandSpec{
		Bin:  bin,
		Args: args,
	})
}

type sandboxInspectInfo struct {
	Name  string
	State string
	Ports []sandboxPortInfo
}

type sandboxPortInfo struct {
	HostIP        string `json:"hostIP"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
}

func (s sandboxInspectInfo) hasLoopbackPort(hostPort int) bool {
	for _, p := range s.Ports {
		if p.HostIP == DefaultHostBindIP && p.HostPort == hostPort && p.ContainerPort == DefaultGatewayPort {
			return true
		}
	}
	return false
}

func (s sandboxInspectInfo) validateLoopbackOnly(expectedHostPort int) error {
	for _, p := range s.Ports {
		if p.ContainerPort == DefaultGatewayPort || (expectedHostPort > 0 && p.HostPort == expectedHostPort) {
			if p.HostIP != DefaultHostBindIP {
				return backend.NewError(
					intent.TargetLocal,
					backend.ComponentRuntime,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("OpenClaw Gateway port published on forbidden host IP %q (must be %q)", p.HostIP, DefaultHostBindIP),
					"re-publish gateway port strictly on 127.0.0.1",
					backend.ErrPolicyViolation,
				)
			}
		}
	}
	return nil
}

func (l *Launcher) inspectSandbox(ctx context.Context, sandboxName string) (sandboxInspectInfo, error) {
	res, err := l.runSBX(ctx, "inspect", "--no-input", "--format", "json", sandboxName)
	if err != nil {
		return sandboxInspectInfo{}, classifySBXError("inspect sandbox", res, err)
	}
	info, parseErr := parseInspectJSON(res.Stdout)
	if parseErr != nil {
		return sandboxInspectInfo{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to parse sbx inspect output: %s", RedactSecrets(parseErr.Error())),
			"verify sbx CLI version compatibility (>= v0.54.0)",
			sanitizeError(parseErr),
		)
	}
	return info, nil
}

func parseInspectJSON(raw []byte) (sandboxInspectInfo, error) {
	idx := strings.IndexByte(string(raw), '{')
	if idx < 0 {
		return sandboxInspectInfo{}, errors.New("missing JSON object in sbx inspect output")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw[idx:], &doc); err != nil {
		return sandboxInspectInfo{}, err
	}
	if nested, ok := doc["sandbox"].(map[string]any); ok {
		for k, v := range nested {
			if _, exists := doc[k]; !exists {
				doc[k] = v
			}
		}
	}
	info := sandboxInspectInfo{
		Name:  stringField(doc, "name"),
		State: firstNonEmpty(stringField(doc, "state"), stringField(doc, "status")),
	}
	var portErr error
	info.Ports, portErr = parsePorts(doc["ports"])
	if portErr != nil {
		return sandboxInspectInfo{}, portErr
	}
	if len(info.Ports) == 0 {
		info.Ports, portErr = parsePorts(doc["publishedPorts"])
		if portErr != nil {
			return sandboxInspectInfo{}, portErr
		}
	}
	if len(info.Ports) == 0 {
		info.Ports, portErr = parsePorts(doc["published_ports"])
		if portErr != nil {
			return sandboxInspectInfo{}, portErr
		}
	}
	return info, nil
}

func parsePorts(raw any) ([]sandboxPortInfo, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("ports field in sbx inspect output must be an array")
	}
	var out []sandboxPortInfo
	for _, item := range items {
		switch val := item.(type) {
		case map[string]any:
			hostIP := firstNonEmpty(stringField(val, "hostIP"), stringField(val, "host_ip"), stringField(val, "hostIp"))
			if hostIP == "" {
				// Fail closed on omitted host IP (implicit wildcard bind).
				hostIP = "0.0.0.0"
			}
			out = append(out, sandboxPortInfo{
				HostIP:        hostIP,
				HostPort:      firstNonZeroInt(intField(val, "hostPort"), intField(val, "host_port")),
				ContainerPort: firstNonZeroInt(intField(val, "sandboxPort"), intField(val, "sandbox_port"), intField(val, "containerPort"), intField(val, "container_port")),
				Protocol:      stringField(val, "protocol"),
			})
		case string:
			p, ok := parsePortString(val)
			if !ok {
				return nil, fmt.Errorf("unparseable published port spec %q in sbx inspect output", val)
			}
			out = append(out, p)
		default:
			return nil, fmt.Errorf("unexpected port entry type %T in sbx inspect output", item)
		}
	}
	return out, nil
}

func parsePortString(s string) (sandboxPortInfo, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return sandboxPortInfo{}, false
	}
	proto := ""
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		proto = strings.TrimSpace(s[slash+1:])
		s = strings.TrimSpace(s[:slash])
	}

	// Support arrow form: "[::]:18789 -> 18789", "127.0.0.1:18789 -> 18789", "18789 -> 18789".
	var hostSpec, containerSpec string
	if arrow := strings.Index(s, "->"); arrow >= 0 {
		hostSpec = strings.TrimSpace(s[:arrow])
		containerSpec = strings.TrimSpace(s[arrow+2:])
	} else {
		// Colon form: "[::]:18789:18789", "127.0.0.1:18789:18789", "18789:18789".
		lastColon := strings.LastIndexByte(s, ':')
		if lastColon < 0 {
			return sandboxPortInfo{}, false
		}
		hostSpec = strings.TrimSpace(s[:lastColon])
		containerSpec = strings.TrimSpace(s[lastColon+1:])
	}

	cp, err := strconv.Atoi(containerSpec)
	if err != nil || cp < 1 || cp > 65535 {
		return sandboxPortInfo{}, false
	}

	hostIP, hp, ok := parseHostPortSpec(hostSpec)
	if !ok {
		return sandboxPortInfo{}, false
	}
	return sandboxPortInfo{HostIP: hostIP, HostPort: hp, ContainerPort: cp, Protocol: proto}, true
}

func parseHostPortSpec(hostSpec string) (hostIP string, hostPort int, ok bool) {
	// Bracketed IPv6: "[::]:18789" or "[::1]:18789".
	if strings.HasPrefix(hostSpec, "[") {
		end := strings.IndexByte(hostSpec, ']')
		if end < 0 || end+2 > len(hostSpec) || hostSpec[end+1] != ':' {
			return "", 0, false
		}
		ip := hostSpec[1:end]
		hp, err := strconv.Atoi(hostSpec[end+2:])
		if err != nil || hp < 1 || hp > 65535 {
			return "", 0, false
		}
		return ip, hp, true
	}

	if colon := strings.LastIndexByte(hostSpec, ':'); colon >= 0 {
		ip := strings.TrimSpace(hostSpec[:colon])
		if ip == "" {
			ip = "0.0.0.0"
		}
		hp, err := strconv.Atoi(strings.TrimSpace(hostSpec[colon+1:]))
		if err != nil || hp < 1 || hp > 65535 {
			return "", 0, false
		}
		return ip, hp, true
	}

	// Implicit host IP ("18789 -> 18789/tcp"): fail closed by classifying as 0.0.0.0.
	hp, err := strconv.Atoi(hostSpec)
	if err != nil || hp < 1 || hp > 65535 {
		return "", 0, false
	}
	return "0.0.0.0", hp, true
}

func mapSandboxState(raw string) backend.WorkloadState {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(lower, "running"):
		return backend.WorkloadStateRunning
	case strings.HasPrefix(lower, "stopped"), strings.HasPrefix(lower, "exited"):
		return backend.WorkloadStateSuspended
	case strings.HasPrefix(lower, "creating"), strings.HasPrefix(lower, "starting"), strings.HasPrefix(lower, "pending"):
		return backend.WorkloadStatePending
	case strings.HasPrefix(lower, "error"), strings.HasPrefix(lower, "failed"):
		return backend.WorkloadStateFailed
	default:
		return backend.WorkloadStatePending
	}
}

func classifySBXError(op string, res dockerruntime.CommandResult, runErr error) *backend.BackendError {
	if errors.Is(runErr, exec.ErrNotFound) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: sbx CLI binary unavailable", op),
			"install Docker Sandboxes CLI (sbx >= v0.54.0)",
			backend.ErrBackendUnavailable,
		)
	}
	var existing *backend.BackendError
	if errors.As(runErr, &existing) {
		return existing
	}
	combined := RedactSecrets(joinOutput(res.Stdout, res.Stderr))
	lower := strings.ToLower(combined)
	if strings.Contains(lower, "not found") || strings.Contains(lower, "no such sandbox") || strings.Contains(lower, "does not exist") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: sandbox not found (%s)", op, combined),
			"create the sandbox before launching OpenClaw Gateway",
			backend.ErrNotFound,
		)
	}
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentRuntime,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed (exit=%d): %s", op, res.ExitCode, firstNonEmpty(combined, RedactSecrets(runErr.Error()))),
		"inspect sbx daemon logs and sandbox state",
		sanitizeError(runErr),
	)
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func intField(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}

func firstNonZeroInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

type execProcessStarter struct{}

type execProcessHandle struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
}

func (s *execProcessStarter) Start(ctx context.Context, spec dockerruntime.CommandSpec) (ProcessHandle, error) {
	if err := validateStarterSpec(spec); err != nil {
		return nil, err
	}
	procCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(procCtx, spec.Bin, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	return &execProcessHandle{cmd: cmd, cancel: cancel, done: done}, nil
}

func (h *execProcessHandle) Wait() error {
	return <-h.done
}

func (h *execProcessHandle) Stop() error {
	h.cancel()
	select {
	case err := <-h.done:
		return err
	case <-time.After(2 * time.Second):
		if h.cmd.Process != nil {
			_ = h.cmd.Process.Kill()
		}
		return <-h.done
	}
}

type runnerProcessStarter struct {
	runner dockerruntime.CommandRunner
	wg     *sync.WaitGroup
}

type runnerProcessHandle struct {
	cancel context.CancelFunc
	done   chan error
}

func (s *runnerProcessStarter) Start(ctx context.Context, spec dockerruntime.CommandSpec) (ProcessHandle, error) {
	if err := validateStarterSpec(spec); err != nil {
		return nil, err
	}
	procCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan error, 1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_, err := s.runner.Run(procCtx, spec)
		done <- err
	}()
	return &runnerProcessHandle{cancel: cancel, done: done}, nil
}

func (h *runnerProcessHandle) Wait() error {
	return <-h.done
}

func (h *runnerProcessHandle) Stop() error {
	h.cancel()
	return <-h.done
}

func validateStarterSpec(spec dockerruntime.CommandSpec) error {
	bin := strings.TrimSpace(spec.Bin)
	if bin == "" || strings.ContainsAny(bin, "\x00\n\r") {
		return errors.New("command binary must not be empty or contain control characters")
	}
	base := strings.ToLower(filepath.Base(bin))
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh":
		return fmt.Errorf("shell execution (%q) is forbidden (C-01)", base)
	}
	for _, a := range spec.Args {
		if strings.ContainsRune(a, '\x00') {
			return errors.New("command argument contains NUL byte")
		}
	}
	return nil
}
