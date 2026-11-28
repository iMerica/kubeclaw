package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Config configures the local Docker Sandboxes (sbx v0.54.0) RuntimeBackend.
type Config struct {
	// SBXBinary is the sbx CLI binary name or path (defaults to "sbx").
	SBXBinary string

	// OpenClawImage is the immutable digest-pinned OpenClaw container image.
	OpenClawImage string

	// KitRef is the immutable digest-pinned sbx v3 kit reference (defaults to DefaultSBXShellKit).
	KitRef string

	// CustomKitPath optionally points to a local KubeClaw-authored v3 kit directory or .zip.
	CustomKitPath string

	// CustomKitManifest optionally validates an explicit v3 KitManifest when CustomKitPath is used.
	CustomKitManifest *KitManifest

	// BaseDir is the host base directory used when WorkspaceDir/StateDir are not explicitly provided.
	BaseDir string

	// WorkspaceDir optionally pins a host workspace directory for mounts.
	WorkspaceDir string

	// StateDir optionally pins a host OpenClaw persistent state directory for /home/node/.openclaw.
	StateDir string

	// WorkspaceDirFunc optionally resolves the workspace host directory per workload.
	WorkspaceDirFunc func(ref backend.WorkloadRef) (string, error)

	// StateDirFunc optionally resolves the OpenClaw persistent state directory per workload.
	StateDirFunc func(ref backend.WorkloadRef) (string, error)

	// BindIP restricts published host ports; must remain "127.0.0.1".
	BindIP string

	// HostPort sets the host port mapped to OpenClaw Gateway port 18789 (defaults to 18789).
	HostPort int

	// SupportsIdleSuspend reports whether the active kit supervises OpenClaw Gateway
	// across sbx stop/start restarts (defaults to false, matching ADR-005 & conformance).
	SupportsIdleSuspend bool

	// Runner executes external binaries strictly via argv slices (zero sh -c).
	Runner CommandRunner

	// Prober inspects host OS and virtualization capabilities.
	Prober HostProber

	// EnsureDir creates host workspace/state directories prior to sbx create.
	EnsureDir func(path string) error
}

// Backend implements backend.RuntimeBackend for Docker Sandboxes (sbx v0.54.0).
type Backend struct {
	cfg    Config
	runner CommandRunner
	prober HostProber

	mu        sync.RWMutex
	preflight preflightState
	workloads map[string]trackedWorkload
}

type trackedWorkload struct {
	ref          backend.WorkloadRef
	sandboxName  string
	generation   int64
	browserReady bool
	wsDir        string
	stateDir     string
	hostPort     int
}

var _ backend.RuntimeBackend = (*Backend)(nil)

// New constructs a Docker Sandbox RuntimeBackend with secure defaults.
func New(cfg Config) *Backend {
	if strings.TrimSpace(cfg.SBXBinary) == "" {
		cfg.SBXBinary = DefaultSBXBinary
	}
	if strings.TrimSpace(cfg.OpenClawImage) == "" {
		cfg.OpenClawImage = DefaultOpenClawImage
	}
	if strings.TrimSpace(cfg.KitRef) == "" {
		cfg.KitRef = DefaultSBXShellKit
	}
	if strings.TrimSpace(cfg.BindIP) == "" {
		cfg.BindIP = DefaultHostBindIP
	}
	if cfg.HostPort == 0 {
		cfg.HostPort = DefaultGatewayPort
	}
	if cfg.Runner == nil {
		cfg.Runner = &ExecCommandRunner{}
	}
	if cfg.Prober == nil {
		cfg.Prober = DefaultHostProber{Runner: cfg.Runner}
	}
	if cfg.EnsureDir == nil {
		cfg.EnsureDir = func(p string) error {
			return os.MkdirAll(p, 0o700)
		}
	}
	return &Backend{
		cfg:       cfg,
		runner:    cfg.Runner,
		prober:    cfg.Prober,
		workloads: make(map[string]trackedWorkload),
	}
}

// NewWithDefaults constructs a Docker Sandbox RuntimeBackend using default configuration.
func NewWithDefaults() *Backend {
	return New(Config{})
}

// RuntimeCapabilities returns the backend.Capabilities matrix reflecting the most
// recent Preflight result. VerifiedSandboxRuntime and Network.DefaultDeny are never
// hardcoded true when preflight has not run or failed.
func (b *Backend) RuntimeCapabilities() backend.Capabilities {
	b.mu.RLock()
	pf := b.preflight
	b.mu.RUnlock()

	caps := backend.PortableBaselineCapabilities(intent.TargetLocal)
	caps.Isolation.VerifiedSandboxRuntime = pf.checked && pf.ready
	caps.Network.DefaultDeny = pf.checked && pf.defaultDenyVerified
	// B9: the forward-bypass network backend cannot verify inner-host enforcement.
	caps.Network.InnerHostVerification = false
	caps.Storage.DurabilityTier = v1alpha1.DurabilityTierExternalStorage
	caps.Storage.SupportsSnapshots = false
	caps.Storage.ZeroSecretsInSnapshots = true
	caps.Scale.SupportsIdleSuspend = b.cfg.SupportsIdleSuspend
	// C-03 invariant: never permit memory snapshots alongside environment secrets.
	caps.Credentials.SupportsMemorySnapshotWithEnv = false
	return caps
}

// Capabilities probes live preflight state and returns a backend.Capabilities matrix
// reflecting actual host and sbx readiness.
func (b *Backend) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	_, _ = b.Preflight(ctx)
	return b.RuntimeCapabilities(), nil
}

// Ensure creates or reconciles an isolated Docker Sandbox microVM for desired.
func (b *Backend) Ensure(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.RuntimeStatus, error) {
	if desired == nil {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetLocal {
		return backend.RuntimeStatus{}, backend.NewError(
			desired.Runtime.Target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("docker sandbox runtime only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes backend",
			backend.ErrCapabilityUnsupported,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}

	if err := b.validateStaticConfig(); err != nil {
		return backend.RuntimeStatus{}, err
	}

	// Fail closed on any missing preflight prerequisite; never fall back to unsandboxed runc.
	if _, err := b.Preflight(ctx); err != nil {
		return backend.RuntimeStatus{}, err
	}

	wsDir, stateDir, err := b.resolveMountDirs(ref, sandboxName)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}

	endpoint := fmt.Sprintf("http://%s:%d", DefaultHostBindIP, b.cfg.HostPort)

	if opts.DryRun {
		return backend.RuntimeStatus{
			Ref:                ref,
			State:              backend.WorkloadStateRunning,
			Ready:              true,
			SandboxVerified:    true,
			Endpoint:           endpoint,
			BrowserReady:       desired.Tools.Browser,
			ObservedGeneration: desired.Generation,
			Message:            "dry-run: verified Docker Sandbox runtime plan",
		}, nil
	}

	if err := b.cfg.EnsureDir(wsDir); err != nil {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to prepare workspace directory %q: %v", wsDir, err),
			"verify host directory permissions",
			err,
		)
	}
	if err := b.cfg.EnsureDir(stateDir); err != nil {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to prepare OpenClaw state directory %q: %v", stateDir, err),
			"verify host directory permissions",
			err,
		)
	}

	existing, inspectErr := b.inspectSandbox(ctx, sandboxName)
	if inspectErr != nil {
		if !isNotFoundError(inspectErr) {
			return backend.RuntimeStatus{}, inspectErr
		}

		// Create fresh sandbox: ALWAYS --no-input, NEVER --clone, loopback port bind,
		// digest-pinned image & kit, explicit <WS_DIR> and <STATE_DIR>:/home/node/.openclaw.
		kitArg := b.activeKitArg()
		portSpec := fmt.Sprintf("%s:%d:%d/tcp4", DefaultHostBindIP, b.cfg.HostPort, DefaultGatewayPort)
		stateMount := stateDir + ":" + OpenClawStateContainerPath

		createArgs := []string{
			"create",
			"--no-input",
			"--name", sandboxName,
			"-t", b.cfg.OpenClawImage,
			"-p", portSpec,
			kitArg,
			wsDir,
			stateMount,
		}
		createRes, createErr := b.runner.Run(ctx, CommandSpec{
			Bin:  b.cfg.SBXBinary,
			Args: createArgs,
		})
		if createErr != nil {
			return backend.RuntimeStatus{}, classifySBXCommandError("create sandbox", createRes, createErr)
		}
	} else {
		// Reconcile existing sandbox: start if stopped, re-inspect, then ensure the
		// 127.0.0.1 port is published. Restart after Stop is idempotent (B7).
		if err := rejectNonLoopbackGatewayPorts(existing); err != nil {
			return backend.RuntimeStatus{}, err
		}
		if mapSBXState(existing.State) != backend.WorkloadStateRunning {
			startRes, startErr := b.runner.Run(ctx, CommandSpec{
				Bin:  b.cfg.SBXBinary,
				Args: []string{"exec", "--no-input", sandboxName, "true"},
			})
			if startErr != nil {
				return backend.RuntimeStatus{}, classifySBXCommandError("start existing sandbox", startRes, startErr)
			}
			refreshed, rerr := b.inspectSandbox(ctx, sandboxName)
			if rerr != nil {
				// Fail closed: the post-start port re-check must run.
				return backend.RuntimeStatus{}, rerr
			}
			existing = refreshed
			if err := rejectNonLoopbackGatewayPorts(existing); err != nil {
				return backend.RuntimeStatus{}, err
			}
		}
		if !existing.hasPort(DefaultHostBindIP, b.cfg.HostPort, DefaultGatewayPort) {
			pubSpec := fmt.Sprintf("%s:%d:%d/tcp4", DefaultHostBindIP, b.cfg.HostPort, DefaultGatewayPort)
			pubRes, pubErr := b.runner.Run(ctx, CommandSpec{
				Bin:  b.cfg.SBXBinary,
				Args: []string{"port", "publish", "--no-input", sandboxName, pubSpec},
			})
			if pubErr != nil {
				if !isLoopbackAlreadyPublished(combineOutput(pubRes), b.cfg.HostPort, DefaultGatewayPort) {
					return backend.RuntimeStatus{}, classifySBXCommandError("publish sandbox port", pubRes, pubErr)
				}
				// 409 names the exact loopback binding; confirm via inspect when it reports ports.
				refreshed, rerr := b.inspectSandbox(ctx, sandboxName)
				if rerr != nil {
					return backend.RuntimeStatus{}, rerr
				}
				if err := rejectNonLoopbackGatewayPorts(refreshed); err != nil {
					return backend.RuntimeStatus{}, err
				}
			}
		}
	}

	b.mu.Lock()
	b.workloads[ref.Key()] = trackedWorkload{
		ref:          ref,
		sandboxName:  sandboxName,
		generation:   desired.Generation,
		browserReady: desired.Tools.Browser,
		wsDir:        wsDir,
		stateDir:     stateDir,
		hostPort:     b.cfg.HostPort,
	}
	b.mu.Unlock()

	return backend.RuntimeStatus{
		Ref:                ref,
		State:              backend.WorkloadStateRunning,
		Ready:              true,
		SandboxVerified:    true,
		Endpoint:           endpoint,
		BrowserReady:       desired.Tools.Browser,
		ObservedGeneration: desired.Generation,
		Message:            fmt.Sprintf("Docker Sandbox %q running with isolated microVM and persistent state mount", sandboxName),
	}, nil
}

// Delete removes the managed Docker Sandbox cleanly and idempotently using --force.
// Missing sandboxes (ErrNotFound) succeed idempotently. Host workspace and state
// directories are preserved here and governed by StorageBackend retention policies.
func (b *Backend) Delete(ctx context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return err
	}

	res, runErr := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"rm", "--no-input", "--force", sandboxName},
	})
	if runErr != nil {
		classified := classifySBXCommandError("delete sandbox", res, runErr)
		if !isNotFoundError(classified) {
			return classified
		}
	}

	b.mu.Lock()
	delete(b.workloads, ref.Key())
	b.mu.Unlock()
	return nil
}

// Suspend pauses an active sandbox if SupportsIdleSuspend is enabled; otherwise it
// fails closed with ErrCapabilityUnsupported (wrapping intent.ErrCapability) to match
// conformance.RunPortableSuite and ADR-005.
func (b *Backend) Suspend(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	if !b.cfg.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"idle suspend is unsupported on local Docker Sandboxes without a supervising OpenClaw v3 kit",
			"set scale.idleSuspend=false or configure a supervising v3 kit",
			backend.ErrCapabilityUnsupported,
		)
	}
	return b.stopSandbox(ctx, ref, sandboxName)
}

// Resume reactivates a suspended sandbox if SupportsIdleSuspend is enabled; otherwise it
// fails closed with ErrCapabilityUnsupported (wrapping intent.ErrCapability).
func (b *Backend) Resume(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	if !b.cfg.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"resume is unsupported on local Docker Sandboxes without a supervising OpenClaw v3 kit",
			"set scale.idleSuspend=false or configure a supervising v3 kit",
			backend.ErrCapabilityUnsupported,
		)
	}
	return b.startSandbox(ctx, ref, sandboxName)
}

// Stop stops the Docker Sandbox microVM in place via sbx stop without deleting it.
func (b *Backend) Stop(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	return b.stopSandbox(ctx, ref, sandboxName)
}

// Start starts a stopped Docker Sandbox microVM in place.
func (b *Backend) Start(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	return b.startSandbox(ctx, ref, sandboxName)
}

func (b *Backend) stopSandbox(ctx context.Context, ref backend.WorkloadRef, sandboxName string) (backend.RuntimeStatus, error) {
	res, runErr := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"stop", "--no-input", sandboxName},
	})
	if runErr != nil {
		classified := classifySBXCommandError("stop sandbox", res, runErr)
		if isNotFoundError(classified) {
			return backend.RuntimeStatus{Ref: ref, State: backend.WorkloadStateNotFound}, classified
		}
		return backend.RuntimeStatus{}, classified
	}

	b.mu.RLock()
	tr := b.workloads[ref.Key()]
	b.mu.RUnlock()

	gen := tr.generation
	if gen == 0 {
		gen = ref.Generation
	}
	return backend.RuntimeStatus{
		Ref:                ref,
		State:              backend.WorkloadStateSuspended,
		Ready:              false,
		SandboxVerified:    b.isPreflightReady(),
		ObservedGeneration: gen,
		BrowserReady:       tr.browserReady,
		Message:            fmt.Sprintf("Docker Sandbox %q stopped", sandboxName),
	}, nil
}

func (b *Backend) startSandbox(ctx context.Context, ref backend.WorkloadRef, sandboxName string) (backend.RuntimeStatus, error) {
	// Verify the sandbox exists before attempting to start it.
	if _, err := b.inspectSandbox(ctx, sandboxName); err != nil {
		if isNotFoundError(err) {
			return backend.RuntimeStatus{Ref: ref, State: backend.WorkloadStateNotFound}, err
		}
		return backend.RuntimeStatus{}, err
	}

	res, runErr := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"exec", "--no-input", sandboxName, "true"},
	})
	if runErr != nil {
		return backend.RuntimeStatus{}, classifySBXCommandError("start sandbox", res, runErr)
	}

	b.mu.RLock()
	tr := b.workloads[ref.Key()]
	b.mu.RUnlock()

	port := tr.hostPort
	if port == 0 {
		port = b.cfg.HostPort
	}
	gen := tr.generation
	if gen == 0 {
		gen = ref.Generation
	}
	return backend.RuntimeStatus{
		Ref:                ref,
		State:              backend.WorkloadStateRunning,
		Ready:              true,
		SandboxVerified:    b.isPreflightReady(),
		Endpoint:           fmt.Sprintf("http://%s:%d", DefaultHostBindIP, port),
		BrowserReady:       tr.browserReady,
		ObservedGeneration: gen,
		Message:            fmt.Sprintf("Docker Sandbox %q running", sandboxName),
	}, nil
}

// Status inspects live Docker Sandbox state and returns WorkloadStateNotFound + ErrNotFound
// when the sandbox has been deleted or never created.
func (b *Backend) Status(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	sandboxName, err := SandboxNameForRef(ref)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}

	info, inspectErr := b.inspectSandbox(ctx, sandboxName)
	if inspectErr != nil {
		if isNotFoundError(inspectErr) {
			b.mu.Lock()
			delete(b.workloads, ref.Key())
			b.mu.Unlock()
			return backend.RuntimeStatus{
				Ref:   ref,
				State: backend.WorkloadStateNotFound,
				Ready: false,
			}, inspectErr
		}
		return backend.RuntimeStatus{}, inspectErr
	}

	b.mu.RLock()
	tr := b.workloads[ref.Key()]
	b.mu.RUnlock()

	gen := tr.generation
	if gen == 0 {
		gen = ref.Generation
	}
	port := info.loopbackPort()
	if port == 0 {
		if tr.hostPort != 0 {
			port = tr.hostPort
		} else {
			port = b.cfg.HostPort
		}
	}

	state := mapSBXState(info.State)
	ready := state == backend.WorkloadStateRunning
	var endpoint string
	if ready && port > 0 {
		endpoint = fmt.Sprintf("http://%s:%d", DefaultHostBindIP, port)
	}

	return backend.RuntimeStatus{
		Ref:                ref,
		State:              state,
		Ready:              ready,
		SandboxVerified:    b.isPreflightReady(),
		Endpoint:           endpoint,
		BrowserReady:       tr.browserReady,
		ObservedGeneration: gen,
		Message:            fmt.Sprintf("Docker Sandbox %q state=%s", sandboxName, info.State),
	}, nil
}

func (b *Backend) validateStaticConfig() error {
	if b.cfg.BindIP != DefaultHostBindIP {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("host bind IP %q is forbidden; must bind strictly to %q", b.cfg.BindIP, DefaultHostBindIP),
			"set BindIP to 127.0.0.1",
			intent.ErrValidation,
		)
	}
	if b.cfg.HostPort < 1 || b.cfg.HostPort > 65535 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid host port %d: must be 1..65535", b.cfg.HostPort),
			"configure a valid TCP host port",
			intent.ErrValidation,
		)
	}
	if err := ValidateDigestPinnedRef("openclawImage", b.cfg.OpenClawImage); err != nil {
		return err
	}
	if strings.TrimSpace(b.cfg.CustomKitPath) != "" {
		if _, err := ValidateCustomKitPath(b.cfg.CustomKitPath); err != nil {
			return err
		}
		if b.cfg.CustomKitManifest != nil {
			if err := b.cfg.CustomKitManifest.Validate(); err != nil {
				return err
			}
		}
	} else {
		if err := ValidateDigestPinnedRef("kitRef", b.cfg.KitRef); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) activeKitArg() string {
	if strings.TrimSpace(b.cfg.CustomKitPath) != "" {
		if cleaned, err := ValidateCustomKitPath(b.cfg.CustomKitPath); err == nil {
			return cleaned
		}
		return strings.TrimSpace(b.cfg.CustomKitPath)
	}
	return b.cfg.KitRef
}

func (b *Backend) resolveMountDirs(ref backend.WorkloadRef, sandboxName string) (wsDir, stateDir string, err error) {
	base := strings.TrimSpace(b.cfg.BaseDir)
	if base == "" {
		if home, herr := os.UserHomeDir(); herr == nil && home != "" {
			base = filepath.Join(home, ".kubeclaw", "sandboxes")
		} else {
			base = filepath.Join(os.TempDir(), "kubeclaw", "sandboxes")
		}
	}

	switch {
	case b.cfg.WorkspaceDirFunc != nil:
		wsDir, err = b.cfg.WorkspaceDirFunc(ref)
		if err != nil {
			return "", "", err
		}
	case strings.TrimSpace(b.cfg.WorkspaceDir) != "":
		wsDir = b.cfg.WorkspaceDir
	default:
		wsDir = filepath.Join(base, sandboxName, "workspace")
	}

	switch {
	case b.cfg.StateDirFunc != nil:
		stateDir, err = b.cfg.StateDirFunc(ref)
		if err != nil {
			return "", "", err
		}
	case strings.TrimSpace(b.cfg.StateDir) != "":
		stateDir = b.cfg.StateDir
	default:
		stateDir = filepath.Join(base, sandboxName, "openclaw-state")
	}

	if err := ValidateHostDir("workspaceDir", wsDir); err != nil {
		return "", "", err
	}
	if err := ValidateHostDir("stateDir", stateDir); err != nil {
		return "", "", err
	}
	cleanWS := filepath.Clean(wsDir)
	cleanState := filepath.Clean(stateDir)
	if cleanWS == cleanState {
		return "", "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"workspaceDir and stateDir must be distinct directories",
			"separate user workspace from /home/node/.openclaw state directory",
			intent.ErrValidation,
		)
	}
	return cleanWS, cleanState, nil
}

func (b *Backend) isPreflightReady() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.preflight.checked && b.preflight.ready
}

type sandboxInspectInfo struct {
	Name  string
	State string
	Ports []sandboxPortInfo
}

type sandboxPortInfo struct {
	HostIP        string
	HostPort      int
	ContainerPort int
	Protocol      string
}

func (s sandboxInspectInfo) hasPort(hostIP string, hostPort, containerPort int) bool {
	for _, p := range s.Ports {
		if p.HostIP == hostIP && p.HostPort == hostPort && p.ContainerPort == containerPort {
			return true
		}
	}
	return false
}

// alreadyPublishedRe matches the sbx v0.54 409 body, e.g.
// "409 Conflict: port 127.0.0.1:18789/tcp4 is already published to sandbox port 18789".
var alreadyPublishedRe = regexp.MustCompile(`(?i)port\s+([0-9a-f.:\[\]]+):(\d+)/tcp4?\s+is already published to sandbox port\s+(\d+)`)

// isLoopbackAlreadyPublished reports true only when the conflict names exactly the
// 127.0.0.1 host binding and ports Ensure requested. Any other host IP fails closed.
func isLoopbackAlreadyPublished(out string, hostPort, sandboxPort int) bool {
	if !strings.Contains(out, "409") && !strings.Contains(strings.ToLower(out), "conflict") {
		return false
	}
	matches := alreadyPublishedRe.FindAllStringSubmatch(out, -1)
	if len(matches) != 1 {
		return false
	}
	m := matches[0]
	hp, err1 := strconv.Atoi(m[2])
	sp, err2 := strconv.Atoi(m[3])
	return err1 == nil && err2 == nil && m[1] == DefaultHostBindIP && hp == hostPort && sp == sandboxPort
}

// rejectNonLoopbackGatewayPorts fails closed if the gateway port is published on any
// explicit host IP other than 127.0.0.1 (an unparsed empty IP is not trusted as
// loopback by hasPort, so Ensure still publishes the explicit 127.0.0.1 binding).
func rejectNonLoopbackGatewayPorts(info sandboxInspectInfo) error {
	for _, p := range info.Ports {
		if p.ContainerPort == DefaultGatewayPort && p.HostIP != "" && p.HostIP != DefaultHostBindIP {
			return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("sandbox %q publishes gateway port on non-loopback host IP %q", info.Name, p.HostIP),
				"unpublish the port ('sbx port unpublish') and re-run; only 127.0.0.1 bindings are allowed",
				backend.ErrPolicyViolation)
		}
	}
	return nil
}

func (s sandboxInspectInfo) loopbackPort() int {
	for _, p := range s.Ports {
		if p.HostIP == DefaultHostBindIP && p.ContainerPort == DefaultGatewayPort && p.HostPort > 0 {
			return p.HostPort
		}
	}
	return 0
}

func (b *Backend) inspectSandbox(ctx context.Context, sandboxName string) (sandboxInspectInfo, error) {
	res, err := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"inspect", "--no-input", "--format", "json", sandboxName},
	})
	if err != nil {
		return sandboxInspectInfo{}, classifySBXCommandError("inspect sandbox", res, err)
	}
	info, parseErr := parseInspectJSON(res.Stdout)
	if parseErr != nil {
		return sandboxInspectInfo{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to parse sbx inspect output: %v", parseErr),
			"verify sbx CLI version compatibility (>= v0.54.0)",
			parseErr,
		)
	}
	return info, nil
}

func parseInspectJSON(raw []byte) (sandboxInspectInfo, error) {
	jsonBytes := extractJSONObject(raw)
	if len(jsonBytes) == 0 {
		return sandboxInspectInfo{}, fmt.Errorf("missing JSON object in sbx inspect output")
	}

	var doc map[string]any
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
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
	info.Ports = parsePorts(doc["ports"])
	if len(info.Ports) == 0 {
		info.Ports = parsePorts(doc["publishedPorts"])
	}
	if len(info.Ports) == 0 {
		info.Ports = parsePorts(doc["published_ports"])
	}
	return info, nil
}

func parsePorts(raw any) []sandboxPortInfo {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []sandboxPortInfo
	for _, item := range items {
		switch val := item.(type) {
		case map[string]any:
			out = append(out, sandboxPortInfo{
				HostIP:        firstNonEmpty(stringField(val, "hostIP"), stringField(val, "host_ip"), stringField(val, "hostIp")),
				HostPort:      firstNonZeroInt(intField(val, "hostPort"), intField(val, "host_port")),
				ContainerPort: firstNonZeroInt(intField(val, "sandboxPort"), intField(val, "sandbox_port"), intField(val, "containerPort"), intField(val, "container_port")),
				Protocol:      stringField(val, "protocol"),
			})
		case string:
			// Parse strings like "127.0.0.1:18789 -> 18789/tcp4" or "127.0.0.1:18789:18789/tcp4".
			if p, ok := parsePortString(val); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func parsePortString(s string) (sandboxPortInfo, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return sandboxPortInfo{}, false
	}
	s = strings.ReplaceAll(s, "->", ":")
	s = strings.ReplaceAll(s, " ", "")
	proto := ""
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		proto = s[slash+1:]
		s = s[:slash]
	}
	parts := strings.Split(s, ":")
	if len(parts) == 3 {
		hp, err1 := strconv.Atoi(parts[1])
		cp, err2 := strconv.Atoi(parts[2])
		if err1 == nil && err2 == nil {
			return sandboxPortInfo{HostIP: parts[0], HostPort: hp, ContainerPort: cp, Protocol: proto}, true
		}
	}
	return sandboxPortInfo{}, false
}

func mapSBXState(raw string) backend.WorkloadState {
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

func classifySBXCommandError(op string, res CommandResult, runErr error) *backend.BackendError {
	if errors.Is(runErr, exec.ErrNotFound) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: sbx CLI binary unavailable: %v", op, runErr),
			"install Docker Sandboxes CLI (sbx >= v0.54.0); unsandboxed runc fallback is forbidden",
			backend.ErrBackendUnavailable,
		)
	}

	combined := combineOutput(res)
	lower := strings.ToLower(combined)

	if strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such sandbox") ||
		strings.Contains(lower, "does not exist") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: sandbox not found (%s)", op, combined),
			"reconcile the workload with Ensure before inspecting or operating on it",
			backend.ErrNotFound,
		)
	}

	if isLoginOrDaemonError(combined) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: %s", op, combined),
			"ensure sandboxd daemon is running ('sbx daemon start') and Docker login is active ('sbx login')",
			backend.ErrBackendUnavailable,
		)
	}

	msg := combined
	if msg == "" && runErr != nil {
		msg = runErr.Error()
	}
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentRuntime,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed (exit=%d): %s", op, res.ExitCode, msg),
		"inspect sbx logs or re-run 'kubeclaw doctor'",
		runErr,
	)
}

func isNotFoundError(err error) bool {
	return errors.Is(err, backend.ErrNotFound)
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func intField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(n)
		return i
	default:
		return 0
	}
}

func firstNonZeroInt(vals ...int) int {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
}
