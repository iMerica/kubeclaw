package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var toolSecretRedactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-(?:proj|svcacct)-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bkc-cdp-[0-9a-fA-F]{8,}\b`),
	regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]{12,}`),
	regexp.MustCompile(`(?i)(OPENCLAW_GATEWAY_TOKEN|api_?key|secret_?key|access_?token|auth_?token|password)\s*[:=]\s*("[^"]+"|'[^']+'|[^\s,;]+)`),
}

// RedactToolSecrets redacts any secret-like tokens (including kc-cdp-* session tokens)
// from diagnostic messages and wrapped command errors.
func RedactToolSecrets(raw string) string {
	if raw == "" {
		return ""
	}
	out := raw
	for _, pat := range toolSecretRedactPatterns {
		out = pat.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "kc-ph-") {
				return match
			}
			return "[REDACTED]"
		})
	}
	return out
}

func sanitizeToolError(err error) error {
	if err == nil {
		return nil
	}
	var be *backend.BackendError
	if errors.As(err, &be) {
		return err
	}
	msg := err.Error()
	redacted := RedactToolSecrets(msg)
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

// Config configures local tool wiring (shell, git, and the separate brokered browser sandbox).
type Config struct {
	// SBXBinary is the Docker Sandboxes CLI binary name or path (defaults to "sbx").
	SBXBinary string

	// DockerBinary is the Docker CLI binary invoked inside the microVM (defaults to "docker").
	DockerBinary string

	// BrowserImage is the immutable digest-pinned headless-shell Chromium image.
	BrowserImage string

	// BindIP restricts published endpoints; must remain "127.0.0.1".
	BindIP string

	// BrokerPort sets the authenticated CDP Broker port (defaults to 9443).
	BrokerPort int

	// RawCDPPort is Chromium's internal loopback CDP port (must remain 9222).
	RawCDPPort int

	// BaseDir is the host base directory used for default tools/workspace path resolution.
	BaseDir string

	// WorkspaceDir optionally pins the host workspace directory for git safe.directory wiring.
	WorkspaceDir string

	// WorkspaceDirFunc optionally resolves the workspace host directory per workload.
	WorkspaceDirFunc func(ref backend.WorkloadRef) (string, error)

	// SeccompHostPath optionally overrides the host file path where seccomp-chromium.json is written.
	// Defaults to a dedicated non-agent-writable sibling directory <BaseDir>/<sandbox>/tools/seccomp-chromium.json.
	SeccompHostPath string

	// SeccompContainerPath optionally overrides the path passed to `docker run --security-opt seccomp=...`
	// inside the microVM (defaults to SeccompHostPath).
	SeccompContainerPath string

	// DirectDocker invokes DockerBinary directly instead of `sbx exec --no-input <sandbox> docker`.
	// Default false (browser container runs inside the sbx microVM's private dockerd per ADR-012).
	DirectDocker bool

	// AllowedBrokerHosts sets explicit Host header values accepted by the CDP Broker.
	AllowedBrokerHosts []string

	// AllowedBrokerOrigins sets explicit Origin header values accepted by the CDP Broker.
	AllowedBrokerOrigins []string

	// Resolver resolves target hostnames in the CDP broker for DNS-rebinding SSRF protection.
	// Defaults to NetHostResolver{} when nil.
	Resolver HostResolver

	// StartBrokerServer optionally starts an in-process CDPBroker listener on 127.0.0.1:<BrokerPort>.
	StartBrokerServer bool

	// Runner executes external binaries strictly via argv slices (zero sh -c).
	Runner dockerruntime.CommandRunner

	// EnsureDir creates host directories before writing seccomp-chromium.json.
	EnsureDir func(path string) error
}

// ToolsStatus reports backend-neutral tool enablement and browser isolation status.
// Public fields intentionally exclude Docker/sbx-specific identifiers.
type ToolsStatus struct {
	Ref                    backend.WorkloadRef
	ShellEnabled           bool
	GitEnabled             bool
	BrowserEnabled         bool
	BrowserReady           bool
	BrowserBrokerEndpoint  string
	BrowserSandboxVerified bool
	NoSandboxForbidden     bool
	ObservedGeneration     int64
	Message                string
	Warnings               []string
}

type trackedTools struct {
	status           ToolsStatus
	sandboxName      string
	browserContainer string
	broker           *CDPBroker
}

// Manager wires shell, git, and separate brokered browser sandbox execution according to
// spec.tools without exposing Docker-specific public fields or launching disabled tools.
type Manager struct {
	cfg    Config
	runner dockerruntime.CommandRunner

	mu      sync.Mutex
	tracked map[string]*trackedTools
}

// NewManager constructs a local tool Manager with fail-closed defaults.
func NewManager(cfg Config) *Manager {
	if strings.TrimSpace(cfg.SBXBinary) == "" {
		cfg.SBXBinary = DefaultSBXBinary
	}
	if strings.TrimSpace(cfg.DockerBinary) == "" {
		cfg.DockerBinary = DefaultDockerBinary
	}
	if strings.TrimSpace(cfg.BrowserImage) == "" {
		cfg.BrowserImage = DefaultBrowserImage
	}
	if strings.TrimSpace(cfg.BindIP) == "" {
		cfg.BindIP = DefaultHostBindIP
	}
	if cfg.BrokerPort == 0 {
		cfg.BrokerPort = DefaultCDPBrokerPort
	}
	if cfg.RawCDPPort == 0 {
		cfg.RawCDPPort = DefaultCDPRawPort
	}
	if cfg.Resolver == nil {
		cfg.Resolver = NetHostResolver{}
	}
	if cfg.Runner == nil {
		cfg.Runner = &dockerruntime.ExecCommandRunner{}
	}
	if cfg.EnsureDir == nil {
		cfg.EnsureDir = func(p string) error {
			return os.MkdirAll(p, 0o700)
		}
	}
	return &Manager{
		cfg:     cfg,
		runner:  cfg.Runner,
		tracked: make(map[string]*trackedTools),
	}
}

// Reconcile wires shell, git, and browser tools strictly matching desired.Tools.
// If all tools are disabled in desired.Tools, nothing is launched and any previously
// launched browser container for that workload is cleaned up.
func (m *Manager) Reconcile(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (ToolsStatus, error) {
	if err := m.validateDesired(desired); err != nil {
		return ToolsStatus{}, err
	}
	if err := m.validateStaticConfig(); err != nil {
		return ToolsStatus{}, err
	}
	if err := ValidateBrowserIsolationIntent(desired.Tools.BrowserPolicy); err != nil {
		return ToolsStatus{}, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return ToolsStatus{}, err
	}
	browserName, err := browserContainerName(sandboxName)
	if err != nil {
		return ToolsStatus{}, err
	}

	// Tools disabled in intent => launch NOTHING.
	if !desired.Tools.Shell && !desired.Tools.Git && !desired.Tools.Browser {
		if !opts.DryRun && m.hasTrackedBrowser(ref.Key()) {
			if err := m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, true); err != nil {
				return ToolsStatus{}, err
			}
		}
		st := ToolsStatus{
			Ref:                ref,
			ShellEnabled:       false,
			GitEnabled:         false,
			BrowserEnabled:     false,
			BrowserReady:       false,
			NoSandboxForbidden: true,
			ObservedGeneration: desired.Generation,
			Message:            "all tools disabled in intent; nothing launched",
		}
		if !opts.DryRun {
			m.mu.Lock()
			m.tracked[ref.Key()] = &trackedTools{
				status:           st,
				sandboxName:      sandboxName,
				browserContainer: browserName,
			}
			m.mu.Unlock()
		}
		return st, nil
	}

	var wsDir string
	if desired.Tools.Git {
		wsDir, err = m.resolveWorkspaceDir(ref, sandboxName)
		if err != nil {
			return ToolsStatus{}, err
		}
		if !opts.DryRun {
			if err := m.wireGit(ctx, sandboxName, wsDir); err != nil {
				return ToolsStatus{}, err
			}
		}
	}

	status := ToolsStatus{
		Ref:                ref,
		ShellEnabled:       desired.Tools.Shell,
		GitEnabled:         desired.Tools.Git,
		BrowserEnabled:     desired.Tools.Browser,
		NoSandboxForbidden: true,
		ObservedGeneration: desired.Generation,
	}

	if !desired.Tools.Browser {
		if !opts.DryRun && m.hasTrackedBrowser(ref.Key()) {
			if err := m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, true); err != nil {
				return ToolsStatus{}, err
			}
		}
		status.Message = buildToolsMessage(status)
		if !opts.DryRun {
			m.mu.Lock()
			m.tracked[ref.Key()] = &trackedTools{
				status:           status,
				sandboxName:      sandboxName,
				browserContainer: browserName,
			}
			m.mu.Unlock()
		}
		return status, nil
	}

	seccompHostPath, seccompContainerPath, err := m.resolveSeccompPaths(sandboxName)
	if err != nil {
		return ToolsStatus{}, err
	}

	launchSpec, err := m.buildBrowserCommandSpec(sandboxName, browserName, seccompContainerPath)
	if err != nil {
		return ToolsStatus{}, err
	}
	// Static NT-10 + C-01 audit before any execution or dry-run return.
	if err := AuditBrowserCommandSpec(launchSpec); err != nil {
		return ToolsStatus{}, err
	}

	brokerEndpoint := fmt.Sprintf("http://%s:%d", DefaultHostBindIP, m.cfg.BrokerPort)
	status.BrowserReady = true
	status.BrowserSandboxVerified = true
	status.BrowserBrokerEndpoint = brokerEndpoint
	status.Message = buildToolsMessage(status)

	if opts.DryRun {
		return status, nil
	}

	seccompBytes, err := EmbeddedSeccompProfile()
	if err != nil {
		return ToolsStatus{}, err
	}
	seccompDir := filepath.Dir(seccompHostPath)
	if err := m.cfg.EnsureDir(seccompDir); err != nil {
		return ToolsStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to create seccomp directory %q: %s", seccompDir, RedactToolSecrets(err.Error())),
			"verify host directory permissions",
			sanitizeToolError(err),
		)
	}
	// Validate host path post-MkdirAll via storage.ValidateHostPath to prevent symlink escapes.
	if _, err := dockerstorage.ValidateHostPath("seccompHostPath", seccompHostPath, dockerstorage.PathValidationOptions{}); err != nil {
		return ToolsStatus{}, err
	}
	if err := dockerstorage.AtomicWriteFile(seccompHostPath, seccompBytes, 0o600); err != nil {
		return ToolsStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to write %q: %s", seccompHostPath, RedactToolSecrets(err.Error())),
			"verify host filesystem permissions",
			sanitizeToolError(err),
		)
	}

	running, err := m.isBrowserRunning(ctx, sandboxName, browserName)
	if err != nil {
		return ToolsStatus{}, err
	}
	if !running {
		_ = m.removeBrowserContainer(ctx, sandboxName, browserName)
		res, runErr := m.runner.Run(ctx, launchSpec)
		if runErr != nil {
			return ToolsStatus{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("failed to launch separate browser container %q: %s", browserName, combineResult(res, runErr)),
				"verify microVM docker daemon and chromedp/headless-shell digest availability",
				sanitizeToolError(runErr),
			)
		}
	}

	broker, actualEndpoint, err := m.initBroker(ctx, desired, ref)
	if err != nil {
		return ToolsStatus{}, err
	}
	if actualEndpoint != "" {
		status.BrowserBrokerEndpoint = actualEndpoint
	}

	m.mu.Lock()
	if prev := m.tracked[ref.Key()]; prev != nil && prev.broker != nil && prev.broker != broker {
		_ = prev.broker.Close()
	}
	m.tracked[ref.Key()] = &trackedTools{
		status:           status,
		sandboxName:      sandboxName,
		browserContainer: browserName,
		broker:           broker,
	}
	m.mu.Unlock()

	return status, nil
}

// Delete removes any managed separate browser container and stops any active CDP broker idempotently.
func (m *Manager) Delete(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return err
	}
	browserName, err := browserContainerName(sandboxName)
	if err != nil {
		return err
	}
	if err := m.validateBinaries(); err != nil {
		return err
	}
	err = m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, true)
	m.mu.Lock()
	delete(m.tracked, ref.Key())
	m.mu.Unlock()
	if err != nil && opts.Force && !errors.Is(err, backend.ErrBackendUnavailable) {
		return nil
	}
	return err
}

// Status returns the current ToolsStatus for ref without exposing secrets or Docker-specific fields.
func (m *Manager) Status(_ context.Context, ref backend.WorkloadRef) (ToolsStatus, error) {
	if err := ref.Validate(); err != nil {
		return ToolsStatus{}, err
	}
	m.mu.Lock()
	tr, ok := m.tracked[ref.Key()]
	m.mu.Unlock()
	if !ok {
		return ToolsStatus{
			Ref:                ref,
			NoSandboxForbidden: true,
		}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("tools state for workload %q not found", ref.Key()),
			"reconcile tools with Reconcile first",
			backend.ErrNotFound,
		)
	}
	return tr.status, nil
}

// Close stops all active CDP broker servers tracked by this Manager.
func (m *Manager) Close() {
	m.mu.Lock()
	brokers := make([]*CDPBroker, 0, len(m.tracked))
	for _, tr := range m.tracked {
		if tr.broker != nil {
			brokers = append(brokers, tr.broker)
			tr.broker = nil
		}
	}
	m.mu.Unlock()
	for _, br := range brokers {
		_ = br.Close()
	}
}

func (m *Manager) wireGit(ctx context.Context, sandboxName, wsDir string) error {
	verSpec := m.sandboxExecSpec(sandboxName, "git", "--version")
	if res, err := m.runner.Run(ctx, verSpec); err != nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("git verification failed inside sandbox %q: %s", sandboxName, combineResult(res, err)),
			"ensure git is installed in the OpenClaw image",
			sanitizeToolError(err),
		)
	}
	if wsDir != "" {
		safeSpec := m.sandboxExecSpec(sandboxName, "git", "config", "--global", "--add", "safe.directory", wsDir)
		if res, err := m.runner.Run(ctx, safeSpec); err != nil {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("git safe.directory setup failed inside sandbox %q: %s", sandboxName, combineResult(res, err)),
				"verify workspace path and git configuration inside sandbox",
				sanitizeToolError(err),
			)
		}
	}
	return nil
}

func (m *Manager) buildBrowserCommandSpec(sandboxName, browserName, seccompContainerPath string) (dockerruntime.CommandSpec, error) {
	dockerArgs := []string{
		"run",
		"-d",
		"--name", browserName,
		"--user", DefaultBrowserUser,
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges",
		"--security-opt", "seccomp=" + seccompContainerPath,
		"--read-only",
		"--tmpfs", DefaultBrowserTmpfsMount,
		"--shm-size=" + DefaultBrowserShmSize,
		"-e", "HOME=/tmp",
		"-e", "XDG_CACHE_HOME=/tmp",
		"--entrypoint", DefaultBrowserEntrypoint,
		m.cfg.BrowserImage,
		"--disable-gpu",
		fmt.Sprintf("--remote-debugging-address=%s", DefaultHostBindIP),
		fmt.Sprintf("--remote-debugging-port=%d", m.cfg.RawCDPPort),
		fmt.Sprintf("--user-data-dir=%s", DefaultBrowserUserDataDir),
	}

	if m.cfg.DirectDocker {
		return dockerruntime.CommandSpec{
			Bin:  m.cfg.DockerBinary,
			Args: dockerArgs,
		}, nil
	}
	return m.sandboxExecSpec(sandboxName, append([]string{m.cfg.DockerBinary}, dockerArgs...)...), nil
}

func (m *Manager) isBrowserRunning(ctx context.Context, sandboxName, browserName string) (bool, error) {
	spec := m.dockerCommandSpec(sandboxName, "inspect", "-f", "{{.State.Running}}", browserName)
	res, err := m.runner.Run(ctx, spec)
	if err != nil {
		combined := strings.ToLower(combineResult(res, err))
		if strings.Contains(combined, "no such") || strings.Contains(combined, "not found") {
			return false, nil
		}
		if res.ExitCode > 0 {
			return false, nil
		}
		return false, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to inspect browser container %q: %s", browserName, combineResult(res, err)),
			"verify microVM docker daemon readiness",
			sanitizeToolError(err),
		)
	}
	return strings.EqualFold(strings.TrimSpace(string(res.Stdout)), "true"), nil
}

func (m *Manager) removeBrowserContainer(ctx context.Context, sandboxName, browserName string) error {
	spec := m.dockerCommandSpec(sandboxName, "rm", "-f", browserName)
	res, err := m.runner.Run(ctx, spec)
	if err != nil {
		combined := strings.ToLower(combineResult(res, err))
		if strings.Contains(combined, "no such") || strings.Contains(combined, "not found") {
			return nil
		}
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to remove browser container %q: %s", browserName, combineResult(res, err)),
			"check microVM docker daemon state",
			sanitizeToolError(err),
		)
	}
	return nil
}

func (m *Manager) hasTrackedBrowser(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr, ok := m.tracked[key]
	return ok && (tr.status.BrowserEnabled || tr.broker != nil)
}

func (m *Manager) cleanupBrowser(ctx context.Context, key, sandboxName, browserName string, removeContainer bool) error {
	m.mu.Lock()
	if tr := m.tracked[key]; tr != nil && tr.broker != nil {
		_ = tr.broker.Close()
		tr.broker = nil
	}
	m.mu.Unlock()
	if !removeContainer {
		return nil
	}
	return m.removeBrowserContainer(ctx, sandboxName, browserName)
}

func (m *Manager) initBroker(ctx context.Context, desired *intent.OpenClawIntent, ref backend.WorkloadRef) (*CDPBroker, string, error) {
	token, err := NewBrokerToken()
	if err != nil {
		return nil, "", err
	}

	var allowedTargetHosts []string
	for _, r := range desired.Network.Allow {
		if strings.TrimSpace(r.Host) != "" {
			allowedTargetHosts = append(allowedTargetHosts, r.Host)
		}
	}

	hosts := m.cfg.AllowedBrokerHosts
	if len(hosts) == 0 && m.cfg.BrokerPort > 0 {
		hosts = []string{
			fmt.Sprintf("%s:%d", DefaultHostBindIP, m.cfg.BrokerPort),
			fmt.Sprintf("localhost:%d", m.cfg.BrokerPort),
		}
	}

	resolver := m.cfg.Resolver
	if resolver == nil {
		resolver = NetHostResolver{}
	}

	policy := BrokerPolicy{
		SessionID:               ref.Key(),
		BearerToken:             token,
		AllowedHosts:            hosts,
		AllowedOrigins:          m.cfg.AllowedBrokerOrigins,
		AllowedTargetHosts:      allowedTargetHosts,
		SessionBrowserContextID: ref.Key(),
		Resolver:                resolver,
	}

	upstream := fmt.Sprintf("%s:%d", DefaultHostBindIP, m.cfg.RawCDPPort)
	broker, err := NewCDPBroker(upstream, policy)
	if err != nil {
		return nil, "", err
	}

	if !m.cfg.StartBrokerServer {
		return broker, "", nil
	}

	endpoint, err := broker.Start(ctx, m.cfg.BrokerPort)
	if err != nil {
		return nil, "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to start :%d CDP broker: %s", m.cfg.BrokerPort, RedactToolSecrets(err.Error())),
			"ensure loopback CDP broker port is available",
			sanitizeToolError(err),
		)
	}
	return broker, endpoint, nil
}

func (m *Manager) dockerCommandSpec(sandboxName string, dockerArgs ...string) dockerruntime.CommandSpec {
	if m.cfg.DirectDocker {
		return dockerruntime.CommandSpec{
			Bin:  m.cfg.DockerBinary,
			Args: dockerArgs,
		}
	}
	return m.sandboxExecSpec(sandboxName, append([]string{m.cfg.DockerBinary}, dockerArgs...)...)
}

func (m *Manager) sandboxExecSpec(sandboxName string, cmdAndArgs ...string) dockerruntime.CommandSpec {
	args := make([]string, 0, 3+len(cmdAndArgs))
	args = append(args, "exec", "--no-input", sandboxName)
	args = append(args, cmdAndArgs...)
	return dockerruntime.CommandSpec{
		Bin:  m.cfg.SBXBinary,
		Args: args,
	}
}

func (m *Manager) validateDesired(desired *intent.OpenClawIntent) error {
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
			fmt.Sprintf("local tools manager only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes backend",
			backend.ErrCapabilityUnsupported,
		)
	}
	return nil
}

func (m *Manager) validateBinaries() error {
	if err := validateAllowedBinary("sbxBinary", m.cfg.SBXBinary, DefaultSBXBinary); err != nil {
		return err
	}
	if err := validateAllowedBinary("dockerBinary", m.cfg.DockerBinary, DefaultDockerBinary); err != nil {
		return err
	}
	return nil
}

func validateAllowedBinary(label, bin, allowedBase string) error {
	if bin == "" || strings.TrimSpace(bin) != bin || strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\x00\n\r\t ") {
		return policyViolation(fmt.Sprintf("%s %q must be a clean executable path without whitespace or control characters (C-01)", label, bin))
	}
	base := filepath.Base(bin)
	if base != allowedBase {
		return policyViolation(fmt.Sprintf("%s base name %q must be %q (shell/arbitrary binaries forbidden, C-01)", label, base, allowedBase))
	}
	return nil
}

func (m *Manager) validateStaticConfig() error {
	if err := m.validateBinaries(); err != nil {
		return err
	}
	if m.cfg.BindIP != DefaultHostBindIP {
		return policyViolation(fmt.Sprintf("tools bind IP %q is forbidden; must bind strictly to %q", m.cfg.BindIP, DefaultHostBindIP))
	}
	if m.cfg.RawCDPPort != DefaultCDPRawPort {
		return policyViolation(fmt.Sprintf("raw CDP port must be %d, got %d", DefaultCDPRawPort, m.cfg.RawCDPPort))
	}
	if m.cfg.BrokerPort < 1 || m.cfg.BrokerPort > 65535 || m.cfg.BrokerPort == DefaultCDPRawPort {
		return policyViolation(fmt.Sprintf("invalid CDP broker port %d (must be 1..65535 and never %d)", m.cfg.BrokerPort, DefaultCDPRawPort))
	}
	if err := dockerruntime.ValidateDigestPinnedRef("browserImage", m.cfg.BrowserImage); err != nil {
		return err
	}
	if !strings.HasPrefix(m.cfg.BrowserImage, "chromedp/headless-shell@sha256:") {
		return policyViolation(fmt.Sprintf("browserImage %q must use digest-pinned chromedp/headless-shell@sha256:...", m.cfg.BrowserImage))
	}
	return nil
}

func (m *Manager) resolveWorkspaceDir(ref backend.WorkloadRef, sandboxName string) (string, error) {
	var ws string
	var err error
	switch {
	case m.cfg.WorkspaceDirFunc != nil:
		ws, err = m.cfg.WorkspaceDirFunc(ref)
		if err != nil {
			return "", err
		}
	case strings.TrimSpace(m.cfg.WorkspaceDir) != "":
		ws = m.cfg.WorkspaceDir
	default:
		ws = filepath.Join(m.resolveBaseDir(), sandboxName, "workspace")
	}
	if err := dockerruntime.ValidateHostDir("workspaceDir", ws); err != nil {
		return "", err
	}
	return filepath.Clean(ws), nil
}

func (m *Manager) resolveSeccompPaths(sandboxName string) (hostPath, containerPath string, err error) {
	// Stage seccomp-chromium.json outside agent-writable /home/node/.openclaw in a dedicated
	// host tools directory validated via dockerstorage.ValidateHostPath.
	if strings.TrimSpace(m.cfg.SeccompHostPath) != "" {
		hostPath, err = dockerstorage.ValidateHostPath("seccompHostPath", m.cfg.SeccompHostPath, dockerstorage.PathValidationOptions{})
		if err != nil {
			return "", "", err
		}
	} else {
		raw := filepath.Join(m.resolveBaseDir(), sandboxName, "tools", SeccompProfileFileName)
		hostPath, err = dockerstorage.ValidateHostPath("seccompHostPath", raw, dockerstorage.PathValidationOptions{})
		if err != nil {
			return "", "", err
		}
	}
	if filepath.Base(hostPath) != SeccompProfileFileName {
		return "", "", policyViolation(fmt.Sprintf("seccompHostPath %q must end with %s", hostPath, SeccompProfileFileName))
	}

	containerPath = strings.TrimSpace(m.cfg.SeccompContainerPath)
	if containerPath == "" {
		containerPath = hostPath
	}
	return hostPath, containerPath, nil
}

func (m *Manager) resolveBaseDir() string {
	base := strings.TrimSpace(m.cfg.BaseDir)
	if base != "" {
		return base
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".kubeclaw", "sandboxes")
	}
	return filepath.Join(os.TempDir(), "kubeclaw", "sandboxes")
}

func browserContainerName(sandboxName string) (string, error) {
	name := sandboxName + "-browser"
	if len(name) > 63 {
		name = strings.TrimRight(name[:55], "-") + "-browser"
	}
	if err := dockerruntime.ValidateSandboxName(name); err != nil {
		return "", err
	}
	return name, nil
}

func buildToolsMessage(st ToolsStatus) string {
	var enabled []string
	if st.ShellEnabled {
		enabled = append(enabled, "shell")
	}
	if st.GitEnabled {
		enabled = append(enabled, "git")
	}
	if st.BrowserEnabled {
		enabled = append(enabled, "browser(brokered)")
	}
	if len(enabled) == 0 {
		return "no tools enabled"
	}
	return "enabled tools: " + strings.Join(enabled, ", ")
}

func combineResult(res dockerruntime.CommandResult, err error) string {
	out := RedactToolSecrets(strings.TrimSpace(string(res.Stdout)))
	errOut := RedactToolSecrets(strings.TrimSpace(string(res.Stderr)))
	switch {
	case out != "" && errOut != "":
		return out + "; " + errOut
	case errOut != "":
		return errOut
	case out != "":
		return out
	case err != nil:
		return RedactToolSecrets(err.Error())
	default:
		return ""
	}
}
