package tools

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var placeholderRegex = regexp.MustCompile(`kc-ph-[A-Za-z0-9_-]{4,64}`)

var capabilityRedactRegex = regexp.MustCompile(`kc-ph-[0-9a-fA-F]{64}`)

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
	// Broker capabilities (kc-ph-<64 hex>) are secrets, unlike sbx kc-ph-* placeholders.
	out := capabilityRedactRegex.ReplaceAllString(raw, "[REDACTED]")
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

	// Runner executes external binaries strictly via argv slices (zero sh -c).
	Runner dockerruntime.CommandRunner

	// StreamStarter opens the container-bound CDP tunnel (defaults to ExecStreamStarter).
	StreamStarter StreamStarter

	// BrowserProxyServer is the egress proxy Chromium must use for every request
	// (defaults to DefaultBrowserProxyServer, the sbx proxy inside the microVM).
	BrowserProxyServer string

	// EnsureDir creates host directories before writing seccomp-chromium.json.
	EnsureDir func(path string) error

	// BrowserSandboxKit is the digest-pinned kit for the dedicated browser sandbox (ADR-015).
	BrowserSandboxKit string

	// BrowserSandboxMemory sizes the browser sandbox (defaults to DefaultBrowserSandboxMemory).
	BrowserSandboxMemory string

	// BrowserImagePullHosts are opened sandbox-scoped only while the pinned image is pulled.
	BrowserImagePullHosts []string
}

// ToolsStatus reports backend-neutral tool enablement and browser isolation status.
// Public fields intentionally exclude Docker/sbx-specific identifiers.
type ToolsStatus struct {
	Ref                   backend.WorkloadRef
	ShellEnabled          bool
	GitEnabled            bool
	BrowserEnabled        bool
	BrowserReady          bool
	BrowserBrokerEndpoint string
	// BrowserBrokerSandboxEndpoint is the broker URL as seen from inside the workload sandbox.
	BrowserBrokerSandboxEndpoint string
	// BrowserBrokerTokenEnv names the sandbox env var holding the token placeholder.
	BrowserBrokerTokenEnv string
	// BrowserBrokerTokenPlaceholder is the non-secret kc-ph-* placeholder; the proxy swaps it for
	// the real bearer token on requests to the broker host only.
	BrowserBrokerTokenPlaceholder string
	BrowserSandboxVerified        bool
	NoSandboxForbidden            bool
	ObservedGeneration            int64
	Message                       string
	Warnings                      []string
}

type trackedTools struct {
	status           ToolsStatus
	sandboxName      string
	browserContainer string
	broker           *CDPBroker
	host             *brokerHost
	token            string
	containerID      string
	nonce            string
	tokenPlaceholder string
	// capability is the per-broker URL capability (ADR-015); rotated with every new broker.
	capability string
	// browserSandbox names the dedicated browser sandbox (sbx mode only).
	browserSandbox string
	keepalive      io.Closer
	// policyFP fingerprints every input initBroker reads; a broker is reused only when it,
	// containerID and nonce are all unchanged.
	policyFP string
}

// Manager wires shell, git, and separate brokered browser sandbox execution according to
// spec.tools without exposing Docker-specific public fields or launching disabled tools.
type Manager struct {
	cfg    Config
	runner dockerruntime.CommandRunner

	mu      sync.Mutex
	tracked map[string]*trackedTools

	// keyMu guards keyLocks; each per-workload lock serializes Reconcile/Delete for one key
	// across the read of the previous state and the final write.
	keyMu    sync.Mutex
	keyLocks map[string]*sync.Mutex
}

// lockKey serializes lifecycle operations for one workload key.
func (m *Manager) lockKey(key string) func() {
	m.keyMu.Lock()
	l := m.keyLocks[key]
	if l == nil {
		l = &sync.Mutex{}
		m.keyLocks[key] = l
	}
	m.keyMu.Unlock()
	l.Lock()
	return l.Unlock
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
	if cfg.StreamStarter == nil {
		cfg.StreamStarter = ExecStreamStarter{}
	}
	if strings.TrimSpace(cfg.BrowserProxyServer) == "" {
		cfg.BrowserProxyServer = DefaultBrowserProxyServer
	}
	if strings.TrimSpace(cfg.BrowserSandboxKit) == "" {
		cfg.BrowserSandboxKit = dockerruntime.DefaultSBXShellKit
	}
	if strings.TrimSpace(cfg.BrowserSandboxMemory) == "" {
		cfg.BrowserSandboxMemory = DefaultBrowserSandboxMemory
	}
	if len(cfg.BrowserImagePullHosts) == 0 {
		cfg.BrowserImagePullHosts = slices.Clone(DefaultBrowserImagePullHosts)
	}
	if cfg.EnsureDir == nil {
		cfg.EnsureDir = func(p string) error {
			return os.MkdirAll(p, 0o700)
		}
	}
	return &Manager{
		cfg:      cfg,
		runner:   cfg.Runner,
		tracked:  make(map[string]*trackedTools),
		keyLocks: make(map[string]*sync.Mutex),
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
	defer m.lockKey(ref.Key())()

	// Tools disabled in intent => launch NOTHING.
	if !desired.Tools.Shell && !desired.Tools.Git && !desired.Tools.Browser {
		if !opts.DryRun && m.hasTrackedBrowser(ref.Key()) {
			if err := m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, cleanupSandbox); err != nil {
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
			if err := m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, cleanupSandbox); err != nil {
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
	// dsb is where the browser's docker commands run: the dedicated browser sandbox (ADR-015),
	// never the OpenClaw sandbox. DirectDocker (test-only) ignores it.
	dsb := m.dockerSandbox(sandboxName, browserName)
	netName, err := browserNetworkName(sandboxName)
	if err != nil {
		return ToolsStatus{}, err
	}

	// Reuse the tracked identity when the same container is still running; otherwise mint a new
	// per-launch nonce that names the launcher's CDP socket (the broker tunnel's binding).
	prevID, prevNonce := m.trackedBrowserIdentity(ref.Key())
	nonce := prevNonce
	if nonce == "" {
		if nonce, err = newIdentityNonce(); err != nil {
			return ToolsStatus{}, err
		}
	}

	launchSpec, err := m.buildBrowserCommandSpec(dsb, browserName, seccompContainerPath, netName, nonce)
	if err != nil {
		return ToolsStatus{}, err
	}
	// Static NT-10 + C-01 audit before any execution or dry-run return.
	if err := AuditBrowserCommandSpec(launchSpec); err != nil {
		return ToolsStatus{}, err
	}

	status.BrowserBrokerEndpoint = fmt.Sprintf("http://%s:%d", DefaultHostBindIP, m.cfg.BrokerPort)
	status.BrowserBrokerSandboxEndpoint = fmt.Sprintf("http://%s:%d", BrokerHostAlias, m.cfg.BrokerPort)

	if opts.DryRun {
		// Nothing launched, nothing verified.
		status.Message = "dry-run: browser launch plan passed static audit; sandbox not launched or verified"
		return status, nil
	}

	key := ref.Key()
	if !m.cfg.DirectDocker {
		m.mu.Lock()
		if tr := m.tracked[key]; tr != nil {
			tr.browserSandbox = dsb
		} else {
			m.tracked[key] = &trackedTools{sandboxName: sandboxName, browserContainer: browserName, browserSandbox: dsb}
		}
		m.mu.Unlock()
		if err := m.ensureBrowserSandbox(ctx, dsb); err != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
		if err := m.verifyBrowserSandboxPolicy(ctx, dsb, nil); err != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
		ids, err := m.ensureBrowserImage(ctx, dsb, browserName)
		if err != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
		if err := m.verifyBrowserSandboxPolicy(ctx, dsb, ids); err != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
	}

	if err := m.stageSeccompProfile(ctx, dsb, seccompHostPath, seccompContainerPath); err != nil {
		return ToolsStatus{}, err
	}
	if err := m.ensureBrowserNetwork(ctx, dsb, netName); err != nil {
		return ToolsStatus{}, err
	}

	containerID := ""
	if prevID != "" {
		if info, ierr := m.inspectBrowser(ctx, dsb, prevID); ierr == nil && info.running && info.id == prevID && info.image == m.cfg.BrowserImage {
			containerID = prevID
		}
	}
	if containerID == "" {
		// A stale or foreign container with our name is removed; it can never be trusted.
		if nonce == prevNonce && prevNonce != "" {
			if nonce, err = newIdentityNonce(); err != nil {
				return ToolsStatus{}, err
			}
			if launchSpec, err = m.buildBrowserCommandSpec(dsb, browserName, seccompContainerPath, netName, nonce); err != nil {
				return ToolsStatus{}, err
			}
			if err := AuditBrowserCommandSpec(launchSpec); err != nil {
				return ToolsStatus{}, err
			}
		}
		_ = m.removeBrowserContainer(ctx, dsb, browserName)
		res, runErr := m.runner.Run(ctx, launchSpec)
		if runErr != nil {
			m.removeBrowserNetwork(ctx, dsb, sandboxName)
			m.markBrowserNotReady(key, &status, "browser launch failed")
			return ToolsStatus{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("failed to launch separate browser container %q: %s", browserName, combineResult(res, runErr)),
				"verify the browser sandbox docker daemon and chromedp/headless-shell digest availability",
				sanitizeToolError(runErr),
			)
		}
		containerID = strings.TrimSpace(string(res.Stdout))
		if !containerIDRegex.MatchString(containerID) {
			return m.failBrowser(ctx, key, sandboxName, browserName, status,
				policyViolation("docker run did not return a full 64-hex browser container id; refusing to bind the broker"))
		}
		info, ierr := m.inspectBrowser(ctx, dsb, containerID)
		if ierr != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, ierr)
		}
		if !info.running || info.id != containerID || info.image != m.cfg.BrowserImage {
			return m.failBrowser(ctx, key, sandboxName, browserName, status,
				policyViolation(fmt.Sprintf("browser container identity mismatch after launch (running=%v image=%q)", info.running, info.image)))
		}
	}

	// Broker lifetime is owned by the Manager per workload: one loopback listener (brokerHost)
	// that survives re-reconciles and a CDPBroker that is only replaced (atomically,
	// force-closing live sessions) when the browser container or policy changes. Every new
	// CDPBroker gets a fresh URL capability (rotation on broker restart, ADR-015).
	m.mu.Lock()
	prev := m.tracked[key]
	var (
		host       *brokerHost
		capability string
		reuse      *CDPBroker
		keepalive  io.Closer
	)
	if prev != nil {
		if prev.host.alive() {
			host = prev.host
		}
		if host != nil && prev.broker != nil && prev.containerID == containerID && prev.nonce == nonce &&
			prev.policyFP == m.brokerPolicyFingerprint(desired, ref, host.port) && prev.capability != "" {
			reuse, capability = prev.broker, prev.capability
		}
		if prev.keepalive != nil && prev.containerID == containerID {
			keepalive = prev.keepalive
		}
	}
	m.mu.Unlock()

	if host == nil {
		if prev != nil && prev.host != nil {
			prev.host.close()
		}
		var started atomic.Pointer[brokerHost]
		h, herr := startBrokerHost(m.cfg.BrokerPort, func() { m.hostStopped(key, started.Load()) })
		started.Store(h)
		if herr != nil {
			return m.failBrowser(ctx, key, sandboxName, browserName, status, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("failed to start CDP broker listener: %s", RedactToolSecrets(herr.Error())),
				"ensure a loopback port is available",
				sanitizeToolError(herr),
			))
		}
		host = h
	}

	broker := reuse
	if broker == nil {
		if capability, err = NewBrokerCapability(); err != nil {
			m.trackHost(key, host)
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
		if broker, err = m.initBroker(desired, ref, dsb, containerID, nonce, capability, host.port); err != nil {
			m.trackHost(key, host)
			return m.failBrowser(ctx, key, sandboxName, browserName, status, err)
		}
	}
	// Identity check through the container-bound tunnel before anything is reported ready.
	if err := broker.VerifyUpstream(ctx); err != nil {
		if broker != reuse {
			_ = broker.Close()
		}
		m.trackHost(key, host)
		return m.failBrowser(ctx, key, sandboxName, browserName, status, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("browser upstream identity verification failed: %s", broker.redact(err.Error())),
			"the broker only fronts the managed headless-shell container; check the container and tunnel",
			backend.ErrPolicyViolation,
		))
	}
	if !m.cfg.DirectDocker && keepalive == nil {
		if prev != nil && prev.keepalive != nil {
			_ = prev.keepalive.Close()
		}
		holder := &keepaliveHolder{}
		ka, kerr := m.startKeepalive(ctx, dsb, containerID, func() { m.keepaliveStopped(key, holder) })
		if kerr != nil {
			if broker != reuse {
				_ = broker.Close()
			}
			m.trackHost(key, host)
			return m.failBrowser(ctx, key, sandboxName, browserName, status, kerr)
		}
		holder.c = ka
		keepalive = holder
	}
	host.swap(broker)

	status.BrowserBrokerEndpoint = host.endpoint(DefaultHostBindIP)
	status.BrowserBrokerSandboxEndpoint = host.endpoint(BrokerHostAlias)
	status.BrowserReady = true
	status.BrowserSandboxVerified = true
	status.Message = buildToolsMessage(status)

	m.mu.Lock()
	m.tracked[key] = &trackedTools{
		status:           status,
		sandboxName:      sandboxName,
		browserContainer: browserName,
		broker:           broker,
		host:             host,
		containerID:      containerID,
		nonce:            nonce,
		capability:       capability,
		browserSandbox:   m.trackedSandboxName(dsb),
		keepalive:        keepalive,
		policyFP:         m.brokerPolicyFingerprint(desired, ref, host.port),
	}
	m.mu.Unlock()

	return status, nil
}

// keepaliveHolder gives each keepalive session a unique identity for keepaliveStopped.
type keepaliveHolder struct{ c io.Closer }

func (k *keepaliveHolder) Close() error {
	if k == nil || k.c == nil {
		return nil
	}
	return k.c.Close()
}

// keepaliveStopped marks the workload not-ready if the ended session is still its current one.
func (m *Manager) keepaliveStopped(key string, h *keepaliveHolder) {
	if h == nil {
		return
	}
	m.mu.Lock()
	tr := m.tracked[key]
	current := tr != nil && tr.keepalive == io.Closer(h)
	m.mu.Unlock()
	if current {
		m.markBrowserNotReady(key, nil, "browser sandbox session ended")
	}
}

func (m *Manager) trackedSandboxName(dsb string) string {
	if m.cfg.DirectDocker {
		return ""
	}
	return dsb
}

// dockerSandbox returns the sandbox the browser's docker commands run in.
func (m *Manager) dockerSandbox(openclawSandbox, browserName string) string {
	if m.cfg.DirectDocker {
		return openclawSandbox
	}
	return browserName
}

// BrowserBrokerSandboxEndpoint returns the per-workload broker URL as seen from inside the
// sandbox, for openclaw.Config.BrowserBrokerEndpointFunc. It fails closed unless the browser is
// ready and its listener is alive, so the launcher only ever renders the port this Manager owns.
func (m *Manager) BrowserBrokerSandboxEndpoint(ref backend.WorkloadRef) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.tracked[ref.Key()]
	if tr == nil || !tr.status.BrowserReady || !tr.host.alive() || tr.status.BrowserBrokerSandboxEndpoint == "" {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("browser broker for workload %q is not ready", ref.Key()),
			"reconcile tools with the browser enabled before launching OpenClaw",
			backend.ErrNotFound,
		)
	}
	return tr.status.BrowserBrokerSandboxEndpoint, nil
}

// trackHost records the listener so failBrowser's cleanup closes and unbinds them.
func (m *Manager) trackHost(key string, host *brokerHost) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.tracked[key]
	if tr == nil {
		tr = &trackedTools{}
		m.tracked[key] = tr
	}
	tr.host = host
}

// failBrowser tears the browser down (container, network, broker, listener, token binding) and
// records a not-ready status so Status never reports a browser that is not there.
func (m *Manager) failBrowser(ctx context.Context, key, sandboxName, browserName string, status ToolsStatus, cause error) (ToolsStatus, error) {
	_ = m.cleanupBrowser(ctx, key, sandboxName, browserName, cleanupContainer)
	m.markBrowserNotReady(key, &status, "browser not ready: "+RedactToolSecrets(cause.Error()))
	return ToolsStatus{}, cause
}

// markBrowserNotReady flips readiness off. A nil status keeps the tracked one and only clears
// readiness (used when the listener stops underneath a ready workload).
func (m *Manager) markBrowserNotReady(key string, status *ToolsStatus, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.tracked[key]
	if tr == nil {
		tr = &trackedTools{}
		m.tracked[key] = tr
	}
	if status != nil {
		tr.status = *status
	}
	tr.status.BrowserReady = false
	tr.status.BrowserSandboxVerified = false
	tr.status.Message = msg
}

// hostStopped marks the workload not-ready only if the stopped listener is still its current one.
func (m *Manager) hostStopped(key string, h *brokerHost) {
	m.mu.Lock()
	tr := m.tracked[key]
	current := tr != nil && tr.host == h
	m.mu.Unlock()
	if current {
		m.markBrowserNotReady(key, nil, "CDP broker listener stopped")
	}
}

func (m *Manager) removeBrowserNetwork(ctx context.Context, dsb, sandboxName string) {
	if netName, err := browserNetworkName(sandboxName); err == nil {
		_, _ = m.runner.Run(ctx, m.dockerCommandSpec(dsb, "network", "rm", netName))
	}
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
	defer m.lockKey(ref.Key())()
	err = m.cleanupBrowser(ctx, ref.Key(), sandboxName, browserName, cleanupSandbox)
	m.mu.Lock()
	delete(m.tracked, ref.Key())
	m.mu.Unlock()
	if err == nil || opts.Force {
		if rmErr := m.removeManagedToolsDir(sandboxName); rmErr != nil && err == nil {
			err = rmErr
		}
	}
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
	var (
		st    ToolsStatus
		alive bool
	)
	if ok {
		st, alive = tr.status, tr.host.alive()
	}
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
	if st.BrowserReady && !alive {
		st.BrowserReady = false
		st.BrowserSandboxVerified = false
		st.Message = "CDP broker listener is not running"
	}
	return st, nil
}

// Close stops all active CDP broker servers tracked by this Manager.
func (m *Manager) Close() {
	m.mu.Lock()
	brokers := make([]*CDPBroker, 0, len(m.tracked))
	hosts := make([]*brokerHost, 0, len(m.tracked))
	for _, tr := range m.tracked {
		if tr.broker != nil {
			brokers = append(brokers, tr.broker)
			tr.broker = nil
		}
		if tr.host != nil {
			hosts = append(hosts, tr.host)
			tr.host = nil
		}
		tr.status.BrowserReady = false
		tr.status.BrowserSandboxVerified = false
	}
	m.mu.Unlock()
	for _, br := range brokers {
		_ = br.Close()
	}
	for _, h := range hosts {
		h.close()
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

func (m *Manager) buildBrowserCommandSpec(sandboxName, browserName, seccompContainerPath, netName, nonce string) (dockerruntime.CommandSpec, error) {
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
		"--pids-limit=" + DefaultBrowserPidsLimit,
		"--memory=" + DefaultBrowserMemory,
		"--memory-swap=" + DefaultBrowserMemory,
		"--network=" + netName,
		"-e", "HOME=/tmp",
		"-e", "XDG_CACHE_HOME=/tmp",
		"--init",
		"--entrypoint", DefaultBrowserEntrypoint,
		m.cfg.BrowserImage,
	}
	// socat launcher: unix socket -> Chromium --remote-debugging-pipe (no TCP DevTools listener).
	dockerArgs = append(dockerArgs, BuildBrowserLauncherArgs(nonce, m.cfg.BrowserProxyServer)...)

	if m.cfg.DirectDocker {
		return dockerruntime.CommandSpec{
			Bin:  m.cfg.DockerBinary,
			Args: dockerArgs,
		}, nil
	}
	return m.sandboxExecSpec(sandboxName, append([]string{m.cfg.DockerBinary}, dockerArgs...)...), nil
}

type browserInspect struct {
	id      string
	running bool
	image   string
}

// inspectBrowser reads the immutable id, running state and configured image of a container.
func (m *Manager) inspectBrowser(ctx context.Context, sandboxName, ref string) (browserInspect, error) {
	spec := m.dockerCommandSpec(sandboxName, "inspect", "-f", "{{.Id}}|{{.State.Running}}|{{.Config.Image}}", ref)
	res, err := m.runner.Run(ctx, spec)
	if err != nil {
		return browserInspect{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to inspect browser container: %s", combineResult(res, err)),
			"verify microVM docker daemon readiness",
			sanitizeToolError(err),
		)
	}
	parts := strings.Split(strings.TrimSpace(string(res.Stdout)), "|")
	if len(parts) != 3 {
		return browserInspect{}, policyViolation("unexpected docker inspect output for browser container")
	}
	return browserInspect{id: parts[0], running: parts[1] == "true", image: parts[2]}, nil
}

func (m *Manager) trackedBrowserIdentity(key string) (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tr := m.tracked[key]; tr != nil {
		return tr.containerID, tr.nonce
	}
	return "", ""
}

func newIdentityNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate browser identity nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func browserNetworkName(sandboxName string) (string, error) {
	name := sandboxName + "-bnet"
	if len(name) > 63 {
		name = strings.TrimRight(sandboxName[:58], "-") + "-bnet"
	}
	if !browserNetRegex.MatchString(name) {
		return "", policyViolation(fmt.Sprintf("invalid browser network name %q", name))
	}
	return name, nil
}

// ensureBrowserNetwork creates the dedicated per-workload bridge (inter-container traffic
// disabled) the browser container joins instead of the default bridge.
func (m *Manager) ensureBrowserNetwork(ctx context.Context, sandboxName, netName string) error {
	if _, err := m.runner.Run(ctx, m.dockerCommandSpec(sandboxName, "network", "inspect", netName)); err == nil {
		return nil
	}
	res, err := m.runner.Run(ctx, m.dockerCommandSpec(sandboxName,
		"network", "create", "--driver", "bridge",
		"--opt", "com.docker.network.bridge.enable_icc=false",
		netName))
	if err != nil && !strings.Contains(strings.ToLower(combineResult(res, err)), "already exists") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to create browser network %q: %s", netName, combineResult(res, err)),
			"verify microVM docker daemon readiness",
			sanitizeToolError(err),
		)
	}
	return nil
}

// stageSeccompProfile writes the host copy and proves the profile the Docker CLI will read is
// byte-identical to the embedded W0-P08 profile and not writable by the agent uid.
func (m *Manager) stageSeccompProfile(ctx context.Context, sandboxName, hostPath, cliPath string) error {
	seccompBytes, err := EmbeddedSeccompProfile()
	if err != nil {
		return err
	}
	seccompDir := filepath.Dir(hostPath)
	if err := m.cfg.EnsureDir(seccompDir); err != nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to create seccomp directory %q: %s", seccompDir, RedactToolSecrets(err.Error())),
			"verify host directory permissions",
			sanitizeToolError(err),
		)
	}
	if _, err := dockerstorage.ValidateHostPath("seccompHostPath", hostPath, dockerstorage.PathValidationOptions{}); err != nil {
		return err
	}
	if err := dockerstorage.AtomicWriteFile(hostPath, seccompBytes, 0o600); err != nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to write %q: %s", hostPath, RedactToolSecrets(err.Error())),
			"verify host filesystem permissions",
			sanitizeToolError(err),
		)
	}
	sum := sha256.Sum256(seccompBytes)
	want := hex.EncodeToString(sum[:])
	if m.cfg.DirectDocker {
		// The Docker CLI runs on the host and reads hostPath directly.
		return nil
	}
	// In sbx mode the Docker CLI runs inside the browser sandbox and reads cliPath there. It is
	// staged there as root, 0444, and must match byte-for-byte.
	if err := m.stageSeccompInBrowserSandbox(ctx, sandboxName, cliPath, seccompBytes); err != nil {
		return err
	}
	res, err := m.runner.Run(ctx, m.sandboxExecSpec(sandboxName, "sha256sum", cliPath))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(res.Stdout)), want+" ") {
		return policyViolation(fmt.Sprintf("seccomp profile %q inside the browser sandbox is missing or does not match the embedded W0-P08 profile", cliPath))
	}
	for _, p := range []string{cliPath, filepath.Dir(cliPath)} {
		// `test -w` exits 0 when the agent uid could modify it: that must fail.
		if _, werr := m.runner.Run(ctx, m.sandboxExecSpec(sandboxName, "test", "-w", p)); werr == nil {
			return policyViolation(fmt.Sprintf("seccomp path %q is writable by the sandbox user; it must be root-owned read-only (NT-10)", p))
		}
	}
	return nil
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
	return ok && (tr.status.BrowserEnabled || tr.broker != nil || tr.host != nil || tr.containerID != "" || tr.browserSandbox != "" || tr.keepalive != nil)
}

type cleanupLevel int

const (
	cleanupContainer cleanupLevel = iota // broker, listener, keepalive, container and network
	cleanupSandbox                       // also the dedicated browser sandbox (disable, Delete)
)

func (m *Manager) cleanupBrowser(ctx context.Context, key, sandboxName, browserName string, level cleanupLevel) error {
	var (
		host      *brokerHost
		keepalive io.Closer
		bsb       string
	)
	m.mu.Lock()
	if tr := m.tracked[key]; tr != nil {
		if tr.broker != nil {
			_ = tr.broker.Close()
			tr.broker = nil
		}
		host, tr.host = tr.host, nil
		keepalive, tr.keepalive = tr.keepalive, nil
		bsb = tr.browserSandbox
		tr.capability, tr.containerID, tr.nonce = "", "", ""
		if level == cleanupSandbox {
			tr.browserSandbox = ""
		}
	}
	m.mu.Unlock()
	host.close()
	if keepalive != nil {
		_ = keepalive.Close()
	}
	if m.cfg.DirectDocker {
		if err := m.removeBrowserContainer(ctx, sandboxName, browserName); err != nil {
			return err
		}
		m.removeBrowserNetwork(ctx, sandboxName, sandboxName)
		return nil
	}
	dsb := m.dockerSandbox(sandboxName, browserName)
	if bsb != "" && bsb != dsb {
		return policyViolation("tracked browser sandbox name does not match the derived name")
	}
	if level == cleanupSandbox {
		// Removing the sandbox removes the container, network, staged files, its policy and
		// secrets with it.
		return m.removeBrowserSandbox(ctx, dsb)
	}
	if err := m.removeBrowserContainer(ctx, dsb, browserName); err != nil {
		return err
	}
	m.removeBrowserNetwork(ctx, dsb, sandboxName)
	return nil
}

// brokerPolicyInputs derives the intent- and config-dependent broker policy inputs. Every value
// read here must also feed brokerPolicyFingerprint.
func (m *Manager) brokerPolicyInputs(desired *intent.OpenClawIntent, port int) (allowedTargetHosts, hosts []string) {
	for _, r := range desired.Network.Allow {
		if strings.TrimSpace(r.Host) != "" {
			allowedTargetHosts = append(allowedTargetHosts, r.Host)
		}
	}
	hosts = m.cfg.AllowedBrokerHosts
	if len(hosts) == 0 {
		hosts = []string{
			fmt.Sprintf("%s:%d", DefaultHostBindIP, port),
			fmt.Sprintf("localhost:%d", port),
			// Requests from the sandbox arrive through the sbx proxy with this Host.
			fmt.Sprintf("%s:%d", BrokerHostAlias, port),
		}
	}
	return allowedTargetHosts, hosts
}

// brokerPolicyFingerprint hashes every policy input initBroker reads (target allowlist and the
// raw allow rules, Host/Origin allowlists, port, session id, binaries, tunnel mode) so a changed
// policy always rebuilds and swaps the broker instead of reusing a stale one (fail closed).
func (m *Manager) brokerPolicyFingerprint(desired *intent.OpenClawIntent, ref backend.WorkloadRef, port int) string {
	targets, hosts := m.brokerPolicyInputs(desired, port)
	raw, err := json.Marshal(struct {
		Allow        any
		Targets      []string
		Hosts        []string
		Origins      []string
		Port         int
		Session      string
		SBX, Docker  string
		DirectDocker bool
	}{desired.Network.Allow, targets, hosts, m.cfg.AllowedBrokerOrigins, port, ref.Key(),
		m.cfg.SBXBinary, m.cfg.DockerBinary, m.cfg.DirectDocker})
	if err != nil {
		// An unhashable policy never matches, so the broker is always rebuilt.
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (m *Manager) initBroker(desired *intent.OpenClawIntent, ref backend.WorkloadRef, dsb, containerID, nonce, capability string, port int) (*CDPBroker, error) {
	allowedTargetHosts, hosts := m.brokerPolicyInputs(desired, port)

	policy := BrokerPolicy{
		SessionID:      ref.Key(),
		Capability:     capability,
		PublicHostPort: fmt.Sprintf("%s:%d", BrokerHostAlias, port),
		AllowedHosts:   hosts,
		AllowedOrigins: m.cfg.AllowedBrokerOrigins,
		// The real BrowserContext id is minted by Chromium on first browser connection;
		// all context-scoped commands fail closed until then.
		ProvisionBrowserContext: true,
		AllowedTargetHosts:      allowedTargetHosts,
		Resolver:                m.cfg.Resolver,
	}

	tunnelArgs, err := BuildBrowserTunnelArgs(containerID, nonce)
	if err != nil {
		return nil, err
	}
	var tunnelSpec dockerruntime.CommandSpec
	if m.cfg.DirectDocker {
		tunnelSpec = dockerruntime.CommandSpec{Bin: m.cfg.DockerBinary, Args: tunnelArgs}
	} else {
		// -i keeps stdin open through sbx (v0.54 --no-input only suppresses prompts).
		tunnelSpec = dockerruntime.CommandSpec{
			Bin:  m.cfg.SBXBinary,
			Args: append([]string{"exec", "-i", "--no-input", dsb, m.cfg.DockerBinary}, tunnelArgs...),
		}
	}
	if err := AuditBrowserTunnelSpec(tunnelSpec, m.cfg.SBXBinary, m.cfg.DockerBinary, containerID, nonce); err != nil {
		return nil, err
	}

	return NewCDPBroker(BrokerUpstream{
		Dial:           tunnelDialer(m.cfg.StreamStarter, tunnelSpec, m.cfg.SBXBinary, m.cfg.DockerBinary, containerID, nonce, m.trackedSandboxName(dsb)),
		VerifyIdentity: ExpectBrowserIdentity(),
	}, policy)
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
	if !m.cfg.DirectDocker && !IsAllowedInnerDockerBinary(m.cfg.DockerBinary) {
		return policyViolation(fmt.Sprintf("dockerBinary %q inside the sbx microVM must be one of docker, /usr/bin/docker, /usr/local/bin/docker (C-01)", m.cfg.DockerBinary))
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
		if m.cfg.DirectDocker {
			containerPath = hostPath // Docker CLI runs on the host
		} else {
			containerPath = SeccompVMDir + "/" + SeccompProfileFileName // read-only mount in the microVM
		}
	}
	if err := validateSeccompProfilePath(containerPath, !m.cfg.DirectDocker); err != nil {
		return "", "", err
	}
	return hostPath, containerPath, nil
}

// removeManagedToolsDir removes the KubeClaw-managed <BaseDir>/<sandbox>/tools staging
// directory (W3-P07 B8). It never follows symlinks: the sandbox dir and the tools dir must be
// real directories (Lstat), and os.RemoveAll unlinks nested symlinks without traversing them.
// A caller-supplied SeccompHostPath is not managed and is left alone.
func (m *Manager) removeManagedToolsDir(sandboxName string) error {
	if strings.TrimSpace(m.cfg.SeccompHostPath) != "" {
		return nil
	}
	if err := dockerruntime.ValidateSandboxName(sandboxName); err != nil {
		return err
	}
	base := filepath.Clean(m.resolveBaseDir())
	if !filepath.IsAbs(base) || base == string(filepath.Separator) {
		return policyViolation(fmt.Sprintf("tools base dir %q must be an absolute non-root path", base))
	}
	sbDir := filepath.Join(base, sandboxName)
	dir := filepath.Join(sbDir, "tools")
	if filepath.Dir(dir) != sbDir || filepath.Dir(sbDir) != base {
		return policyViolation("tools dir escapes the base dir")
	}
	for _, p := range []string{sbDir, dir} {
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return sanitizeToolError(err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return policyViolation(fmt.Sprintf("refusing to remove tools dir: %q is not a real directory", p))
		}
	}
	return sanitizeToolError(os.RemoveAll(dir))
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
