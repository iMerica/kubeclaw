// Package local composes the Docker Sandboxes backends (runtime, storage, network, credential,
// tools, OpenClaw launcher) and the local doctor in the order the W3 phases require. It is used
// by kubeclaw dev and the W3-P07 local gate.
package local

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	dockernet "github.com/iMerica/kubeclaw/internal/backend/docker/network"
	dockeropenclaw "github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/backend/docker/tools"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// StackConfig configures the composed local stack. Zero values select the backends' secure
// defaults; tests inject fake runners/resolvers.
type StackConfig struct {
	BaseDir         string
	SBXBinary       string
	Runner          dockerruntime.CommandRunner
	Prober          dockerruntime.HostProber
	Resolver        dockercred.SecretResolver
	StreamStarter   tools.StreamStarter
	GatewayStarter  dockeropenclaw.ProcessStarter
	GatewayProber   dockeropenclaw.HealthProber
	BrokerResolver  tools.HostResolver
	GatewaySecrets  []string
	HTTPSInspection dockernet.HTTPSInspectionMode
	// ModelGatewayEndpoint is the Model Gateway URL rendered into openclaw.json. The launcher
	// fails closed when the intent requires a Model Gateway and this is empty.
	ModelGatewayEndpoint string
	// NetResolver overrides the network backend's host resolver (ADR-015 rebinding check).
	NetResolver dockernet.HostResolver
}

// Stack is the composed local backend.
type Stack struct {
	Runtime  *dockerruntime.Backend
	Storage  *dockerstorage.Backend
	Network  *dockernet.Backend
	Cred     *dockercred.Backend
	Tools    *tools.Manager
	Launcher *dockeropenclaw.Launcher

	gatewaySecrets []string
	lastCDPURL     map[string]string
}

// Steps records the order in which Up called each backend (asserted by tests).
type UpResult struct {
	Steps    []string
	Runtime  backend.RuntimeStatus
	Storage  backend.StorageStatus
	Policy   backend.PolicyStatus
	Cred     backend.CredentialStatus
	Tools    tools.ToolsStatus
	Gateway  dockeropenclaw.GatewayStatus
	Launched bool

	BrowserPolicy    backend.PolicyStatus
	GatewayRestarted bool
}

// NewStack wires every backend against one BaseDir so runtime mounts, storage layout, launcher
// state and tools workspace resolve to the same host directories.
func NewStack(cfg StackConfig) *Stack {
	s := &Stack{gatewaySecrets: append([]string(nil), cfg.GatewaySecrets...), lastCDPURL: map[string]string{}}
	s.Runtime = dockerruntime.New(dockerruntime.Config{
		SBXBinary: cfg.SBXBinary, BaseDir: cfg.BaseDir, Runner: cfg.Runner, Prober: cfg.Prober,
	})
	s.Storage = dockerstorage.New(dockerstorage.Config{BaseDir: cfg.BaseDir})
	s.Tools = tools.NewManager(tools.Config{
		SBXBinary: cfg.SBXBinary, BaseDir: cfg.BaseDir, Runner: cfg.Runner,
		StreamStarter: cfg.StreamStarter, Resolver: cfg.BrokerResolver,
	})
	s.Network = dockernet.New(dockernet.Config{
		SBXBinary: cfg.SBXBinary, Runner: cfg.Runner, HTTPSInspection: cfg.HTTPSInspection,
		BrowserBrokerEndpointFunc: s.Tools.BrowserBrokerSandboxEndpoint,
		Resolver:                  cfg.NetResolver,
	})
	var secretRunner dockercred.SecretRunner
	if cfg.Runner != nil {
		secretRunner = cfg.Runner
	}
	s.Cred = dockercred.New(dockercred.Config{SBXBinary: cfg.SBXBinary, Runner: secretRunner, Resolver: cfg.Resolver})
	s.Launcher = dockeropenclaw.New(dockeropenclaw.Config{
		SBXBinary: cfg.SBXBinary, BaseDir: cfg.BaseDir, Runner: cfg.Runner,
		Starter: cfg.GatewayStarter, Prober: cfg.GatewayProber,
		ModelGatewayEndpoint:      cfg.ModelGatewayEndpoint,
		BrowserCDPURLFunc:         s.Tools.BrowserCDPURL,
		GatewayPlaceholderEnvFunc: s.GatewayPlaceholderEnv,
	})
	return s
}

// GatewayPlaceholderEnv returns only the credential backend's bound placeholders (env ->
// kc-ph-*). The browser capability and any broker token are never included (ADR-015): the
// capability lives only in openclaw.json.
func (s *Stack) GatewayPlaceholderEnv(ref backend.WorkloadRef) (map[string]string, error) {
	out := map[string]string{}
	for env, ph := range s.Cred.Placeholders(ref) {
		if env == tools.BrokerTokenEnv {
			continue
		}
		out[env] = ph
	}
	return out, nil
}

// BrowserPolicyIntent returns the intent the network backend applies to the workload's browser
// sandbox: the workload's network allow rules only (no credentials, no browser, so no broker
// rule). It fails closed unless the derived sandbox name is exactly the tools manager's browser
// sandbox name for ref.
func (s *Stack) BrowserPolicyIntent(desired *intent.OpenClawIntent) (*intent.OpenClawIntent, error) {
	ref := backend.WorkloadRefFromIntent(desired)
	want, err := s.Tools.BrowserSandboxNameForRef(ref)
	if err != nil {
		return nil, err
	}
	c := *desired
	c.Name = desired.Name + "-browser"
	c.Credentials = nil
	c.Tools.Browser = false
	c.Tools.BrowserPolicy = nil
	got, err := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(&c))
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("browser sandbox policy target %q does not match browser sandbox %q", got, want)
	}
	return &c, nil
}

// browserSandboxExists reports whether the browser sandbox for desired exists (sbx inspect).
func (s *Stack) browserSandboxExists(ctx context.Context, desired *intent.OpenClawIntent) bool {
	st, err := s.Tools.Status(ctx, backend.WorkloadRefFromIntent(desired))
	return err == nil && st.BrowserReady
}

// WithoutBrowser returns a shallow copy of desired with tools.browser off. The pre-tools policy
// pass uses it: the broker port does not exist yet, so the stricter policy (no broker rule) is
// applied first and the broker rule is added only after tools Reconcile.
func WithoutBrowser(desired *intent.OpenClawIntent) *intent.OpenClawIntent {
	c := *desired
	c.Tools.Browser = false
	c.Tools.BrowserPolicy = nil
	return &c
}

// Up runs runtime, storage, network (OpenClaw sandbox, no broker rule yet), credential,
// network (browser sandbox, when it already exists), tools Reconcile, network re-apply (OpenClaw
// sandbox with the broker rule, plus the browser sandbox), then launcher. The browser sandbox is
// created by tools Reconcile, so on a fresh setup the pre-tools browser-sandbox apply has no
// target and is skipped (sbx refuses rules for an unknown sandbox).
func (s *Stack) Up(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (UpResult, error) {
	var r UpResult
	var err error
	step := func(n string) { r.Steps = append(r.Steps, n) }

	step("runtime")
	if r.Runtime, err = s.Runtime.Ensure(ctx, desired, opts); err != nil {
		return r, fmt.Errorf("runtime: %w", err)
	}
	step("storage")
	if r.Storage, err = s.Storage.EnsureStorage(ctx, desired, opts); err != nil {
		return r, fmt.Errorf("storage: %w", err)
	}
	step("network")
	if r.Policy, err = s.Network.ApplyPolicy(ctx, WithoutBrowser(desired), opts); err != nil {
		return r, fmt.Errorf("network (pre-tools): %w", err)
	}
	step("credential")
	if r.Cred, err = s.Cred.BindCredentials(ctx, desired, opts); err != nil {
		return r, fmt.Errorf("credential: %w", err)
	}
	if err = s.reconcileToolsAndLaunch(ctx, desired, opts, &r); err != nil {
		return r, err
	}
	return r, nil
}

// ReconcileTools re-runs the browser-sandbox policy, tools Reconcile, policy re-apply and
// Launch (the W3-P05 ordering contract for every tools change or broker listener restart).
func (s *Stack) ReconcileTools(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (UpResult, error) {
	var r UpResult
	err := s.reconcileToolsAndLaunch(ctx, desired, opts, &r)
	return r, err
}

func (s *Stack) applyBrowserPolicy(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.PolicyStatus, error) {
	bi, err := s.BrowserPolicyIntent(desired)
	if err != nil {
		return backend.PolicyStatus{}, err
	}
	return s.Network.ApplyPolicy(ctx, bi, opts)
}

func (s *Stack) reconcileToolsAndLaunch(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions, r *UpResult) error {
	var err error
	ref := backend.WorkloadRefFromIntent(desired)
	if desired.Tools.Browser && !opts.DryRun && s.browserSandboxExists(ctx, desired) {
		r.Steps = append(r.Steps, "network-browser")
		if r.BrowserPolicy, err = s.applyBrowserPolicy(ctx, desired, opts); err != nil {
			return fmt.Errorf("network (browser sandbox): %w", err)
		}
	}
	r.Steps = append(r.Steps, "tools")
	if r.Tools, err = s.Tools.Reconcile(ctx, desired, opts); err != nil {
		return fmt.Errorf("tools: %w", err)
	}
	r.Steps = append(r.Steps, "network")
	if r.Policy, err = s.Network.ApplyPolicy(ctx, desired, opts); err != nil {
		return fmt.Errorf("network (post-tools): %w", err)
	}
	if desired.Tools.Browser {
		r.Steps = append(r.Steps, "network-browser")
		if r.BrowserPolicy, err = s.applyBrowserPolicy(ctx, desired, opts); err != nil {
			return fmt.Errorf("network (browser sandbox, post-tools): %w", err)
		}
	}
	// The capability rotates with every new broker: when the CDP URL changed, the running
	// gateway holds a stale openclaw.json, so stop it and launch with the re-rendered config.
	cdp := ""
	if desired.Tools.Browser && !opts.DryRun {
		if cdp, err = s.Tools.BrowserCDPURL(ref); err != nil {
			return fmt.Errorf("tools: browser CDP URL: %w", err)
		}
	}
	prev, seen := s.lastCDPURL[ref.Key()]
	if seen && prev != cdp && !opts.DryRun {
		r.Steps = append(r.Steps, "launcher-restart")
		r.GatewayRestarted = true
		if _, err := s.Launcher.Stop(ctx, ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return fmt.Errorf("launcher stop (CDP URL changed): %w", err)
		}
	}
	r.Steps = append(r.Steps, "launcher")
	if r.Gateway, err = s.Launcher.Launch(ctx, desired, opts); err != nil {
		return fmt.Errorf("launcher: %w", err)
	}
	if !opts.DryRun {
		s.lastCDPURL[ref.Key()] = cdp
	}
	r.Launched = true
	return nil
}

// Down tears everything down (launcher, tools, credential, network, storage, runtime) and
// returns every error (joined). Network also removes the browser sandbox's rules (normally
// already gone with the sandbox), and the launcher's host-only gateway secrets are deleted.
func (s *Stack) Down(ctx context.Context, desired *intent.OpenClawIntent, opts backend.DeleteOptions) error {
	ref := backend.WorkloadRefFromIntent(desired)
	var errs []error
	if _, err := s.Launcher.Stop(ctx, ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("launcher stop: %w", err))
	}
	if err := s.Launcher.DeleteGatewaySecrets(ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("launcher gateway secrets: %w", err))
	}
	delete(s.lastCDPURL, ref.Key())
	if err := s.Tools.Delete(ctx, ref, opts); err != nil {
		errs = append(errs, fmt.Errorf("tools delete: %w", err))
	}
	if err := s.Cred.UnbindCredentials(ctx, ref, opts); err != nil {
		errs = append(errs, fmt.Errorf("credential unbind: %w", err))
	}
	if err := s.Network.DeletePolicy(ctx, ref, opts); err != nil {
		errs = append(errs, fmt.Errorf("network delete: %w", err))
	}
	if bi, err := s.BrowserPolicyIntent(desired); err != nil {
		errs = append(errs, fmt.Errorf("network delete (browser sandbox): %w", err))
	} else if err := s.Network.DeletePolicy(ctx, backend.WorkloadRefFromIntent(bi), opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("network delete (browser sandbox): %w", err))
	}
	if err := s.Storage.DeleteStorage(ctx, ref, opts); err != nil {
		errs = append(errs, fmt.Errorf("storage delete: %w", err))
	}
	if err := s.Runtime.Delete(ctx, ref, opts); err != nil {
		errs = append(errs, fmt.Errorf("runtime delete: %w", err))
	}
	return errors.Join(errs...)
}

// Close stops long-lived goroutines (broker listeners, gateway handles).
func (s *Stack) Close() {
	s.Tools.Close()
	s.Launcher.Close()
}

// runtimeIdentity implements doctor IdentityProbe from the runtime's deterministic sandbox name
// and observed runtime status.
type runtimeIdentity struct {
	rt *dockerruntime.Backend
	tl *tools.Manager
}

func (i runtimeIdentity) SandboxIdentifiers(ctx context.Context, ref backend.WorkloadRef) (map[string]string, error) {
	name, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return nil, err
	}
	st, err := i.rt.Status(ctx, ref)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{"sandbox": name, "state": string(st.State)}
	if bsb, err := i.tl.BrowserSandboxNameForRef(ref); err == nil {
		ids["browserSandbox"] = bsb
	}
	return ids, nil
}

// Doctor wires the W3-P06 doctor: credential probe = credential backend CredentialStatus,
// identity probe from runtime, Secrets = gateway secrets, caller material and the launcher's
// DoctorSecrets(ref) (the browser CDP capability) when available.
func (s *Stack) Doctor(ref backend.WorkloadRef, extraSecrets ...string) *doctordocker.Doctor {
	secrets := append(append([]string(nil), s.gatewaySecrets...), extraSecrets...)
	if ls, err := s.Launcher.DoctorSecrets(ref); err == nil {
		secrets = append(secrets, ls...)
	}
	return &doctordocker.Doctor{
		Runtime:    s.Runtime,
		Policy:     s.Network,
		Credential: s.Cred,
		Gateway:    s.Launcher,
		Tools:      s.Tools,
		Identity:   runtimeIdentity{rt: s.Runtime, tl: s.Tools},
		Secrets:    secrets,
	}
}

// WorkloadDirs returns the managed host directories for ref under baseDir.
func WorkloadDirs(baseDir string, ref backend.WorkloadRef) (sandbox, workspace, state string, err error) {
	sandbox, err = dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return "", "", "", err
	}
	root := filepath.Join(baseDir, sandbox)
	return sandbox, filepath.Join(root, dockerstorage.Tier1MountName), filepath.Join(root, dockerstorage.Tier2MountName), nil
}
