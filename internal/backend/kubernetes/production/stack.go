// Package production composes the real Kubernetes/Agent Substrate backends (substrate runtime, storage, network, credential, model
// gateway, telemetry) into one backend.Backend and wires the cross-backend contracts the W4
// phases left to integration: one shared network.ContributionRegistry (single EgressPolicy
// writer), an ActorResolver that matches the substrate backend's actor naming, and telemetry
// producers wired to telemetry.NewEmitter.
package production

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/storage"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ActorDirectory maps the network backend's (atespace, EgressPolicy name) key to the Agent
// Substrate Actor name. Names come from substrate.Compile, so the network/ateapi client and the
// runtime backend always address the same Atespace and Actor. Unknown keys fail closed.
type ActorDirectory struct {
	cfg substrate.Config

	mu     sync.RWMutex
	actors map[string]string // atespace + "\x00" + policyName -> actor
}

// NewActorDirectory returns a directory that derives names with the given substrate config.
func NewActorDirectory(cfg substrate.Config) *ActorDirectory {
	return &ActorDirectory{cfg: cfg, actors: map[string]string{}}
}

// Names returns the substrate-compiled Atespace and Actor names for desired.
func (d *ActorDirectory) Names(desired *intent.OpenClawIntent) (atespace, actor string, err error) {
	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()
	cw, err := substrate.Compile(desired, cfg, backend.ApplyOptions{})
	if err != nil {
		return "", "", err
	}
	return cw.Atespace.Name, cw.Actor.Name, nil
}

// Register records desired's (atespace, policy) -> actor mapping and returns the names. It fails
// closed if the network backend's atespace naming disagrees with the substrate backend's.
func (d *ActorDirectory) Register(desired *intent.OpenClawIntent) (atespace, actor string, err error) {
	atespace, actor, err = d.Names(desired)
	if err != nil {
		return "", "", err
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if got := network.AtespaceNameForRef(ref); got != atespace {
		return "", "", fmt.Errorf("atespace naming mismatch: network %q, substrate %q", got, atespace)
	}
	if got := credential.AtespaceNameForRef(ref); got != atespace {
		return "", "", fmt.Errorf("atespace naming mismatch: credential %q, substrate %q", got, atespace)
	}
	d.mu.Lock()
	d.actors[atespace+"\x00"+network.EgressPolicyNameForRef(ref)] = actor
	d.mu.Unlock()
	return atespace, actor, nil
}

// Resolve implements network.ActorResolver.
func (d *ActorDirectory) Resolve(atespace, policyName string) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	a, ok := d.actors[atespace+"\x00"+policyName]
	if !ok {
		return "", fmt.Errorf("no actor registered for atespace %q policy %q", atespace, policyName)
	}
	return a, nil
}

// StackConfig carries fully built backend configs. Network must already hold its clients (from
// network.NewLiveConfig in live runs); Registry is shared by network and credential.
type StackConfig struct {
	Registry  *network.ContributionRegistry
	Directory *ActorDirectory
	Network   network.Config
	Cred      credential.Config
	Substrate substrate.Config
	Storage   storage.Config
	Model     model.Options
	Telemetry telemetry.Options
	// Sink receives composer-emitted telemetry (policy decision, credential mediation, runtime
	// state, sandbox verification, preflight failure) through telemetry.NewEmitter.
	Sink telemetry.Sink
	// SkipRuntime leaves runtime Ensure/Delete out of Up/Down (used live when no substrate
	// SubstrateClient exists; see blocker B1 in the evidence doc).
	SkipRuntime bool
	// SkipStorage leaves storage out of Up/Down and Capabilities: persistence is the runtime's
	// durableDir only (no object store; used by kubeclaw deploy until live storage lands).
	SkipStorage bool
	// TelemetryConfig, when Enabled, is applied by Up through ConfigureTelemetry.
	TelemetryConfig backend.TelemetryConfig
}

// Stack is the composed production backend.
type Stack struct {
	Registry  *network.ContributionRegistry
	Directory *ActorDirectory
	Net       *network.Backend
	Cred      *credential.Backend
	Runtime   *substrate.Backend
	Storage   *storage.Backend
	Model     *model.ModelGateway
	Tel       *telemetry.Telemetry

	sink        telemetry.Sink
	skipRuntime bool
	skipStorage bool
	telCfg      backend.TelemetryConfig
}

// NewStack builds every backend. The network and credential configs are forced onto the same
// registry; a mismatch is an error rather than a silent second writer.
func NewStack(cfg StackConfig) (*Stack, error) {
	if cfg.Registry == nil || cfg.Directory == nil {
		return nil, errors.New("stack requires a ContributionRegistry and an ActorDirectory")
	}
	if cfg.Network.CredentialContributions != nil && cfg.Network.CredentialContributions != cfg.Registry {
		return nil, errors.New("network config uses a different ContributionRegistry")
	}
	if cfg.Cred.EgressContributions != nil && cfg.Cred.EgressContributions != cfg.Registry {
		return nil, errors.New("credential config uses a different ContributionRegistry")
	}
	cfg.Network.CredentialContributions = cfg.Registry
	cfg.Cred.EgressContributions = cfg.Registry
	// One snapshot policy for the whole stack (C-03): storage and credential follow the runtime's
	// resolution (empty/UNSPECIFIED -> MEMORY, or NONE when GoldenSnapshots is explicitly false).
	fid := storage.ResolveConfigSnapshotFidelity(cfg.Substrate.PreferredSnapshotFidelity, cfg.Substrate.GoldenSnapshots)
	golden := fid != substrate.SnapshotFidelityNone
	if cfg.Substrate.GoldenSnapshots != nil {
		golden = *cfg.Substrate.GoldenSnapshots
	}
	cfg.Storage.PreferredSnapshotFidelity = cfg.Substrate.PreferredSnapshotFidelity
	cfg.Storage.GoldenSnapshots = cfg.Substrate.GoldenSnapshots
	cfg.Cred.SnapshotFidelity = string(fid)
	cfg.Cred.MemorySnapshotsEnabled = fid == substrate.SnapshotFidelityMemory
	cfg.Cred.GoldenSnapshotsEnabled = golden
	if cfg.Sink == nil {
		cfg.Sink = telemetry.NoopSink{}
	}
	s := &Stack{Registry: cfg.Registry, Directory: cfg.Directory, sink: cfg.Sink, skipRuntime: cfg.SkipRuntime, skipStorage: cfg.SkipStorage, telCfg: cfg.TelemetryConfig}
	var err error
	if s.Net, err = network.New(cfg.Network); err != nil {
		return nil, fmt.Errorf("network: %w", err)
	}
	if s.Cred, err = credential.New(cfg.Cred); err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	if s.Model, err = model.New(cfg.Model); err != nil {
		return nil, fmt.Errorf("model: %w", err)
	}
	// The model backend is the single source of the per-workload gateway address.
	if cfg.Substrate.ModelGatewayEndpointFunc == nil && cfg.Substrate.ModelGatewayEndpoint == "" {
		gw := s.Model
		cfg.Substrate.ModelGatewayEndpointFunc = func(ref backend.WorkloadRef) (string, error) { return gw.Endpoint(ref), nil }
	}
	// Naming and the runtime compile from the same substrate config.
	cfg.Directory.mu.Lock()
	cfg.Directory.cfg = cfg.Substrate
	cfg.Directory.mu.Unlock()
	if s.Runtime, err = substrate.New(cfg.Substrate); err != nil {
		return nil, fmt.Errorf("substrate: %w", err)
	}
	if !cfg.SkipStorage {
		if s.Storage, err = storage.New(cfg.Storage); err != nil {
			return nil, fmt.Errorf("storage: %w", err)
		}
	}
	if s.Tel, err = telemetry.New(cfg.Telemetry); err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}
	return s, nil
}

// Emitter returns a telemetry emitter for ref on the stack sink.
func (s *Stack) Emitter(ref backend.WorkloadRef, canaries ...string) *telemetry.Emitter {
	return telemetry.NewEmitter(ref, s.sink, canaries...)
}

// UpResult records step order and statuses.
type UpResult struct {
	Steps    []string
	Atespace string
	Actor    string
	Storage  backend.StorageStatus
	Cred     backend.CredentialStatus
	Policy   backend.PolicyStatus
	Gateway  backend.GatewayStatus
	Runtime  backend.RuntimeStatus
	Tel      backend.TelemetryStatus

	Preflight    backend.PreflightResult
	PreflightErr error
}

// Up runs preflight, runtime prepare (Atespace + WorkerPool, no Actor), storage, credential (publishes the contribution), network (single
// EgressPolicy writer, merges the contribution), model gateway, then runtime. Every outcome is
// emitted through telemetry.NewEmitter.
func (s *Stack) Up(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (UpResult, error) {
	var r UpResult
	var err error
	ref := backend.WorkloadRefFromIntent(desired)
	em := s.Emitter(ref)
	step := func(n string) { r.Steps = append(r.Steps, n) }

	if r.Atespace, r.Actor, err = s.Directory.Register(desired); err != nil {
		return r, fmt.Errorf("naming: %w", err)
	}
	step("preflight")
	pf, pfErr := s.Runtime.Preflight(ctx)
	for _, c := range pf.FailedRequired() {
		_ = em.EmitPreflightFailure(ctx, c.Name, c.Message)
	}
	r.Preflight, r.PreflightErr = pf, pfErr
	if pfErr != nil {
		_ = em.EmitSandboxVerification(ctx, false, "runsc", "preflight failed")
		// Preflight gates runtime provisioning (substrate Ensure re-checks it and fails closed).
		// When the stack does not provision the runtime (SkipRuntime), the failure is recorded
		// and emitted, and the remaining backends still reconcile.
		if !s.skipRuntime {
			return r, fmt.Errorf("preflight: %w", pfErr)
		}
	} else {
		_ = em.EmitSandboxVerification(ctx, true, "runsc", "gvisor SandboxConfig verified")
	}

	if !s.skipRuntime {
		// Atespace and worker Namespace must exist before network writes policy into them.
		step("runtime-prepare")
		if err = s.Runtime.Prepare(ctx, desired, opts); err != nil {
			return r, fmt.Errorf("runtime prepare: %w", err)
		}
	}
	if !s.skipStorage {
		step("storage")
		if r.Storage, err = s.Storage.EnsureStorage(ctx, desired, opts); err != nil {
			return r, fmt.Errorf("storage: %w", err)
		}
	}
	step("credential")
	if r.Cred, err = s.Cred.BindCredentials(ctx, desired, opts); err != nil {
		for _, c := range desired.Credentials {
			_ = em.EmitCredentialMediation(ctx, c.Name, string(c.Expose), "denied", firstHost(c.Hosts))
		}
		return r, fmt.Errorf("credential: %w", err)
	}
	for _, c := range desired.Credentials {
		_ = em.EmitCredentialMediation(ctx, c.Name, string(c.Expose), "bound", firstHost(c.Hosts))
	}
	step("network")
	if r.Policy, err = s.Net.ApplyPolicy(ctx, desired, opts); err != nil {
		_ = em.EmitPolicyDecision(ctx, "deny", "*", 0, "*", "apply", "policy apply failed closed")
		return r, fmt.Errorf("network: %w", err)
	}
	for _, a := range desired.Network.Allow {
		_ = em.EmitPolicyDecision(ctx, "allow", a.Host, a.Port, a.Protocol, "allow", "compiled into EgressPolicy")
	}
	_ = em.EmitPolicyDecision(ctx, "deny", "*", 0, "*", "default", "default deny")
	step("model-gateway")
	if r.Gateway, err = s.Model.ReconcileGateway(ctx, desired, opts); err != nil {
		return r, fmt.Errorf("model gateway: %w", err)
	}
	if s.telCfg.Enabled {
		step("telemetry")
		if r.Tel, err = s.Tel.ConfigureTelemetry(ctx, desired, s.telCfg, opts); err != nil {
			return r, fmt.Errorf("telemetry: %w", err)
		}
	}
	if !s.skipRuntime {
		step("runtime")
		if r.Runtime, err = s.Runtime.Ensure(ctx, desired, opts); err != nil {
			_ = em.EmitRuntimeState(ctx, backend.WorkloadStateFailed, "runtime ensure failed")
			return r, fmt.Errorf("runtime: %w", err)
		}
		_ = em.EmitRuntimeState(ctx, r.Runtime.State, "runtime ensured")
	}
	return r, nil
}

// Down tears down in reverse order. Credential unbind revokes credential rules from the live
// EgressPolicy (network RevokeCredentials) before the policy itself is deleted.
func (s *Stack) Down(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	var errs []error
	if !s.skipRuntime {
		if err := s.Runtime.Delete(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
			errs = append(errs, fmt.Errorf("runtime delete: %w", err))
		}
	}
	if err := s.Model.DeleteGateway(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("model gateway delete: %w", err))
	}
	if err := s.Cred.UnbindCredentials(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("credential unbind: %w", err))
	}
	if err := s.Net.DeletePolicy(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("network delete: %w", err))
	}
	if !s.skipStorage {
		if err := s.Storage.DeleteStorage(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
			errs = append(errs, fmt.Errorf("storage delete: %w", err))
		}
	}
	if err := s.Tel.DeleteTelemetry(ctx, ref, opts); err != nil && !errors.Is(err, backend.ErrNotFound) {
		errs = append(errs, fmt.Errorf("telemetry delete: %w", err))
	}
	_ = s.Emitter(ref).EmitRuntimeState(ctx, backend.WorkloadStateNotFound, "deleted")
	return errors.Join(errs...)
}

func firstHost(h []string) string {
	if len(h) == 0 {
		return ""
	}
	return h[0]
}

// Backend returns the composed backend.Backend. Its NetworkPolicy view publishes the credential
// contribution for the same generation before applying policy, which is the composer's ordering
// contract (credential before network); it never skips the merge.
func (s *Stack) Backend() backend.Backend { return &composite{s: s} }

type composite struct{ s *Stack }

func (c *composite) Target() intent.RuntimeTarget { return intent.TargetKubernetes }
func (c *composite) Name() string                 { return "kubernetes-agent-substrate-production" }

// Capabilities merges the live-reported runtime capabilities with each backend's own section.
func (c *composite) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	caps, err := c.s.Runtime.Capabilities(ctx)
	if err != nil {
		return caps, err
	}
	caps.ModelGateway = model.Capabilities()
	caps.Telemetry = telemetry.Capabilities()
	if c.s.skipStorage {
		return caps, nil
	}
	sc, err := c.s.Storage.Capabilities(ctx)
	if err != nil {
		return caps, err
	}
	caps.Storage = sc
	return caps, nil
}

func (c *composite) Runtime() backend.RuntimeBackend             { return c.s.Runtime }
func (c *composite) NetworkPolicy() backend.NetworkPolicyBackend { return orderedNetwork{c.s} }
func (c *composite) Credentials() backend.CredentialBackend      { return c.s.Cred }
func (c *composite) ModelGateway() backend.ModelGatewayBackend   { return c.s.Model }
func (c *composite) Storage() backend.StorageBackend             { return c.s.Storage }
func (c *composite) Telemetry() backend.TelemetryBackend         { return c.s.Tel }

type orderedNetwork struct{ s *Stack }

func (o orderedNetwork) ApplyPolicy(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.PolicyStatus, error) {
	if _, _, err := o.s.Directory.Register(desired); err != nil {
		return backend.PolicyStatus{}, err
	}
	if hasMediated(desired) {
		if _, err := o.s.Cred.BindCredentials(ctx, desired, opts); err != nil {
			return backend.PolicyStatus{}, err
		}
	}
	return o.s.Net.ApplyPolicy(ctx, desired, opts)
}

func (o orderedNetwork) DeletePolicy(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	return o.s.Net.DeletePolicy(ctx, ref, opts)
}

func (o orderedNetwork) VerifyEnforcement(ctx context.Context, ref backend.WorkloadRef) (backend.PolicyStatus, error) {
	return o.s.Net.VerifyEnforcement(ctx, ref)
}

func hasMediated(desired *intent.OpenClawIntent) bool {
	for _, c := range desired.Credentials {
		if c.Expose == intent.CredentialExposeMediated {
			return true
		}
	}
	return false
}
