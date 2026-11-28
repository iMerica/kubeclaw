package substrate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/status"
)

// Config configures the Agent Substrate v1.0.1 production RuntimeBackend (ADR-006 / ADR-007).
type Config struct {
	// Client performs Agent Substrate v1.0.1 control-plane operations (ate.dev/v1 + ateapi/v1).
	Client SubstrateClient

	// PreflightChecker executes fail-closed W4-P01 cluster prerequisite checks.
	// If nil and ClusterProbe is set, New constructs a PreflightChecker automatically.
	PreflightChecker *bootstrap.PreflightChecker

	// ClusterProbe supplies live cluster probes when PreflightChecker is nil.
	ClusterProbe bootstrap.ClusterProbe

	// OpenClawImage is the immutable digest-pinned OpenClaw workload image (C-10).
	// Defaults to PinnedOpenClawImage.
	OpenClawImage string

	// WorkerImage is the immutable digest-pinned ateworker-gvisor image (C-10).
	// Defaults to PinnedWorkerImage.
	WorkerImage string

	// SandboxClass selects the Agent Substrate sandbox class. Must remain "gvisor" (C-06).
	SandboxClass string

	// SubstrateNamespace is the Substrate control-plane namespace (defaults to "ate-system").
	SubstrateNamespace string

	// WorkerNamespacePrefix prefixes per-tenant isolated WorkerPool namespaces (C-06).
	WorkerNamespacePrefix string

	// WorkerPoolReplicas sets warm WorkerPool replicas (defaults to 2).
	WorkerPoolReplicas int32

	// ActorCPUMillicores sets Actor CPU limit (defaults to 2000m).
	ActorCPUMillicores int64

	// ActorMemoryBytes sets Actor memory limit (defaults to 2 GiB).
	ActorMemoryBytes int64

	// WorkerPoolCPUMillicores sets WorkerPool pod CPU limit (defaults to max(ActorCPUMillicores, 2000)).
	WorkerPoolCPUMillicores int64

	// WorkerPoolMemoryBytes optionally sets explicit WorkerPool pod memory limit.
	// When zero, automatically padded by WorkerPoolMemoryPaddingBytes (>= +256 MiB).
	// Explicitly under-padded values (< ActorMemoryBytes + 256 MiB) fail closed (C-06).
	WorkerPoolMemoryBytes int64

	// WorkerPoolMemoryPaddingBytes sets the headroom added above ActorMemoryBytes when
	// WorkerPoolMemoryBytes is zero. Defaults to MinWorkerPoolMemoryPaddingBytes (+256 MiB).
	// Explicit values below +256 MiB fail closed (C-06).
	WorkerPoolMemoryPaddingBytes int64

	// PreferredSnapshotFidelity configures ActorTemplate snapshot fidelity.
	// Defaults to SnapshotFidelityMemory. SnapshotFidelityNone is rejected with
	// ErrCapabilityUnsupported (ateapi v1.0.1 has no NONE level, ADR-016.1).
	PreferredSnapshotFidelity SnapshotFidelity

	// GoldenSnapshots toggles golden ActorTemplate snapshots (GOLDEN_SNAPSHOT_MODE).
	// Defaults to true. False never disables runtime snapshots (ADR-016.1).
	GoldenSnapshots *bool

	// SupportsIdleSuspend enables explicit Suspend/Resume using DURABILITY_MODE_SYNCHRONOUS.
	// When false, Suspend and Resume fail closed with backend.ErrCapabilityUnsupported.
	SupportsIdleSuspend bool

	// VolumeKind selects Tier 1/2 storage backing ("external" CSI vs "durableDir").
	// Defaults to VolumeKindExternal (DurabilityTierExternalStorage).
	VolumeKind VolumeKind

	// CSIDriverConfigName names the cluster-scoped CSIDriverConfig when VolumeKind=="external".
	CSIDriverConfigName string

	// IngressAllowedSPIFFEIDs configures atenet-router SPIFFE mTLS allowlist (C-04).
	// Defaults to [DefaultRouterAllowedSPIFFEID].
	IngressAllowedSPIFFEIDs []string

	// ModelGatewayEndpoint is the internal Model Gateway URL rendered into openclaw.json.
	ModelGatewayEndpoint string

	// ActorDeleteTimeout bounds the wait for a deleted Actor to disappear (defaults to
	// DefaultActorDeleteTimeout).
	ActorDeleteTimeout time.Duration

	// WorkerPoolResolveTimeout bounds the wait for a created WorkerPool to resolve gvisor
	// (defaults to DefaultWorkerPoolResolveTimeout).
	WorkerPoolResolveTimeout time.Duration

	// ModelGatewayEndpointFunc, when set, returns the per-workload Model Gateway URL and takes
	// precedence over ModelGatewayEndpoint.
	ModelGatewayEndpointFunc func(backend.WorkloadRef) (string, error)

	// BrowserBrokerEndpoint is the isolated CDP Broker (:9443) URL rendered into openclaw.json.
	BrowserBrokerEndpoint string

	// AllowedOrigins lists explicit non-wildcard Control UI origins for openclaw.json.
	AllowedOrigins []string

	// GatewayPort sets the OpenClaw Gateway port (defaults to 18789).
	GatewayPort int

	// MaxSessionsLimit declares the backend scale ceiling (defaults to 100).
	MaxSessionsLimit int32

	// Now overrides time.Now for deterministic condition timestamps in tests.
	Now func() time.Time
}

func (c Config) goldenSnapshotsEnabled() bool {
	if c.GoldenSnapshots != nil {
		return *c.GoldenSnapshots
	}
	return c.PreferredSnapshotFidelity != SnapshotFidelityNone
}

type preflightSnapshot struct {
	checked           bool
	ready             bool
	sandboxVerified   bool
	cniEnforced       bool
	controlPlaneReady bool
	egressHealthy     bool
	lastResult        backend.PreflightResult
	lastErr           error
}

type trackedResources struct {
	atespace        string
	actorName       string
	workerNamespace string
	workerPoolName  string
	templateNames   []string
}

// Backend implements backend.RuntimeBackend targeting Agent Substrate v1.0.1
// (ate.dev/v1 + ateapi/v1) directly without kagent (ADR-007).
type Backend struct {
	cfg              Config
	client           SubstrateClient
	preflightChecker *bootstrap.PreflightChecker
	now              func() time.Time

	mu        sync.RWMutex
	preflight preflightSnapshot
	tracked   map[string]trackedResources
}

var _ backend.RuntimeBackend = (*Backend)(nil)

// New constructs and validates an Agent Substrate RuntimeBackend.
func New(cfg Config) (*Backend, error) {
	normCfg, err := normalizeAndValidateConfig(cfg)
	if err != nil {
		return nil, err
	}

	checker := normCfg.PreflightChecker
	if checker == nil && normCfg.ClusterProbe != nil {
		checker = bootstrap.NewPreflightChecker(normCfg.ClusterProbe)
	}
	if checker == nil {
		// Delegate even nil probes to bootstrap.PreflightChecker so Preflight fails closed consistently.
		checker = bootstrap.NewPreflightChecker(nil)
	}

	nowFn := normCfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Backend{
		cfg:              normCfg,
		client:           normCfg.Client,
		preflightChecker: checker,
		now:              nowFn,
		tracked:          make(map[string]trackedResources),
	}, nil
}

func normalizeAndValidateConfig(cfg Config) (Config, error) {
	out := cfg
	if strings.TrimSpace(out.OpenClawImage) == "" {
		out.OpenClawImage = PinnedOpenClawImage
	}
	if err := bootstrap.ValidateImageReference(out.OpenClawImage, true); err != nil {
		return Config{}, err
	}

	if strings.TrimSpace(out.WorkerImage) == "" {
		out.WorkerImage = PinnedWorkerImage
	}
	if err := bootstrap.ValidateImageReference(out.WorkerImage, true); err != nil {
		return Config{}, err
	}

	if strings.TrimSpace(out.SandboxClass) == "" {
		out.SandboxClass = GVisorSandboxClass
	}
	if out.SandboxClass != GVisorSandboxClass {
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported sandbox class %q (only %q is allowed, never fall back to runc)", out.SandboxClass, GVisorSandboxClass),
			"set SandboxClass to 'gvisor'", nil)
	}

	if strings.TrimSpace(out.SubstrateNamespace) == "" {
		out.SubstrateNamespace = SubstrateNamespace
	}
	if strings.TrimSpace(out.WorkerNamespacePrefix) == "" {
		out.WorkerNamespacePrefix = DefaultWorkerNamespacePrefix
	}
	if out.WorkerPoolReplicas <= 0 {
		out.WorkerPoolReplicas = DefaultWorkerPoolReplicas
	}
	if out.ActorCPUMillicores <= 0 {
		out.ActorCPUMillicores = DefaultActorCPUMillicores
	}
	if out.ActorMemoryBytes <= 0 {
		out.ActorMemoryBytes = DefaultActorMemoryBytes
	}
	if out.WorkerPoolCPUMillicores <= 0 {
		out.WorkerPoolCPUMillicores = maxInt64(out.ActorCPUMillicores, DefaultActorCPUMillicores)
	}
	if out.WorkerPoolCPUMillicores < out.ActorCPUMillicores {
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("WorkerPool CPU limit (%dm) must be >= Actor CPU limit (%dm)", out.WorkerPoolCPUMillicores, out.ActorCPUMillicores),
			"increase WorkerPoolCPUMillicores", intent.ErrValidation)
	}

	if out.WorkerPoolMemoryPaddingBytes < 0 {
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"WorkerPoolMemoryPaddingBytes must be non-negative",
			"set WorkerPoolMemoryPaddingBytes >= 268435456 (+256 MiB)", intent.ErrValidation)
	}
	if out.WorkerPoolMemoryPaddingBytes == 0 {
		out.WorkerPoolMemoryPaddingBytes = MinWorkerPoolMemoryPaddingBytes
	}
	if out.WorkerPoolMemoryPaddingBytes < MinWorkerPoolMemoryPaddingBytes {
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("WorkerPool memory padding (%d bytes) is below mandatory +%d byte (+256 MiB) minimum (C-06)",
				out.WorkerPoolMemoryPaddingBytes, MinWorkerPoolMemoryPaddingBytes),
			"set WorkerPoolMemoryPaddingBytes to at least 268435456 (+256 MiB)", intent.ErrValidation)
	}

	minWorkerMem := out.ActorMemoryBytes + MinWorkerPoolMemoryPaddingBytes
	if out.WorkerPoolMemoryBytes == 0 {
		out.WorkerPoolMemoryBytes = out.ActorMemoryBytes + out.WorkerPoolMemoryPaddingBytes
	} else if out.WorkerPoolMemoryBytes < minWorkerMem {
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("WorkerPoolMemoryBytes (%d) is below ActorMemoryBytes (%d) + 256 MiB minimum padding (%d) (C-06 / W0-P04)",
				out.WorkerPoolMemoryBytes, out.ActorMemoryBytes, minWorkerMem),
			"increase WorkerPoolMemoryBytes to at least ActorMemoryBytes + 268435456", intent.ErrValidation)
	}

	if out.PreferredSnapshotFidelity == "" || out.PreferredSnapshotFidelity == SnapshotFidelityUnspecified {
		// ADR-016.1: production always snapshots; GoldenSnapshots=false only
		// disables the golden template snapshot, never runtime snapshots.
		out.PreferredSnapshotFidelity = SnapshotFidelityMemory
	}
	if err := validateSnapshotFidelity(out.PreferredSnapshotFidelity, false); err != nil {
		return Config{}, err
	}

	if out.VolumeKind == "" {
		out.VolumeKind = VolumeKindExternal
	}
	switch out.VolumeKind {
	case VolumeKindExternal, VolumeKindDurableDir:
	default:
		return Config{}, backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported volume kind %q", out.VolumeKind),
			"use 'external' or 'durableDir'", intent.ErrValidation)
	}
	if out.VolumeKind == VolumeKindExternal && strings.TrimSpace(out.CSIDriverConfigName) == "" {
		out.CSIDriverConfigName = DefaultCSIDriverConfigName
	}

	if len(out.IngressAllowedSPIFFEIDs) == 0 {
		out.IngressAllowedSPIFFEIDs = []string{DefaultRouterAllowedSPIFFEID}
	} else {
		out.IngressAllowedSPIFFEIDs = slices.Clone(out.IngressAllowedSPIFFEIDs)
	}
	if err := validateSPIFFEIDs(out.IngressAllowedSPIFFEIDs); err != nil {
		return Config{}, err
	}
	slices.Sort(out.IngressAllowedSPIFFEIDs)
	out.IngressAllowedSPIFFEIDs = slices.Compact(out.IngressAllowedSPIFFEIDs)

	if out.GatewayPort == 0 {
		out.GatewayPort = DefaultGatewayPort
	}
	if out.MaxSessionsLimit == 0 {
		out.MaxSessionsLimit = 100
	}
	return out, nil
}

// Preflight delegates to W4-P01 bootstrap.PreflightChecker, failing closed on missing
// certificates.k8s.io/v1beta1, missing gVisor SandboxConfig, missing proxy_arp=1, or
// missing live CNI NetworkPolicy enforcement (NT-01 / C-06). Never falls back to runc.
func (b *Backend) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	res, err := b.preflightChecker.Preflight(ctx)
	snap := summarizePreflight(res, err)

	b.mu.Lock()
	b.preflight = snap
	b.mu.Unlock()

	return res, err
}

// Capabilities dynamically reflects live cluster preflight verification and active
// runtime configuration (C-03, C-06, ADR-006, ADR-011). It never hardcodes
// VerifiedSandboxRuntime=true or CNIEnforced=true when preflight fails.
func (b *Backend) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	if ctx != nil && ctx.Err() != nil {
		return backend.Capabilities{}, ctx.Err()
	}

	res, err := b.Preflight(ctx)
	snap := summarizePreflight(res, err)

	caps := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
	caps.Target = intent.TargetKubernetes

	// Dynamically reflect per-dimension preflight state (NT-01 / C-06).
	caps.Isolation.VerifiedSandboxRuntime = snap.sandboxVerified && snap.controlPlaneReady
	caps.Network.CNIEnforced = snap.cniEnforced
	caps.Network.DefaultDeny = snap.cniEnforced && snap.egressHealthy

	// C-03: SupportsMemorySnapshotWithEnv MUST always remain false.
	caps.Credentials.SupportsMemorySnapshotWithEnv = false
	snapshotsEnabled := b.snapshotsEnabled()
	caps.Storage.SupportsSnapshots = snapshotsEnabled
	caps.Storage.ZeroSecretsInSnapshots = true

	if b.cfg.VolumeKind == VolumeKindDurableDir {
		caps.Storage.DurabilityTier = v1alpha1.DurabilityTierSyncCheckpoint
	} else {
		caps.Storage.DurabilityTier = v1alpha1.DurabilityTierExternalStorage
	}

	// ADR-016.1: expose: env is never advertised on the Kubernetes target.
	caps.Credentials.SupportedExposeModes = []intent.CredentialExposeMode{
		intent.CredentialExposeMediated,
		intent.CredentialExposeGateway,
	}

	caps.Scale.SupportsIdleSuspend = b.cfg.SupportsIdleSuspend
	caps.Scale.MaxSessionsLimit = b.cfg.MaxSessionsLimit
	return caps, nil
}

// snapshotsEnabled is always true on Kubernetes (ADR-016.1): normalized config
// never carries SNAPSHOT_FIDELITY_NONE.
func (b *Backend) snapshotsEnabled() bool {
	return b.cfg.PreferredSnapshotFidelity != SnapshotFidelityNone
}

// Ensure reconciles an isolated OpenClaw runtime on Agent Substrate v1.0.1.
// It runs fail-closed preflight, compiles and audits security invariants (C-03, C-04,
// C-06, C-10), reconciles Atespace/WorkerPool/ActorTemplate/Actor, performs suspended
// synchronous upgrades on template/config changes (ADR-011), and honors scale.minReady
// and scale.idleSuspend (ADR-006).
func (b *Backend) Ensure(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.RuntimeStatus, error) {
	// Always verify cluster security prerequisites fail-closed (NT-01 / C-06).
	pfRes, pfErr := b.Preflight(ctx)
	if pfErr != nil || !pfRes.Ready {
		if pfErr == nil {
			pfErr = backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodeCapabilityUnsupported,
				"cluster failed required security prerequisites (fail-closed, no runc fallback)",
				"remediate failed preflight checks before deploying", nil)
		}
		return backend.RuntimeStatus{}, pfErr
	}

	compiled, err := Compile(desired, b.cfg, opts)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if opts.DryRun {
		plannedActor := compiled.Actor.Clone()
		if desired.Scale.MinReady >= 1 || !desired.Scale.IdleSuspend {
			plannedActor.State = ActorStateRunning
		} else {
			plannedActor.State = ActorStateSuspended
		}
		return b.mapActorToStatus(ref, plannedActor, true), nil
	}

	if b.client == nil {
		return backend.RuntimeStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client before reconciling workloads", nil)
	}

	if _, err := b.client.EnsureAtespace(ctx, compiled.Atespace); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if err := b.ensureResolvedWorkerPool(ctx, compiled.WorkerPool); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if _, err := b.client.EnsureActorTemplate(ctx, compiled.ActorTemplate); err != nil {
		return backend.RuntimeStatus{}, err
	}

	b.recordTracked(ref.Key(), compiled)

	existing, getErr := b.client.GetActor(ctx, compiled.Actor.Atespace, compiled.Actor.Name)
	var activeActor Actor

	switch {
	case getErr == nil:
		// The template revision name hashes generation, config SHA and SPIFFE
		// IDs. A live client that restarted cannot recover those KubeClaw-only
		// fields from ateapi (zero generation and empty SHA), so the template
		// name alone decides for such an Actor.
		metadataUnknown := existing.Generation == 0 && existing.OpenClawConfigSHA256 == ""
		needsUpgrade := existing.TemplateName != compiled.Actor.TemplateName ||
			(!metadataUnknown && (existing.Generation != compiled.Actor.Generation ||
				existing.OpenClawConfigSHA256 != compiled.Actor.OpenClawConfigSHA256 ||
				!slices.Equal(existing.IngressAllowedSPIFFEIDs, compiled.Actor.IngressAllowedSPIFFEIDs))) ||
			opts.ForceReconcile

		activeActor = existing
		if needsUpgrade {
			// ADR-011 / W0-P07: SuspendActor --mode=sync -> UpdateActor (immutable volumes) -> ResumeActor.
			if err := validateVolumeInvariance(existing.Volumes, compiled.Actor.Volumes); err != nil {
				return backend.RuntimeStatus{}, err
			}
			if activeActor.State != ActorStateSuspended {
				activeActor, err = b.client.SuspendActor(ctx, SuspendRequest{
					Atespace:       compiled.Actor.Atespace,
					ActorName:      compiled.Actor.Name,
					DurabilityMode: DurabilityModeSynchronous,
				})
				if err != nil {
					return backend.RuntimeStatus{}, err
				}
			}
			activeActor, err = b.client.UpdateActor(ctx, UpdateActorRequest{
				Atespace:                compiled.Actor.Atespace,
				ActorName:               compiled.Actor.Name,
				TemplateName:            compiled.Actor.TemplateName,
				Generation:              compiled.Actor.Generation,
				Labels:                  compiled.Actor.Labels,
				Annotations:             compiled.Actor.Annotations,
				Volumes:                 compiled.Actor.Volumes,
				OpenClawConfigJSON:      compiled.Actor.OpenClawConfigJSON,
				OpenClawConfigSHA256:    compiled.Actor.OpenClawConfigSHA256,
				IngressAllowedSPIFFEIDs: compiled.Actor.IngressAllowedSPIFFEIDs,
			})
			if err != nil {
				return backend.RuntimeStatus{}, err
			}
		}

		// ADR-006: Keep always-on when scale.minReady >= 1; only keep suspended when
		// minReady == 0 and idleSuspend is explicitly enabled.
		if desired.Scale.MinReady >= 1 || !desired.Scale.IdleSuspend {
			if activeActor.State != ActorStateRunning {
				activeActor, err = b.client.ResumeActor(ctx, compiled.Actor.Atespace, compiled.Actor.Name)
				if err != nil {
					return backend.RuntimeStatus{}, err
				}
			}
		} else if activeActor.State == ActorStateRunning {
			activeActor, err = b.client.SuspendActor(ctx, SuspendRequest{
				Atespace:       compiled.Actor.Atespace,
				ActorName:      compiled.Actor.Name,
				DurabilityMode: DurabilityModeSynchronous,
			})
			if err != nil {
				return backend.RuntimeStatus{}, err
			}
		}

	case errors.Is(getErr, backend.ErrNotFound):
		created, err := b.client.EnsureActor(ctx, compiled.Actor)
		if err != nil {
			return backend.RuntimeStatus{}, err
		}
		activeActor = created
		if desired.Scale.MinReady >= 1 || !desired.Scale.IdleSuspend {
			activeActor, err = b.client.ResumeActor(ctx, compiled.Actor.Atespace, compiled.Actor.Name)
			if err != nil {
				return backend.RuntimeStatus{}, err
			}
		}

	default:
		return backend.RuntimeStatus{}, getErr
	}

	return b.mapActorToStatus(ref, activeActor, true), nil
}

// Delete removes managed runtime resources cleanly and idempotently in reverse
// dependency order (Actor -> ActorTemplates -> WorkerPool -> Atespace).
func (b *Backend) Delete(ctx context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	if err := ref.Validate(); err != nil {
		return err
	}
	if b.client == nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client", nil)
	}

	atespace := atespaceNameForRef(ref)
	actorName := actorNameForRef(ref)
	workerNS := workerNamespaceForTenant(b.cfg.WorkerNamespacePrefix, ref.Namespace)
	workerPool := workerPoolNameForWorkload(ref.Name)

	templateSet := make(map[string]struct{})
	b.mu.Lock()
	if tr, ok := b.tracked[ref.Key()]; ok {
		atespace = tr.atespace
		actorName = tr.actorName
		workerNS = tr.workerNamespace
		workerPool = tr.workerPoolName
		for _, tmpl := range tr.templateNames {
			templateSet[tmpl] = struct{}{}
		}
	}
	b.mu.Unlock()

	// The Actor's worker must outlive it: wait until the Actor is gone before removing
	// templates and the WorkerPool. A DeleteActor error on an Actor already being deleted is
	// resolved by the wait; an Actor still present at the deadline fails Delete and leaves
	// the WorkerPool in place so a retry can finish.
	delErr := b.client.DeleteActor(ctx, atespace, actorName)
	if delErr != nil && errors.Is(delErr, backend.ErrNotFound) {
		delErr = nil
	}
	if err := b.waitActorGone(ctx, atespace, actorName); err != nil {
		if delErr != nil {
			return delErr
		}
		return err
	}

	// Discover ActorTemplates via SubstrateClient so post-restart Delete removes every
	// template revision before DeleteAtespace (preventing orphaned templates/Atespace).
	discovered, listErr := b.client.ListActorTemplates(ctx, atespace)
	if listErr != nil && !errors.Is(listErr, backend.ErrNotFound) {
		return listErr
	}
	for _, tmpl := range discovered {
		templateSet[tmpl.Name] = struct{}{}
	}
	templates := make([]string, 0, len(templateSet))
	for name := range templateSet {
		templates = append(templates, name)
	}
	slices.Sort(templates)

	for _, tmpl := range templates {
		if err := b.client.DeleteActorTemplate(ctx, atespace, tmpl); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return err
		}
	}
	if err := b.client.DeleteWorkerPool(ctx, workerNS, workerPool); err != nil && !errors.Is(err, backend.ErrNotFound) {
		return err
	}
	if err := b.client.DeleteAtespace(ctx, atespace); err != nil && !errors.Is(err, backend.ErrNotFound) {
		return err
	}

	b.mu.Lock()
	delete(b.tracked, ref.Key())
	b.mu.Unlock()
	return nil
}

// Suspend pauses an active workload with DURABILITY_MODE_SYNCHRONOUS when
// SupportsIdleSuspend is enabled, or returns backend.ErrCapabilityUnsupported otherwise.
func (b *Backend) Suspend(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if !b.cfg.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"workload idle suspension is disabled on this production runtime",
			"enable SupportsIdleSuspend to permit synchronous suspend/resume",
			nil,
		)
	}
	if b.client == nil {
		return backend.RuntimeStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client", nil)
	}

	atespace, actorName := b.lookupActorCoords(ref)
	actor, err := b.client.GetActor(ctx, atespace, actorName)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	if actor.State != ActorStateSuspended {
		actor, err = b.client.SuspendActor(ctx, SuspendRequest{
			Atespace:       atespace,
			ActorName:      actorName,
			DurabilityMode: DurabilityModeSynchronous,
		})
		if err != nil {
			return backend.RuntimeStatus{}, err
		}
	}
	if !b.hasCheckedPreflight() {
		_, _ = b.Preflight(ctx)
	}
	return b.mapActorToStatus(ref, actor, b.isPreflightVerified()), nil
}

// Resume reactivates a suspended workload when SupportsIdleSuspend is enabled,
// or returns backend.ErrCapabilityUnsupported otherwise.
func (b *Backend) Resume(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if !b.cfg.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"workload resume is disabled because idle suspension is not enabled on this production runtime",
			"enable SupportsIdleSuspend to permit synchronous suspend/resume",
			nil,
		)
	}
	pfRes, pfErr := b.Preflight(ctx)
	if pfErr != nil || !pfRes.Ready {
		if pfErr == nil {
			pfErr = backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodeCapabilityUnsupported,
				"cluster failed required security prerequisites before resume (fail-closed)",
				"remediate failed preflight checks before resuming", nil)
		}
		return backend.RuntimeStatus{}, pfErr
	}
	if b.client == nil {
		return backend.RuntimeStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client", nil)
	}

	atespace, actorName := b.lookupActorCoords(ref)
	actor, err := b.client.ResumeActor(ctx, atespace, actorName)
	if err != nil {
		return backend.RuntimeStatus{}, err
	}
	return b.mapActorToStatus(ref, actor, true), nil
}

// Status inspects current runtime lifecycle state and returns backend-neutral
// RuntimeStatus and metav1.Condition values without leaking Substrate internals.
func (b *Backend) Status(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if b.client == nil {
		return backend.RuntimeStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client", nil)
	}

	atespace, actorName := b.lookupActorCoords(ref)
	actor, err := b.client.GetActor(ctx, atespace, actorName)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return backend.RuntimeStatus{
				Ref:     ref,
				State:   backend.WorkloadStateNotFound,
				Message: "managed workload runtime not found",
			}, err
		}
		return backend.RuntimeStatus{}, err
	}

	if !b.hasCheckedPreflight() {
		_, _ = b.Preflight(ctx)
	}
	return b.mapActorToStatus(ref, actor, b.isPreflightVerified()), nil
}

func (b *Backend) recordTracked(key string, compiled *CompiledWorkload) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tr := b.tracked[key]
	tr.atespace = compiled.Actor.Atespace
	tr.actorName = compiled.Actor.Name
	tr.workerNamespace = compiled.WorkerPool.Namespace
	tr.workerPoolName = compiled.WorkerPool.Name
	if !slices.Contains(tr.templateNames, compiled.ActorTemplate.Name) {
		tr.templateNames = append(tr.templateNames, compiled.ActorTemplate.Name)
	}
	b.tracked[key] = tr
}

func (b *Backend) lookupActorCoords(ref backend.WorkloadRef) (string, string) {
	b.mu.RLock()
	tr, ok := b.tracked[ref.Key()]
	b.mu.RUnlock()
	if ok && tr.atespace != "" && tr.actorName != "" {
		return tr.atespace, tr.actorName
	}
	return atespaceNameForRef(ref), actorNameForRef(ref)
}

func (b *Backend) hasCheckedPreflight() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.preflight.checked
}

func (b *Backend) isPreflightVerified() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.preflight.checked && b.preflight.ready && b.preflight.sandboxVerified
}

// mapActorToStatus converts internal Agent Substrate Actor states into backend-neutral
// RuntimeStatus and metav1.Condition entries with zero leaked Substrate terminology.
func (b *Backend) mapActorToStatus(ref backend.WorkloadRef, actor Actor, preflightVerified bool) backend.RuntimeStatus {
	now := metav1.NewTime(b.now().UTC())
	if ref.Target == "" {
		ref.Target = intent.TargetKubernetes
	}

	st := backend.RuntimeStatus{
		Ref:                ref,
		ObservedGeneration: actor.Generation,
		Endpoint:           sanitizeNeutralEndpoint(ref, b.cfg.GatewayPort),
	}

	browserEnabled := actor.Annotations[AnnotationBrowserEnabled] == "true"
	unsafeEnvActive := actor.Annotations[AnnotationUnsafeEnvActive] == "true"

	var sandboxCond metav1.Condition
	var readyCond metav1.Condition

	switch actor.State {
	case ActorStateRunning:
		st.State = backend.WorkloadStateRunning
		st.SandboxVerified = preflightVerified && actor.SandboxClass == GVisorSandboxClass
		st.Ready = st.SandboxVerified
		st.BrowserReady = st.Ready && browserEnabled
		if st.Ready {
			st.Message = "isolated workload is running"
			sandboxCond = metav1.Condition{
				Type:               status.ConditionSandboxVerified,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: actor.Generation,
				LastTransitionTime: now,
				Reason:             status.ReasonReady,
				Message:            "sandbox isolation boundary verified",
			}
			readyCond = metav1.Condition{
				Type:               status.ConditionReady,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: actor.Generation,
				LastTransitionTime: now,
				Reason:             status.ReasonReady,
				Message:            "isolated workload is ready",
			}
		} else {
			st.State = backend.WorkloadStateDegraded
			st.Message = "sandbox isolation verification pending"
			sandboxCond = metav1.Condition{
				Type:               status.ConditionSandboxVerified,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: actor.Generation,
				LastTransitionTime: now,
				Reason:             status.ReasonSandboxUnavailable,
				Message:            "sandbox isolation boundary is not verified",
			}
			readyCond = metav1.Condition{
				Type:               status.ConditionReady,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: actor.Generation,
				LastTransitionTime: now,
				Reason:             status.ReasonSandboxUnavailable,
				Message:            "workload is not ready because sandbox verification failed",
			}
		}

	case ActorStateSuspended:
		st.State = backend.WorkloadStateSuspended
		st.Ready = false
		st.SandboxVerified = false
		st.Message = "isolated workload is suspended"
		sandboxCond = metav1.Condition{
			Type:               status.ConditionSandboxVerified,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonSuspended,
			Message:            "isolated workload is suspended",
		}
		readyCond = metav1.Condition{
			Type:               status.ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonSuspended,
			Message:            "isolated workload is suspended",
		}

	case ActorStateCreating, ActorStateResuming, ActorStateSuspending:
		st.State = backend.WorkloadStateProvisioning
		st.Ready = false
		st.SandboxVerified = false
		st.Message = "isolated workload is reconciling"
		sandboxCond = metav1.Condition{
			Type:               status.ConditionSandboxVerified,
			Status:             metav1.ConditionUnknown,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonReconciling,
			Message:            "sandbox lifecycle transition in progress",
		}
		readyCond = metav1.Condition{
			Type:               status.ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonReconciling,
			Message:            "isolated workload is reconciling",
		}

	case ActorStateFailed:
		st.State = backend.WorkloadStateFailed
		st.Ready = false
		st.SandboxVerified = false
		st.Message = "isolated workload failed"
		sandboxCond = metav1.Condition{
			Type:               status.ConditionSandboxVerified,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonFailed,
			Message:            "isolated workload failed to verify sandbox runtime",
		}
		readyCond = metav1.Condition{
			Type:               status.ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonFailed,
			Message:            "isolated workload failed",
		}

	default:
		st.State = backend.WorkloadStatePending
		st.Ready = false
		st.SandboxVerified = false
		st.Message = "isolated workload is pending"
		sandboxCond = metav1.Condition{
			Type:               status.ConditionSandboxVerified,
			Status:             metav1.ConditionUnknown,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonReconciling,
			Message:            "waiting for sandbox initialization",
		}
		readyCond = metav1.Condition{
			Type:               status.ConditionReady,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonReconciling,
			Message:            "isolated workload is pending",
		}
	}

	st.Conditions = []metav1.Condition{readyCond, sandboxCond}
	if unsafeEnvActive {
		st.Warnings = append(st.Warnings, "unsafe environment credentials active; runtime snapshots disabled (C-03)")
		st.Conditions = append(st.Conditions, metav1.Condition{
			Type:               status.ConditionCredentialsMediated,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: actor.Generation,
			LastTransitionTime: now,
			Reason:             status.ReasonUnsafeEnvCredentialsActive,
			Message:            "One or more credentials use expose=env; secret material is not mediated.",
		})
	}
	if b.cfg.VolumeKind == VolumeKindDurableDir {
		st.Warnings = append(st.Warnings, "degraded durability mode active: synchronous checkpoints required on suspend")
	}

	slices.SortFunc(st.Conditions, func(a, b metav1.Condition) int {
		return strings.Compare(a.Type, b.Type)
	})
	return st
}

// sanitizeNeutralEndpoint returns a backend-neutral internal service endpoint
// without exposing internal Substrate path segments or resource names.
func sanitizeNeutralEndpoint(ref backend.WorkloadRef, port int) string {
	ns := sanitizeDNSLabel(ref.Namespace)
	if ns == "" {
		ns = "default"
	}
	name := sanitizeDNSLabel(ref.Name)
	if name == "" {
		name = "openclaw"
	}
	if port <= 0 {
		port = DefaultGatewayPort
	}
	return fmt.Sprintf("https://%s.%s.svc.cluster.local:%d", name, ns, port)
}

func summarizePreflight(res backend.PreflightResult, err error) preflightSnapshot {
	snap := preflightSnapshot{
		checked:    true,
		ready:      err == nil && res.Ready,
		lastResult: res,
		lastErr:    err,
	}
	checkPassed := make(map[string]bool, len(res.Checks))
	for _, ch := range res.Checks {
		checkPassed[ch.Name] = ch.Passed
	}
	snap.sandboxVerified = checkPassed["gvisor-sandboxconfig"] &&
		checkPassed["certificates-v1beta1-api"] &&
		checkPassed["node-proxy-arp"]
	snap.cniEnforced = checkPassed["cni-networkpolicy-enforcement"]
	snap.controlPlaneReady = checkPassed["substrate-control-plane"]
	snap.egressHealthy = checkPassed["substrate-control-plane"] &&
		checkPassed["substrate-trust-bundles"] &&
		checkPassed["egress-dns-lookup-family"]
	return snap
}

// ensureResolvedWorkerPool creates or updates the workload's WorkerPool and waits until its
// status resolves sandbox class gvisor to the gvisor SandboxConfig. Preflight cannot check a
// pool that does not exist yet, so this is where gVisor resolution is proven before any Actor
// is created. A pool that never resolves fails closed (no runc fallback).
func (b *Backend) ensureResolvedWorkerPool(ctx context.Context, spec WorkerPool) error {
	timeout := b.cfg.WorkerPoolResolveTimeout
	if timeout <= 0 {
		timeout = DefaultWorkerPoolResolveTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		wp, err := b.client.EnsureWorkerPool(ctx, spec)
		if err != nil {
			return err
		}
		if wp.ResolvedSandboxClasses[GVisorSandboxClass] == GVisorSandboxConfigName {
			return nil
		}
		if !time.Now().Before(deadline) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("WorkerPool %s/%s did not resolve sandbox class %s to %s within %s (fail closed, no runc fallback)",
					spec.Namespace, spec.Name, GVisorSandboxClass, GVisorSandboxConfigName, timeout),
				"verify SandboxConfig gvisor-default and the gVisor worker image", nil)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// Prepare creates the workload's Atespace, gvisor-resolved WorkerPool (and so its worker
// Namespace), ActorTemplate and a not-yet-resumed Actor. Composed stacks call it before the network backend,
// which writes the CNI NetworkPolicy into the worker Namespace and the EgressPolicy into the
// Atespace (a child of the Actor); no workload runs until Ensure resumes it, after policy is in place. It is idempotent and
// fails closed on preflight like Ensure.
func (b *Backend) Prepare(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) error {
	pfRes, pfErr := b.Preflight(ctx)
	if pfErr != nil || !pfRes.Ready {
		if pfErr == nil {
			pfErr = backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodeCapabilityUnsupported,
				"cluster failed required security prerequisites (fail-closed, no runc fallback)",
				"remediate failed preflight checks before deploying", nil)
		}
		return pfErr
	}
	compiled, err := Compile(desired, b.cfg, opts)
	if err != nil {
		return err
	}
	if opts.DryRun {
		return nil
	}
	if b.client == nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"substrate client is not configured", "configure Config.Client before reconciling workloads", nil)
	}
	if _, err := b.client.EnsureAtespace(ctx, compiled.Atespace); err != nil {
		return err
	}
	if err := b.ensureResolvedWorkerPool(ctx, compiled.WorkerPool); err != nil {
		return err
	}
	if _, err := b.client.EnsureActorTemplate(ctx, compiled.ActorTemplate); err != nil {
		return err
	}
	// ateapi EgressPolicy is a child of the Actor, so the Actor must exist before policy is
	// applied. It is created but not resumed: nothing runs until Ensure.
	if _, err := b.client.GetActor(ctx, compiled.Actor.Atespace, compiled.Actor.Name); err != nil {
		if !errors.Is(err, backend.ErrNotFound) {
			return err
		}
		if _, err := b.client.EnsureActor(ctx, compiled.Actor); err != nil {
			return err
		}
	}
	return nil
}

// waitActorGone polls until the Actor is NotFound or the delete timeout elapses.
func (b *Backend) waitActorGone(ctx context.Context, atespace, name string) error {
	timeout := b.cfg.ActorDeleteTimeout
	if timeout <= 0 {
		timeout = DefaultActorDeleteTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		_, err := b.client.GetActor(ctx, atespace, name)
		if errors.Is(err, backend.ErrNotFound) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeTransient,
				fmt.Sprintf("actor %s/%s still present %s after delete; WorkerPool kept so deletion can finish", atespace, name, timeout),
				"retry Delete", nil)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
