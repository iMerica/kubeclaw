package substrate

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// SubstrateClient defines the pluggable control-plane client for Agent Substrate v1.0.1
// (ate.dev/v1 WorkerPool CRs + ateapi/v1 Control gRPC operations).
type SubstrateClient interface {
	EnsureAtespace(ctx context.Context, spec Atespace) (Atespace, error)
	DeleteAtespace(ctx context.Context, name string) error

	EnsureWorkerPool(ctx context.Context, spec WorkerPool) (WorkerPool, error)
	DeleteWorkerPool(ctx context.Context, namespace, name string) error

	EnsureActorTemplate(ctx context.Context, spec ActorTemplate) (ActorTemplate, error)
	ListActorTemplates(ctx context.Context, atespace string) ([]ActorTemplate, error)
	DeleteActorTemplate(ctx context.Context, atespace, name string) error

	GetActor(ctx context.Context, atespace, name string) (Actor, error)
	EnsureActor(ctx context.Context, spec Actor) (Actor, error)
	UpdateActor(ctx context.Context, req UpdateActorRequest) (Actor, error)
	SuspendActor(ctx context.Context, req SuspendRequest) (Actor, error)
	ResumeActor(ctx context.Context, atespace, name string) (Actor, error)
	DeleteActor(ctx context.Context, atespace, name string) error
}

// ClientCall records a single operation invoked against FakeSubstrateClient.
type ClientCall struct {
	Operation      string
	Atespace       string
	Namespace      string
	Name           string
	DurabilityMode DurabilityMode
}

// FakeClientFaults injects deterministic errors into FakeSubstrateClient for testing.
type FakeClientFaults struct {
	EnsureAtespaceErr      error
	DeleteAtespaceErr      error
	EnsureWorkerPoolErr    error
	DeleteWorkerPoolErr    error
	EnsureActorTemplateErr error
	ListActorTemplatesErr  error
	DeleteActorTemplateErr error
	GetActorErr            error
	EnsureActorErr         error
	UpdateActorErr         error
	SuspendActorErr        error
	ResumeActorErr         error
	DeleteActorErr         error
}

// FakeSubstrateClient is a thread-safe in-memory SubstrateClient implementing real
// Agent Substrate v1.0.1 admission and lifecycle invariants (digest pinning, 64 MiB
// WorkerPool overhead, suspended UpdateActor with immutable volumes, non-empty Atespace
// deletion protection).
type FakeSubstrateClient struct {
	mu          sync.RWMutex
	atespaces   map[string]Atespace
	workerPools map[string]WorkerPool
	templates   map[string]ActorTemplate
	actors      map[string]Actor
	calls       []ClientCall
	faults      FakeClientFaults
	now         func() time.Time
	uidSeq      int64
}

var _ SubstrateClient = (*FakeSubstrateClient)(nil)

// NewFakeSubstrateClient constructs an initialized in-memory FakeSubstrateClient.
func NewFakeSubstrateClient() *FakeSubstrateClient {
	return &FakeSubstrateClient{
		atespaces:   make(map[string]Atespace),
		workerPools: make(map[string]WorkerPool),
		templates:   make(map[string]ActorTemplate),
		actors:      make(map[string]Actor),
		now:         time.Now,
	}
}

// SetFaults configures fault injection hooks on the fake client.
func (f *FakeSubstrateClient) SetFaults(faults FakeClientFaults) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = faults
}

// Calls returns a copy of all recorded client calls in invocation order.
func (f *FakeSubstrateClient) Calls() []ClientCall {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Clone(f.calls)
}

// ResetCalls clears recorded client call history.
func (f *FakeSubstrateClient) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// GetAtespace inspects a stored Atespace for test assertions.
func (f *FakeSubstrateClient) GetAtespace(name string) (Atespace, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	a, ok := f.atespaces[name]
	return a.Clone(), ok
}

// GetWorkerPool inspects a stored WorkerPool for test assertions.
func (f *FakeSubstrateClient) GetWorkerPool(namespace, name string) (WorkerPool, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	wp, ok := f.workerPools[namespace+"/"+name]
	return wp.Clone(), ok
}

// GetActorTemplate inspects a stored ActorTemplate for test assertions.
func (f *FakeSubstrateClient) GetActorTemplate(atespace, name string) (ActorTemplate, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	t, ok := f.templates[atespace+"/"+name]
	return t.Clone(), ok
}

// ListActorTemplates returns all ActorTemplates stored under atespace in deterministic name order.
func (f *FakeSubstrateClient) ListActorTemplates(_ context.Context, atespace string) ([]ActorTemplate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "ListActorTemplates", Atespace: atespace})
	if f.faults.ListActorTemplatesErr != nil {
		return nil, f.faults.ListActorTemplatesErr
	}
	var out []ActorTemplate
	for _, t := range f.templates {
		if t.Atespace == atespace {
			out = append(out, t.Clone())
		}
	}
	slices.SortFunc(out, func(a, b ActorTemplate) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// SetActorState overrides an Actor's state directly for failure/edge-case tests.
func (f *FakeSubstrateClient) SetActorState(atespace, name string, state ActorState, msg string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := atespace + "/" + name
	a, ok := f.actors[key]
	if !ok {
		return false
	}
	a.State = state
	a.Message = msg
	f.actors[key] = a
	return true
}

func (f *FakeSubstrateClient) recordLocked(call ClientCall) {
	f.calls = append(f.calls, call)
}

func (f *FakeSubstrateClient) EnsureAtespace(_ context.Context, spec Atespace) (Atespace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "EnsureAtespace", Atespace: spec.Name, Name: spec.Name})
	if f.faults.EnsureAtespaceErr != nil {
		return Atespace{}, f.faults.EnsureAtespaceErr
	}
	if strings.TrimSpace(spec.Name) == "" {
		return Atespace{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"atespace name must not be empty", "provide a valid atespace identifier", intent.ErrValidation)
	}
	stored := spec.Clone()
	f.atespaces[spec.Name] = stored
	return stored.Clone(), nil
}

func (f *FakeSubstrateClient) DeleteAtespace(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "DeleteAtespace", Atespace: name, Name: name})
	if f.faults.DeleteAtespaceErr != nil {
		return f.faults.DeleteAtespaceErr
	}
	if _, ok := f.atespaces[name]; !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("atespace %q not found", name), "", nil)
	}
	for _, a := range f.actors {
		if a.Atespace == name {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
				fmt.Sprintf("atespace %q is not empty (actor %q exists)", name, a.Name),
				"delete all actors and actor templates before deleting atespace", nil)
		}
	}
	for _, t := range f.templates {
		if t.Atespace == name {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
				fmt.Sprintf("atespace %q is not empty (actor template %q exists)", name, t.Name),
				"delete all actor templates before deleting atespace", nil)
		}
	}
	delete(f.atespaces, name)
	return nil
}

func (f *FakeSubstrateClient) EnsureWorkerPool(_ context.Context, spec WorkerPool) (WorkerPool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "EnsureWorkerPool", Namespace: spec.Namespace, Name: spec.Name})
	if f.faults.EnsureWorkerPoolErr != nil {
		return WorkerPool{}, f.faults.EnsureWorkerPoolErr
	}
	if strings.TrimSpace(spec.Namespace) == "" || strings.TrimSpace(spec.Name) == "" {
		return WorkerPool{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"worker pool namespace and name must not be empty", "set namespace and name on WorkerPool", intent.ErrValidation)
	}
	if err := bootstrap.ValidateImageReference(spec.WorkerImage, true); err != nil {
		return WorkerPool{}, err
	}
	hasGVisor := false
	for _, sc := range spec.SandboxClasses {
		if sc.Name == GVisorSandboxClass {
			hasGVisor = true
		} else {
			return WorkerPool{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported sandbox class %q (only gvisor is permitted)", sc.Name),
				"configure sandbox class gvisor", nil)
		}
	}
	if !hasGVisor {
		return WorkerPool{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"worker pool must declare sandbox class gvisor", "configure sandbox class gvisor", nil)
	}
	stored := spec.Clone()
	if stored.ResolvedSandboxClasses == nil {
		stored.ResolvedSandboxClasses = map[string]string{
			GVisorSandboxClass: GVisorSandboxConfigName,
		}
	}
	f.workerPools[stored.Namespace+"/"+stored.Name] = stored
	return stored.Clone(), nil
}

func (f *FakeSubstrateClient) DeleteWorkerPool(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "DeleteWorkerPool", Namespace: namespace, Name: name})
	if f.faults.DeleteWorkerPoolErr != nil {
		return f.faults.DeleteWorkerPoolErr
	}
	key := namespace + "/" + name
	if _, ok := f.workerPools[key]; !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("worker pool %q not found", key), "", nil)
	}
	delete(f.workerPools, key)
	return nil
}

func (f *FakeSubstrateClient) EnsureActorTemplate(_ context.Context, spec ActorTemplate) (ActorTemplate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "EnsureActorTemplate", Atespace: spec.Atespace, Name: spec.Name})
	if f.faults.EnsureActorTemplateErr != nil {
		return ActorTemplate{}, f.faults.EnsureActorTemplateErr
	}
	if _, ok := f.atespaces[spec.Atespace]; !ok {
		return ActorTemplate{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("atespace %q not found", spec.Atespace), "create atespace before actor template", nil)
	}
	if len(spec.Containers) == 0 {
		return ActorTemplate{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"actor template must define at least one container", "add a digest-pinned OpenClaw container", intent.ErrValidation)
	}
	for _, c := range spec.Containers {
		// Mirrors Agent Substrate v1.0.1 ateapi InvalidArgument digest requirement (W0-P04 §5.3).
		if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
			return ActorTemplate{}, err
		}
	}
	stored := spec.Clone()
	key := spec.Atespace + "/" + spec.Name
	if existing, exists := f.templates[key]; exists {
		// Agent Substrate ActorTemplates are immutable once created (W0-P04 §7.4).
		if !reflect.DeepEqual(existing, stored) {
			return ActorTemplate{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
				fmt.Sprintf("actor template %q is immutable and already exists with a different specification", key),
				"create a new ActorTemplate revision rather than mutating an existing template in place", nil)
		}
		return existing.Clone(), nil
	}
	f.templates[key] = stored
	return stored.Clone(), nil
}

func (f *FakeSubstrateClient) DeleteActorTemplate(_ context.Context, atespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "DeleteActorTemplate", Atespace: atespace, Name: name})
	if f.faults.DeleteActorTemplateErr != nil {
		return f.faults.DeleteActorTemplateErr
	}
	key := atespace + "/" + name
	if _, ok := f.templates[key]; !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor template %q not found", key), "", nil)
	}
	delete(f.templates, key)
	return nil
}

func (f *FakeSubstrateClient) GetActor(_ context.Context, atespace, name string) (Actor, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.faults.GetActorErr != nil {
		return Actor{}, f.faults.GetActorErr
	}
	a, ok := f.actors[atespace+"/"+name]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("workload %s/%s not found", atespace, name), "", nil)
	}
	return a.Clone(), nil
}

func (f *FakeSubstrateClient) EnsureActor(_ context.Context, spec Actor) (Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "EnsureActor", Atespace: spec.Atespace, Name: spec.Name})
	if f.faults.EnsureActorErr != nil {
		return Actor{}, f.faults.EnsureActorErr
	}
	if _, ok := f.atespaces[spec.Atespace]; !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("atespace %q not found", spec.Atespace), "create atespace before actor", nil)
	}
	tmpl, ok := f.templates[spec.Atespace+"/"+spec.TemplateName]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor template %q not found", spec.TemplateName), "create actor template before actor", nil)
	}
	if err := f.verifyWorkerCapacityLocked(spec.WorkerNamespace, spec.WorkerPoolName, tmpl); err != nil {
		return Actor{}, err
	}

	key := spec.Atespace + "/" + spec.Name
	if existing, exists := f.actors[key]; exists {
		return existing.Clone(), nil
	}

	f.uidSeq++
	stored := spec.Clone()
	if stored.UID == "" {
		stored.UID = fmt.Sprintf("actor-%06d", f.uidSeq)
	}
	// Agent Substrate creates actors in ACTOR_STATE_SUSPENDED pointing at the template tag (W0-P04 §4).
	stored.State = ActorStateSuspended
	if stored.Endpoint == "" {
		stored.Endpoint = fmt.Sprintf("https://atenet-router.%s.svc.cluster.local:8443/atespaces/%s/actors/%s",
			SubstrateNamespace, stored.Atespace, stored.Name)
	}
	f.actors[key] = stored
	return stored.Clone(), nil
}

func (f *FakeSubstrateClient) UpdateActor(_ context.Context, req UpdateActorRequest) (Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "UpdateActor", Atespace: req.Atespace, Name: req.ActorName})
	if f.faults.UpdateActorErr != nil {
		return Actor{}, f.faults.UpdateActorErr
	}
	key := req.Atespace + "/" + req.ActorName
	actor, ok := f.actors[key]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor %q not found", key), "", nil)
	}
	// ADR-011 / W0-P07: UpdateActor requires ACTOR_STATE_SUSPENDED.
	if actor.State != ActorStateSuspended {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
			fmt.Sprintf("UpdateActor requires suspended state, got %s", actor.State),
			"suspend workload with synchronous durability before updating", nil)
	}
	tmpl, ok := f.templates[req.Atespace+"/"+req.TemplateName]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor template %q not found", req.TemplateName), "create target actor template before updating", nil)
	}
	// ADR-011 / W0-P07: Logical volume names and mount paths must remain invariant across upgrades.
	if err := validateVolumeInvariance(actor.Volumes, req.Volumes); err != nil {
		return Actor{}, err
	}
	if err := f.verifyWorkerCapacityLocked(actor.WorkerNamespace, actor.WorkerPoolName, tmpl); err != nil {
		return Actor{}, err
	}

	actor.TemplateName = req.TemplateName
	actor.Generation = req.Generation
	actor.Labels = maps.Clone(req.Labels)
	actor.Annotations = maps.Clone(req.Annotations)
	actor.Volumes = slices.Clone(req.Volumes)
	actor.OpenClawConfigJSON = slices.Clone(req.OpenClawConfigJSON)
	actor.OpenClawConfigSHA256 = req.OpenClawConfigSHA256
	if len(req.IngressAllowedSPIFFEIDs) > 0 {
		actor.IngressAllowedSPIFFEIDs = slices.Clone(req.IngressAllowedSPIFFEIDs)
	} else {
		actor.IngressAllowedSPIFFEIDs = slices.Clone(tmpl.IngressAuth.AllowedSPIFFEIDs)
	}
	f.actors[key] = actor
	return actor.Clone(), nil
}

func (f *FakeSubstrateClient) SuspendActor(_ context.Context, req SuspendRequest) (Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{
		Operation:      "SuspendActor",
		Atespace:       req.Atespace,
		Name:           req.ActorName,
		DurabilityMode: req.DurabilityMode,
	})
	if f.faults.SuspendActorErr != nil {
		return Actor{}, f.faults.SuspendActorErr
	}
	key := req.Atespace + "/" + req.ActorName
	actor, ok := f.actors[key]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor %q not found", key), "", nil)
	}
	if req.DurabilityMode == "" || req.DurabilityMode == DurabilityModeUnspecified {
		req.DurabilityMode = DurabilityModeSynchronous
	}
	actor.State = ActorStateSuspended
	actor.LastDurabilityMode = req.DurabilityMode
	actor.LastCheckpointAt = f.now().UTC()
	actor.SnapshotCount++
	f.actors[key] = actor
	return actor.Clone(), nil
}

func (f *FakeSubstrateClient) ResumeActor(_ context.Context, atespace, name string) (Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "ResumeActor", Atespace: atespace, Name: name})
	if f.faults.ResumeActorErr != nil {
		return Actor{}, f.faults.ResumeActorErr
	}
	key := atespace + "/" + name
	actor, ok := f.actors[key]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor %q not found", key), "", nil)
	}
	tmpl, ok := f.templates[atespace+"/"+actor.TemplateName]
	if !ok {
		return Actor{}, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor template %q not found", actor.TemplateName), "", nil)
	}
	if err := f.verifyWorkerCapacityLocked(actor.WorkerNamespace, actor.WorkerPoolName, tmpl); err != nil {
		return Actor{}, err
	}
	actor.State = ActorStateRunning
	f.actors[key] = actor
	return actor.Clone(), nil
}

func (f *FakeSubstrateClient) DeleteActor(_ context.Context, atespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(ClientCall{Operation: "DeleteActor", Atespace: atespace, Name: name})
	if f.faults.DeleteActorErr != nil {
		return f.faults.DeleteActorErr
	}
	key := atespace + "/" + name
	if _, ok := f.actors[key]; !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("actor %q not found", key), "", nil)
	}
	delete(f.actors, key)
	return nil
}

// verifyWorkerCapacityLocked mirrors W0-P04 AssignWorker failure when WorkerPool
// available memory (MemoryLimitBytes - 64 MiB overhead) is smaller than Actor memory limit.
func (f *FakeSubstrateClient) verifyWorkerCapacityLocked(workerNS, workerPoolName string, tmpl ActorTemplate) error {
	poolKey := workerNS + "/" + workerPoolName
	pool, ok := f.workerPools[poolKey]
	if !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("no active worker capacity found for pool %q", poolKey),
			"reconcile worker pool before activating workload", nil)
	}
	availMem := pool.AvailableMemoryBytes()
	if tmpl.Resources.MemoryBytes > availMem {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
			fmt.Sprintf("AssignWorker: no worker has room for the actor (requested %d bytes > available %d bytes after %d byte worker overhead)",
				tmpl.Resources.MemoryBytes, availMem, SubstrateWorkerOverheadBytes),
			"pad WorkerPool memory limits by at least +256 MiB above Actor memory limits (C-06)", nil)
	}
	if tmpl.Resources.CPUMillicores > pool.CPULimitMillicores {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
			fmt.Sprintf("AssignWorker: insufficient worker CPU (%dm requested > %dm limit)",
				tmpl.Resources.CPUMillicores, pool.CPULimitMillicores),
			"increase WorkerPool CPU limit", nil)
	}
	return nil
}

func validateVolumeInvariance(existing, updated []ActorVolume) error {
	if len(existing) != len(updated) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("volume count changed across upgrade (%d -> %d); logical volume names and mount paths must remain immutable (ADR-011)",
				len(existing), len(updated)),
			"keep canonical volume names (workspace, openclaw-state) and mount paths unchanged across upgrades",
			intent.ErrValidation)
	}
	for i := range existing {
		if existing[i].Name != updated[i].Name || existing[i].MountPath != updated[i].MountPath || existing[i].Kind != updated[i].Kind {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("volume %d changed from %s:%s(%s) to %s:%s(%s) across upgrade (ADR-011)",
					i, existing[i].Name, existing[i].MountPath, existing[i].Kind, updated[i].Name, updated[i].MountPath, updated[i].Kind),
				"keep canonical logical volume names, mount paths, and backing kinds immutable across upgrades",
				intent.ErrValidation)
		}
	}
	return nil
}
