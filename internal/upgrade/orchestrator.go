package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	DefaultHistoryConfigMap = "kubeclaw-upgrade-history"
)

var (
	// ErrUpgradeRolledBack indicates an upgrade failed mid-flight and was
	// cleanly rolled back to the previous compatible state.
	ErrUpgradeRolledBack = errors.New("upgrade failed and rolled back to previous version")
	// ErrRollbackFailed indicates both the upgrade and automatic rollback failed.
	ErrRollbackFailed = errors.New("upgrade failed and rollback also failed")
	// ErrNoPreviousVersion indicates no previous compatible manifest is recorded.
	ErrNoPreviousVersion = errors.New("no previous compatible version recorded for rollback")
	// ErrIncompatibleUpgrade indicates a compatibility check rejected the upgrade.
	ErrIncompatibleUpgrade = errors.New("incompatible upgrade target")
)

// StateProtector checkpoints and suspends active workloads before dependency
// mutations and resumes them afterward (ADR-011).
type StateProtector interface {
	CheckpointAndSuspend(ctx context.Context) (snapshotID string, err error)
	Resume(ctx context.Context, snapshotID string) error
}

// HistoryStore persists the last known-good Manifest for rollback.
type HistoryStore interface {
	LoadPrevious(ctx context.Context) (*dependencies.Manifest, error)
	SaveCurrent(ctx context.Context, m dependencies.Manifest) error
}

// KubeHistoryStore stores the last known-good Manifest in a Kubernetes ConfigMap.
type KubeHistoryStore struct {
	client    kubernetes.Interface
	namespace string
	name      string
}

// NewKubeHistoryStore constructs a ConfigMap-backed HistoryStore.
func NewKubeHistoryStore(client kubernetes.Interface, namespace, name string) *KubeHistoryStore {
	if namespace == "" {
		namespace = dependencies.DefaultLedgerNamespace
	}
	if name == "" {
		name = DefaultHistoryConfigMap
	}
	return &KubeHistoryStore{
		client:    client,
		namespace: namespace,
		name:      name,
	}
}

func (s *KubeHistoryStore) LoadPrevious(ctx context.Context) (*dependencies.Manifest, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	cm, err := s.client.CoreV1().ConfigMaps(s.namespace).Get(ctx, s.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get upgrade history %s/%s: %w", s.namespace, s.name, err)
	}
	raw := cm.Data["previous.json"]
	if raw == "" {
		return nil, nil
	}
	var m dependencies.Manifest
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, fmt.Errorf("decode previous manifest: %w", err)
	}
	return &m, nil
}

func (s *KubeHistoryStore) SaveCurrent(ctx context.Context, m dependencies.Manifest) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("kubernetes client is nil")
	}
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	cmClient := s.client.CoreV1().ConfigMaps(s.namespace)
	existing, err := cmClient.Get(ctx, s.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      s.name,
				Namespace: s.namespace,
				Labels: map[string]string{
					dependencies.LabelManagedBy: dependencies.OwnerManagedBy,
				},
			},
			Data: map[string]string{
				"current.json": string(encoded),
			},
		}
		_, err := cmClient.Create(ctx, cm, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	updated := existing.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string]string{}
	}
	if prev := updated.Data["current.json"]; prev != "" {
		updated.Data["previous.json"] = prev
	}
	updated.Data["current.json"] = string(encoded)
	_, err = cmClient.Update(ctx, updated, metav1.UpdateOptions{})
	return err
}

// StepAction describes what an upgrade step will do.
type StepAction string

const (
	StepUpgrade   StepAction = "upgrade"
	StepUnchanged StepAction = "unchanged"
)

// Step describes one ordered component action in an UpgradePlan.
type Step struct {
	Component   dependencies.Component
	FromVersion string
	ToVersion   string
	Action      StepAction
}

// UpgradePlan is the validated, ordered plan produced before mutating cluster state.
type UpgradePlan struct {
	ManifestName string
	Steps        []Step
	HasChanges   bool
}

// UpgradeResult summarizes a completed upgrade or rollback.
type UpgradeResult struct {
	ManifestName string
	SnapshotID   string
	Upgraded     []string
	Unchanged    []string
	RolledBack   []string
}

// Orchestrator coordinates safe, ordered, state-protected upgrades and rollbacks.
type Orchestrator struct {
	applier   dependencies.Applier
	store     dependencies.RecordStore
	history   HistoryStore
	protector StateProtector
	now       func() time.Time
}

// NewOrchestrator constructs an Orchestrator.
func NewOrchestrator(applier dependencies.Applier, store dependencies.RecordStore, history HistoryStore, protector StateProtector) *Orchestrator {
	return &Orchestrator{
		applier:   applier,
		store:     store,
		history:   history,
		protector: protector,
		now:       time.Now,
	}
}

// Plan validates target and computes the ordered upgrade steps without mutating state.
func (o *Orchestrator) Plan(ctx context.Context, target dependencies.Manifest) (UpgradePlan, error) {
	if o == nil || o.store == nil {
		return UpgradePlan{}, fmt.Errorf("upgrade orchestrator store is nil")
	}
	if err := target.Validate(); err != nil {
		return UpgradePlan{}, err
	}
	records, err := o.store.Load(ctx)
	if err != nil {
		return UpgradePlan{}, err
	}

	plan := UpgradePlan{
		ManifestName: target.Metadata.Name,
	}
	// target.Components() returns canonical safe upgrade order:
	// agent-substrate -> gvisor -> agentgateway -> chromium -> openclaw.
	for _, comp := range target.Components() {
		step := Step{
			Component: comp,
			ToVersion: comp.Version,
			Action:    StepUpgrade,
		}
		if existing, ok := records[comp.Name]; ok {
			if existing.ManagedBy != "" && existing.ManagedBy != dependencies.OwnerManagedBy {
				return plan, fmt.Errorf("%w: component %q is managed by %q", dependencies.ErrForeignOwnership, comp.Name, existing.ManagedBy)
			}
			step.FromVersion = existing.Version
			if existing.Version == comp.Version &&
				existing.Digest == comp.Digest &&
				existing.Namespace == comp.Namespace &&
				maps.Equal(existing.Artifacts, comp.Artifacts) {
				step.Action = StepUnchanged
			}
		}
		if step.Action == StepUpgrade {
			plan.HasChanges = true
		}
		plan.Steps = append(plan.Steps, step)
	}
	return plan, nil
}

// Upgrade executes a state-protected, ordered upgrade to target.
// If any component fails mid-upgrade, all previously mutated components are
// rolled back in reverse order so cluster state is never silently corrupted.
func (o *Orchestrator) Upgrade(ctx context.Context, target dependencies.Manifest) (UpgradeResult, error) {
	if o == nil || o.applier == nil || o.store == nil || o.history == nil {
		return UpgradeResult{}, fmt.Errorf("upgrade orchestrator dependencies must be non-nil")
	}

	plan, err := o.Plan(ctx, target)
	if err != nil {
		return UpgradeResult{}, err
	}

	res := UpgradeResult{ManifestName: target.Metadata.Name}
	if !plan.HasChanges {
		for _, s := range plan.Steps {
			res.Unchanged = append(res.Unchanged, s.Component.Name)
		}
		return res, nil
	}

	prevRecords, err := o.store.Load(ctx)
	if err != nil {
		return res, err
	}

	var snapID string
	if o.protector != nil {
		snapID, err = o.protector.CheckpointAndSuspend(ctx)
		if err != nil {
			return res, fmt.Errorf("protect persistent state before upgrade: %w", err)
		}
		res.SnapshotID = snapID
	}

	nowFn := time.Now
	if o.now != nil {
		nowFn = o.now
	}

	nextRecords := make(map[string]dependencies.OwnershipRecord, len(prevRecords))
	maps.Copy(nextRecords, prevRecords)

	var applied []dependencies.Component
	for _, step := range plan.Steps {
		if step.Action == StepUnchanged {
			res.Unchanged = append(res.Unchanged, step.Component.Name)
			continue
		}
		labels, annots := dependencies.OwnershipMetadata(target.Metadata.Name, step.Component)
		if err := o.applier.Apply(ctx, step.Component, labels, annots); err != nil {
			// Roll back every component mutated so far in reverse order.
			rbErr := o.rollbackApplied(ctx, applied, prevRecords)
			if o.protector != nil {
				_ = o.protector.Resume(ctx, snapID)
			}
			for i := len(applied) - 1; i >= 0; i-- {
				res.RolledBack = append(res.RolledBack, applied[i].Name)
			}
			if rbErr != nil {
				return res, fmt.Errorf("%w: apply %q failed (%v); rollback error: %v", ErrRollbackFailed, step.Component.Name, err, rbErr)
			}
			return res, fmt.Errorf("%w: apply %q failed: %v", ErrUpgradeRolledBack, step.Component.Name, err)
		}
		applied = append(applied, step.Component)
		res.Upgraded = append(res.Upgraded, step.Component.Name)

		artifactsCopy := make(map[string]string, len(step.Component.Artifacts))
		maps.Copy(artifactsCopy, step.Component.Artifacts)
		nextRecords[step.Component.Name] = dependencies.OwnershipRecord{
			Component:    step.Component.Name,
			Namespace:    step.Component.Namespace,
			Version:      step.Component.Version,
			Digest:       step.Component.Digest,
			Artifacts:    artifactsCopy,
			ManagedBy:    dependencies.OwnerManagedBy,
			InstallOwner: dependencies.OwnerInstaller,
			ManifestName: target.Metadata.Name,
			UpdatedAt:    nowFn().UTC(),
		}
	}

	if err := o.store.Save(ctx, nextRecords); err != nil {
		return res, fmt.Errorf("save upgraded ledger: %w", err)
	}
	if err := o.history.SaveCurrent(ctx, target); err != nil {
		return res, fmt.Errorf("save upgrade history: %w", err)
	}
	if o.protector != nil {
		if err := o.protector.Resume(ctx, snapID); err != nil {
			return res, fmt.Errorf("resume workloads after upgrade: %w", err)
		}
	}
	return res, nil
}

// Rollback restores the previous compatible manifest recorded in HistoryStore.
func (o *Orchestrator) Rollback(ctx context.Context) (UpgradeResult, error) {
	if o == nil || o.history == nil {
		return UpgradeResult{}, fmt.Errorf("upgrade orchestrator history store is nil")
	}
	prev, err := o.history.LoadPrevious(ctx)
	if err != nil {
		return UpgradeResult{}, err
	}
	if prev == nil {
		return UpgradeResult{}, ErrNoPreviousVersion
	}
	return o.Upgrade(ctx, *prev)
}

func (o *Orchestrator) rollbackApplied(ctx context.Context, applied []dependencies.Component, prevRecords map[string]dependencies.OwnershipRecord) error {
	for i := len(applied) - 1; i >= 0; i-- {
		comp := applied[i]
		prev, ok := prevRecords[comp.Name]
		if !ok {
			continue
		}
		restoreComp := dependencies.Component{
			Name:       comp.Name,
			Namespace:  prev.Namespace,
			Version:    prev.Version,
			Artifacts:  prev.Artifacts,
			Digest:     prev.Digest,
			Privileged: comp.Privileged,
		}
		labels, annots := dependencies.OwnershipMetadata(prev.ManifestName, restoreComp)
		if err := o.applier.Apply(ctx, restoreComp, labels, annots); err != nil {
			return fmt.Errorf("restore %q to %s: %w", comp.Name, prev.Version, err)
		}
	}
	return nil
}
