package dependencies

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// OwnerManagedBy is the canonical label value identifying KubeClaw-owned resources.
	OwnerManagedBy = "kubeclaw"
	// OwnerInstaller identifies resources installed by the pinned dependency installer.
	OwnerInstaller = "kubeclaw-installer"

	LabelManagedBy    = "app.kubernetes.io/managed-by"
	LabelComponent    = "kubeclaw.ai/component"
	LabelInstallOwner = "kubeclaw.ai/install-owner"

	AnnotationVersion      = "kubeclaw.ai/dependency-version"
	AnnotationDigest       = "kubeclaw.ai/dependency-digest"
	AnnotationManifestName = "kubeclaw.ai/manifest-name"

	DefaultLedgerNamespace = "kubeclaw-system"
	DefaultLedgerConfigMap = "kubeclaw-installed-dependencies"
)

// ErrForeignOwnership is returned when a target dependency is already managed
// by a non-KubeClaw owner (fail closed to avoid clobbering user-managed stacks).
var ErrForeignOwnership = errors.New("dependency owned by another manager")

// OwnershipMetadata returns standard labels and annotations stamped on every
// KubeClaw-managed dependency resource.
func OwnershipMetadata(manifestName string, comp Component) (labels map[string]string, annotations map[string]string) {
	labels = map[string]string{
		LabelManagedBy:    OwnerManagedBy,
		LabelComponent:    comp.Name,
		LabelInstallOwner: OwnerInstaller,
	}
	annotations = map[string]string{
		AnnotationVersion:      comp.Version,
		AnnotationDigest:       comp.Digest,
		AnnotationManifestName: manifestName,
	}
	return labels, annotations
}

// OwnershipRecord records a single installed dependency in the cluster ledger.
type OwnershipRecord struct {
	Component    string            `json:"component"`
	Namespace    string            `json:"namespace"`
	Version      string            `json:"version"`
	Digest       string            `json:"digest"`
	Artifacts    map[string]string `json:"artifacts"`
	ManagedBy    string            `json:"managedBy"`
	InstallOwner string            `json:"installOwner"`
	ManifestName string            `json:"manifestName"`
	UpdatedAt    time.Time         `json:"updatedAt"`
}

// Applier applies a single pinned Component with KubeClaw ownership metadata.
type Applier interface {
	Apply(ctx context.Context, comp Component, labels, annotations map[string]string) error
}

// RecordStore reads and writes the dependency ownership ledger.
type RecordStore interface {
	Load(ctx context.Context) (map[string]OwnershipRecord, error)
	Save(ctx context.Context, records map[string]OwnershipRecord) error
}

// KubeRecordStore persists dependency ownership records in a Kubernetes ConfigMap.
type KubeRecordStore struct {
	client    kubernetes.Interface
	namespace string
	name      string
}

// NewKubeRecordStore constructs a ConfigMap-backed RecordStore.
func NewKubeRecordStore(client kubernetes.Interface, namespace, name string) *KubeRecordStore {
	if namespace == "" {
		namespace = DefaultLedgerNamespace
	}
	if name == "" {
		name = DefaultLedgerConfigMap
	}
	return &KubeRecordStore{
		client:    client,
		namespace: namespace,
		name:      name,
	}
}

func (s *KubeRecordStore) Load(ctx context.Context) (map[string]OwnershipRecord, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	cm, err := s.client.CoreV1().ConfigMaps(s.namespace).Get(ctx, s.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return map[string]OwnershipRecord{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get ledger configmap %s/%s: %w", s.namespace, s.name, err)
	}
	raw := cm.Data["records.json"]
	if raw == "" {
		return map[string]OwnershipRecord{}, nil
	}
	var records map[string]OwnershipRecord
	if err := json.Unmarshal([]byte(raw), &records); err != nil {
		return nil, fmt.Errorf("decode ledger records: %w", err)
	}
	if records == nil {
		records = map[string]OwnershipRecord{}
	}
	return records, nil
}

func (s *KubeRecordStore) Save(ctx context.Context, records map[string]OwnershipRecord) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("kubernetes client is nil")
	}
	encoded, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("encode ledger records: %w", err)
	}

	cmClient := s.client.CoreV1().ConfigMaps(s.namespace)
	existing, err := cmClient.Get(ctx, s.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      s.name,
				Namespace: s.namespace,
				Labels: map[string]string{
					LabelManagedBy:    OwnerManagedBy,
					LabelInstallOwner: OwnerInstaller,
				},
			},
			Data: map[string]string{
				"records.json": string(encoded),
			},
		}
		if _, err := cmClient.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create ledger configmap %s/%s: %w", s.namespace, s.name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("get ledger configmap %s/%s: %w", s.namespace, s.name, err)
	}

	updated := existing.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	updated.Labels[LabelManagedBy] = OwnerManagedBy
	updated.Labels[LabelInstallOwner] = OwnerInstaller
	if updated.Data == nil {
		updated.Data = map[string]string{}
	}
	updated.Data["records.json"] = string(encoded)
	if _, err := cmClient.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update ledger configmap %s/%s: %w", s.namespace, s.name, err)
	}
	return nil
}

// InstallReport summarizes the outcome of an idempotent dependency install run.
type InstallReport struct {
	ManifestName string                     `json:"manifestName"`
	Converged    bool                       `json:"converged"`
	Applied      []string                   `json:"applied,omitempty"`
	Unchanged    []string                   `json:"unchanged,omitempty"`
	Records      map[string]OwnershipRecord `json:"records"`
}

// Installer reconciles pinned dependencies idempotently and tracks ownership.
type Installer struct {
	applier Applier
	store   RecordStore
	now     func() time.Time
}

// NewInstaller creates an Installer backed by applier and store.
func NewInstaller(applier Applier, store RecordStore) *Installer {
	return &Installer{
		applier: applier,
		store:   store,
		now:     time.Now,
	}
}

// Install validates manifest and idempotently reconciles every pinned component.
// Repeated runs with the same manifest converge with zero applies.
func (i *Installer) Install(ctx context.Context, manifest Manifest) (InstallReport, error) {
	if i == nil || i.applier == nil || i.store == nil {
		return InstallReport{}, fmt.Errorf("installer applier and record store must be non-nil")
	}
	if err := manifest.Validate(); err != nil {
		return InstallReport{}, err
	}

	records, err := i.store.Load(ctx)
	if err != nil {
		return InstallReport{}, err
	}

	report := InstallReport{
		ManifestName: manifest.Metadata.Name,
		Records:      make(map[string]OwnershipRecord, len(records)),
	}
	maps.Copy(report.Records, records)

	nowFn := time.Now
	if i.now != nil {
		nowFn = i.now
	}

	dirty := false
	for _, comp := range manifest.Components() {
		if existing, ok := report.Records[comp.Name]; ok {
			if existing.ManagedBy != "" && existing.ManagedBy != OwnerManagedBy {
				return report, fmt.Errorf("%w: component %q is managed by %q", ErrForeignOwnership, comp.Name, existing.ManagedBy)
			}
			if existing.Version == comp.Version &&
				existing.Digest == comp.Digest &&
				existing.Namespace == comp.Namespace &&
				maps.Equal(existing.Artifacts, comp.Artifacts) {
				report.Unchanged = append(report.Unchanged, comp.Name)
				continue
			}
		}

		labels, annotations := OwnershipMetadata(manifest.Metadata.Name, comp)
		if err := i.applier.Apply(ctx, comp, labels, annotations); err != nil {
			return report, fmt.Errorf("apply component %q: %w", comp.Name, err)
		}

		artifactsCopy := make(map[string]string, len(comp.Artifacts))
		maps.Copy(artifactsCopy, comp.Artifacts)

		report.Records[comp.Name] = OwnershipRecord{
			Component:    comp.Name,
			Namespace:    comp.Namespace,
			Version:      comp.Version,
			Digest:       comp.Digest,
			Artifacts:    artifactsCopy,
			ManagedBy:    OwnerManagedBy,
			InstallOwner: OwnerInstaller,
			ManifestName: manifest.Metadata.Name,
			UpdatedAt:    nowFn().UTC(),
		}
		report.Applied = append(report.Applied, comp.Name)
		dirty = true
	}

	if dirty {
		if err := i.store.Save(ctx, report.Records); err != nil {
			return report, err
		}
	}

	report.Converged = true
	return report, nil
}

// CheckInstalledOCESkew verifies that any already-installed openclaw-enterprise
// record in the ownership ledger matches the pinned manifest before mutation.
func (i *Installer) CheckInstalledOCESkew(ctx context.Context, manifest Manifest) error {
	if i == nil || i.store == nil {
		return fmt.Errorf("installer record store must be non-nil")
	}
	if err := manifest.Validate(); err != nil {
		return err
	}
	records, err := i.store.Load(ctx)
	if err != nil {
		return err
	}
	existing, ok := records["openclaw-enterprise"]
	if !ok {
		return nil
	}
	return manifest.Spec.OpenClawEnterprise.CheckVersionSkew(
		existing.Artifacts["commit"],
		existing.Artifacts["contractVersion"],
	)
}

// RemoveComponent removes a single KubeClaw-managed dependency from the ledger
// via remover without mutating any other component or KubeClaw durable state.
func (i *Installer) RemoveComponent(ctx context.Context, name string, remover func(ctx context.Context, rec OwnershipRecord) error) error {
	if i == nil || i.store == nil {
		return fmt.Errorf("installer record store must be non-nil")
	}
	records, err := i.store.Load(ctx)
	if err != nil {
		return err
	}
	rec, ok := records[name]
	if !ok {
		return nil
	}
	if rec.ManagedBy != "" && rec.ManagedBy != OwnerManagedBy {
		return fmt.Errorf("%w: component %q is managed by %q", ErrForeignOwnership, name, rec.ManagedBy)
	}
	if remover != nil {
		if err := remover(ctx, rec); err != nil {
			return fmt.Errorf("remove component %q: %w", name, err)
		}
	}
	delete(records, name)
	return i.store.Save(ctx, records)
}
