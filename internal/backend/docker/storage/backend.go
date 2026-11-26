package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	identifierRegex  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	sandboxNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`)
)

// Config configures the local Docker Sandbox StorageBackend (ADR-011).
type Config struct {
	// BaseDir is the managed host storage root (defaults to ~/.kubeclaw/sandboxes).
	BaseDir string

	// HomeDir optionally overrides the resolved $HOME path used for over-mount checks.
	HomeDir string

	// WorkspaceDir optionally pins an explicit host Tier 1 workspace directory.
	WorkspaceDir string

	// StateDir optionally pins an explicit host Tier 2 /home/node/.openclaw directory.
	StateDir string

	// WorkspaceDirFunc optionally resolves the Tier 1 workspace directory per workload.
	WorkspaceDirFunc func(ref backend.WorkloadRef) (string, error)

	// StateDirFunc optionally resolves the Tier 2 OpenClaw state directory per workload.
	StateDirFunc func(ref backend.WorkloadRef) (string, error)

	// SandboxNameFunc optionally overrides deterministic sbx sandbox name derivation.
	SandboxNameFunc func(ref backend.WorkloadRef) (string, error)

	// DirPerm sets permissions on newly created storage directories (defaults to 0o700).
	DirPerm os.FileMode

	// FilePerm sets permissions on persisted metadata files (defaults to 0o600).
	FilePerm os.FileMode

	// Now optionally overrides clock time for deterministic metadata timestamps.
	Now func() time.Time
}

// Backend implements backend.StorageBackend for local Docker Sandbox microVMs
// following ADR-011's authoritative 4-tier persistence model.
type Backend struct {
	cfg Config

	mu      sync.RWMutex
	records map[string]Metadata
}

var _ backend.StorageBackend = (*Backend)(nil)

// New constructs a local Docker Sandbox StorageBackend with secure defaults.
func New(cfg Config) *Backend {
	if cfg.DirPerm == 0 {
		cfg.DirPerm = 0o700
	}
	if cfg.FilePerm == 0 {
		cfg.FilePerm = 0o600
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Backend{
		cfg:     cfg,
		records: make(map[string]Metadata),
	}
}

// NewWithDefaults constructs a local StorageBackend using default configuration.
func NewWithDefaults() *Backend {
	return New(Config{})
}

// Capabilities returns the declared local StorageCapabilities matrix.
func (b *Backend) Capabilities() backend.StorageCapabilities {
	return backend.StorageCapabilities{
		SupportsPersistence: true,
		SupportedRetentionPolicies: []intent.RetentionPolicy{
			intent.RetentionRetain,
			intent.RetentionDelete,
		},
		DurabilityTier:         v1alpha1.DurabilityTierExternalStorage,
		SupportsSnapshots:      false,
		ZeroSecretsInSnapshots: true,
	}
}

func validateIntentTargetAndRetention(desired *intent.OpenClawIntent) (intent.RetentionPolicy, error) {
	if desired == nil {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetLocal {
		return "", backend.NewError(
			desired.Runtime.Target,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("docker storage backend only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes storage backend",
			backend.ErrCapabilityUnsupported,
		)
	}

	retention := desired.Persistence.Retention
	if retention == "" {
		retention = intent.RetentionRetain
	}
	switch retention {
	case intent.RetentionRetain, intent.RetentionDelete:
		return retention, nil
	default:
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported persistence retention policy %q", retention),
			"use retention 'retain' or 'delete'",
			backend.ErrCapabilityUnsupported,
		)
	}
}

// EnsureStorage provisions and validates Tier 1 workspace and Tier 2 /home/node/.openclaw
// virtiofs host directories and persists zero-secret storage metadata atomically.
func (b *Backend) EnsureStorage(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.StorageStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.StorageStatus{}, err
	}
	retention, err := validateIntentTargetAndRetention(desired)
	if err != nil {
		return backend.StorageStatus{}, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.StorageStatus{}, err
	}

	layout, baseDir, sandboxRoot, meta, err := b.planLayout(desired, ref, retention, opts)
	if err != nil {
		return backend.StorageStatus{}, err
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return backend.StorageStatus{}, fmt.Errorf("marshal local storage metadata: %w", err)
	}
	if err := ScanZeroSecrets(metaBytes); err != nil {
		return backend.StorageStatus{}, err
	}

	var warnings []string
	if desired.HasUnsafeEnvCredentials() {
		warnings = append(warnings, "unsafe expose=env credentials may be visible inside sandbox environment or workspace")
	}

	status := backend.StorageStatus{
		Ref:                 ref,
		Ready:               true,
		DurabilityTier:      layout.DurabilityTier,
		DegradedDurability:  desired.Persistence.Enabled && layout.DurabilityTier == v1alpha1.DurabilityTierEphemeral,
		ZeroSecretsVerified: meta.ZeroSecretsVerified,
		Retention:           retention,
		SizeBytes:           desired.Persistence.SizeBytes,
		ObservedGeneration:  desired.Generation,
		Message:             fmt.Sprintf("Local virtiofs storage ready (tier=%s, retention=%s)", layout.DurabilityTier, retention),
		Warnings:            warnings,
	}

	if opts.DryRun {
		status.Message = fmt.Sprintf("dry-run: verified local virtiofs storage plan (tier=%s, retention=%s)", layout.DurabilityTier, retention)
		return status, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if err := os.MkdirAll(sandboxRoot, b.cfg.DirPerm); err != nil {
		return backend.StorageStatus{}, transientStorageError(fmt.Sprintf("create sandbox storage root %q", sandboxRoot), err)
	}
	if layout.Workspace.HostPath != "" {
		if err := os.MkdirAll(layout.Workspace.HostPath, b.cfg.DirPerm); err != nil {
			return backend.StorageStatus{}, transientStorageError(fmt.Sprintf("create workspace directory %q", layout.Workspace.HostPath), err)
		}
		wsOpts := PathValidationOptions{HomeDir: b.cfg.HomeDir}
		if meta.ManagedWorkspace {
			wsOpts.BaseRoot = baseDir
		}
		if _, err := ValidateHostPath("workspaceDir", layout.Workspace.HostPath, wsOpts); err != nil {
			return backend.StorageStatus{}, err
		}
	}
	if layout.PersistenceEnabled && layout.OpenClawState.HostPath != "" {
		if err := os.MkdirAll(layout.OpenClawState.HostPath, b.cfg.DirPerm); err != nil {
			return backend.StorageStatus{}, transientStorageError(fmt.Sprintf("create OpenClaw state directory %q", layout.OpenClawState.HostPath), err)
		}
		stOpts := PathValidationOptions{HomeDir: b.cfg.HomeDir}
		if meta.ManagedState {
			stOpts.BaseRoot = baseDir
		}
		if _, err := ValidateHostPath("stateDir", layout.OpenClawState.HostPath, stOpts); err != nil {
			return backend.StorageStatus{}, err
		}
	}

	// Re-validate sandboxRoot against baseDir post-MkdirAll to defeat TOCTOU symlink swaps.
	if _, err := ValidateHostPath("sandboxRoot", sandboxRoot, PathValidationOptions{
		BaseRoot: baseDir,
		HomeDir:  b.cfg.HomeDir,
	}); err != nil {
		return backend.StorageStatus{}, err
	}

	metaPath := filepath.Join(sandboxRoot, MetadataFileName)
	if err := AtomicWriteFile(metaPath, append(metaBytes, '\n'), b.cfg.FilePerm); err != nil {
		return backend.StorageStatus{}, transientStorageError(fmt.Sprintf("persist storage metadata %q", metaPath), err)
	}

	b.records[ref.Key()] = meta
	return status, nil
}

// DeleteStorage deletes or retains managed local storage strictly according to
// RetentionRetain vs RetentionDelete and DeleteOptions.RetainStorage override.
// When unspecified, deletion fails safe to retain. Re-deleting missing storage is idempotent.
func (b *Backend) DeleteStorage(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}

	baseDir, err := b.resolveBaseDir()
	if err != nil {
		return err
	}
	sandboxName, err := b.sandboxName(ref)
	if err != nil {
		return err
	}
	sandboxRoot, err := b.validateSandboxRoot(baseDir, sandboxName)
	if err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	rec, exists, err := b.loadRecordLocked(ref, sandboxRoot)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}

	// Fail-safe to retain unless explicitly RetentionDelete, overridden by opts.RetainStorage.
	retain := true
	if rec.Retention == intent.RetentionDelete {
		retain = false
	}
	if opts.RetainStorage != nil {
		retain = *opts.RetainStorage
	}
	if retain {
		return nil
	}

	if rec.ManagedState && rec.StateDir != "" {
		if err := b.safeRemoveManagedDir(baseDir, "stateDir", rec.StateDir); err != nil {
			return err
		}
	}
	if rec.ManagedWorkspace && rec.WorkspaceDir != "" {
		if err := b.safeRemoveManagedDir(baseDir, "workspaceDir", rec.WorkspaceDir); err != nil {
			return err
		}
	}

	metaPath := filepath.Join(sandboxRoot, MetadataFileName)
	if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return transientStorageError(fmt.Sprintf("remove storage metadata %q", metaPath), err)
	}

	// Clean up empty sandbox root directory without failing if an external path remains.
	if entries, rerr := os.ReadDir(sandboxRoot); rerr == nil && len(entries) == 0 {
		_ = os.Remove(sandboxRoot)
	}

	delete(b.records, ref.Key())
	return nil
}

// DurabilityTier reports the active backend-neutral durability tier for ref,
// returning backend.ErrNotFound once deleted or never provisioned.
func (b *Backend) DurabilityTier(ctx context.Context, ref backend.WorkloadRef) (v1alpha1.DurabilityTier, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}

	baseDir, err := b.resolveBaseDir()
	if err != nil {
		return "", err
	}
	sandboxName, err := b.sandboxName(ref)
	if err != nil {
		return "", err
	}
	sandboxRoot, err := b.validateSandboxRoot(baseDir, sandboxName)
	if err != nil {
		return "", err
	}

	b.mu.RLock()
	rec, exists, err := b.loadRecordLocked(ref, sandboxRoot)
	b.mu.RUnlock()
	if err != nil {
		return "", err
	}
	if !exists {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("local storage for workload %q not found", ref.Key()),
			"provision local storage with EnsureStorage first",
			backend.ErrNotFound,
		)
	}
	return rec.DurabilityTier, nil
}

// ResolveLayout returns the validated 4-tier local StorageLayout for desired without mutating disk.
func (b *Backend) ResolveLayout(desired *intent.OpenClawIntent) (StorageLayout, error) {
	retention, err := validateIntentTargetAndRetention(desired)
	if err != nil {
		return StorageLayout{}, err
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return StorageLayout{}, err
	}
	layout, _, _, _, err := b.planLayout(desired, ref, retention, backend.ApplyOptions{})
	return layout, err
}

// Layout inspects persisted storage state for ref and reconstructs its StorageLayout.
func (b *Backend) Layout(ctx context.Context, ref backend.WorkloadRef) (StorageLayout, error) {
	if err := ctx.Err(); err != nil {
		return StorageLayout{}, err
	}
	if err := ref.Validate(); err != nil {
		return StorageLayout{}, err
	}
	baseDir, err := b.resolveBaseDir()
	if err != nil {
		return StorageLayout{}, err
	}
	sandboxName, err := b.sandboxName(ref)
	if err != nil {
		return StorageLayout{}, err
	}
	sandboxRoot, err := b.validateSandboxRoot(baseDir, sandboxName)
	if err != nil {
		return StorageLayout{}, err
	}

	b.mu.RLock()
	rec, exists, err := b.loadRecordLocked(ref, sandboxRoot)
	b.mu.RUnlock()
	if err != nil {
		return StorageLayout{}, err
	}
	if !exists {
		return StorageLayout{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("local storage for workload %q not found", ref.Key()),
			"provision local storage with EnsureStorage first",
			backend.ErrNotFound,
		)
	}

	return StorageLayout{
		Ref:                ref,
		SandboxName:        rec.SandboxName,
		PersistenceEnabled: rec.PersistenceEnabled,
		Retention:          rec.Retention,
		DurabilityTier:     rec.DurabilityTier,
		Workspace: MountSpec{
			Tier:       1,
			Name:       Tier1MountName,
			HostPath:   rec.WorkspaceDir,
			Filesystem: VirtioFSFilesystem,
			Managed:    rec.ManagedWorkspace,
		},
		OpenClawState: MountSpec{
			Tier:          2,
			Name:          Tier2MountName,
			HostPath:      rec.StateDir,
			ContainerPath: OpenClawStateContainerPath,
			Filesystem:    VirtioFSFilesystem,
			Managed:       rec.ManagedState,
		},
		Ephemeral: defaultEphemeralSpec(),
		Snapshots: defaultSnapshotSpec(),
	}, nil
}

func (b *Backend) planLayout(
	desired *intent.OpenClawIntent,
	ref backend.WorkloadRef,
	retention intent.RetentionPolicy,
	opts backend.ApplyOptions,
) (StorageLayout, string, string, Metadata, error) {
	baseDir, err := b.resolveBaseDir()
	if err != nil {
		return StorageLayout{}, "", "", Metadata{}, err
	}
	sandboxName, err := b.sandboxName(ref)
	if err != nil {
		return StorageLayout{}, "", "", Metadata{}, err
	}
	sandboxRoot, err := ValidateHostPath("sandboxRoot", filepath.Join(baseDir, sandboxName), PathValidationOptions{
		BaseRoot: baseDir,
		HomeDir:  b.cfg.HomeDir,
	})
	if err != nil {
		return StorageLayout{}, "", "", Metadata{}, err
	}

	wsDir, managedWS, err := b.resolveWorkspaceDir(ref, baseDir, sandboxRoot)
	if err != nil {
		return StorageLayout{}, "", "", Metadata{}, err
	}

	var stateDir string
	var managedState bool
	durabilityTier := v1alpha1.DurabilityTierExternalStorage
	if desired.Persistence.Enabled {
		stateDir, managedState, err = b.resolveStateDir(ref, baseDir, sandboxRoot)
		if err != nil {
			return StorageLayout{}, "", "", Metadata{}, err
		}
		if err := ensureDistinctNonNested(wsDir, stateDir); err != nil {
			return StorageLayout{}, "", "", Metadata{}, err
		}
	} else {
		durabilityTier = v1alpha1.DurabilityTierEphemeral
	}

	zeroSecrets := !desired.HasUnsafeEnvCredentials()

	layout := StorageLayout{
		Ref:                ref,
		SandboxName:        sandboxName,
		PersistenceEnabled: desired.Persistence.Enabled,
		Retention:          retention,
		DurabilityTier:     durabilityTier,
		Workspace: MountSpec{
			Tier:       1,
			Name:       Tier1MountName,
			HostPath:   wsDir,
			Filesystem: VirtioFSFilesystem,
			Managed:    managedWS,
		},
		OpenClawState: MountSpec{
			Tier:          2,
			Name:          Tier2MountName,
			HostPath:      stateDir,
			ContainerPath: OpenClawStateContainerPath,
			Filesystem:    VirtioFSFilesystem,
			Managed:       managedState,
		},
		Ephemeral: defaultEphemeralSpec(),
		Snapshots: defaultSnapshotSpec(),
	}

	var labelsCopy map[string]string
	if len(opts.OwnershipLabels) > 0 {
		labelsCopy = make(map[string]string, len(opts.OwnershipLabels))
		for k, v := range opts.OwnershipLabels {
			labelsCopy[k] = v
		}
	}

	meta := Metadata{
		WorkloadKey:         ref.Key(),
		Namespace:           ref.Namespace,
		Name:                ref.Name,
		SandboxName:         sandboxName,
		Generation:          desired.Generation,
		PersistenceEnabled:  desired.Persistence.Enabled,
		Retention:           retention,
		DurabilityTier:      durabilityTier,
		SizeBytes:           desired.Persistence.SizeBytes,
		WorkspaceDir:        wsDir,
		ManagedWorkspace:    managedWS,
		StateDir:            stateDir,
		ManagedState:        managedState,
		OwnershipLabels:     labelsCopy,
		ZeroSecretsVerified: zeroSecrets,
		UpdatedAt:           b.cfg.Now().UTC(),
	}

	return layout, baseDir, sandboxRoot, meta, nil
}

func (b *Backend) resolveBaseDir() (string, error) {
	raw := strings.TrimSpace(b.cfg.BaseDir)
	if raw == "" {
		home := strings.TrimSpace(b.cfg.HomeDir)
		if home == "" {
			if h, err := os.UserHomeDir(); err == nil {
				home = strings.TrimSpace(h)
			}
		}
		if home != "" {
			raw = filepath.Join(home, ".kubeclaw", "sandboxes")
		} else {
			raw = filepath.Join(os.TempDir(), "kubeclaw", "sandboxes")
		}
	}
	return ValidateBaseRoot(raw, b.cfg.HomeDir)
}

func (b *Backend) resolveWorkspaceDir(ref backend.WorkloadRef, baseDir, sandboxRoot string) (string, bool, error) {
	var raw string
	managed := false

	switch {
	case b.cfg.WorkspaceDirFunc != nil:
		var err error
		raw, err = b.cfg.WorkspaceDirFunc(ref)
		if err != nil {
			return "", false, err
		}
	case strings.TrimSpace(b.cfg.WorkspaceDir) != "":
		raw = b.cfg.WorkspaceDir
	default:
		raw = filepath.Join(sandboxRoot, Tier1MountName)
		managed = true
	}

	opts := PathValidationOptions{HomeDir: b.cfg.HomeDir}
	if managed || isLexicallyInside(baseDir, raw) {
		opts.BaseRoot = baseDir
	}
	cleaned, err := ValidateHostPath("workspaceDir", raw, opts)
	if err != nil {
		return "", false, err
	}
	if isLexicallyInside(sandboxRoot, cleaned) {
		managed = true
	}
	return cleaned, managed, nil
}

func (b *Backend) resolveStateDir(ref backend.WorkloadRef, baseDir, sandboxRoot string) (string, bool, error) {
	var raw string
	managed := false

	switch {
	case b.cfg.StateDirFunc != nil:
		var err error
		raw, err = b.cfg.StateDirFunc(ref)
		if err != nil {
			return "", false, err
		}
	case strings.TrimSpace(b.cfg.StateDir) != "":
		raw = b.cfg.StateDir
	default:
		raw = filepath.Join(sandboxRoot, Tier2MountName)
		managed = true
	}

	opts := PathValidationOptions{HomeDir: b.cfg.HomeDir}
	if managed || isLexicallyInside(baseDir, raw) {
		opts.BaseRoot = baseDir
	}
	cleaned, err := ValidateHostPath("stateDir", raw, opts)
	if err != nil {
		return "", false, err
	}
	if isLexicallyInside(sandboxRoot, cleaned) {
		managed = true
	}
	return cleaned, managed, nil
}

func isLexicallyInside(root, target string) bool {
	if !filepath.IsAbs(root) || !filepath.IsAbs(target) {
		return false
	}
	return isStrictSubpath(filepath.Clean(root), filepath.Clean(target))
}

func (b *Backend) validateSandboxRoot(baseDir, sandboxName string) (string, error) {
	return ValidateHostPath("sandboxRoot", filepath.Join(baseDir, sandboxName), PathValidationOptions{
		BaseRoot: baseDir,
		HomeDir:  b.cfg.HomeDir,
	})
}

func ensureDistinctNonNested(wsDir, stateDir string) error {
	cleanWS := filepath.Clean(wsDir)
	cleanState := filepath.Clean(stateDir)
	pairs := [][2]string{{cleanWS, cleanState}}

	resWS, errWS := resolveSymlinkSafe(cleanWS)
	if errWS != nil {
		return policyPathError("workspaceDir", fmt.Sprintf("%q could not be resolved safely: %v", wsDir, errWS), "ensure workspaceDir is valid")
	}
	resState, errState := resolveSymlinkSafe(cleanState)
	if errState != nil {
		return policyPathError("stateDir", fmt.Sprintf("%q could not be resolved safely: %v", stateDir, errState), "ensure stateDir is valid")
	}
	pairs = append(pairs, [2]string{resWS, resState})

	for _, p := range pairs {
		a, b := p[0], p[1]
		if pathsEqual(a, b) {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"workspaceDir and stateDir must be distinct directories",
				"separate Tier 1 user workspace from Tier 2 /home/node/.openclaw state directory",
				intent.ErrValidation,
			)
		}
		if isStrictSubpath(a, b) || isStrictSubpath(b, a) {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("workspaceDir (%q) and stateDir (%q) must not be nested inside each other", cleanWS, cleanState),
				"use separate sibling directories for Tier 1 workspace and Tier 2 /home/node/.openclaw state",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

func (b *Backend) loadRecordLocked(ref backend.WorkloadRef, sandboxRoot string) (Metadata, bool, error) {
	if rec, ok := b.records[ref.Key()]; ok {
		return rec, true, nil
	}
	metaPath := filepath.Join(sandboxRoot, MetadataFileName)
	data, err := os.ReadFile(metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Metadata{}, false, nil
		}
		return Metadata{}, false, transientStorageError(fmt.Sprintf("read storage metadata %q", metaPath), err)
	}
	if err := ScanZeroSecrets(data); err != nil {
		return Metadata{}, false, err
	}
	var rec Metadata
	if err := json.Unmarshal(data, &rec); err != nil {
		return Metadata{}, false, transientStorageError(fmt.Sprintf("decode storage metadata %q", metaPath), err)
	}
	return rec, true, nil
}

func (b *Backend) safeRemoveManagedDir(baseDir, label, dir string) error {
	validated, err := ValidateHostPath(label, dir, PathValidationOptions{
		BaseRoot: baseDir,
		HomeDir:  b.cfg.HomeDir,
	})
	if err != nil {
		return err
	}
	if err := os.RemoveAll(validated); err != nil {
		return transientStorageError(fmt.Sprintf("remove managed %s %q", label, validated), err)
	}
	return nil
}

func (b *Backend) sandboxName(ref backend.WorkloadRef) (string, error) {
	if b.cfg.SandboxNameFunc != nil {
		name, err := b.cfg.SandboxNameFunc(ref)
		if err != nil {
			return "", err
		}
		if err := validateSandboxName(name); err != nil {
			return "", err
		}
		return name, nil
	}
	return SandboxNameForRef(ref)
}

// SandboxNameForRef derives a deterministic, strictly validated sandbox directory/identifier
// from a WorkloadRef matching the local Docker Sandbox runtime naming convention.
func SandboxNameForRef(ref backend.WorkloadRef) (string, error) {
	if err := ref.Validate(); err != nil {
		return "", err
	}
	if err := validateIdentifier("workload.name", ref.Name); err != nil {
		return "", err
	}
	raw := "kubeclaw-" + strings.ToLower(ref.Name)
	if ref.Namespace != "" {
		if err := validateIdentifier("workload.namespace", ref.Namespace); err != nil {
			return "", err
		}
		raw = "kubeclaw-" + strings.ToLower(ref.Namespace) + "-" + strings.ToLower(ref.Name)
	}
	if len(raw) > 63 {
		sum := sha256.Sum256([]byte(raw))
		suffix := hex.EncodeToString(sum[:4])
		prefix := strings.TrimRight(raw[:63-1-len(suffix)], "-")
		raw = prefix + "-" + suffix
	}
	if err := validateSandboxName(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func validateIdentifier(label, value string) error {
	if !identifierRegex.MatchString(value) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match %s", label, value, identifierRegex.String()),
			fmt.Sprintf("use a valid RFC 1123 identifier for %s", label),
			intent.ErrValidation,
		)
	}
	return nil
}

func validateSandboxName(name string) error {
	if name == "default" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"sandbox name \"default\" is reserved",
			"choose a non-reserved workload name",
			intent.ErrValidation,
		)
	}
	if len(name) < 2 || len(name) > 63 || !sandboxNameRegex.MatchString(name) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid sandbox name %q: must be 2..63 lowercase alphanumeric/hyphen characters", name),
			"use lowercase letters, digits, and hyphens for workload names",
			intent.ErrValidation,
		)
	}
	return nil
}

func transientStorageError(op string, cause error) *backend.BackendError {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentStorage,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s: %v", op, cause),
		"check host filesystem permissions and disk space",
		cause,
	)
}
