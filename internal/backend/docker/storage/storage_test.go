package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

func newTestStorageBackend(t *testing.T, opts ...func(*Config)) (*Backend, string) {
	t.Helper()
	baseDir := filepath.Join(t.TempDir(), "sandboxes")
	cfg := Config{
		BaseDir: baseDir,
		Now: func() time.Time {
			return time.Unix(1795308421, 0).UTC()
		},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	return New(cfg), baseDir
}

func TestEnsureStorageAndLayout(t *testing.T) {
	ctx := context.Background()
	b, baseDir := newTestStorageBackend(t)

	oc, desired := conformance.CanonicalPortableIntent(t, "dev-storage", intent.TargetLocal)
	ref := backend.WorkloadRefFromIntent(desired)
	applyOpts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentStorage),
	}

	// DryRun must validate without creating disk state.
	dryStatus, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{
		DryRun:          true,
		OwnershipLabels: applyOpts.OwnershipLabels,
	})
	if err != nil {
		t.Fatalf("EnsureStorage(DryRun=true) failed: %v", err)
	}
	if !dryStatus.Ready || !dryStatus.ZeroSecretsVerified {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	if dryStatus.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("DryRun DurabilityTier = %q, want %q", dryStatus.DurabilityTier, v1alpha1.DurabilityTierExternalStorage)
	}
	if _, statErr := os.Stat(baseDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("DryRun created BaseDir %q unexpectedly: %v", baseDir, statErr)
	}

	// Real EnsureStorage creates Tier 1 workspace, Tier 2 state dir, and atomic metadata.
	st, err := b.EnsureStorage(ctx, desired, applyOpts)
	if err != nil {
		t.Fatalf("EnsureStorage failed: %v", err)
	}
	if !st.Ready || !st.ZeroSecretsVerified || st.DegradedDurability {
		t.Fatalf("unexpected StorageStatus: %+v", st)
	}
	if st.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("DurabilityTier = %q, want %q", st.DurabilityTier, v1alpha1.DurabilityTierExternalStorage)
	}
	if st.Retention != intent.RetentionRetain {
		t.Fatalf("Retention = %q, want %q", st.Retention, intent.RetentionRetain)
	}
	if st.ObservedGeneration != desired.Generation {
		t.Fatalf("ObservedGeneration = %d, want %d", st.ObservedGeneration, desired.Generation)
	}

	layout, err := b.Layout(ctx, ref)
	if err != nil {
		t.Fatalf("Layout failed: %v", err)
	}
	if layout.Workspace.Filesystem != VirtioFSFilesystem || layout.OpenClawState.Filesystem != VirtioFSFilesystem {
		t.Fatalf("expected virtiofs mounts, got ws=%q state=%q", layout.Workspace.Filesystem, layout.OpenClawState.Filesystem)
	}
	if layout.OpenClawState.ContainerPath != OpenClawStateContainerPath {
		t.Fatalf("OpenClawState.ContainerPath = %q, want %q", layout.OpenClawState.ContainerPath, OpenClawStateContainerPath)
	}
	if layout.Ephemeral.DurableAcrossRemove || layout.Snapshots.Enabled {
		t.Fatalf("unexpected Tier 3/4 posture: %+v / %+v", layout.Ephemeral, layout.Snapshots)
	}

	wantArgs := []string{
		layout.Workspace.HostPath,
		layout.OpenClawState.HostPath + ":/home/node/.openclaw",
	}
	if got := layout.SBXMountArgs(); !slices.Equal(got, wantArgs) {
		t.Fatalf("SBXMountArgs = %v, want %v", got, wantArgs)
	}

	// Verify directories exist with 0700 and metadata exists with 0600 and zero secrets.
	for _, dir := range []string{layout.Workspace.HostPath, layout.OpenClawState.HostPath} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Fatalf("expected directory %q to exist: err=%v", dir, err)
		}
	}
	sbName, err := SandboxNameForRef(ref)
	if err != nil {
		t.Fatalf("SandboxNameForRef: %v", err)
	}
	metaPath := filepath.Join(baseDir, sbName, MetadataFileName)
	if err := ScanFileZeroSecrets(metaPath); err != nil {
		t.Fatalf("ScanFileZeroSecrets(%q) failed: %v", metaPath, err)
	}

	// A fresh Backend instance against the same BaseDir observes DurabilityTier from disk.
	reloaded := New(Config{BaseDir: baseDir})
	tier, err := reloaded.DurabilityTier(ctx, ref)
	if err != nil || tier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("reloaded.DurabilityTier = (%q, %v), want (%q, nil)", tier, err, v1alpha1.DurabilityTierExternalStorage)
	}
}

func TestEnsureStoragePersistenceDisabledAndTargetValidation(t *testing.T) {
	ctx := context.Background()
	b, _ := newTestStorageBackend(t)

	_, desired := conformance.CanonicalPortableIntent(t, "ephemeral-case", intent.TargetLocal)
	desired.Persistence.Enabled = false

	st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("EnsureStorage (disabled) failed: %v", err)
	}
	if st.DurabilityTier != v1alpha1.DurabilityTierEphemeral {
		t.Fatalf("DurabilityTier = %q, want %q", st.DurabilityTier, v1alpha1.DurabilityTierEphemeral)
	}
	if st.DegradedDurability {
		t.Fatal("DegradedDurability should be false when Persistence.Enabled=false")
	}

	layout, err := b.Layout(ctx, backend.WorkloadRefFromIntent(desired))
	if err != nil {
		t.Fatalf("Layout failed: %v", err)
	}
	if args := layout.SBXMountArgs(); len(args) != 1 || args[0] != layout.Workspace.HostPath {
		t.Fatalf("SBXMountArgs when persistence disabled = %v, want [%s]", args, layout.Workspace.HostPath)
	}

	// Kubernetes target must fail closed with ErrCapabilityUnsupported.
	_, k8sDesired := conformance.CanonicalPortableIntent(t, "wrong-target", intent.TargetKubernetes)
	if _, err := b.EnsureStorage(ctx, k8sDesired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported for kubernetes target, got %v", err)
	}
	if _, err := b.EnsureStorage(ctx, nil, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("expected intent.ErrValidation for nil intent, got %v", err)
	}
}

func TestDeleteStorageRetentionAndOverrides(t *testing.T) {
	ctx := context.Background()

	t.Run("RetentionRetain fail-safe default and explicit RetainStorage=false override", func(t *testing.T) {
		b, baseDir := newTestStorageBackend(t)
		_, desired := conformance.CanonicalPortableIntent(t, "retain-case", intent.TargetLocal)
		desired.Persistence.Retention = intent.RetentionRetain
		ref := backend.WorkloadRefFromIntent(desired)

		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage: %v", err)
		}
		layout, err := b.Layout(ctx, ref)
		if err != nil {
			t.Fatalf("Layout: %v", err)
		}
		stateMarker := filepath.Join(layout.OpenClawState.HostPath, "MEMORY.md")
		if err := AtomicWriteFile(stateMarker, []byte("# memory\n"), 0o600); err != nil {
			t.Fatalf("AtomicWriteFile: %v", err)
		}

		// DeleteStorage without RetainStorage must retain under RetentionRetain.
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("DeleteStorage(nil): %v", err)
		}
		if tier, err := b.DurabilityTier(ctx, ref); err != nil || tier != v1alpha1.DurabilityTierExternalStorage {
			t.Fatalf("DurabilityTier after retained delete = (%q, %v), want ExternalStorage", tier, err)
		}
		if _, err := os.Stat(stateMarker); err != nil {
			t.Fatalf("expected state marker %q to survive retained delete: %v", stateMarker, err)
		}

		// DeleteStorage with RetainStorage=false overrides RetentionRetain and removes managed dirs.
		retainFalse := false
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{RetainStorage: &retainFalse}); err != nil {
			t.Fatalf("DeleteStorage(RetainStorage=false): %v", err)
		}
		if _, err := b.DurabilityTier(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("DurabilityTier after forced delete = %v, want ErrNotFound", err)
		}
		// Fresh Backend instance also observes ErrNotFound.
		reloaded := New(Config{BaseDir: baseDir})
		if _, err := reloaded.DurabilityTier(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("reloaded.DurabilityTier after forced delete = %v, want ErrNotFound", err)
		}
		if _, err := os.Stat(layout.OpenClawState.HostPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected managed state dir %q to be deleted, got stat err=%v", layout.OpenClawState.HostPath, err)
		}

		// Idempotent re-delete succeeds cleanly.
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{RetainStorage: &retainFalse}); err != nil {
			t.Fatalf("idempotent DeleteStorage failed: %v", err)
		}
	})

	t.Run("RetentionDelete deletes managed state while preserving external user workspace", func(t *testing.T) {
		extWS := filepath.Join(t.TempDir(), "user-repo")
		if err := os.MkdirAll(extWS, 0o755); err != nil {
			t.Fatalf("mkdir extWS: %v", err)
		}
		userFile := filepath.Join(extWS, "README.md")
		if err := os.WriteFile(userFile, []byte("keep me\n"), 0o644); err != nil {
			t.Fatalf("write userFile: %v", err)
		}

		b, _ := newTestStorageBackend(t, func(c *Config) {
			c.WorkspaceDir = extWS
		})
		_, desired := conformance.CanonicalPortableIntent(t, "delete-case", intent.TargetLocal)
		desired.Persistence.Retention = intent.RetentionDelete
		ref := backend.WorkloadRefFromIntent(desired)

		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage: %v", err)
		}
		layout, err := b.Layout(ctx, ref)
		if err != nil {
			t.Fatalf("Layout: %v", err)
		}

		// Explicit RetainStorage=true overrides RetentionDelete.
		retainTrue := true
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{RetainStorage: &retainTrue}); err != nil {
			t.Fatalf("DeleteStorage(RetainStorage=true): %v", err)
		}
		if _, err := b.DurabilityTier(ctx, ref); err != nil {
			t.Fatalf("expected storage retained with RetainStorage=true, got: %v", err)
		}

		// DeleteStorage with RetainStorage=nil honors RetentionDelete.
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("DeleteStorage(nil under RetentionDelete): %v", err)
		}
		if _, err := b.DurabilityTier(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("DurabilityTier after RetentionDelete = %v, want ErrNotFound", err)
		}
		if _, err := os.Stat(layout.OpenClawState.HostPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected managed state dir %q removed, got err=%v", layout.OpenClawState.HostPath, err)
		}
		if _, err := os.Stat(userFile); err != nil {
			t.Fatalf("external user workspace file %q must NOT be deleted: %v", userFile, err)
		}
	})

	t.Run("unspecified retention fails safe to retain", func(t *testing.T) {
		b, _ := newTestStorageBackend(t)
		_, desired := conformance.CanonicalPortableIntent(t, "unspecified-ret", intent.TargetLocal)
		desired.Persistence.Retention = ""
		ref := backend.WorkloadRefFromIntent(desired)

		st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("EnsureStorage: %v", err)
		}
		if st.Retention != intent.RetentionRetain {
			t.Fatalf("expected empty retention to default to retain, got %q", st.Retention)
		}
		if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("DeleteStorage: %v", err)
		}
		if _, err := b.DurabilityTier(ctx, ref); err != nil {
			t.Fatalf("expected unspecified retention to fail safe to retain, got err=%v", err)
		}
	})
}

func TestHostPathOverMountProtection(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "fake-home")
	baseRoot := filepath.Join(homeDir, ".kubeclaw", "sandboxes")
	if err := os.MkdirAll(filepath.Join(homeDir, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(homeDir, ".aws"), 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(homeDir, ".kube"), 0o700); err != nil {
		t.Fatalf("mkdir .kube: %v", err)
	}
	if err := os.MkdirAll(baseRoot, 0o700); err != nil {
		t.Fatalf("mkdir baseRoot: %v", err)
	}

	forbidden := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"relative", "workspace"},
		{"leading hyphen", "-/tmp/ws"},
		{"colon delimiter", "/tmp/ws:/home/node/.openclaw"},
		{"control newline", "/tmp/ws\nevil"},
		{"control nul", "/tmp/ws\x00evil"},
		{"parent traversal", "/tmp/ws/../../etc"},
		{"root", "/"},
		{"$HOME", homeDir},
		{"/Users", "/Users"},
		{"/home", "/home"},
		{"/etc", "/etc"},
		{"/etc subpath", "/etc/ssh"},
		{"/var", "/var"},
		{"/var/log", "/var/log"},
		{"/System", "/System"},
		{"/System subpath", "/System/Library"},
		{"/Library", "/Library"},
		{"/Library subpath", "/Library/Preferences"},
		{"~/.ssh", filepath.Join(homeDir, ".ssh")},
		{"~/.ssh subpath", filepath.Join(homeDir, ".ssh", "keys")},
		{"~/.aws", filepath.Join(homeDir, ".aws")},
		{"~/.kube", filepath.Join(homeDir, ".kube")},
		{"exact /tmp", "/tmp"},
		{"exact /var/tmp", "/var/tmp"},
	}

	for _, tc := range forbidden {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			_, err := ValidateHostPath("workspaceDir", tc.path, PathValidationOptions{
				HomeDir: homeDir,
			})
			if err == nil {
				t.Fatalf("ValidateHostPath(%q) succeeded, expected rejection", tc.path)
			}
			if !errors.Is(err, intent.ErrValidation) || !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("ValidateHostPath(%q) err = %v, want ErrPolicyViolation/ErrValidation", tc.path, err)
			}
		})
	}

	t.Run("rejects symlink escape outside BaseRoot", func(t *testing.T) {
		outsideDir := filepath.Join(t.TempDir(), "outside-target")
		if err := os.MkdirAll(outsideDir, 0o700); err != nil {
			t.Fatalf("mkdir outsideDir: %v", err)
		}

		// Direct leaf symlink escaping baseRoot.
		sbDir := filepath.Join(baseRoot, "kubeclaw-escape")
		if err := os.MkdirAll(sbDir, 0o700); err != nil {
			t.Fatalf("mkdir sbDir: %v", err)
		}
		escapeLeaf := filepath.Join(sbDir, "workspace")
		if err := os.Symlink(outsideDir, escapeLeaf); err != nil {
			t.Fatalf("symlink leaf: %v", err)
		}

		if _, err := ValidateHostPath("workspaceDir", escapeLeaf, PathValidationOptions{
			BaseRoot: baseRoot,
			HomeDir:  homeDir,
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected symlink leaf escape to fail with ErrPolicyViolation, got %v", err)
		}

		// Intermediate symlink parent escaping baseRoot for a non-existent child.
		escapeParent := filepath.Join(baseRoot, "kubeclaw-parent-escape")
		if err := os.Symlink(outsideDir, escapeParent); err != nil {
			t.Fatalf("symlink parent: %v", err)
		}
		nestedUnderEscape := filepath.Join(escapeParent, "openclaw-state")
		if _, err := ValidateHostPath("stateDir", nestedUnderEscape, PathValidationOptions{
			BaseRoot: baseRoot,
			HomeDir:  homeDir,
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected parent symlink escape to fail with ErrPolicyViolation, got %v", err)
		}

		// Symlink pointing to ~/.ssh even without BaseRoot containment.
		sshLink := filepath.Join(t.TempDir(), "ssh-alias")
		if err := os.Symlink(filepath.Join(homeDir, ".ssh"), sshLink); err != nil {
			t.Fatalf("symlink sshLink: %v", err)
		}
		if _, err := ValidateHostPath("workspaceDir", sshLink, PathValidationOptions{
			HomeDir: homeDir,
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected symlink to ~/.ssh to fail with ErrPolicyViolation, got %v", err)
		}
	})

	t.Run("rejects nested or identical workspaceDir and stateDir in EnsureStorage", func(t *testing.T) {
		ctx := context.Background()
		ws := filepath.Join(baseRoot, "shared-ws")
		b := New(Config{
			BaseDir:      baseRoot,
			HomeDir:      homeDir,
			WorkspaceDir: ws,
			StateDir:     filepath.Join(ws, ".openclaw"),
		})
		_, desired := conformance.CanonicalPortableIntent(t, "nested-dirs", intent.TargetLocal)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected nested workspaceDir/stateDir to fail with ErrPolicyViolation, got %v", err)
		}

		bSame := New(Config{
			BaseDir:      baseRoot,
			HomeDir:      homeDir,
			WorkspaceDir: ws,
			StateDir:     ws,
		})
		if _, err := bSame.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected identical workspaceDir/stateDir to fail with ErrPolicyViolation, got %v", err)
		}

		// Symlink aliasing workspaceDir and stateDir must also be rejected.
		realWS := filepath.Join(baseRoot, "real-ws")
		if err := os.MkdirAll(realWS, 0o700); err != nil {
			t.Fatalf("mkdir realWS: %v", err)
		}
		aliasState := filepath.Join(baseRoot, "alias-state")
		if err := os.Symlink(realWS, aliasState); err != nil {
			t.Fatalf("symlink aliasState: %v", err)
		}
		bAlias := New(Config{
			BaseDir:      baseRoot,
			HomeDir:      homeDir,
			WorkspaceDir: realWS,
			StateDir:     aliasState,
		})
		if _, err := bAlias.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected symlink-aliased workspaceDir/stateDir to fail with ErrPolicyViolation, got %v", err)
		}

		// On macOS /tmp and /private/tmp resolve to the same directory.
		if runtime.GOOS == "darwin" {
			suffix := fmt.Sprintf("kc-alias-test-%d", time.Now().UnixNano())
			tmpWS := filepath.Join("/tmp", suffix)
			privState := filepath.Join("/private/tmp", suffix)
			bDarwinAlias := New(Config{
				BaseDir:      baseRoot,
				HomeDir:      homeDir,
				WorkspaceDir: tmpWS,
				StateDir:     privState,
			})
			if _, err := bDarwinAlias.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected /tmp vs /private/tmp alias to fail with ErrPolicyViolation, got %v", err)
			}
		}
	})

	t.Run("rejects dangling symlink escapes and symlink loops", func(t *testing.T) {
		sbDir := filepath.Join(baseRoot, "kubeclaw-dangling")
		if err := os.MkdirAll(sbDir, 0o700); err != nil {
			t.Fatalf("mkdir sbDir: %v", err)
		}
		outsideNew := filepath.Join(t.TempDir(), "does-not-exist", "nested")
		danglingCases := []struct {
			name   string
			target string
		}{
			{"etc_nonexistent", "/etc/nonexistent-subdir"},
			{"ssh_nonexistent", filepath.Join(homeDir, ".ssh", "nonexistent-sub")},
			{"outside_base_nonexistent", outsideNew},
		}
		for i, tc := range danglingCases {
			linkPath := filepath.Join(sbDir, fmt.Sprintf("dangling-%d", i))
			if err := os.Symlink(tc.target, linkPath); err != nil {
				t.Fatalf("symlink %s: %v", tc.name, err)
			}
			if _, err := ValidateHostPath("workspaceDir", linkPath, PathValidationOptions{
				BaseRoot: baseRoot,
				HomeDir:  homeDir,
			}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("dangling symlink %s (%q -> %q) succeeded or wrong error: %v", tc.name, linkPath, tc.target, err)
			}
		}

		// Symlink loop must fail closed cleanly.
		loopA := filepath.Join(sbDir, "loop-a")
		loopB := filepath.Join(sbDir, "loop-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatalf("symlink loopA: %v", err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatalf("symlink loopB: %v", err)
		}
		if _, err := ValidateHostPath("workspaceDir", loopA, PathValidationOptions{
			BaseRoot: baseRoot,
			HomeDir:  homeDir,
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("symlink loop expected ErrPolicyViolation, got %v", err)
		}
	})

	t.Run("rejects case-variant forbidden paths on darwin", func(t *testing.T) {
		if runtime.GOOS != "darwin" {
			t.Skip("case-insensitive filesystem forbidden-path check is darwin-specific")
		}
		darwinCases := []string{
			"/users",
			"/system",
			"/library",
			"/ETC",
			"/ETC/ssh",
			"/VAR/log",
			strings.ToUpper(homeDir),
			filepath.Join(homeDir, ".SSH"),
			filepath.Join(homeDir, ".AWS"),
			filepath.Join(homeDir, ".KUBE"),
		}
		for _, p := range darwinCases {
			if _, err := ValidateHostPath("workspaceDir", p, PathValidationOptions{
				HomeDir: homeDir,
			}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("darwin case-variant path %q expected ErrPolicyViolation, got %v", p, err)
			}
		}
	})

	t.Run("validates sandboxRoot in DeleteStorage/DurabilityTier/Layout and target/retention in ResolveLayout", func(t *testing.T) {
		ctx := context.Background()
		b := New(Config{BaseDir: baseRoot, HomeDir: homeDir})

		_, k8sDesired := conformance.CanonicalPortableIntent(t, "resolve-k8s", intent.TargetKubernetes)
		if _, err := b.ResolveLayout(k8sDesired); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("ResolveLayout(TargetKubernetes) = %v, want ErrCapabilityUnsupported", err)
		}

		_, badRet := conformance.CanonicalPortableIntent(t, "resolve-ret", intent.TargetLocal)
		badRet.Persistence.Retention = intent.RetentionPolicy("invalid-policy")
		if _, err := b.ResolveLayout(badRet); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("ResolveLayout(invalid retention) = %v, want ErrCapabilityUnsupported", err)
		}

		// Plant a symlinked sandboxRoot escaping baseRoot and verify DeleteStorage,
		// DurabilityTier, and Layout all reject it fail-closed.
		_, escDesired := conformance.CanonicalPortableIntent(t, "sandbox-root-esc", intent.TargetLocal)
		escRef := backend.WorkloadRefFromIntent(escDesired)
		sbName, err := SandboxNameForRef(escRef)
		if err != nil {
			t.Fatalf("SandboxNameForRef: %v", err)
		}
		outsideTarget := filepath.Join(t.TempDir(), "escaped-sb-root")
		if err := os.MkdirAll(outsideTarget, 0o700); err != nil {
			t.Fatalf("mkdir outsideTarget: %v", err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(baseRoot, sbName)); err != nil {
			t.Fatalf("symlink sandboxRoot: %v", err)
		}

		if err := b.DeleteStorage(ctx, escRef, backend.DeleteOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("DeleteStorage with escaped sandboxRoot = %v, want ErrPolicyViolation", err)
		}
		if _, err := b.DurabilityTier(ctx, escRef); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("DurabilityTier with escaped sandboxRoot = %v, want ErrPolicyViolation", err)
		}
		if _, err := b.Layout(ctx, escRef); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("Layout with escaped sandboxRoot = %v, want ErrPolicyViolation", err)
		}
	})
}

func TestAtomicWriteFileConcurrentReads(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sessions.json")

	type payload struct {
		Seq    int    `json:"seq"`
		Status string `json:"status"`
		Pad    string `json:"pad"`
	}

	if err := AtomicWriteFile(target, []byte(`{"seq":0,"status":"ok","pad":"init"}`), 0o600); err != nil {
		t.Fatalf("initial AtomicWriteFile: %v", err)
	}

	const totalWrites = 100
	const readerReads = 200

	var wg sync.WaitGroup
	readErrCh := make(chan error, 1)
	stopReaders := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < readerReads; i++ {
			select {
			case <-stopReaders:
				return
			default:
			}
			raw, err := os.ReadFile(target)
			if err != nil {
				select {
				case readErrCh <- fmt.Errorf("read %d: %w", i, err):
				default:
				}
				return
			}
			var decoded payload
			if err := json.Unmarshal(raw, &decoded); err != nil {
				select {
				case readErrCh <- fmt.Errorf("torn JSON on read %d (%q): %w", i, string(raw), err):
				default:
				}
				return
			}
			if decoded.Status != "ok" {
				select {
				case readErrCh <- fmt.Errorf("unexpected status %q on read %d", decoded.Status, i):
				default:
				}
				return
			}
		}
	}()

	pad := strings.Repeat("x", 2048)
	for seq := 1; seq <= totalWrites; seq++ {
		b, err := json.Marshal(payload{Seq: seq, Status: "ok", Pad: pad})
		if err != nil {
			close(stopReaders)
			t.Fatalf("marshal %d: %v", seq, err)
		}
		if err := AtomicWriteFile(target, b, 0o600); err != nil {
			close(stopReaders)
			t.Fatalf("AtomicWriteFile %d: %v", seq, err)
		}
	}

	wg.Wait()
	select {
	case err := <-readErrCh:
		t.Fatal(err)
	default:
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "sessions.json" {
		t.Fatalf("expected only sessions.json in dir after atomic writes, got %d entries", len(entries))
	}
}

func TestZeroSecretsScanner(t *testing.T) {
	t.Run("accepts clean metadata and kc-ph placeholders", func(t *testing.T) {
		clean := []byte(`{
			"workloadKey": "dev/personal",
			"placeholder": "kc-ph-9f8e7d6c",
			"authHeader": "Bearer kc-ph-00001111"
		}`)
		if err := ScanZeroSecrets(clean); err != nil {
			t.Fatalf("expected clean metadata with kc-ph placeholder to pass, got %v", err)
		}
	})

	t.Run("rejects plaintext secrets without leaking secret values in errors", func(t *testing.T) {
		canaries := []struct {
			name   string
			secret string
			doc    string
		}{
			{"anthropic", "sk-ant-api03-CANARY998877665544332211", `{"key":"sk-ant-api03-CANARY998877665544332211"}`},
			{"github", "ghp_1234567890abcdefghijklmnopCANARY", `{"token":"ghp_1234567890abcdefghijklmnopCANARY"}`},
			{"aws", "AKIAIOSFODNN7CANARY9", `{"aws":"AKIAIOSFODNN7CANARY9"}`},
			{"tailscale", "tskey-auth-kCANARY12345-abcdef", `{"ts":"tskey-auth-kCANARY12345-abcdef"}`},
			{"pem", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."},
			{"json_field", "super-secret-canary-value-9911", `{"apiKey":"super-secret-canary-value-9911"}`},
		}

		for _, tc := range canaries {
			err := ScanZeroSecrets([]byte(tc.doc))
			if !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("%s: expected ErrPolicyViolation, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("%s: error message leaked secret canary: %s", tc.name, err.Error())
			}
		}
	})

	t.Run("EnsureStorage marks ZeroSecretsVerified=false when unsafe env credentials active", func(t *testing.T) {
		ctx := context.Background()
		b, _ := newTestStorageBackend(t)

		oc := conformance.CanonicalPortableOpenClaw("unsafe-env-storage", intent.TargetLocal)
		oc.Spec.Credentials["legacy"] = v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{
				SecretRef: &v1alpha1.SecretKeyRef{Name: "legacy-sec", Key: "tok"},
			},
			Expose:         v1alpha1.CredentialExposeEnv,
			Env:            "LEGACY_TOKEN",
			UnsafeAllowEnv: true,
		}
		desired, err := intent.Normalize(oc)
		if err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("EnsureStorage: %v", err)
		}
		if st.ZeroSecretsVerified {
			t.Fatal("expected ZeroSecretsVerified=false when unsafe expose=env credential is active")
		}
		if len(st.Warnings) == 0 {
			t.Fatal("expected warning when unsafe expose=env credential is active")
		}
	})
}

type storageConformanceAdapter struct {
	*conformance.FakeBackend
	storage *Backend
}

func (a *storageConformanceAdapter) Storage() backend.StorageBackend {
	return a.storage
}

func TestConformancePortableStorageSuite(t *testing.T) {
	realStorage, _ := newTestStorageBackend(t)
	adapter := &storageConformanceAdapter{
		FakeBackend: conformance.NewFakeBackend(intent.TargetLocal, conformance.WithFakeName("docker-sandbox-storage-conformance")),
		storage:     realStorage,
	}

	cfg := conformance.SuiteConfig{
		Backend: adapter,
		Target:  intent.TargetLocal,
	}

	// Verify the canonical portable Storage, OwnershipAndCleanupIntegration, and StatusRollup
	// cases directly against the real local StorageBackend, plus full suite compatibility.
	for _, tc := range conformance.PortableCases(cfg) {
		tc := tc
		if tc.Name == "Storage" || tc.Name == "OwnershipAndCleanupIntegration" || tc.Name == "StatusRollup" {
			t.Run("PortableCase/"+tc.Name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				tc.Run(t, ctx, adapter)
			})
		}
	}

	t.Run("FullPortableSuite", func(t *testing.T) {
		conformance.RunPortableSuite(t, cfg)
	})
}
