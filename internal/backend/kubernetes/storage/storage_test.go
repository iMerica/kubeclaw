package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func boolPtr(v bool) *bool { return &v }

func healthyExternalProbe() StaticCapabilityProbe {
	return StaticCapabilityProbe{
		Caps: ClusterStorageCapabilities{
			ExternalVolumesAvailable: true,
			PreviewGateEnabled:       true,
			CSIDriverConfigReady:     true,
			CSIDriverConfigName:      DefaultCSIDriverConfigName,
			StorageClassName:         DefaultCSIStorageClassName,
			UsePodIdentity:           true,
			ControllerEndpoint:       DefaultCSIControllerEndpoint,
			NodeSocketReady:          true,
			NodeSocketPath:           DefaultCSINodeSocketPath,
			ObjectStoreAvailable:     true,
			Details:                  "ExternalVolumes preview gate and CSIDriverConfig ready",
		},
	}
}

func syncCheckpointOnlyProbe() StaticCapabilityProbe {
	return StaticCapabilityProbe{
		Caps: ClusterStorageCapabilities{
			ExternalVolumesAvailable: false,
			PreviewGateEnabled:       false,
			CSIDriverConfigReady:     false,
			UsePodIdentity:           false,
			NodeSocketReady:          false,
			ObjectStoreAvailable:     true,
			Details:                  "ate-api-server running with --preview= (ExternalVolumes disabled); SyncCheckpoint fallback active",
		},
	}
}

func hardenedObjectStoreConfig() *ObjectStoreConfig {
	return &ObjectStoreConfig{
		Endpoint: "https://s3.us-west-2.amazonaws.com",
		Bucket:   "kubeclaw-prod-snapshots",
		Region:   "us-west-2",
		Prefix:   "kubeclaw/snapshots/",
		TLS: ObjectStoreTLSConfig{
			Enabled:            true,
			InsecureSkipVerify: false,
			CABundleRef:        "ate-system/s3-ca-bundle",
		},
		Encryption: ObjectStoreEncryptionConfig{
			Enabled:  true,
			Mode:     EncryptionModeSSEKMS,
			KMSKeyID: "arn:aws:kms:us-west-2:123456789012:key/kubeclaw-snapshots",
		},
		IAM: ObjectStoreIAMConfig{
			LeastPrivilege: true,
			Principal:      "spiffe://cluster.local/ns/ate-system/sa/ate-snapshot-writer",
			AllowedPrefix:  "kubeclaw/snapshots/",
			AllowedActions: []string{
				"s3:GetObject",
				"s3:PutObject",
				"s3:DeleteObject",
				"s3:ListBucket",
			},
			PublicAccessBlocked: true,
		},
		GarbageCollection: ObjectStoreGCConfig{
			Enabled:                       true,
			DeleteOnWorkloadRemoval:       true,
			MaxRetention:                  DefaultObjectStoreGCRetention,
			AbortIncompleteMultipartAfter: DefaultAbortIncompleteMultipartAfter,
		},
	}
}

func newTestBackend(t *testing.T, probe StorageCapabilityProbe, mutate func(*Config)) (*Backend, *FakeStorageClient) {
	t.Helper()
	client := NewFakeStorageClient()
	cfg := Config{
		Client:                    client,
		CapabilityProbe:           probe,
		ObjectStore:               hardenedObjectStoreConfig(),
		PreferredSnapshotFidelity: substrate.SnapshotFidelityMemory,
		GoldenSnapshots:           boolPtr(true),
		CheckpointInterval:        DefaultCheckpointInterval,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("storage.New failed: %v", err)
	}
	return b, client
}

func TestFourTierModelExternalStoragePreferredAndSyncCheckpointFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("ExternalStorage preferred when probe reports ExternalVolumes available", func(t *testing.T) {
		b, client := newTestBackend(t, healthyExternalProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "ext-agent", intent.TargetKubernetes)

		spec, err := b.CompiledSpec(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("CompiledSpec failed: %v", err)
		}
		if spec.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
			t.Fatalf("DurabilityTier = %q, want ExternalStorage", spec.DurabilityTier)
		}
		if spec.DegradedDurability {
			t.Fatal("DegradedDurability = true, want false for ExternalStorage")
		}
		if spec.ExternalStorage == nil || !spec.ExternalStorage.UsePodIdentity || !spec.ExternalStorage.ExcludedFromSnapshots || spec.ExternalStorage.RewoundOnRevert || spec.ExternalStorage.CreatesKubernetesPVC {
			t.Fatalf("unexpected ExternalStorage config: %+v", spec.ExternalStorage)
		}
		if len(spec.Volumes) != 2 || spec.Volumes[0].Name != CanonicalWorkspaceVolumeName || spec.Volumes[1].Name != CanonicalStateVolumeName {
			t.Fatalf("unexpected canonical volumes: %+v", spec.Volumes)
		}
		if spec.Volumes[0].Kind != substrate.VolumeKindExternal || spec.Volumes[1].Kind != substrate.VolumeKindExternal {
			t.Fatalf("expected VolumeKindExternal for Tier 1/2, got %+v", spec.Volumes)
		}
		actorVols := spec.ToActorVolumes()
		if len(actorVols) != 2 || actorVols[0].Name != "workspace" || actorVols[1].Name != "openclaw-state" {
			t.Fatalf("ToActorVolumes mismatch: %+v", actorVols)
		}
		if len(spec.FourTierModel.Tiers) != 4 {
			t.Fatalf("FourTierModel tier count = %d, want 4", len(spec.FourTierModel.Tiers))
		}
		if !spec.SnapshotPolicy.ActivationOnly || spec.FourTierModel.SnapshotsAreSoleSource || spec.FourTierModel.ClaimsZeroRPO {
			t.Fatalf("ADR-011 snapshot/zero-RPO invariant violated: snap=%+v model=%+v", spec.SnapshotPolicy, spec.FourTierModel)
		}

		// Dry-run does not mutate client.
		drySt, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{DryRun: true})
		if err != nil {
			t.Fatalf("EnsureStorage(DryRun) failed: %v", err)
		}
		if !drySt.Ready || drySt.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
			t.Fatalf("unexpected dry-run status: %+v", drySt)
		}
		if _, err := b.DurabilityTier(ctx, backend.WorkloadRefFromIntent(desired)); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after dry-run, got %v", err)
		}

		// Real EnsureStorage persists record and initializes git subdir.
		st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}
		if !st.Ready || st.DurabilityTier != v1alpha1.DurabilityTierExternalStorage || st.DegradedDurability || !st.ZeroSecretsVerified {
			t.Fatalf("unexpected StorageStatus: %+v", st)
		}
		assertNoZeroRPOOrInternalLeaks(t, st, spec)

		gitInit, subdir, uid, gid := client.GitWorkspaceStatus(backend.WorkloadRefFromIntent(desired))
		if !gitInit || subdir != DefaultGitWorkspaceSubdir || uid != 1000 || gid != 1000 {
			t.Fatalf("unexpected git workspace init: init=%v subdir=%q uid=%d gid=%d", gitInit, subdir, uid, gid)
		}

		caps, err := b.Capabilities(ctx)
		if err != nil {
			t.Fatalf("Capabilities failed: %v", err)
		}
		if caps.DurabilityTier != v1alpha1.DurabilityTierExternalStorage || !caps.SupportsSnapshots || !caps.ZeroSecretsInSnapshots {
			t.Fatalf("unexpected StorageCapabilities: %+v", caps)
		}
	})

	t.Run("SyncCheckpoint fallback when ExternalVolumes unavailable reports DegradedDurability", func(t *testing.T) {
		b, _ := newTestBackend(t, syncCheckpointOnlyProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "sync-agent", intent.TargetKubernetes)

		spec, err := b.CompiledSpec(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("CompiledSpec failed: %v", err)
		}
		if spec.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint {
			t.Fatalf("DurabilityTier = %q, want SyncCheckpoint", spec.DurabilityTier)
		}
		if !spec.DegradedDurability {
			t.Fatal("DegradedDurability = false, want true for SyncCheckpoint fallback")
		}
		if spec.Volumes[0].Kind != substrate.VolumeKindDurableDir || spec.Volumes[1].Kind != substrate.VolumeKindDurableDir {
			t.Fatalf("expected durableDir fallback volumes, got %+v", spec.Volumes)
		}
		if spec.CheckpointPolicy.DurabilityMode != substrate.DurabilityModeSynchronous {
			t.Fatalf("DurabilityMode = %q, want DURABILITY_MODE_SYNCHRONOUS", spec.CheckpointPolicy.DurabilityMode)
		}
		if spec.CheckpointPolicy.CheckpointInterval <= 0 || spec.CheckpointPolicy.CheckpointInterval > MaxCheckpointInterval {
			t.Fatalf("unbounded CheckpointInterval: %s", spec.CheckpointPolicy.CheckpointInterval)
		}
		if len(spec.Warnings) == 0 {
			t.Fatal("expected explicit degraded-durability warning on SyncCheckpoint fallback")
		}

		st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}
		if !st.Ready || st.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint || !st.DegradedDurability {
			t.Fatalf("unexpected degraded StorageStatus: %+v", st)
		}
		assertNoZeroRPOOrInternalLeaks(t, st, spec)

		caps, err := b.Capabilities(ctx)
		if err != nil {
			t.Fatalf("Capabilities failed: %v", err)
		}
		if caps.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint {
			t.Fatalf("Capabilities.DurabilityTier = %q, want SyncCheckpoint", caps.DurabilityTier)
		}
	})

	t.Run("RequireExternalStorage fails closed when ExternalVolumes unavailable", func(t *testing.T) {
		b, _ := newTestBackend(t, syncCheckpointOnlyProbe(), func(cfg *Config) {
			cfg.RequireExternalStorage = true
		})
		_, desired := conformance.CanonicalPortableIntent(t, "strict-ext", intent.TargetKubernetes)
		_, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrCapabilityUnsupported) || !backend.IsFailClosed(err) {
			t.Fatalf("expected fail-closed ErrCapabilityUnsupported, got %v", err)
		}
	})

	t.Run("Persistence disabled maps to Ephemeral", func(t *testing.T) {
		b, _ := newTestBackend(t, healthyExternalProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "ephemeral-agent", intent.TargetKubernetes)
		desired.Persistence.Enabled = false

		st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("EnsureStorage(ephemeral) failed: %v", err)
		}
		if st.DurabilityTier != v1alpha1.DurabilityTierEphemeral || st.DegradedDurability {
			t.Fatalf("unexpected ephemeral status: %+v", st)
		}
	})

	t.Run("Non-kubernetes target fails closed", func(t *testing.T) {
		b, _ := newTestBackend(t, healthyExternalProbe(), nil)
		_, localDesired := conformance.CanonicalPortableIntent(t, "local-agent", intent.TargetLocal)
		_, err := b.EnsureStorage(ctx, localDesired, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported for local target, got %v", err)
		}
	})
}

func TestRetentionFailSafeIdempotentDeleteAndCanonicalVolumeImmutability(t *testing.T) {
	ctx := context.Background()
	b, client := newTestBackend(t, healthyExternalProbe(), nil)

	// 1. Unspecified retention fails safe to retain.
	_, desired := conformance.CanonicalPortableIntent(t, "retain-failsafe", intent.TargetKubernetes)
	desired.Persistence.Retention = ""
	ref := backend.WorkloadRefFromIntent(desired)

	st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("EnsureStorage failed: %v", err)
	}
	if st.Retention != intent.RetentionRetain {
		t.Fatalf("Retention = %q, want retain", st.Retention)
	}
	if _, err := b.Checkpoint(ctx, ref); err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}

	// DeleteStorage with RetainStorage=nil retains storage.
	if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeleteStorage(nil) failed: %v", err)
	}
	tier, err := b.DurabilityTier(ctx, ref)
	if err != nil || tier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("expected retained DurabilityTier=ExternalStorage, got (%q, %v)", tier, err)
	}

	// Override RetainStorage=false purges snapshots and deletes storage.
	client.ResetCalls()
	delFalse := false
	if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{RetainStorage: &delFalse}); err != nil {
		t.Fatalf("DeleteStorage(RetainStorage=false) failed: %v", err)
	}
	if _, err := b.DurabilityTier(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("DurabilityTier after delete = %v, want ErrNotFound", err)
	}
	if _, err := client.GetSnapshotBundle(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected snapshots purged on delete, got %v", err)
	}
	// Verify PurgeSnapshots was invoked.
	sawPurge := false
	for _, c := range client.Calls() {
		if c.Operation == "PurgeSnapshots" {
			sawPurge = true
		}
	}
	if !sawPurge {
		t.Fatalf("expected PurgeSnapshots call on non-retained delete; calls=%+v", client.Calls())
	}

	// Idempotent second delete succeeds cleanly.
	if err := b.DeleteStorage(ctx, ref, backend.DeleteOptions{RetainStorage: &delFalse}); err != nil {
		t.Fatalf("idempotent DeleteStorage failed: %v", err)
	}

	// 2. Retention=delete overridden by RetainStorage=true preserves storage.
	_, delIntent := conformance.CanonicalPortableIntent(t, "del-override", intent.TargetKubernetes)
	delIntent.Persistence.Retention = intent.RetentionDelete
	delRef := backend.WorkloadRefFromIntent(delIntent)
	if _, err := b.EnsureStorage(ctx, delIntent, backend.ApplyOptions{}); err != nil {
		t.Fatalf("EnsureStorage(delete) failed: %v", err)
	}
	retainTrue := true
	if err := b.DeleteStorage(ctx, delRef, backend.DeleteOptions{RetainStorage: &retainTrue}); err != nil {
		t.Fatalf("DeleteStorage(RetainStorage=true) failed: %v", err)
	}
	if _, err := b.DurabilityTier(ctx, delRef); err != nil {
		t.Fatalf("expected storage retained when RetainStorage=true overrides delete policy, got %v", err)
	}

	// 3. Canonical volume immutability across revisions / upgrades.
	prev := []VolumeSpec{
		{Tier: 1, Name: CanonicalWorkspaceVolumeName, Kind: substrate.VolumeKindExternal, MountPath: DefaultWorkspaceMountPath, Immutable: true},
		{Tier: 2, Name: CanonicalStateVolumeName, Kind: substrate.VolumeKindExternal, MountPath: DefaultOpenClawStateMountPath, Immutable: true},
	}
	mutatedName := []VolumeSpec{
		{Tier: 1, Name: "renamed-workspace", Kind: substrate.VolumeKindExternal, MountPath: DefaultWorkspaceMountPath, Immutable: true},
		prev[1],
	}
	if err := ValidateVolumeCompatibility(prev, mutatedName); err == nil {
		t.Fatal("expected renamed canonical volume to fail closed")
	}
	mutatedPath := []VolumeSpec{
		prev[0],
		{Tier: 2, Name: CanonicalStateVolumeName, Kind: substrate.VolumeKindExternal, MountPath: "/tmp/openclaw", Immutable: true},
	}
	if err := ValidateVolumeCompatibility(prev, mutatedPath); err == nil {
		t.Fatal("expected mutated mount path to fail closed")
	}
	mutatedKind := []VolumeSpec{
		{Tier: 1, Name: CanonicalWorkspaceVolumeName, Kind: substrate.VolumeKindDurableDir, MountPath: DefaultWorkspaceMountPath, Immutable: true},
		{Tier: 2, Name: CanonicalStateVolumeName, Kind: substrate.VolumeKindDurableDir, MountPath: DefaultOpenClawStateMountPath, Immutable: true},
	}
	if err := ValidateVolumeCompatibility(prev, mutatedKind); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("expected ErrConflict on volume kind mutation, got %v", err)
	}

	// Live probe flip on an already provisioned ExternalStorage workload must fail closed with ErrConflict.
	flipProbe := &mutableProbe{caps: healthyExternalProbe().Caps}
	bFlip, _ := newTestBackend(t, flipProbe, nil)
	_, flipIntent := conformance.CanonicalPortableIntent(t, "immut-agent", intent.TargetKubernetes)
	if _, err := bFlip.EnsureStorage(ctx, flipIntent, backend.ApplyOptions{}); err != nil {
		t.Fatalf("initial EnsureStorage failed: %v", err)
	}
	flipProbe.caps = syncCheckpointOnlyProbe().Caps
	if _, err := bFlip.EnsureStorage(ctx, flipIntent, backend.ApplyOptions{}); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("expected ErrConflict when backing kind mutates across revisions, got %v", err)
	}
}

type mutableProbe struct {
	caps ClusterStorageCapabilities
}

func (m *mutableProbe) ProbeStorageCapabilities(context.Context) (ClusterStorageCapabilities, error) {
	return m.caps, nil
}

func TestGitWorkspaceUID1000SubdirEnforcement(t *testing.T) {
	cases := []struct {
		name    string
		spec    GitWorkspaceInitSpec
		wantErr bool
	}{
		{
			name: "valid uid-1000 subdir under /workspace",
			spec: GitWorkspaceInitSpec{
				Enabled:    true,
				RootPath:   "/workspace",
				SubdirPath: "/workspace/repo",
				OwnerUID:   1000,
				OwnerGID:   1000,
				FSGroup:    1000,
				DirMode:    0o750,
			},
		},
		{
			name: "reject /workspace root (W0-P05 dubious ownership)",
			spec: GitWorkspaceInitSpec{
				Enabled:    true,
				RootPath:   "/workspace",
				SubdirPath: "/workspace",
				OwnerUID:   1000,
				OwnerGID:   1000,
				FSGroup:    1000,
			},
			wantErr: true,
		},
		{
			name: "reject path traversal out of /workspace",
			spec: GitWorkspaceInitSpec{
				Enabled:    true,
				RootPath:   "/workspace",
				SubdirPath: "/workspace/../etc",
				OwnerUID:   1000,
				OwnerGID:   1000,
				FSGroup:    1000,
			},
			wantErr: true,
		},
		{
			name: "reject root UID 0 owner",
			spec: GitWorkspaceInitSpec{
				Enabled:    true,
				RootPath:   "/workspace",
				SubdirPath: "/workspace/repo",
				OwnerUID:   0,
				OwnerGID:   1000,
				FSGroup:    1000,
			},
			wantErr: true,
		},
		{
			name: "reject wrong fsGroup",
			spec: GitWorkspaceInitSpec{
				Enabled:    true,
				RootPath:   "/workspace",
				SubdirPath: "/workspace/repo",
				OwnerUID:   1000,
				OwnerGID:   1000,
				FSGroup:    0,
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateGitWorkspaceInit(tc.spec)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %+v, got nil", tc.spec)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %+v: %v", tc.spec, err)
			}
		})
	}
}

func TestC03EnvCredentialsForbiddenWithMemoryAndGoldenSnapshots(t *testing.T) {
	ctx := context.Background()

	oc := conformance.CanonicalPortableOpenClaw("c03-env-agent", intent.TargetKubernetes)
	oc.Spec.Credentials["legacy"] = v1alpha1.CredentialSpec{
		Source: v1alpha1.CredentialSource{
			SecretRef: &v1alpha1.SecretKeyRef{Name: "legacy-sec", Key: "token"},
		},
		Expose:         v1alpha1.CredentialExposeEnv,
		Env:            "LEGACY_TOKEN",
		UnsafeAllowEnv: true,
	}
	desired, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	// Must fail closed with SNAPSHOT_FIDELITY_MEMORY + GoldenSnapshots=true.
	bMem, _ := newTestBackend(t, healthyExternalProbe(), nil)
	if _, err := bMem.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected C-03 ErrCapabilityUnsupported with MEMORY snapshots, got %v", err)
	}

	// Must fail closed with SNAPSHOT_FIDELITY_ROOTFS + GoldenSnapshots=false.
	bRootfs, _ := newTestBackend(t, healthyExternalProbe(), func(cfg *Config) {
		cfg.PreferredSnapshotFidelity = substrate.SnapshotFidelityRootFS
		cfg.GoldenSnapshots = boolPtr(false)
	})
	if _, err := bRootfs.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected C-03 ErrCapabilityUnsupported with ROOTFS snapshots, got %v", err)
	}

	// ADR-016.1: SNAPSHOT_FIDELITY_NONE no longer exists on Kubernetes; the old
	// "snapshots disabled" escape hatch is refused at construction.
	if _, err := New(Config{Client: NewFakeStorageClient(), CapabilityProbe: healthyExternalProbe(),
		ObjectStore: hardenedObjectStoreConfig(), PreferredSnapshotFidelity: substrate.SnapshotFidelityNone,
		GoldenSnapshots: boolPtr(false)}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected NONE refusal, got %v", err)
	}
	// VOLUMES (lowest wire fidelity) + golden off still refuses env.
	bVol, _ := newTestBackend(t, healthyExternalProbe(), func(cfg *Config) {
		cfg.PreferredSnapshotFidelity = substrate.SnapshotFidelityVolumes
		cfg.GoldenSnapshots = boolPtr(false)
	})
	if _, err := bVol.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected env refusal with VOLUMES, got %v", err)
	}
}

func TestC04ObjectStoreAndExternalStorageFailClosedMatrix(t *testing.T) {
	ctx := context.Background()
	_, desired := conformance.CanonicalPortableIntent(t, "c04-sec", intent.TargetKubernetes)

	// Missing ObjectStore fails closed for ExternalStorage, SyncCheckpoint, and enabled snapshots.
	for _, tc := range []struct {
		name  string
		probe StorageCapabilityProbe
	}{
		{"ExternalStorage_NilObjectStore", healthyExternalProbe()},
		{"SyncCheckpoint_NilObjectStore", syncCheckpointOnlyProbe()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newTestBackend(t, tc.probe, func(cfg *Config) {
				cfg.ObjectStore = nil
			})
			_, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
			if !errors.Is(err, backend.ErrPolicyViolation) || !backend.IsFailClosed(err) {
				t.Fatalf("expected fail-closed ErrPolicyViolation for nil ObjectStore, got %v", err)
			}
		})
	}

	// ObjectStore C-04 negative matrix.
	objectStoreCases := []struct {
		name   string
		mutate func(*ObjectStoreConfig)
	}{
		{"empty_endpoint", func(c *ObjectStoreConfig) { c.Endpoint = "" }},
		{"http_endpoint", func(c *ObjectStoreConfig) { c.Endpoint = "http://rustfs.ate-system:9000" }},
		{"invalid_bucket", func(c *ObjectStoreConfig) { c.Bucket = "INVALID_BUCKET!" }},
		{"tls_disabled", func(c *ObjectStoreConfig) { c.TLS.Enabled = false }},
		{"tls_insecure_skip_verify", func(c *ObjectStoreConfig) { c.TLS.InsecureSkipVerify = true }},
		{"encryption_disabled", func(c *ObjectStoreConfig) { c.Encryption.Enabled = false }},
		{"encryption_mode_none", func(c *ObjectStoreConfig) { c.Encryption.Mode = EncryptionModeNone }},
		{"sse_kms_missing_key_id", func(c *ObjectStoreConfig) { c.Encryption.Mode = EncryptionModeSSEKMS; c.Encryption.KMSKeyID = "" }},
		{"iam_not_least_privilege", func(c *ObjectStoreConfig) { c.IAM.LeastPrivilege = false }},
		{"iam_empty_principal", func(c *ObjectStoreConfig) { c.IAM.Principal = "" }},
		{"iam_wildcard_prefix", func(c *ObjectStoreConfig) { c.IAM.AllowedPrefix = "*" }},
		{"iam_root_prefix", func(c *ObjectStoreConfig) { c.IAM.AllowedPrefix = "/" }},
		{"iam_empty_actions", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = nil }},
		{"iam_wildcard_action", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = []string{"s3:*"} }},
		{"public_access_not_blocked", func(c *ObjectStoreConfig) { c.IAM.PublicAccessBlocked = false }},
		{"gc_disabled", func(c *ObjectStoreConfig) { c.GarbageCollection.Enabled = false }},
		{"gc_delete_on_removal_false", func(c *ObjectStoreConfig) { c.GarbageCollection.DeleteOnWorkloadRemoval = false }},
		{"gc_zero_retention", func(c *ObjectStoreConfig) { c.GarbageCollection.MaxRetention = 0 }},
		{"gc_unbounded_retention", func(c *ObjectStoreConfig) { c.GarbageCollection.MaxRetention = 365 * 24 * time.Hour }},
		{"gc_zero_abort_multipart", func(c *ObjectStoreConfig) { c.GarbageCollection.AbortIncompleteMultipartAfter = 0 }},
	}

	for _, tc := range objectStoreCases {
		t.Run("ObjectStore/"+tc.name, func(t *testing.T) {
			cfg := hardenedObjectStoreConfig()
			tc.mutate(cfg)
			err := ValidateObjectStoreConfig(*cfg)
			if !errors.Is(err, backend.ErrPolicyViolation) || !backend.IsFailClosed(err) {
				t.Fatalf("expected ErrPolicyViolation for %s, got %v", tc.name, err)
			}
		})
	}

	// SSE-S3 is valid without KMSKeyID.
	sseS3 := hardenedObjectStoreConfig()
	sseS3.Encryption = ObjectStoreEncryptionConfig{Enabled: true, Mode: EncryptionModeSSES3}
	if err := ValidateObjectStoreConfig(*sseS3); err != nil {
		t.Fatalf("expected SSE-S3 to validate cleanly, got %v", err)
	}

	// ExternalStorage CSI fail-closed matrix.
	extValid := ExternalStorageConfig{
		CSIDriverConfigName:   DefaultCSIDriverConfigName,
		StorageClassName:      DefaultCSIStorageClassName,
		UsePodIdentity:        true,
		ControllerEndpoint:    DefaultCSIControllerEndpoint,
		NodeSocketPath:        DefaultCSINodeSocketPath,
		CreatesKubernetesPVC:  false,
		ExcludedFromSnapshots: true,
		RewoundOnRevert:       false,
	}
	if err := ValidateExternalStorageConfig(extValid); err != nil {
		t.Fatalf("valid ExternalStorageConfig failed: %v", err)
	}
	extCases := []struct {
		name   string
		mutate func(*ExternalStorageConfig)
	}{
		{"empty_csi_driver_config", func(e *ExternalStorageConfig) { e.CSIDriverConfigName = "" }},
		{"empty_storage_class", func(e *ExternalStorageConfig) { e.StorageClassName = "" }},
		{"no_spiffe_pod_identity", func(e *ExternalStorageConfig) { e.UsePodIdentity = false }},
		{"invalid_controller_endpoint", func(e *ExternalStorageConfig) { e.ControllerEndpoint = "http://csi:9000" }},
		{"relative_node_socket", func(e *ExternalStorageConfig) { e.NodeSocketPath = "relative/csi.sock" }},
		{"creates_k8s_pvc_true", func(e *ExternalStorageConfig) { e.CreatesKubernetesPVC = true }},
		{"included_in_snapshots", func(e *ExternalStorageConfig) { e.ExcludedFromSnapshots = false }},
		{"rewound_on_revert", func(e *ExternalStorageConfig) { e.RewoundOnRevert = true }},
	}
	for _, tc := range extCases {
		t.Run("ExternalStorage/"+tc.name, func(t *testing.T) {
			e := extValid
			tc.mutate(&e)
			if err := ValidateExternalStorageConfig(e); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation for %s, got %v", tc.name, err)
			}
		})
	}

	// CheckpointPolicy fail-closed checks.
	if err := ValidateCheckpointPolicy(CheckpointPolicy{
		DurabilityMode:         substrate.DurabilityModeAsynchronous,
		CheckpointInterval:     5 * time.Minute,
		SuspendOnEviction:      true,
		EvictionShutdownBudget: 30 * time.Minute,
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for ASYNCHRONOUS durability mode, got %v", err)
	}
	if err := ValidateCheckpointPolicy(CheckpointPolicy{
		DurabilityMode:         substrate.DurabilityModeSynchronous,
		CheckpointInterval:     2 * time.Hour,
		MaxCheckpointInterval:  30 * time.Minute,
		SuspendOnEviction:      true,
		EvictionShutdownBudget: 30 * time.Minute,
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for unbounded checkpoint interval, got %v", err)
	}
}

func TestNT09ATESPRSEZstdSnapshotSecretScannerCanaries(t *testing.T) {
	ctx := context.Background()
	scanner := NewSnapshotScanner(nil)

	t.Run("ATESPRSE header framing and corrupt header fail-closed", func(t *testing.T) {
		plain := []byte(`{"status":"clean","placeholder":"kc-ph-0000"}`)
		zstdPayload, err := CompressZstd(ctx, plain)
		if err != nil {
			t.Fatalf("CompressZstd failed: %v", err)
		}
		framed, err := EncodeATESPRSE(ATESPRSEVersion2, zstdPayload)
		if err != nil {
			t.Fatalf("EncodeATESPRSE failed: %v", err)
		}
		if len(framed) != ATESPRSEHeaderLen+len(zstdPayload) || string(framed[:8]) != ATESPRSEMagic {
			t.Fatalf("unexpected ATESPRSE framing length/magic")
		}
		ver, stripped, hasHeader, err := ParseATESPRSEHeader(framed)
		if err != nil || !hasHeader || ver != ATESPRSEVersion2 || len(stripped) != len(zstdPayload) {
			t.Fatalf("ParseATESPRSEHeader mismatch: ver=%d hasHeader=%v len=%d err=%v", ver, hasHeader, len(stripped), err)
		}

		// Truncated header fails closed.
		if _, _, _, err := ParseATESPRSEHeader([]byte("ATESPRSE\x02\x00")); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected truncated ATESPRSE header error, got %v", err)
		}
		// Unsupported version fails closed.
		if _, _, _, err := ParseATESPRSEHeader([]byte("ATESPRSE\x63\x00\x00\x00payload")); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected unsupported ATESPRSE version error, got %v", err)
		}
		// Corrupt zstd payload after valid ATESPRSE header fails closed.
		corrupt, _ := EncodeATESPRSE(ATESPRSEVersion2, []byte("not-valid-zstd-stream"))
		_, scanErr := scanner.ScanBundle(ctx, SnapshotBundle{
			SnapshotID: "corrupt-snap",
			Artifacts:  []SnapshotArtifact{{Path: "checkpoint.img.zstd", Data: corrupt}},
		}, ScanOptions{})
		if scanErr == nil {
			t.Fatal("expected corrupt zstd payload to fail closed")
		}
	})

	t.Run("W0-P07 canary-memory detects ENV/HEAP/TMP/STATE canaries across checkpoint, pages, and fs without leaking raw secrets", func(t *testing.T) {
		b, client := newTestBackend(t, syncCheckpointOnlyProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "canary-memory", intent.TargetKubernetes)
		ref := backend.WorkloadRefFromIntent(desired)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}

		canaries := map[string]string{
			"ENV":   "KUBECLAW_CANARY_ENV_SECRET_9911",
			"HEAP":  "KUBECLAW_CANARY_HEAP_SECRET_9911",
			"TMP":   "KUBECLAW_CANARY_TMP_SECRET_9911",
			"STATE": "KUBECLAW_CANARY_STATE_SECRET_9911",
		}
		_ = client.SetProcessRuntimeState(ref, map[string]string{
			"ANTHROPIC_API_KEY": canaries["ENV"],
		}, "v8-heap:"+canaries["HEAP"])
		_ = client.WriteTierFile(ref, 3, "/tmp/canary.txt", canaries["TMP"])
		_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/canary-state.txt", canaries["STATE"])

		if _, err := b.Checkpoint(ctx, ref); err != nil {
			t.Fatalf("Checkpoint failed: %v", err)
		}

		report, err := b.ScanLatestSnapshot(ctx, ref, ScanOptions{
			Canaries:                canaries,
			IsGoldenSnapshot:        true,
			RequireCompleteManifest: true,
		})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation on leaked memory snapshot canaries, got %v", err)
		}
		if report.Clean {
			t.Fatal("expected report.Clean=false")
		}

		// Verify all 4 canaries detected and zero raw canary strings leaked in err.Error().
		foundRules := map[string]bool{}
		foundSections := map[string]bool{}
		for _, f := range report.Findings {
			foundRules[f.RuleName] = true
			foundSections[f.ArtifactSection] = true
			if f.Format != "ATESPRSE+zstd" {
				t.Fatalf("expected ATESPRSE+zstd format for finding %+v", f)
			}
		}
		for cname, rawVal := range canaries {
			if !foundRules["canary:"+cname] {
				t.Fatalf("expected canary:%s finding; got findings=%+v", cname, report.Findings)
			}
			if strings.Contains(err.Error(), rawVal) {
				t.Fatalf("scan error leaked raw canary value for %s: %s", cname, err.Error())
			}
		}
		for _, sec := range []string{"checkpoint", "pages", "fs"} {
			if !foundSections[sec] {
				t.Fatalf("expected findings in section %q; sections=%+v", sec, foundSections)
			}
		}
	})

	t.Run("W0-P07 canary-rootfs detects STATE and rootfs leaks", func(t *testing.T) {
		b, client := newTestBackend(t, syncCheckpointOnlyProbe(), func(cfg *Config) {
			cfg.PreferredSnapshotFidelity = substrate.SnapshotFidelityRootFS
			cfg.GoldenSnapshots = boolPtr(false)
		})
		_, desired := conformance.CanonicalPortableIntent(t, "canary-rootfs", intent.TargetKubernetes)
		ref := backend.WorkloadRefFromIntent(desired)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}
		_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/creds.txt", "sk-ant-api03-CANARYSECRET9911")
		_ = client.WriteTierFile(ref, 3, "/rootfs/etc/leaked.env", "ghp_CANARYGITHUBTOKEN1234567890")
		if _, err := b.Checkpoint(ctx, ref); err != nil {
			t.Fatalf("Checkpoint failed: %v", err)
		}

		report, err := b.ScanLatestSnapshot(ctx, ref, ScanOptions{RequireCompleteManifest: true})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for rootfs/fs provider secret leak, got %v", err)
		}
		sawFS, sawRootfs := false, false
		for _, f := range report.Findings {
			if f.ArtifactSection == "fs" && f.RuleName == "anthropic-api-key" {
				sawFS = true
			}
			if f.ArtifactSection == "rootfs" && f.RuleName == "github-pat-classic" {
				sawRootfs = true
			}
		}
		if !sawFS || !sawRootfs {
			t.Fatalf("expected findings in both fs and rootfs; got %+v", report.Findings)
		}
	})

	t.Run("C-04 golden snapshot rejects baked OPENCLAW_GATEWAY_TOKEN and shared Ed25519 device key", func(t *testing.T) {
		b, client := newTestBackend(t, healthyExternalProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "golden-trap", intent.TargetKubernetes)
		ref := backend.WorkloadRefFromIntent(desired)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}
		sharedGatewayToken := "ocgw-shared-golden-token-9911"
		_ = client.SetProcessRuntimeState(ref, map[string]string{
			"OPENCLAW_GATEWAY_TOKEN": sharedGatewayToken,
		}, `{"devicePrivateKey":"ed25519-shared-private-seed-9911"}`)
		if _, err := b.Checkpoint(ctx, ref); err != nil {
			t.Fatalf("Checkpoint failed: %v", err)
		}

		report, err := b.ScanLatestSnapshot(ctx, ref, ScanOptions{
			Canaries:                map[string]string{"SHARED_GW_TOKEN": sharedGatewayToken},
			IsGoldenSnapshot:        true,
			RequireCompleteManifest: true,
		})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for golden snapshot gateway token/device key, got %v", err)
		}
		if strings.Contains(err.Error(), sharedGatewayToken) {
			t.Fatalf("error leaked shared gateway token: %s", err.Error())
		}
		sawGW, sawDev := false, false
		for _, f := range report.Findings {
			if f.Category == "golden-gateway-token" {
				sawGW = true
			}
			if f.Category == "golden-device-key" {
				sawDev = true
			}
		}
		if !sawGW || !sawDev {
			t.Fatalf("expected both golden-gateway-token and golden-device-key findings; got %+v", report.Findings)
		}
	})

	t.Run("NT-09 mediated golden snapshot with placeholders only passes clean (zero provider secrets, zero shared gateway token)", func(t *testing.T) {
		b, client := newTestBackend(t, healthyExternalProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "mediated-golden", intent.TargetKubernetes)
		ref := backend.WorkloadRefFromIntent(desired)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}

		// Only non-secret placeholders exist inside the sandbox; real secrets stay in mediation proxies.
		_ = client.SetProcessRuntimeState(ref, map[string]string{
			"GITHUB_TOKEN":         "kc-ph-0000",
			"OPENCLAW_CONFIG_PATH": "/home/node/.openclaw/openclaw.json",
		}, "Authorization: Bearer kc-ph-0000")
		_ = client.WriteTierFile(ref, 1, "/workspace/repo/README.md", "# clean project")
		_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "session memory ok")

		if _, err := b.Checkpoint(ctx, ref); err != nil {
			t.Fatalf("Checkpoint failed: %v", err)
		}

		report, err := b.ScanLatestSnapshot(ctx, ref, ScanOptions{
			Canaries: map[string]string{
				"ANTHROPIC_REAL": "sk-ant-real-canary-9911",
				"GITHUB_REAL":    "ghp_RealCanaryToken9911abcdef",
				"GW_TOKEN_REAL":  "ocgw-per-actor-secret-9911",
			},
			IsGoldenSnapshot:        true,
			RequireCompleteManifest: true,
		})
		if err != nil {
			t.Fatalf("expected mediated golden snapshot to scan CLEAN, got err=%v report=%+v", err, report)
		}
		if !report.Clean || len(report.Findings) != 0 || report.ArtifactsScanned < 5 {
			t.Fatalf("unexpected clean scan report: %+v", report)
		}
		if len(report.PlaceholderHits["kc-ph-0000"]) == 0 {
			t.Fatalf("expected non-secret placeholder kc-ph-0000 recorded in PlaceholderHits, got %+v", report.PlaceholderHits)
		}
	})
}

func TestRestoreAfterActorWorkerAndNodeLoss(t *testing.T) {
	ctx := context.Background()
	lossKinds := []LossKind{LossKindActor, LossKindWorker, LossKindNode}

	for _, kind := range lossKinds {
		t.Run("ExternalStorage_Survives_"+string(kind)+"_Loss", func(t *testing.T) {
			b, client := newTestBackend(t, healthyExternalProbe(), nil)
			_, desired := conformance.CanonicalPortableIntent(t, "ext-loss-"+string(kind), intent.TargetKubernetes)
			ref := backend.WorkloadRefFromIntent(desired)
			if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
				t.Fatalf("EnsureStorage failed: %v", err)
			}

			// Write pre-checkpoint data and take synchronous checkpoint.
			_ = client.WriteTierFile(ref, 1, "/workspace/repo/file.txt", "v1-checkpointed")
			_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "mem-v1")
			if _, err := b.Checkpoint(ctx, ref); err != nil {
				t.Fatalf("Checkpoint failed: %v", err)
			}

			// Write post-checkpoint data + Tier 3 ephemeral scratch.
			_ = client.WriteTierFile(ref, 1, "/workspace/repo/file.txt", "v2-post-checkpoint")
			_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "mem-v2-post-checkpoint")
			_ = client.WriteTierFile(ref, 3, "/tmp/scratch.txt", "ephemeral-tmp")

			// Simulate loss and restore.
			res, err := client.SimulateLossAndRestore(ctx, ref, kind)
			if err != nil {
				t.Fatalf("SimulateLossAndRestore(%s) failed: %v", kind, err)
			}
			if res.DurabilityTier != v1alpha1.DurabilityTierExternalStorage || res.DegradedDurability {
				t.Fatalf("unexpected ExternalStorage restore tier/degraded: %+v", res)
			}
			if !res.Tier1Survived || !res.Tier2Survived || res.PostCheckpointWritesLost || !res.ExternalVolumesNotRewound || !res.EphemeralWiped {
				t.Fatalf("ExternalStorage loss guarantee failed: %+v", res)
			}

			// Post-checkpoint writes MUST survive on ExternalStorage; Tier 3 MUST be wiped.
			if got, ok := client.ReadTierFile(ref, 1, "/workspace/repo/file.txt"); !ok || got != "v2-post-checkpoint" {
				t.Fatalf("Tier 1 after %s loss = (%q, %v), want v2-post-checkpoint", kind, got, ok)
			}
			if got, ok := client.ReadTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md"); !ok || got != "mem-v2-post-checkpoint" {
				t.Fatalf("Tier 2 after %s loss = (%q, %v), want mem-v2-post-checkpoint", kind, got, ok)
			}
			if _, ok := client.ReadTierFile(ref, 3, "/tmp/scratch.txt"); ok {
				t.Fatalf("Tier 3 /tmp must be wiped after %s loss", kind)
			}

			// Explicit RevertToCheckpoint MUST NOT rewind ExternalStorage volumes (ExternalVolumeNotReverted).
			if _, err := client.RevertToCheckpoint(ctx, ref); err != nil {
				t.Fatalf("RevertToCheckpoint failed: %v", err)
			}
			if got, _ := client.ReadTierFile(ref, 1, "/workspace/repo/file.txt"); got != "v2-post-checkpoint" {
				t.Fatalf("ExternalStorage Tier 1 was unexpectedly rewound on RevertToCheckpoint: %q", got)
			}
		})

		t.Run("SyncCheckpoint_LosesPostCheckpointWritesAndReportsDegraded_"+string(kind)+"_Loss", func(t *testing.T) {
			b, client := newTestBackend(t, syncCheckpointOnlyProbe(), nil)
			_, desired := conformance.CanonicalPortableIntent(t, "sync-loss-"+string(kind), intent.TargetKubernetes)
			ref := backend.WorkloadRefFromIntent(desired)
			st, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("EnsureStorage failed: %v", err)
			}
			if !st.DegradedDurability || st.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint {
				t.Fatalf("expected degraded SyncCheckpoint status, got %+v", st)
			}

			// Write pre-checkpoint data and flush DURABILITY_MODE_SYNCHRONOUS.
			_ = client.WriteTierFile(ref, 1, "/workspace/repo/file.txt", "checkpoint-v1")
			_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "mem-checkpoint-v1")
			cpRes, err := b.Checkpoint(ctx, ref)
			if err != nil {
				t.Fatalf("Checkpoint failed: %v", err)
			}
			if cpRes.DurabilityMode != substrate.DurabilityModeSynchronous {
				t.Fatalf("Checkpoint DurabilityMode = %q, want DURABILITY_MODE_SYNCHRONOUS", cpRes.DurabilityMode)
			}

			// Write post-checkpoint data (NOT checkpointed) + Tier 3 ephemeral scratch.
			_ = client.WriteTierFile(ref, 1, "/workspace/repo/file.txt", "uncheckpointed-post-sync-LOST")
			_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "uncheckpointed-mem-LOST")
			_ = client.WriteTierFile(ref, 3, "/tmp/scratch.txt", "ephemeral-tmp")

			// Simulate loss -> restores last synchronous checkpoint, loses post-checkpoint writes, reports degraded.
			res, err := client.SimulateLossAndRestore(ctx, ref, kind)
			if err != nil {
				t.Fatalf("SimulateLossAndRestore(%s) failed: %v", kind, err)
			}
			if res.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint || !res.DegradedDurability {
				t.Fatalf("expected degraded SyncCheckpoint restore result, got %+v", res)
			}
			if !res.Tier1Survived || !res.Tier2Survived || !res.PostCheckpointWritesLost || res.ExternalVolumesNotRewound || !res.EphemeralWiped {
				t.Fatalf("SyncCheckpoint loss guarantee mismatch: %+v", res)
			}
			if res.RevertedToSnapshotID != cpRes.SnapshotID {
				t.Fatalf("RevertedToSnapshotID = %q, want %q", res.RevertedToSnapshotID, cpRes.SnapshotID)
			}

			// Verify rewind to exact last synchronous checkpoint (W0-P07 §5.1).
			if got, ok := client.ReadTierFile(ref, 1, "/workspace/repo/file.txt"); !ok || got != "checkpoint-v1" {
				t.Fatalf("Tier 1 after %s loss = (%q, %v), want checkpoint-v1", kind, got, ok)
			}
			if got, ok := client.ReadTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md"); !ok || got != "mem-checkpoint-v1" {
				t.Fatalf("Tier 2 after %s loss = (%q, %v), want mem-checkpoint-v1", kind, got, ok)
			}
			if _, ok := client.ReadTierFile(ref, 3, "/tmp/scratch.txt"); ok {
				t.Fatalf("Tier 3 /tmp must be wiped after %s loss", kind)
			}
		})
	}

	t.Run("Suspended template upgrade preserves Tier 1 and Tier 2 and discards Tier 3", func(t *testing.T) {
		b, client := newTestBackend(t, syncCheckpointOnlyProbe(), nil)
		_, desired := conformance.CanonicalPortableIntent(t, "upgrade-agent", intent.TargetKubernetes)
		ref := backend.WorkloadRefFromIntent(desired)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("EnsureStorage failed: %v", err)
		}
		spec, _ := b.CompiledSpec(ctx, desired, backend.ApplyOptions{})

		_ = client.WriteTierFile(ref, 1, "/workspace/repo/app.go", "durable-across-upgrade")
		_ = client.WriteTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md", "state-across-upgrade")
		_ = client.WriteTierFile(ref, 3, "/tmp/ephemeral.txt", "wiped-on-upgrade")

		// Upgrade before suspend MUST fail closed.
		if err := client.UpgradeTemplateSuspended(ctx, ref, spec.Volumes); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("expected ErrConflict upgrading unsuspended workload, got %v", err)
		}

		// Synchronous suspend then upgrade with identical canonical volumes succeeds.
		if _, err := b.Checkpoint(ctx, ref); err != nil {
			t.Fatalf("Checkpoint failed: %v", err)
		}
		if err := client.UpgradeTemplateSuspended(ctx, ref, spec.Volumes); err != nil {
			t.Fatalf("UpgradeTemplateSuspended failed: %v", err)
		}
		if got, _ := client.ReadTierFile(ref, 1, "/workspace/repo/app.go"); got != "durable-across-upgrade" {
			t.Fatalf("Tier 1 lost across upgrade: %q", got)
		}
		if got, _ := client.ReadTierFile(ref, 2, "/home/node/.openclaw/MEMORY.md"); got != "state-across-upgrade" {
			t.Fatalf("Tier 2 lost across upgrade: %q", got)
		}
		if _, ok := client.ReadTierFile(ref, 3, "/tmp/ephemeral.txt"); ok {
			t.Fatal("Tier 3 /tmp must be discarded across upgrade")
		}
	})
}

func TestNoStorageInternalsInPublicAPIPackage(t *testing.T) {
	apiDir := filepath.Join("..", "..", "..", "..", "api", "v1alpha1")
	entries, err := os.ReadDir(apiDir)
	if err != nil {
		t.Fatalf("read api/v1alpha1: %v", err)
	}
	forbidden := []string{
		"CSIDriverConfig", "durableDir", "SnapshotFidelity", "ATESPRSE",
		"rustfs", "ExternalVolumes", "StorageClass", "PersistentVolumeClaim",
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(apiDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		content := string(raw)
		for _, term := range forbidden {
			if strings.Contains(content, term) {
				t.Fatalf("public API file api/v1alpha1/%s leaked storage internal term %q", entry.Name(), term)
			}
		}
	}
}

func assertNoZeroRPOOrInternalLeaks(t *testing.T, st backend.StorageStatus, spec *CompiledStorageSpec) {
	t.Helper()
	forbiddenInternals := []string{
		"csidriverconfig", "durabledir", "rustfs", "atesprse", "actortemplate", "ate.dev/v1",
	}
	lowerMsg := strings.ToLower(st.Message)
	for _, term := range forbiddenInternals {
		if strings.Contains(lowerMsg, term) {
			t.Fatalf("backend-neutral StorageStatus.Message %q leaked internal term %q", st.Message, term)
		}
	}
	if zeroRPOClaimRegex.MatchString(st.Message) {
		t.Fatalf("StorageStatus.Message must never claim zero-RPO: %q", st.Message)
	}
	for _, w := range st.Warnings {
		if zeroRPOClaimRegex.MatchString(w) {
			t.Fatalf("StorageStatus.Warnings must never claim zero-RPO: %q", w)
		}
	}
	if spec != nil {
		for _, tier := range spec.FourTierModel.Tiers {
			if zeroRPOClaimRegex.MatchString(tier.Notes) {
				t.Fatalf("FourTierModel tier note must never claim zero-RPO: %q", tier.Notes)
			}
		}
	}
}

type storageConformanceAdapter struct {
	*conformance.FakeBackend
	storage *Backend
}

func (a *storageConformanceAdapter) Storage() backend.StorageBackend {
	return a.storage
}

func (a *storageConformanceAdapter) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	caps, err := a.FakeBackend.Capabilities(ctx)
	if err != nil {
		return backend.Capabilities{}, err
	}
	stCaps, err := a.storage.Capabilities(ctx)
	if err != nil {
		return backend.Capabilities{}, err
	}
	caps.Storage = stCaps
	return caps, nil
}

func TestConformancePortableStorageSuite(t *testing.T) {
	t.Run("FullPortableSuite_ExternalStorage", func(t *testing.T) {
		// ADR-016.1: StatusRollup's opted-in expose:env subcase is refused on the
		// Kubernetes target (no snapshots-disabled state exists), so it is skipped
		// here and its refusal asserted in TestRevB2F7EnvRefusedRegardlessOfFidelity.
		realStorage, _ := newTestBackend(t, healthyExternalProbe(), func(cfg *Config) {
			cfg.PreferredSnapshotFidelity = substrate.SnapshotFidelityVolumes
			cfg.GoldenSnapshots = boolPtr(false)
		})
		adapter := &storageConformanceAdapter{
			FakeBackend: conformance.NewFakeBackend(
				intent.TargetKubernetes,
				conformance.WithFakeName("kubernetes-storage-conformance"),
			),
			storage: realStorage,
		}
		cfg := conformance.SuiteConfig{Backend: adapter, Target: intent.TargetKubernetes}
		for _, tc := range conformance.PortableCases(cfg) {
			if tc.Name == "StatusRollup" {
				continue
			}
			t.Run(tc.Name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				tc.Run(t, ctx, adapter)
			})
		}
	})

	t.Run("StorageAndCleanup_ExternalStorageWithMemorySnapshots", func(t *testing.T) {
		realStorage, _ := newTestBackend(t, healthyExternalProbe(), nil)
		adapter := &storageConformanceAdapter{
			FakeBackend: conformance.NewFakeBackend(
				intent.TargetKubernetes,
				conformance.WithFakeName("kubernetes-storage-ext-snap"),
			),
			storage: realStorage,
		}
		cfg := conformance.SuiteConfig{
			Backend: adapter,
			Target:  intent.TargetKubernetes,
		}
		for _, tc := range conformance.PortableCases(cfg) {
			tc := tc
			if tc.Name == "Storage" || tc.Name == "OwnershipAndCleanupIntegration" {
				t.Run(tc.Name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					tc.Run(t, ctx, adapter)
				})
			}
		}
	})

	t.Run("StorageAndCleanup_SyncCheckpointFallback", func(t *testing.T) {
		realStorage, _ := newTestBackend(t, syncCheckpointOnlyProbe(), nil)
		adapter := &storageConformanceAdapter{
			FakeBackend: conformance.NewFakeBackend(
				intent.TargetKubernetes,
				conformance.WithFakeName("kubernetes-storage-sync-fallback"),
			),
			storage: realStorage,
		}
		cfg := conformance.SuiteConfig{
			Backend: adapter,
			Target:  intent.TargetKubernetes,
		}
		for _, tc := range conformance.PortableCases(cfg) {
			tc := tc
			if tc.Name == "Storage" || tc.Name == "OwnershipAndCleanupIntegration" {
				t.Run(tc.Name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					tc.Run(t, ctx, adapter)
				})
			}
		}
	})
}
