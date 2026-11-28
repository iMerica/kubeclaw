package storage

import (
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
	corestorage "github.com/iMerica/kubeclaw/internal/storage"
)

var (
	bucketNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

	zeroRPOClaimRegex = regexp.MustCompile(`(?i)\b(zero[-\s]?rpo|0[-\s]?rpo|rpo\s*=\s*0)\b`)
)

// Compile compiles a backend-neutral OpenClawIntent plus cluster capability probe results
// and backend configuration into a validated CompiledStorageSpec enforcing ADR-011,
// C-03, C-04, NT-09, and W0-P05 invariants fail-closed.
func Compile(
	desired *intent.OpenClawIntent,
	probeCaps ClusterStorageCapabilities,
	cfg Config,
	opts backend.ApplyOptions,
) (*CompiledStorageSpec, error) {
	if desired == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"desired OpenClaw intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != intent.TargetKubernetes {
		return nil, backend.NewError(
			desired.Runtime.Target,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes storage backend cannot execute target %q", desired.Runtime.Target),
			"set spec.runtime.target to 'kubernetes'",
			nil,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return nil, err
	}

	retention, err := normalizeRetention(desired.Persistence.Retention)
	if err != nil {
		return nil, err
	}

	if desired.Persistence.Enabled && desired.Persistence.SizeBytes <= 0 {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("persistence.size must resolve to a positive byte count, got %d", desired.Persistence.SizeBytes),
			"set spec.persistence.size to a positive Kubernetes quantity such as 20Gi",
			intent.ErrValidation,
		)
	}

	snapPolicy, err := resolveSnapshotPolicy(cfg)
	if err != nil {
		return nil, err
	}

	// Enforce C-03: expose: env / IncompatibleWithMemorySnapshot credentials are
	// forbidden alongside SNAPSHOT_FIDELITY_MEMORY and golden snapshots.
	if err := ValidateEnvCredentialSnapshotPolicy(desired, snapPolicy); err != nil {
		return nil, err
	}

	// Resolve checkpoint policy (always synchronous on suspend/eviction, bounded interval).
	cpPolicy := resolveCheckpointPolicy(cfg)
	if err := ValidateCheckpointPolicy(cpPolicy); err != nil {
		return nil, err
	}

	// Resolve W0-P05 git-workspace uid-1000 subdirectory initialization spec.
	gitSpec := resolveGitWorkspaceInit(desired, cfg)
	if err := ValidateGitWorkspaceInit(gitSpec); err != nil {
		return nil, err
	}

	// Select durability tier per ADR-011 4-tier model.
	var (
		tier               v1alpha1.DurabilityTier
		degraded           bool
		volKind            substrate.VolumeKind
		extCfg             *ExternalStorageConfig
		warnings           []string
		requireObjectStore bool
	)

	if !desired.Persistence.Enabled {
		tier = v1alpha1.DurabilityTierEphemeral
		degraded = false
		volKind = substrate.VolumeKindDurableDir
		if snapPolicy.Enabled() {
			requireObjectStore = true
		}
		warnings = append(warnings,
			"persistence is disabled; workspace and application state are ephemeral and will not survive workload replacement",
		)
	} else if probeCaps.ExternalStorageReady() {
		tier = v1alpha1.DurabilityTierExternalStorage
		degraded = false
		volKind = substrate.VolumeKindExternal

		resolvedExt, err := resolveExternalStorageConfig(probeCaps, cfg)
		if err != nil {
			return nil, err
		}
		if err := ValidateExternalStorageConfig(resolvedExt); err != nil {
			return nil, err
		}
		extCfg = &resolvedExt

		// C-04: require hardened S3/object-store settings for ExternalStorage/snapshot use.
		requireObjectStore = true
	} else {
		if cfg.RequireExternalStorage {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodeCapabilityUnsupported,
				"external CSI storage is required but cluster capability probe reported ExternalVolumes unavailable",
				"enable --preview=ExternalVolumes with a ready CSIDriverConfig, StorageClass, SPIFFE pod identity, and node CSI socket, or allow SyncCheckpoint fallback",
				nil,
			)
		}
		tier = v1alpha1.DurabilityTierSyncCheckpoint
		degraded = true
		volKind = substrate.VolumeKindDurableDir
		// durableDir checkpoints serialize fs/* to S3/object storage; object-store security is mandatory.
		requireObjectStore = true

		warnings = append(warnings,
			fmt.Sprintf(
				"degraded durability active (SyncCheckpoint, interval=%s): writes after the last synchronous checkpoint are lost on worker or node crash; configure external repository or object sync for durable workspaces",
				cpPolicy.CheckpointInterval,
			),
		)
	}

	var objStore *ObjectStoreConfig
	if requireObjectStore || snapPolicy.Enabled() {
		if !probeCaps.ObjectStoreAvailable {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodeCapabilityUnsupported,
				"snapshot object store is required for ExternalStorage, SyncCheckpoint, or snapshot use but the cluster capability probe reported it unavailable",
				"make the S3-compatible snapshot object store reachable, or disable persistence and snapshots (SNAPSHOT_FIDELITY_NONE + GoldenSnapshots=false)",
				nil,
			)
		}
		if cfg.ObjectStore == nil {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"C-04 violation: S3/object-store security configuration (encryption, TLS, least-privilege IAM, deletion GC) is required for ExternalStorage and snapshot use",
				"configure Config.ObjectStore with HTTPS endpoint, TLS, SSE-KMS/SSE-S3 encryption, least-privilege IAM, and bounded deletion GC",
				intent.ErrValidation,
			)
		}
		clonedObj := cfg.ObjectStore.Clone()
		if err := ValidateObjectStoreConfig(clonedObj); err != nil {
			return nil, err
		}
		objStore = &clonedObj
	}

	volumes, mounts := buildCanonicalVolumes(desired, volKind, extCfg)
	fourTier := buildFourTierModel(desired, tier, extCfg, cpPolicy, snapPolicy)

	zeroSecretsVerified := true
	if hasUnsafeEnvCredentials(desired) {
		zeroSecretsVerified = false
		warnings = append(warnings,
			"unsafe expose=env credentials are active; snapshots are disabled to prevent credential leakage into object storage",
		)
	}

	labels := buildStorageLabels(ref, opts.OwnershipLabels)
	spec := &CompiledStorageSpec{
		Ref:                 ref,
		WorkloadKey:         ref.Key(),
		PersistenceEnabled:  desired.Persistence.Enabled,
		Retention:           retention,
		SizeBytes:           desired.Persistence.SizeBytes,
		DurabilityTier:      tier,
		DegradedDurability:  degraded,
		ZeroSecretsVerified: zeroSecretsVerified,
		OwnershipLabels:     labels,
		Volumes:             volumes,
		VolumeMounts:        mounts,
		GitWorkspaceInit:    gitSpec,
		ExternalStorage:     extCfg,
		CheckpointPolicy:    cpPolicy,
		SnapshotPolicy:      snapPolicy,
		ObjectStore:         objStore,
		FourTierModel:       fourTier,
		Warnings:            warnings,
	}

	if err := ValidateCompiledStorageSpec(spec, desired); err != nil {
		return nil, err
	}
	return spec, nil
}

// ValidateCompiledStorageSpec runs a full static audit over a CompiledStorageSpec.
func ValidateCompiledStorageSpec(spec *CompiledStorageSpec, desired *intent.OpenClawIntent) error {
	if spec == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"compiled storage spec must not be nil",
			"compile storage intent before validation",
			intent.ErrValidation,
		)
	}
	if err := ValidateCanonicalVolumes(spec.Volumes); err != nil {
		return err
	}
	if err := ValidateGitWorkspaceInit(spec.GitWorkspaceInit); err != nil {
		return err
	}
	if err := ValidateCheckpointPolicy(spec.CheckpointPolicy); err != nil {
		return err
	}
	if desired != nil {
		if err := ValidateEnvCredentialSnapshotPolicy(desired, spec.SnapshotPolicy); err != nil {
			return err
		}
	}
	if spec.SnapshotPolicy.PreferredFidelity == substrate.SnapshotFidelityNone {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			"SNAPSHOT_FIDELITY_NONE is not supported on the Kubernetes target (Agent Substrate v1.0.1 always snapshots, ADR-016.1)",
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS or SNAPSHOT_FIDELITY_MEMORY",
			nil,
		)
	}
	switch spec.SnapshotPolicy.PreferredFidelity {
	case substrate.SnapshotFidelityVolumes,
		substrate.SnapshotFidelityRootFS,
		substrate.SnapshotFidelityMemory:
	default:
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-03 violation: compiled snapshot fidelity %q must be explicit (empty and SNAPSHOT_FIDELITY_UNSPECIFIED resolve to SNAPSHOT_FIDELITY_MEMORY at runtime)", spec.SnapshotPolicy.PreferredFidelity),
			"compile storage via storage.Compile or set an explicit SNAPSHOT_FIDELITY_* value",
			intent.ErrValidation,
		)
	}
	if spec.SnapshotPolicy.GoldenSnapshot && spec.SnapshotPolicy.PreferredFidelity == substrate.SnapshotFidelityNone {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"GoldenSnapshot=true is incompatible with SNAPSHOT_FIDELITY_NONE",
			"set GoldenSnapshot=false or select a snapshot fidelity",
			intent.ErrValidation,
		)
	}
	if !spec.SnapshotPolicy.ActivationOnly || !spec.SnapshotPolicy.ZeroSecretsRequired {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: runtime snapshots must remain activation-only and enforce zero secrets",
			"keep SnapshotPolicy.ActivationOnly=true and SnapshotPolicy.ZeroSecretsRequired=true",
			intent.ErrValidation,
		)
	}
	if spec.FourTierModel.SnapshotsAreSoleSource {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: runtime snapshots must never be the sole durable source of user data",
			"separate durable Tier 1/Tier 2 storage from Tier 4 runtime snapshots",
			intent.ErrValidation,
		)
	}
	if spec.FourTierModel.ClaimsZeroRPO {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: storage contract must never claim zero-RPO crash guarantees",
			"document explicit crash-consistency bounds without claiming zero-RPO",
			intent.ErrValidation,
		)
	}

	if spec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage {
		if spec.ExternalStorage == nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"ExternalStorage durability tier requires ExternalStorageConfig",
				"configure CSIDriverConfig and StorageClass settings",
				intent.ErrValidation,
			)
		}
		if err := ValidateExternalStorageConfig(*spec.ExternalStorage); err != nil {
			return err
		}
	}

	if spec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage ||
		spec.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint ||
		spec.SnapshotPolicy.Enabled() {
		if spec.ObjectStore == nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"C-04 violation: ObjectStoreConfig is required for ExternalStorage, SyncCheckpoint, or snapshot use",
				"configure encrypted TLS object storage with least-privilege IAM and deletion GC",
				intent.ErrValidation,
			)
		}
		if err := ValidateObjectStoreConfig(*spec.ObjectStore); err != nil {
			return err
		}
	}

	// Ensure no zero-RPO claim or leaked secret appears in compiled metadata/warnings/tier notes.
	for _, w := range spec.Warnings {
		if zeroRPOClaimRegex.MatchString(w) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"ADR-011 violation: storage warning must never claim zero-RPO",
				"remove zero-RPO phrasing from storage diagnostics",
				intent.ErrValidation,
			)
		}
	}
	for _, t := range spec.FourTierModel.Tiers {
		if zeroRPOClaimRegex.MatchString(t.Notes) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"ADR-011 violation: tier guarantee notes must never claim zero-RPO",
				"remove zero-RPO phrasing from tier descriptions",
				intent.ErrValidation,
			)
		}
	}
	for k, v := range spec.OwnershipLabels {
		if containsSecretValue(v) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: secret-like value detected in storage label %q", k),
				"never place secret material in storage metadata labels",
				intent.ErrValidation,
			)
		}
	}

	return nil
}

// ValidateObjectStoreConfig enforces C-04 fail-closed requirements for S3/object storage:
// HTTPS + TLS (no InsecureSkipVerify), server-side encryption (SSE-KMS with key ID or SSE-S3),
// least-privilege IAM (scoped prefix, non-wildcard actions, public access blocked),
// and bounded deletion garbage collection.
func ValidateObjectStoreConfig(cfg ObjectStoreConfig) error {
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store endpoint must not be empty",
			"configure an https:// S3/object-store endpoint",
			intent.ErrValidation,
		)
	}
	u, err := url.Parse(rawEndpoint)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: object-store endpoint %q must use https:// with a valid host", cfg.Endpoint),
			"enable HTTPS/TLS on the snapshot object store endpoint",
			intent.ErrValidation,
		)
	}

	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store endpoint must not embed userinfo credentials, query, or fragment",
			"remove user:password@, ?query, and #fragment from ObjectStore.Endpoint; supply credentials via workload identity",
			intent.ErrValidation,
		)
	}

	bucket := strings.TrimSpace(cfg.Bucket)
	if !bucketNameRegex.MatchString(bucket) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: invalid object-store bucket name %q", cfg.Bucket),
			"provide a valid lowercase DNS-compatible bucket name (3-63 chars)",
			intent.ErrValidation,
		)
	}

	// TLS validation.
	if !cfg.TLS.Enabled {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store TLS must be enabled",
			"set ObjectStore.TLS.Enabled=true",
			intent.ErrValidation,
		)
	}
	if cfg.TLS.InsecureSkipVerify {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store TLS InsecureSkipVerify=true is forbidden",
			"set ObjectStore.TLS.InsecureSkipVerify=false and configure a valid trust bundle",
			intent.ErrValidation,
		)
	}

	// Server-side encryption validation.
	if !cfg.Encryption.Enabled {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store server-side encryption must be enabled",
			"set ObjectStore.Encryption.Enabled=true with SSE-KMS (recommended) or SSE-S3",
			intent.ErrValidation,
		)
	}
	switch cfg.Encryption.Mode {
	case EncryptionModeSSEKMS:
		if strings.TrimSpace(cfg.Encryption.KMSKeyID) == "" {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"C-04 violation: SSE-KMS encryption requires a non-empty KMSKeyID",
				"set ObjectStore.Encryption.KMSKeyID to a valid KMS key ARN or resource ID",
				intent.ErrValidation,
			)
		}
	case EncryptionModeSSES3:
		// Valid server-side encryption mode.
	default:
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: unsupported object-store encryption mode %q (require SSE-KMS or SSE-S3)", cfg.Encryption.Mode),
			"set ObjectStore.Encryption.Mode to SSE-KMS or SSE-S3",
			intent.ErrValidation,
		)
	}

	// Least-privilege IAM validation.
	if !cfg.IAM.LeastPrivilege {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store least-privilege IAM must be enabled",
			"set ObjectStore.IAM.LeastPrivilege=true with scoped principal, prefix, and actions",
			intent.ErrValidation,
		)
	}
	if strings.TrimSpace(cfg.IAM.Principal) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store IAM principal must be explicitly scoped",
			"set ObjectStore.IAM.Principal to a dedicated workload identity or service account",
			intent.ErrValidation,
		)
	}
	if err := validateObjectKeyPrefix("IAM.AllowedPrefix", cfg.IAM.AllowedPrefix); err != nil {
		return err
	}
	if err := validateObjectKeyPrefix("Prefix", cfg.Prefix); err != nil {
		return err
	}
	if !prefixWithin(cfg.Prefix, cfg.IAM.AllowedPrefix) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: object-store Prefix %q escapes IAM AllowedPrefix %q", cfg.Prefix, cfg.IAM.AllowedPrefix),
			"set ObjectStore.Prefix to IAM.AllowedPrefix or a sub-prefix of it",
			intent.ErrValidation,
		)
	}
	if len(cfg.IAM.AllowedActions) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store IAM AllowedActions must list explicit least-privilege S3 actions",
			"specify minimal actions such as s3:GetObject, s3:PutObject, s3:DeleteObject, s3:ListBucket",
			intent.ErrValidation,
		)
	}
	for _, action := range cfg.IAM.AllowedActions {
		a := strings.TrimSpace(action)
		if a == "" || strings.ContainsAny(a, "*?") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04 violation: wildcard or empty object-store IAM action %q is forbidden", action),
				"replace wildcard actions with explicit minimal S3 object actions",
				intent.ErrValidation,
			)
		}
		if _, ok := allowedObjectStoreActions[strings.ToLower(a)]; !ok {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04 violation: object-store IAM action %q is not a least-privilege snapshot object action", action),
				"restrict actions to s3:GetObject, s3:PutObject, s3:DeleteObject, s3:ListBucket, object-version and multipart-cleanup actions",
				intent.ErrValidation,
			)
		}
	}
	if !cfg.IAM.PublicAccessBlocked {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store bucket must enforce PublicAccessBlocked=true",
			"set ObjectStore.IAM.PublicAccessBlocked=true",
			intent.ErrValidation,
		)
	}

	// Deletion garbage-collection validation.
	if !cfg.GarbageCollection.Enabled || !cfg.GarbageCollection.DeleteOnWorkloadRemoval {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"C-04 violation: object-store deletion garbage collection must be enabled (Enabled=true and DeleteOnWorkloadRemoval=true)",
			"enable ObjectStore.GarbageCollection to purge snapshots on workload deletion and expire orphans",
			intent.ErrValidation,
		)
	}
	if cfg.GarbageCollection.MaxRetention <= 0 || cfg.GarbageCollection.MaxRetention > MaxObjectStoreGCRetention {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: object-store GC MaxRetention (%s) must be > 0 and <= %s",
				cfg.GarbageCollection.MaxRetention, MaxObjectStoreGCRetention),
			"configure a bounded ObjectStore.GarbageCollection.MaxRetention (e.g. 168h)",
			intent.ErrValidation,
		)
	}
	if cfg.GarbageCollection.AbortIncompleteMultipartAfter <= 0 || cfg.GarbageCollection.AbortIncompleteMultipartAfter > cfg.GarbageCollection.MaxRetention {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: object-store GC AbortIncompleteMultipartAfter (%s) must be > 0 and <= MaxRetention (%s)",
				cfg.GarbageCollection.AbortIncompleteMultipartAfter, cfg.GarbageCollection.MaxRetention),
			"set ObjectStore.GarbageCollection.AbortIncompleteMultipartAfter (e.g. 24h)",
			intent.ErrValidation,
		)
	}

	return nil
}

// allowedObjectStoreActions is the least-privilege S3 action allowlist (lowercase) for
// snapshot object storage. Bucket administration actions (e.g. s3:PutBucketPolicy,
// s3:DeleteBucket, s3:PutBucketPublicAccessBlock) are never permitted.
var allowedObjectStoreActions = map[string]struct{}{
	"s3:getobject":                  {},
	"s3:putobject":                  {},
	"s3:deleteobject":               {},
	"s3:listbucket":                 {},
	"s3:getobjectversion":           {},
	"s3:deleteobjectversion":        {},
	"s3:abortmultipartupload":       {},
	"s3:listmultipartuploadparts":   {},
	"s3:listbucketmultipartuploads": {},
	"s3:getbucketlocation":          {},
}

// validateObjectKeyPrefix rejects empty, wildcard (* or ?), absolute, dot-relative,
// double-slash, traversal, backslash, whitespace-padded, or control-character prefixes.
func validateObjectKeyPrefix(field, raw string) error {
	bad := raw == "" || raw != strings.TrimSpace(raw) ||
		strings.ContainsAny(raw, "*?\\") ||
		strings.HasPrefix(raw, "/") ||
		strings.Contains(raw, "//") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f })
	if !bad {
		for _, seg := range strings.Split(strings.TrimSuffix(raw, "/"), "/") {
			if seg == "" || seg == "." || seg == ".." {
				bad = true
				break
			}
		}
	}
	if bad {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: object-store %s %q must be a non-wildcard scoped relative key prefix", field, raw),
			"scope the prefix to a tenant/workload path such as kubeclaw/snapshots/ (no *, ?, leading / or ./, //, or ..)",
			intent.ErrValidation,
		)
	}
	return nil
}

// prefixWithin reports whether prefix equals allowed or is nested beneath it on a
// path-segment boundary.
func prefixWithin(prefix, allowed string) bool {
	if prefix == allowed {
		return true
	}
	base := allowed
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return strings.HasPrefix(prefix, base)
}

// ValidateExternalStorageConfig enforces ADR-011 / W0-P07 §5.3 invariants on
// Agent Substrate ExternalVolumes (CSIDriverConfig + StorageClass + SPIFFE mTLS).
func ValidateExternalStorageConfig(cfg ExternalStorageConfig) error {
	if strings.TrimSpace(cfg.CSIDriverConfigName) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ExternalStorage requires a non-empty CSIDriverConfigName",
			"configure ExternalStorage.CSIDriverConfigName",
			intent.ErrValidation,
		)
	}
	if strings.TrimSpace(cfg.StorageClassName) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ExternalStorage requires a non-empty StorageClassName",
			"configure ExternalStorage.StorageClassName (e.g. standard-rwo)",
			intent.ErrValidation,
		)
	}
	if !cfg.UsePodIdentity {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ExternalStorage CSI Controller gRPC requires SPIFFE mTLS (UsePodIdentity=true)",
			"set ExternalStorage.UsePodIdentity=true for SPIFFE mTLS CSI controller authentication",
			intent.ErrValidation,
		)
	}
	ep := strings.TrimSpace(cfg.ControllerEndpoint)
	if ep == "" || (!strings.HasPrefix(ep, "tcp://") && !strings.HasPrefix(ep, "dns:///")) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ExternalStorage ControllerEndpoint %q must use tcp:// or dns:/// (Agent Substrate CSIDriverConfig contract)", cfg.ControllerEndpoint),
			"configure ExternalStorage.ControllerEndpoint with dns:/// or tcp://",
			intent.ErrValidation,
		)
	}
	sock := strings.TrimSpace(cfg.NodeSocketPath)
	if sock == "" || !strings.HasPrefix(sock, "/") || strings.Contains(sock, "..") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ExternalStorage NodeSocketPath %q must be an absolute Unix socket path without traversal", cfg.NodeSocketPath),
			"set ExternalStorage.NodeSocketPath (e.g. /var/lib/kubelet/plugins/<driver>/csi.sock)",
			intent.ErrValidation,
		)
	}
	if cfg.CreatesKubernetesPVC {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"Agent Substrate ExternalVolumes calls CSI Controller gRPC directly and does not create Kubernetes PV/PVC objects",
			"keep CreatesKubernetesPVC=false",
			intent.ErrValidation,
		)
	}
	if !cfg.ExcludedFromSnapshots || cfg.RewoundOnRevert {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: ExternalStorage volumes must be excluded from snapshots and never rewound on RevertActor",
			"set ExcludedFromSnapshots=true and RewoundOnRevert=false",
			intent.ErrValidation,
		)
	}
	return nil
}

// ValidateCheckpointPolicy enforces ADR-011 synchronous checkpointing and bounded intervals.
func ValidateCheckpointPolicy(policy CheckpointPolicy) error {
	if policy.DurabilityMode != substrate.DurabilityModeSynchronous {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: suspend/eviction durability mode must be %s, got %q",
				substrate.DurabilityModeSynchronous, policy.DurabilityMode),
			"enforce DURABILITY_MODE_SYNCHRONOUS on suspend and eviction",
			intent.ErrValidation,
		)
	}
	maxInterval := policy.MaxCheckpointInterval
	if maxInterval <= 0 || maxInterval > MaxCheckpointInterval {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: MaxCheckpointInterval (%s) must be > 0 and <= hard maximum %s",
				policy.MaxCheckpointInterval, MaxCheckpointInterval),
			"set MaxCheckpointInterval within (0, 30m] or leave it unset to use the 30m default",
			intent.ErrValidation,
		)
	}
	if policy.CheckpointInterval <= 0 || policy.CheckpointInterval > maxInterval {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: checkpoint interval (%s) must be bounded (> 0 and <= %s)",
				policy.CheckpointInterval, maxInterval),
			"configure a positive bounded CheckpointInterval (e.g. 5m)",
			intent.ErrValidation,
		)
	}
	if !policy.SuspendOnEviction {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: SuspendOnEviction must be enabled to flush synchronous checkpoints on SIGTERM",
			"set CheckpointPolicy.SuspendOnEviction=true",
			intent.ErrValidation,
		)
	}
	if policy.EvictionShutdownBudget <= 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: EvictionShutdownBudget must be positive",
			"set EvictionShutdownBudget (e.g. 30m)",
			intent.ErrValidation,
		)
	}
	return nil
}

// ValidateGitWorkspaceInit enforces the W0-P05 finding: git workspaces on Kubernetes
// volumes must be initialized inside a uid-1000-owned subdirectory beneath /workspace
// (never at the uid 0 / fsGroup 1000 volume mount root).
func ValidateGitWorkspaceInit(spec GitWorkspaceInitSpec) error {
	if !spec.Enabled {
		return nil
	}
	root := path.Clean(strings.TrimSpace(spec.RootPath))
	if root != DefaultWorkspaceMountPath {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("git workspace root %q must match canonical mount path %q", spec.RootPath, DefaultWorkspaceMountPath),
			"set GitWorkspaceInit.RootPath to /workspace",
			intent.ErrValidation,
		)
	}
	rawSub := strings.TrimSpace(spec.SubdirPath)
	if rawSub == "" || strings.Contains(rawSub, "..") || !strings.HasPrefix(rawSub, "/") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("W0-P05 violation: invalid git workspace subdirectory %q", spec.SubdirPath),
			"configure a clean uid-1000 subdirectory under /workspace (e.g. /workspace/repo)",
			intent.ErrValidation,
		)
	}
	cleaned := path.Clean(rawSub)
	if cleaned == root || !strings.HasPrefix(cleaned, root+"/") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("W0-P05 violation: git workspace path %q must be a strict subdirectory under %q (operating git at uid-0 mount root fails dubious-ownership)",
				spec.SubdirPath, root),
			"initialize git repositories in a uid-1000-owned subdirectory such as /workspace/repo",
			intent.ErrValidation,
		)
	}
	if spec.OwnerUID != WorkspaceOwnerUID || spec.OwnerGID != WorkspaceOwnerGID {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("W0-P05 violation: git workspace subdirectory must be owned by %d:%d (got %d:%d)",
				WorkspaceOwnerUID, WorkspaceOwnerGID, spec.OwnerUID, spec.OwnerGID),
			"set OwnerUID=1000 and OwnerGID=1000 on git workspace initialization",
			intent.ErrValidation,
		)
	}
	if spec.FSGroup != WorkspaceOwnerGID {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("W0-P05 violation: git workspace FSGroup must be %d (got %d)", WorkspaceOwnerGID, spec.FSGroup),
			"set FSGroup=1000",
			intent.ErrValidation,
		)
	}
	return nil
}

// ValidateCanonicalVolumes verifies that canonical logical volumes (`workspace`, `openclaw-state`)
// and their mount paths match ADR-011 invariants.
func ValidateCanonicalVolumes(vols []VolumeSpec) error {
	if len(vols) != 2 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: expected exactly 2 canonical volumes (%q, %q), got %d",
				CanonicalWorkspaceVolumeName, CanonicalStateVolumeName, len(vols)),
			"preserve canonical workspace and openclaw-state logical volumes",
			intent.ErrValidation,
		)
	}
	if vols[0].Name != CanonicalWorkspaceVolumeName || vols[0].MountPath != DefaultWorkspaceMountPath {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: Tier 1 volume must be named %q at %q (got %q at %q)",
				CanonicalWorkspaceVolumeName, DefaultWorkspaceMountPath, vols[0].Name, vols[0].MountPath),
			"keep canonical Tier 1 volume name 'workspace' and mount path '/workspace' immutable",
			intent.ErrValidation,
		)
	}
	if vols[1].Name != CanonicalStateVolumeName || vols[1].MountPath != DefaultOpenClawStateMountPath {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: Tier 2 volume must be named %q at %q (got %q at %q)",
				CanonicalStateVolumeName, DefaultOpenClawStateMountPath, vols[1].Name, vols[1].MountPath),
			"keep canonical Tier 2 volume name 'openclaw-state' and mount path '/home/node/.openclaw' immutable",
			intent.ErrValidation,
		)
	}
	for _, v := range vols {
		if !v.Immutable {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("ADR-011 violation: canonical volume %q must be marked immutable", v.Name),
				"mark canonical volume definitions immutable across upgrades",
				intent.ErrValidation,
			)
		}
		if v.Kind != substrate.VolumeKindExternal && v.Kind != substrate.VolumeKindDurableDir {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("unsupported volume kind %q on volume %q", v.Kind, v.Name),
				"use external CSI or durableDir backing",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// ValidateVolumeCompatibility enforces ADR-011 / W0-P07 §5.2 immutability across
// workload revisions and UpdateActor upgrades: logical volume names, mount paths,
// and backing kinds cannot change on an active workload.
func ValidateVolumeCompatibility(prev, next []VolumeSpec) error {
	if err := ValidateCanonicalVolumes(next); err != nil {
		return err
	}
	if len(prev) == 0 {
		return nil
	}
	if len(prev) != len(next) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeConflict,
			fmt.Sprintf("ADR-011 immutability violation: volume count changed from %d to %d across revisions", len(prev), len(next)),
			"keep canonical volume set (workspace, openclaw-state) immutable across upgrades",
			nil,
		)
	}
	for i := range prev {
		if prev[i].Name != next[i].Name || prev[i].MountPath != next[i].MountPath || prev[i].Kind != next[i].Kind {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodeConflict,
				fmt.Sprintf("ADR-011 immutability violation: volume[%d] mutated from (%s, %s, %s) to (%s, %s, %s)",
					i, prev[i].Name, prev[i].MountPath, prev[i].Kind,
					next[i].Name, next[i].MountPath, next[i].Kind),
				"preserve identical canonical volume names, mount paths, and backing kinds across UpdateActor upgrades",
				nil,
			)
		}
	}
	return nil
}

// ValidateEnvCredentialSnapshotPolicy enforces binding security invariant C-03:
// direct env credentials (expose: env / IncompatibleWithMemorySnapshot) are forbidden
// under strict isolation, require unsafeAllowEnv opt-in, and are forbidden alongside
// SNAPSHOT_FIDELITY_MEMORY or golden ActorTemplate snapshots.
func ValidateEnvCredentialSnapshotPolicy(desired *intent.OpenClawIntent, snap SnapshotPolicy) error {
	if !hasUnsafeEnvCredentials(desired) {
		return nil
	}
	if desired.Isolation.Level == intent.IsolationStrict {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"C-03 violation: expose: env credentials are forbidden under strict isolation",
			"migrate credentials to expose: mediated or expose: gateway",
			intent.ErrValidation,
		)
	}
	for _, c := range desired.Credentials {
		if c.Expose == intent.CredentialExposeEnv && !c.UnsafeAllowEnv {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-03 violation: credential %q uses expose: env without explicit unsafeAllowEnv opt-in", c.Name),
				"use expose: mediated or set unsafeAllowEnv: true with snapshots disabled",
				intent.ErrValidation,
			)
		}
	}
	// ADR-016.1: production always snapshots (ateapi v1.0.1 has no
	// SNAPSHOT_FIDELITY_NONE), so expose: env is a capability error on the
	// Kubernetes target regardless of fidelity or golden settings.
	_ = snap
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentCredentials,
		backend.ErrorCodeCapabilityUnsupported,
		"C-03 / ADR-016: expose: env credentials are not supported on the Kubernetes target (Agent Substrate always snapshots)",
		"use expose: mediated or file credentials",
		nil,
	)
}

// KubernetesWireSnapshotFidelity maps a compiled fidelity to the value that
// may be sent to ateapi v1.0.1. SNAPSHOT_FIDELITY_NONE does not exist on the
// wire (the server rejects it), and empty/UNSPECIFIED are never sent; all
// three fail closed (ADR-016.1, F7).
func KubernetesWireSnapshotFidelity(f substrate.SnapshotFidelity) (substrate.SnapshotFidelity, error) {
	switch f {
	case substrate.SnapshotFidelityVolumes, substrate.SnapshotFidelityRootFS, substrate.SnapshotFidelityMemory:
		return f, nil
	default:
		return "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("snapshot fidelity %q cannot be sent to Agent Substrate", f),
			"compile storage with an explicit SNAPSHOT_FIDELITY_VOLUMES, ROOTFS or MEMORY",
			nil,
		)
	}
}

func normalizeRetention(ret intent.RetentionPolicy) (intent.RetentionPolicy, error) {
	if ret == "" {
		return intent.RetentionRetain, nil
	}
	switch ret {
	case intent.RetentionRetain, intent.RetentionDelete:
		return ret, nil
	default:
		return "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported persistence retention policy %q", ret),
			"use retention 'retain' or 'delete'",
			nil,
		)
	}
}

func resolveSnapshotPolicy(cfg Config) (SnapshotPolicy, error) {
	// C-03: empty and UNSPECIFIED resolve to MEMORY unless GoldenSnapshots is
	// explicitly false (then NONE), identical to substrate config normalization.
	fid := ResolveConfigSnapshotFidelity(cfg.PreferredSnapshotFidelity, cfg.GoldenSnapshots)
	switch fid {
	case substrate.SnapshotFidelityNone:
		// ADR-016.1 / F7: ateapi v1.0.1 has no SNAPSHOT_FIDELITY_NONE and the
		// server rejects it; production always snapshots.
		return SnapshotPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeCapabilityUnsupported,
			"SNAPSHOT_FIDELITY_NONE is not supported on the Kubernetes target (Agent Substrate v1.0.1 always snapshots, ADR-016.1)",
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS or SNAPSHOT_FIDELITY_MEMORY; disable golden snapshots with GoldenSnapshots=false",
			nil,
		)
	case substrate.SnapshotFidelityVolumes,
		substrate.SnapshotFidelityRootFS,
		substrate.SnapshotFidelityMemory:
	default:
		return SnapshotPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported snapshot fidelity %q", fid),
			"use SNAPSHOT_FIDELITY_NONE, SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS, or SNAPSHOT_FIDELITY_MEMORY",
			intent.ErrValidation,
		)
	}

	golden := fid != substrate.SnapshotFidelityNone
	if cfg.GoldenSnapshots != nil {
		golden = *cfg.GoldenSnapshots
	}
	if golden && fid == substrate.SnapshotFidelityNone {
		return SnapshotPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"GoldenSnapshots=true is incompatible with SNAPSHOT_FIDELITY_NONE",
			"set GoldenSnapshots=false or select a snapshot fidelity",
			intent.ErrValidation,
		)
	}

	return SnapshotPolicy{
		PreferredFidelity:   fid,
		GoldenSnapshot:      golden,
		ActivationOnly:      true,
		ZeroSecretsRequired: true,
	}, nil
}

func resolveCheckpointPolicy(cfg Config) CheckpointPolicy {
	mode := cfg.CheckpointDurabilityMode
	if mode == "" {
		mode = substrate.DurabilityModeSynchronous
	}
	interval := cfg.CheckpointInterval
	if interval == 0 {
		interval = DefaultCheckpointInterval
	}
	maxInterval := cfg.MaxCheckpointInterval
	if maxInterval == 0 {
		maxInterval = MaxCheckpointInterval
	}
	suspendOnEvict := true
	if cfg.SuspendOnEviction != nil {
		suspendOnEvict = *cfg.SuspendOnEviction
	}
	budget := cfg.EvictionShutdownBudget
	if budget == 0 {
		budget = DefaultEvictionShutdownBudget
	}
	return CheckpointPolicy{
		DurabilityMode:         mode,
		CheckpointInterval:     interval,
		MaxCheckpointInterval:  maxInterval,
		SuspendOnEviction:      suspendOnEvict,
		EvictionShutdownBudget: budget,
	}
}

func resolveGitWorkspaceInit(desired *intent.OpenClawIntent, cfg Config) GitWorkspaceInitSpec {
	subdir := strings.TrimSpace(cfg.GitWorkspaceSubdir)
	if subdir == "" {
		subdir = DefaultGitWorkspaceSubdir
	}
	ownerUID := cfg.WorkspaceOwnerUID
	if ownerUID == 0 {
		ownerUID = WorkspaceOwnerUID
	}
	ownerGID := cfg.WorkspaceOwnerGID
	if ownerGID == 0 {
		ownerGID = WorkspaceOwnerGID
	}
	fsGroup := cfg.WorkspaceFSGroup
	if fsGroup == 0 {
		fsGroup = WorkspaceOwnerGID
	}
	return GitWorkspaceInitSpec{
		Enabled:               desired.Tools.Git,
		RootPath:              DefaultWorkspaceMountPath,
		SubdirPath:            subdir,
		OwnerUID:              ownerUID,
		OwnerGID:              ownerGID,
		FSGroup:               fsGroup,
		DirMode:               DefaultWorkspaceSubdirMode,
		SafeDirectoryFallback: false,
	}
}

func resolveExternalStorageConfig(probeCaps ClusterStorageCapabilities, cfg Config) (ExternalStorageConfig, error) {
	if cfg.ExternalStorageConfigured && (!cfg.ExternalStorage.ExcludedFromSnapshots || cfg.ExternalStorage.RewoundOnRevert) {
		return ExternalStorageConfig{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ADR-011 violation: configured ExternalStorage must set ExcludedFromSnapshots=true and RewoundOnRevert=false",
			"set Config.ExternalStorage.ExcludedFromSnapshots=true and RewoundOnRevert=false",
			intent.ErrValidation,
		)
	}
	ext := ExternalStorageConfig{
		CSIDriverConfigName:   firstNonEmpty(cfg.ExternalStorage.CSIDriverConfigName, probeCaps.CSIDriverConfigName, DefaultCSIDriverConfigName),
		StorageClassName:      firstNonEmpty(cfg.ExternalStorage.StorageClassName, probeCaps.StorageClassName, DefaultCSIStorageClassName),
		UsePodIdentity:        cfg.ExternalStorage.UsePodIdentity && probeCaps.UsePodIdentity,
		ControllerEndpoint:    firstNonEmpty(cfg.ExternalStorage.ControllerEndpoint, probeCaps.ControllerEndpoint, DefaultCSIControllerEndpoint),
		NodeSocketPath:        firstNonEmpty(cfg.ExternalStorage.NodeSocketPath, probeCaps.NodeSocketPath, DefaultCSINodeSocketPath),
		CreatesKubernetesPVC:  cfg.ExternalStorage.CreatesKubernetesPVC,
		ExcludedFromSnapshots: true,
		RewoundOnRevert:       false,
	}
	if !cfg.ExternalStorageConfigured {
		ext.UsePodIdentity = probeCaps.UsePodIdentity
	}
	return ext, nil
}

func buildCanonicalVolumes(desired *intent.OpenClawIntent, kind substrate.VolumeKind, ext *ExternalStorageConfig) ([]VolumeSpec, []substrate.VolumeMount) {
	sizeBytes := desired.Persistence.SizeBytes
	if sizeBytes <= 0 {
		sizeBytes = 20 * 1024 * 1024 * 1024
	}
	var csiName, scName string
	excluded := false
	rewound := true
	if kind == substrate.VolumeKindExternal && ext != nil {
		csiName = ext.CSIDriverConfigName
		scName = ext.StorageClassName
		excluded = ext.ExcludedFromSnapshots
		rewound = ext.RewoundOnRevert
	}

	vols := []VolumeSpec{
		{
			Tier:                  1,
			Name:                  CanonicalWorkspaceVolumeName,
			Kind:                  kind,
			MountPath:             DefaultWorkspaceMountPath,
			SizeBytes:             sizeBytes,
			CSIDriverConfigName:   csiName,
			StorageClassName:      scName,
			ExcludedFromSnapshots: excluded,
			RewoundOnRevert:       rewound,
			Immutable:             true,
		},
		{
			Tier:                  2,
			Name:                  CanonicalStateVolumeName,
			Kind:                  kind,
			MountPath:             DefaultOpenClawStateMountPath,
			SizeBytes:             sizeBytes,
			CSIDriverConfigName:   csiName,
			StorageClassName:      scName,
			ExcludedFromSnapshots: excluded,
			RewoundOnRevert:       rewound,
			Immutable:             true,
		},
	}

	mounts := []substrate.VolumeMount{
		{
			Name:      CanonicalWorkspaceVolumeName,
			MountPath: DefaultWorkspaceMountPath,
		},
		{
			Name:      CanonicalStateVolumeName,
			MountPath: DefaultOpenClawStateMountPath,
		},
	}
	return vols, mounts
}

func buildFourTierModel(
	desired *intent.OpenClawIntent,
	tier v1alpha1.DurabilityTier,
	ext *ExternalStorageConfig,
	cp CheckpointPolicy,
	snap SnapshotPolicy,
) FourTierModel {
	isExternal := tier == v1alpha1.DurabilityTierExternalStorage
	isSync := tier == v1alpha1.DurabilityTierSyncCheckpoint

	var t1Backing, t2Backing, t1Notes, t2Notes string
	var crashWindow time.Duration

	switch {
	case isExternal:
		t1Backing = "external-csi"
		t2Backing = "external-csi"
		sc := ""
		if ext != nil {
			sc = ext.StorageClassName
		}
		t1Notes = fmt.Sprintf("Crash-safe external CSI volume (storageClass=%s); excluded from snapshots and never rewound on revert. Durability follows underlying CSI storage class replication.", sc)
		t2Notes = fmt.Sprintf("Crash-safe external CSI volume at /home/node/.openclaw (storageClass=%s); survives worker/node replacement and upgrades; excluded from snapshots.", sc)
	case isSync:
		t1Backing = "durableDir+sync-checkpoint"
		t2Backing = "durableDir+sync-checkpoint"
		crashWindow = cp.CheckpointInterval
		t1Notes = fmt.Sprintf("Degraded fallback on durableDir with DURABILITY_MODE_SYNCHRONOUS (interval=%s): post-checkpoint writes are lost on worker or node crash and rewound on revert; pair with external git or object sync.", cp.CheckpointInterval)
		t2Notes = fmt.Sprintf("Degraded fallback on durableDir at /home/node/.openclaw with DURABILITY_MODE_SYNCHRONOUS (interval=%s): survives synchronous suspend and suspended upgrades, loses post-checkpoint writes on worker or node crash.", cp.CheckpointInterval)
	default:
		t1Backing = "ephemeral"
		t2Backing = "ephemeral"
		t1Notes = "Persistence disabled; workspace is ephemeral and does not survive workload replacement."
		t2Notes = "Persistence disabled; /home/node/.openclaw is ephemeral and does not survive workload replacement."
	}

	tiers := []TierGuarantee{
		{
			Tier:                 corestorage.TierDurableWorkspace,
			Number:               1,
			Name:                 "Durable User / Workspace",
			MountName:            CanonicalWorkspaceVolumeName,
			MountPath:            DefaultWorkspaceMountPath,
			Backing:              t1Backing,
			DurableAcrossCrash:   isExternal,
			DurableAcrossUpgrade: desired.Persistence.Enabled,
			IncludedInSnapshots:  isSync,
			RewoundOnRevert:      !isExternal,
			ZeroSecretsRequired:  true,
			ActivationOnly:       false,
			CrashWindow:          crashWindow,
			Notes:                t1Notes,
		},
		{
			Tier:                 corestorage.TierDurableAppState,
			Number:               2,
			Name:                 "OpenClaw Durable App State",
			MountName:            CanonicalStateVolumeName,
			MountPath:            DefaultOpenClawStateMountPath,
			Backing:              t2Backing,
			DurableAcrossCrash:   isExternal,
			DurableAcrossUpgrade: desired.Persistence.Enabled,
			IncludedInSnapshots:  isSync,
			RewoundOnRevert:      !isExternal,
			ZeroSecretsRequired:  true,
			ActivationOnly:       false,
			CrashWindow:          crashWindow,
			Notes:                t2Notes,
		},
		{
			Tier:                 corestorage.TierEphemeralScratch,
			Number:               3,
			Name:                 "Ephemeral Process Memory & Scratch",
			MountName:            "",
			MountPath:            strings.Join(DefaultEphemeralPaths, ","),
			Backing:              "gvisor-sentry-tmpfs-and-overlay",
			DurableAcrossCrash:   false,
			DurableAcrossUpgrade: false,
			IncludedInSnapshots:  false,
			RewoundOnRevert:      true,
			ZeroSecretsRequired:  true,
			ActivationOnly:       false,
			Notes:                "Process heap, environment, /tmp, /dev/shm, /var/tmp, and rootfs overlay are strictly ephemeral and discarded on crash, revert, or upgrade.",
		},
		{
			Tier:                 corestorage.TierRuntimeSnapshot,
			Number:               4,
			Name:                 "Runtime Snapshots",
			MountName:            "",
			MountPath:            "",
			Backing:              string(snap.PreferredFidelity),
			DurableAcrossCrash:   false,
			DurableAcrossUpgrade: false,
			IncludedInSnapshots:  snap.Enabled(),
			RewoundOnRevert:      false,
			ZeroSecretsRequired:  true,
			ActivationOnly:       true,
			Notes:                "Activation optimization only; never the sole durable source of Tier 1/Tier 2 data, invalid for memory restore across OpenClaw or gVisor upgrades, and verified free of provider secrets and shared gateway tokens.",
		},
	}

	return FourTierModel{
		Tiers:                  tiers,
		ZeroSecretsInSnapshots: true,
		SnapshotsAreSoleSource: false,
		ClaimsZeroRPO:          false,
	}
}

func buildStorageLabels(ref backend.WorkloadRef, extra map[string]string) map[string]string {
	labels := make(map[string]string, len(extra)+5)
	maps.Copy(labels, extra)
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[ownership.LabelComponent] = string(backend.ComponentStorage)
	if ref.Name != "" {
		labels[ownership.LabelOwnerName] = ref.Name
		labels[ownership.LabelAppInstance] = ref.Name
	}
	if ref.Namespace != "" {
		labels[ownership.LabelOwnerNamespace] = ref.Namespace
	}
	return labels
}

func hasUnsafeEnvCredentials(desired *intent.OpenClawIntent) bool {
	if desired == nil {
		return false
	}
	if desired.HasUnsafeEnvCredentials() {
		return true
	}
	for _, c := range desired.Credentials {
		if c.IncompatibleWithMemorySnapshot {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
