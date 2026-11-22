package storage

import (
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func boolPtr(v bool) *bool { return &v }

func TestNormalizePersistenceDefaults(t *testing.T) {
	got, err := NormalizePersistence(v1alpha1.PersistenceSpec{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Enabled {
		t.Fatal("expected Enabled=true by default")
	}
	if got.SizeText != DefaultPersistenceSize {
		t.Fatalf("expected default size %q, got %q", DefaultPersistenceSize, got.SizeText)
	}
	if got.Retention != v1alpha1.RetentionPolicyRetain {
		t.Fatalf("expected default retention %q, got %q", v1alpha1.RetentionPolicyRetain, got.Retention)
	}
	if len(got.Contract.Tiers) != 4 {
		t.Fatalf("expected 4 persistence tiers, got %d", len(got.Contract.Tiers))
	}
	if !got.Contract.ZeroSecretsInSnapshots {
		t.Fatal("expected ZeroSecretsInSnapshots=true")
	}
}

func TestNormalizePersistenceExplicitValues(t *testing.T) {
	got, err := NormalizePersistence(v1alpha1.PersistenceSpec{
		Enabled:   boolPtr(false),
		Size:      "50Gi",
		Retention: v1alpha1.RetentionPolicyDelete,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Enabled {
		t.Fatal("expected Enabled=false")
	}
	if got.SizeText != "50Gi" {
		t.Fatalf("expected size 50Gi, got %q", got.SizeText)
	}
	if got.Retention != v1alpha1.RetentionPolicyDelete {
		t.Fatalf("expected retention delete, got %q", got.Retention)
	}
}

func TestNormalizePersistenceRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		spec v1alpha1.PersistenceSpec
	}{
		{name: "zero", spec: v1alpha1.PersistenceSpec{Size: "0"}},
		{name: "zero gi", spec: v1alpha1.PersistenceSpec{Size: "0Gi"}},
		{name: "negative", spec: v1alpha1.PersistenceSpec{Size: "-10Gi"}},
		{name: "malformed", spec: v1alpha1.PersistenceSpec{Size: "twenty-gigs"}},
		{name: "invalid retention", spec: v1alpha1.PersistenceSpec{Retention: "archive"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizePersistence(tc.spec); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestDefaultPersistenceContractInvariants(t *testing.T) {
	c := DefaultPersistenceContract()
	if len(c.Tiers) != 4 {
		t.Fatalf("expected 4 tiers, got %d", len(c.Tiers))
	}
	if c.WorkspaceOwnerUID != 1000 {
		t.Fatalf("expected WorkspaceOwnerUID 1000, got %d", c.WorkspaceOwnerUID)
	}

	byTier := make(map[PersistenceTier]PersistenceTierContract, len(c.Tiers))
	for _, tier := range c.Tiers {
		byTier[tier.Tier] = tier
	}

	t1 := byTier[TierDurableWorkspace]
	if !t1.DurableAcrossCrash || !t1.DurableAcrossUpgrade || t1.IncludedInSnapshots || t1.ActivationOnly {
		t.Fatalf("unexpected Tier 1 contract: %+v", t1)
	}

	t2 := byTier[TierDurableAppState]
	if !t2.DurableAcrossCrash || !t2.DurableAcrossUpgrade || t2.MountPath != OpenClawStatePath {
		t.Fatalf("unexpected Tier 2 contract: %+v", t2)
	}

	t3 := byTier[TierEphemeralScratch]
	if t3.DurableAcrossCrash || t3.DurableAcrossUpgrade || t3.IncludedInSnapshots {
		t.Fatalf("unexpected Tier 3 contract: %+v", t3)
	}

	t4 := byTier[TierRuntimeSnapshot]
	if !t4.ActivationOnly || !t4.ZeroSecretsRequired || t4.DurableAcrossCrash {
		t.Fatalf("unexpected Tier 4 contract: %+v", t4)
	}
}
