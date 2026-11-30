package dependencies

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

type fakeApplier struct {
	calls       []string
	lastLabels  map[string]map[string]string
	lastAnnots  map[string]map[string]string
}

func newFakeApplier() *fakeApplier {
	return &fakeApplier{
		lastLabels: make(map[string]map[string]string),
		lastAnnots: make(map[string]map[string]string),
	}
}

func (f *fakeApplier) Apply(_ context.Context, comp Component, labels, annotations map[string]string) error {
	f.calls = append(f.calls, comp.Name)
	f.lastLabels[comp.Name] = labels
	f.lastAnnots[comp.Name] = annotations
	return nil
}

func TestLoadRealCompatibilityManifest(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("expected real compatibility-manifest.yaml to validate, got: %v", err)
	}
	comps := m.Components()
	if len(comps) != 6 {
		t.Fatalf("expected 6 components, got %d", len(comps))
	}
	for _, c := range comps {
		if strings.Contains(strings.ToLower(c.Version), "latest") {
			t.Fatalf("component %q has latest version: %q", c.Name, c.Version)
		}
		if c.Digest == "" {
			t.Fatalf("component %q missing digest", c.Name)
		}
	}
}

func TestManifestRejectsLatestAndMissingDigest(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	base, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("load base manifest: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{
			name: "latest image tag",
			mutate: func(m *Manifest) {
				m.Spec.OpenClaw.Image = "ghcr.io/openclaw/openclaw:latest"
			},
		},
		{
			name: "latest version string",
			mutate: func(m *Manifest) {
				m.Spec.Agentgateway.Version = "latest"
			},
		},
		{
			name: "missing sha256 digest",
			mutate: func(m *Manifest) {
				m.Spec.Chromium.Image = "chromedp/headless-shell:159.0.8154.13"
			},
		},
		{
			name: "bad gvisor sha256",
			mutate: func(m *Manifest) {
				b := m.Spec.GVisor.Bundles["arm64"]
				b.SHA256 = "not-a-sha"
				m.Spec.GVisor.Bundles["arm64"] = b
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			m.Spec.GVisor.Bundles = map[string]BundleArchive{
				"arm64": base.Spec.GVisor.Bundles["arm64"],
				"amd64": base.Spec.GVisor.Bundles["amd64"],
			}
			tc.mutate(&m)
			if err := m.Validate(); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("expected ErrInvalidManifest for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestRepeatedInstallConvergesIdempotentlyAndRecordsOwnership(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}

	client := fake.NewSimpleClientset()
	store := NewKubeRecordStore(client, DefaultLedgerNamespace, DefaultLedgerConfigMap)
	applier := newFakeApplier()
	inst := NewInstaller(applier, store)
	inst.now = func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }

	// First install applies all 6 components.
	rep1, err := inst.Install(context.Background(), m)
	if err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	if !rep1.Converged || len(rep1.Applied) != 6 || len(rep1.Unchanged) != 0 {
		t.Fatalf("unexpected first install report: applied=%v unchanged=%v", rep1.Applied, rep1.Unchanged)
	}
	if applier.lastLabels["agent-substrate"][LabelManagedBy] != OwnerManagedBy {
		t.Fatalf("missing ownership label on agent-substrate: %+v", applier.lastLabels["agent-substrate"])
	}

	// Second install converges with zero applies.
	applier.calls = nil
	rep2, err := inst.Install(context.Background(), m)
	if err != nil {
		t.Fatalf("second install failed: %v", err)
	}
	if !rep2.Converged || len(rep2.Applied) != 0 || len(rep2.Unchanged) != 6 {
		t.Fatalf("expected 0 applied / 6 unchanged on repeat, got applied=%v unchanged=%v", rep2.Applied, rep2.Unchanged)
	}
	if len(applier.calls) != 0 {
		t.Fatalf("expected zero applier calls on converged repeat, got %v", applier.calls)
	}

	// Verify ledger persisted in ConfigMap.
	loaded, err := store.Load(context.Background())
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	if len(loaded) != 6 || loaded["openclaw"].ManagedBy != OwnerManagedBy {
		t.Fatalf("unexpected persisted ledger: %+v", loaded)
	}
}

func TestForeignOwnershipFailsClosed(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}

	client := fake.NewSimpleClientset()
	store := NewKubeRecordStore(client, DefaultLedgerNamespace, DefaultLedgerConfigMap)
	if err := store.Save(context.Background(), map[string]OwnershipRecord{
		"agent-substrate": {
			Component: "agent-substrate",
			ManagedBy: "helm",
		},
	}); err != nil {
		t.Fatalf("seed foreign record: %v", err)
	}

	inst := NewInstaller(newFakeApplier(), store)
	_, err = inst.Install(context.Background(), m)
	if !errors.Is(err, ErrForeignOwnership) {
		t.Fatalf("expected ErrForeignOwnership, got %v", err)
	}
}

func TestOCEPinnedManifestSkewAndSafeRemoval(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	if m.Spec.OpenClawEnterprise.Commit != "139c81c2b30a4f5aa157afec986947cc7e58ec85" {
		t.Fatalf("unexpected OCE commit: %q", m.Spec.OpenClawEnterprise.Commit)
	}

	// Invalid OCE commit must fail closed.
	bad := m
	bad.Spec.OpenClawEnterprise.Commit = "not-a-sha"
	if err := bad.Validate(); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest for bad OCE commit, got %v", err)
	}

	// Install all components idempotently.
	client := fake.NewSimpleClientset()
	store := NewKubeRecordStore(client, DefaultLedgerNamespace, DefaultLedgerConfigMap)
	applier := newFakeApplier()
	inst := NewInstaller(applier, store)
	if _, err := inst.Install(context.Background(), m); err != nil {
		t.Fatalf("install failed: %v", err)
	}

	// Matching OCE passes skew check.
	if err := inst.CheckInstalledOCESkew(context.Background(), m); err != nil {
		t.Fatalf("expected no skew, got %v", err)
	}

	// Skewed OCE commit fails closed before mutation.
	skewed := m
	skewed.Spec.OpenClawEnterprise.Commit = "0000000000000000000000000000000000000000"
	if err := inst.CheckInstalledOCESkew(context.Background(), skewed); !errors.Is(err, ErrVersionSkew) {
		t.Fatalf("expected ErrVersionSkew, got %v", err)
	}

	// Removing OCE preserves all other KubeClaw components.
	removed := false
	if err := inst.RemoveComponent(context.Background(), "openclaw-enterprise", func(_ context.Context, rec OwnershipRecord) error {
		if rec.Component != "openclaw-enterprise" {
			t.Fatalf("unexpected component: %q", rec.Component)
		}
		removed = true
		return nil
	}); err != nil {
		t.Fatalf("remove OCE failed: %v", err)
	}
	if !removed {
		t.Fatalf("expected remover callback to run")
	}
	records, err := store.Load(context.Background())
	if err != nil {
		t.Fatalf("load records: %v", err)
	}
	if _, ok := records["openclaw-enterprise"]; ok {
		t.Fatalf("expected openclaw-enterprise removed from ledger")
	}
	if _, ok := records["agent-substrate"]; !ok {
		t.Fatalf("expected agent-substrate preserved in ledger")
	}
}
