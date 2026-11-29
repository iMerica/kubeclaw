package upgrade

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"k8s.io/client-go/kubernetes/fake"
)

type recordingApplier struct {
	failOn  string
	applied []string
	versions map[string]string
}

func newRecordingApplier(failOn string) *recordingApplier {
	return &recordingApplier{
		failOn:   failOn,
		versions: make(map[string]string),
	}
}

func (a *recordingApplier) Apply(_ context.Context, comp dependencies.Component, _, _ map[string]string) error {
	if a.failOn != "" && comp.Name == a.failOn {
		return errors.New("simulated apply failure")
	}
	a.applied = append(a.applied, comp.Name+"@"+comp.Version)
	a.versions[comp.Name] = comp.Version
	return nil
}

type fakeProtector struct {
	suspended int
	resumed   int
}

func (p *fakeProtector) CheckpointAndSuspend(_ context.Context) (string, error) {
	p.suspended++
	return "snap-001", nil
}

func (p *fakeProtector) Resume(_ context.Context, _ string) error {
	p.resumed++
	return nil
}

func loadFixtureManifests(t *testing.T) (prev, curr dependencies.Manifest) {
	t.Helper()
	path := filepath.Join("..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	curr, err := dependencies.LoadManifest(path)
	if err != nil {
		t.Fatalf("load current manifest: %v", err)
	}
	// Construct a valid previous-version fixture with distinct pinned digests.
	prev = curr
	prev.Metadata.Name = "kubeclaw-production-dependencies-prev"
	prev.Spec.OpenClaw.Version = "2026.6.9"
	prev.Spec.OpenClaw.Image = "ghcr.io/openclaw/openclaw:2026.6.9@sha256:0000000000000000000000000000000000000000000000000000000000000001"
	prev.Spec.AgentSubstrate.Version = "v1.0.0"
	prev.Spec.AgentSubstrate.Components = map[string]dependencies.SubstrateComponent{
		"atecontroller": {
			Version: "v1.0.0",
			Image:   "ghcr.io/agent-substrate/substrate/atecontroller:v1.0.0@sha256:0000000000000000000000000000000000000000000000000000000000000002",
		},
	}
	prev.Spec.Agentgateway.Version = "v1.6.0"
	prev.Spec.Agentgateway.DataPlaneImage = "cr.agentgateway.dev/agentgateway:v1.6.0@sha256:0000000000000000000000000000000000000000000000000000000000000003"
	prev.Spec.Agentgateway.ControllerImage = "cr.agentgateway.dev/controller:v1.6.0@sha256:0000000000000000000000000000000000000000000000000000000000000004"
	prev.Spec.Agentgateway.Charts = map[string]string{
		"standalone": "agentgateway-standalone:v1.6.0@sha256:0000000000000000000000000000000000000000000000000000000000000005",
	}
	if err := prev.Validate(); err != nil {
		t.Fatalf("prev fixture invalid: %v", err)
	}
	return prev, curr
}

func TestUpgradeFromPreviousReleaseFixtureAndExplicitRollback(t *testing.T) {
	prev, curr := loadFixtureManifests(t)
	client := fake.NewSimpleClientset()
	store := dependencies.NewKubeRecordStore(client, "", "")
	history := NewKubeHistoryStore(client, "", "")
	applier := newRecordingApplier("")
	protector := &fakeProtector{}

	orch := NewOrchestrator(applier, store, history, protector)
	orch.now = func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }

	// Seed cluster at previous version.
	if _, err := orch.Upgrade(context.Background(), prev); err != nil {
		t.Fatalf("initial seed install failed: %v", err)
	}

	// Upgrade to current manifest.
	applier.applied = nil
	res, err := orch.Upgrade(context.Background(), curr)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	wantOrder := []string{"agent-substrate", "agentgateway", "openclaw"}
	if !reflect.DeepEqual(res.Upgraded, wantOrder) {
		t.Fatalf("unexpected upgrade order: got %v, want %v", res.Upgraded, wantOrder)
	}
	if protector.suspended != 2 || protector.resumed != 2 {
		t.Fatalf("expected state protector suspend/resume on both runs, got suspend=%d resume=%d", protector.suspended, protector.resumed)
	}

	// Explicit rollback returns to previous version.
	rbRes, err := orch.Rollback(context.Background())
	if err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if !reflect.DeepEqual(rbRes.Upgraded, wantOrder) {
		t.Fatalf("unexpected rollback components: %v", rbRes.Upgraded)
	}
	if applier.versions["openclaw"] != "2026.6.9" || applier.versions["agent-substrate"] != "v1.0.0" {
		t.Fatalf("rollback did not restore previous versions: %+v", applier.versions)
	}
}

func TestFailedUpgradeRollsBackWithoutCorruptingState(t *testing.T) {
	prev, curr := loadFixtureManifests(t)
	client := fake.NewSimpleClientset()
	store := dependencies.NewKubeRecordStore(client, "", "")
	history := NewKubeHistoryStore(client, "", "")

	// Seed previous version cleanly.
	seedApplier := newRecordingApplier("")
	seedOrch := NewOrchestrator(seedApplier, store, history, &fakeProtector{})
	if _, err := seedOrch.Upgrade(context.Background(), prev); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Attempt upgrade that fails on agentgateway (after agent-substrate succeeded).
	failApplier := newRecordingApplier("agentgateway")
	protector := &fakeProtector{}
	orch := NewOrchestrator(failApplier, store, history, protector)

	res, err := orch.Upgrade(context.Background(), curr)
	if !errors.Is(err, ErrUpgradeRolledBack) {
		t.Fatalf("expected ErrUpgradeRolledBack, got %v", err)
	}
	if !reflect.DeepEqual(res.RolledBack, []string{"agent-substrate"}) {
		t.Fatalf("expected agent-substrate rolled back, got %v", res.RolledBack)
	}
	// Verify agent-substrate was restored to v1.0.0 and ledger was NOT corrupted.
	if failApplier.versions["agent-substrate"] != "v1.0.0" {
		t.Fatalf("expected agent-substrate restored to v1.0.0, got %q", failApplier.versions["agent-substrate"])
	}
	loaded, err := store.Load(context.Background())
	if err != nil {
		t.Fatalf("reload ledger: %v", err)
	}
	if loaded["agent-substrate"].Version != "v1.0.0" || loaded["openclaw"].Version != "2026.6.9" {
		t.Fatalf("ledger state was corrupted after failed upgrade: %+v", loaded)
	}
	if protector.resumed != 1 {
		t.Fatalf("expected workloads resumed after rollback, got resumed=%d", protector.resumed)
	}
}

func TestIncompatibleManifestFailsClosedBeforeMutation(t *testing.T) {
	_, curr := loadFixtureManifests(t)
	curr.Spec.OpenClaw.Image = "ghcr.io/openclaw/openclaw:latest"

	client := fake.NewSimpleClientset()
	applier := newRecordingApplier("")
	protector := &fakeProtector{}
	orch := NewOrchestrator(applier, dependencies.NewKubeRecordStore(client, "", ""), NewKubeHistoryStore(client, "", ""), protector)

	if _, err := orch.Upgrade(context.Background(), curr); !errors.Is(err, dependencies.ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest, got %v", err)
	}
	if len(applier.applied) != 0 || protector.suspended != 0 {
		t.Fatalf("invalid manifest must fail closed before any mutation")
	}
}
