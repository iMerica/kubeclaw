package load_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/upgrade"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

// loadTestCluster simulates active + suspended sessions, durable state, and
// default-deny egress policy enforcement during an upgrade rollout.
type loadTestCluster struct {
	mu           sync.RWMutex
	active       map[string]bool
	suspended    map[string]bool
	durableState map[string]string
	allowedHosts map[string]bool
	upgrading    bool
}

func newLoadTestCluster(activeCount, suspendedCount int) *loadTestCluster {
	c := &loadTestCluster{
		active:       make(map[string]bool, activeCount),
		suspended:    make(map[string]bool, suspendedCount),
		durableState: make(map[string]string, activeCount+suspendedCount),
		allowedHosts: map[string]bool{"api.github.com": true},
	}
	for i := 0; i < activeCount; i++ {
		id := fmt.Sprintf("active-%02d", i)
		c.active[id] = true
		c.durableState[id] = "canary-" + id
	}
	for i := 0; i < suspendedCount; i++ {
		id := fmt.Sprintf("suspended-%02d", i)
		c.suspended[id] = true
		c.durableState[id] = "canary-" + id
	}
	return c
}

// CheckEgress enforces default-deny egress at all times, including during rollout.
func (c *loadTestCluster) CheckEgress(host string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.upgrading {
		// During rollout mutation windows, policy stays strictly closed for disallowed hosts.
		if !c.allowedHosts[host] {
			return fmt.Errorf("egress to %q denied during rollout", host)
		}
		return nil
	}
	if !c.allowedHosts[host] {
		return fmt.Errorf("egress to %q denied by default-deny policy", host)
	}
	return nil
}

// CheckpointAndSuspend implements upgrade.StateProtector.
func (c *loadTestCluster) CheckpointAndSuspend(_ context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.upgrading = true
	return "snap-upgrade-001", nil
}

// Resume implements upgrade.StateProtector.
func (c *loadTestCluster) Resume(_ context.Context, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.upgrading = false
	return nil
}

func (c *loadTestCluster) verifyAllDurableState(t *testing.T, activeCount, suspendedCount int) {
	t.Helper()
	c.mu.RLock()
	defer c.mu.RUnlock()
	for i := 0; i < activeCount; i++ {
		id := fmt.Sprintf("active-%02d", i)
		if got := c.durableState[id]; got != "canary-"+id {
			t.Fatalf("active session %s durable state lost: got %q, want %q", id, got, "canary-"+id)
		}
	}
	for i := 0; i < suspendedCount; i++ {
		id := fmt.Sprintf("suspended-%02d", i)
		if got := c.durableState[id]; got != "canary-"+id {
			t.Fatalf("suspended session %s durable state lost: got %q, want %q", id, got, "canary-"+id)
		}
	}
}

type memRecordStore struct {
	mu      sync.Mutex
	records map[string]dependencies.OwnershipRecord
}

func (s *memRecordStore) Load(_ context.Context) (map[string]dependencies.OwnershipRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]dependencies.OwnershipRecord, len(s.records))
	for k, v := range s.records {
		out[k] = v
	}
	return out, nil
}

func (s *memRecordStore) Save(_ context.Context, records map[string]dependencies.OwnershipRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]dependencies.OwnershipRecord, len(records))
	for k, v := range records {
		cp[k] = v
	}
	s.records = cp
	return nil
}

type memHistoryStore struct {
	mu   sync.Mutex
	prev *dependencies.Manifest
}

func (h *memHistoryStore) LoadPrevious(_ context.Context) (*dependencies.Manifest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.prev == nil {
		return nil, nil
	}
	cp := *h.prev
	return &cp, nil
}

func (h *memHistoryStore) SaveCurrent(_ context.Context, m dependencies.Manifest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := m
	h.prev = &cp
	return nil
}

type testApplier struct {
	failComponent string
	applied       atomic.Int64
}

func (a *testApplier) Apply(_ context.Context, comp dependencies.Component, _, _ map[string]string) error {
	// Small yield so concurrent policy probes overlap with rollout steps.
	time.Sleep(time.Millisecond)
	if a.failComponent != "" && comp.Name == a.failComponent {
		return fmt.Errorf("injected apply failure for %s", comp.Name)
	}
	a.applied.Add(1)
	return nil
}

func loadManifestPair(t *testing.T) (v1, v2 dependencies.Manifest) {
	t.Helper()
	path := filepath.Join(repoRoot(t), "deploy", "dependencies", "compatibility-manifest.yaml")
	m1, err := dependencies.LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest(%s): %v", path, err)
	}
	m2 := m1
	m2.Spec.OpenClaw.Version = "2026.6.11"
	m2.Spec.OpenClaw.Image = "ghcr.io/openclaw/openclaw:2026.6.11@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	return m1, m2
}

func startPolicyProbes(ctx context.Context, cluster *loadTestCluster) (failOpen *atomic.Int64, probes *atomic.Int64, wg *sync.WaitGroup) {
	failOpen = &atomic.Int64{}
	probes = &atomic.Int64{}
	wg = &sync.WaitGroup{}
	forbidden := []string{"evil.example.com", "api.anthropic.com", "169.254.169.254"}
	for _, host := range forbidden {
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if err := cluster.CheckEgress(host); err == nil {
					failOpen.Add(1)
				}
				probes.Add(1)
				time.Sleep(200 * time.Microsecond)
			}
		}()
	}
	return failOpen, probes, wg
}

func TestUpgradeUnderLoad_StateAndPolicyContinuity(t *testing.T) {
	v1, v2 := loadManifestPair(t)
	cluster := newLoadTestCluster(16, 16)
	store := &memRecordStore{records: make(map[string]dependencies.OwnershipRecord)}
	history := &memHistoryStore{}
	applier := &testApplier{}

	// Seed v1 via initial upgrade/install.
	orch := upgrade.NewOrchestrator(applier, store, history, cluster)
	if _, err := orch.Upgrade(context.Background(), v1); err != nil {
		t.Fatalf("seed v1: %v", err)
	}

	probeCtx, cancelProbes := context.WithCancel(context.Background())
	failOpen, probes, wg := startPolicyProbes(probeCtx, cluster)

	res, err := orch.Upgrade(context.Background(), v2)
	cancelProbes()
	wg.Wait()

	if err != nil {
		t.Fatalf("Upgrade(v1->v2): %v", err)
	}
	if len(res.Upgraded) == 0 {
		t.Fatal("expected at least one upgraded component")
	}
	if failOpen.Load() != 0 {
		t.Fatalf("policy failed open %d times during upgrade rollout", failOpen.Load())
	}
	if probes.Load() == 0 {
		t.Fatal("expected background policy probes to execute during upgrade")
	}
	cluster.verifyAllDurableState(t, 16, 16)
	t.Logf("upgrade under load passed: upgraded=%d policyProbes=%d failOpen=0", len(res.Upgraded), probes.Load())
}

func TestUpgradeUnderLoad_RollbackPreservesStateAndPolicy(t *testing.T) {
	v1, v2 := loadManifestPair(t)
	cluster := newLoadTestCluster(16, 16)
	store := &memRecordStore{records: make(map[string]dependencies.OwnershipRecord)}
	history := &memHistoryStore{}

	seedApplier := &testApplier{}
	orchSeed := upgrade.NewOrchestrator(seedApplier, store, history, cluster)
	if _, err := orchSeed.Upgrade(context.Background(), v1); err != nil {
		t.Fatalf("seed v1: %v", err)
	}

	failApplier := &testApplier{failComponent: "openclaw"}
	orchFail := upgrade.NewOrchestrator(failApplier, store, history, cluster)

	probeCtx, cancelProbes := context.WithCancel(context.Background())
	failOpen, probes, wg := startPolicyProbes(probeCtx, cluster)

	_, err := orchFail.Upgrade(context.Background(), v2)
	cancelProbes()
	wg.Wait()

	if !errors.Is(err, upgrade.ErrUpgradeRolledBack) {
		t.Fatalf("Upgrade with injected failure = %v, want %v", err, upgrade.ErrUpgradeRolledBack)
	}
	if failOpen.Load() != 0 {
		t.Fatalf("policy failed open %d times during failed upgrade/rollback", failOpen.Load())
	}
	if probes.Load() == 0 {
		t.Fatal("expected background policy probes to execute during rollback")
	}
	cluster.verifyAllDurableState(t, 16, 16)
	t.Logf("rollback under load passed: policyProbes=%d failOpen=0", probes.Load())
}
