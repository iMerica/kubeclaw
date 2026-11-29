package sessions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// SessionDriver abstracts session lifecycle operations for scale benchmarking.
// It intentionally models only KubeClaw session intent (start, suspend, resume,
// delete) without exposing upstream WorkerPool or runtime internals.
type SessionDriver interface {
	Mode() string
	Start(ctx context.Context, sessionID string) error
	Suspend(ctx context.Context, sessionID string) error
	Resume(ctx context.Context, sessionID string) error
	Delete(ctx context.Context, sessionID string) error
	ResourceSnapshot(ctx context.Context) (ResourceUsage, error)
}

// ResourceUsage captures aggregate active/idle session counts and resource readings.
type ResourceUsage struct {
	ActiveSessions int
	IdleSessions   int
	CPUmillicores  int64
	MemoryMiB      int64
}

// ScaleConfig defines a reproducible session scale profile.
type ScaleConfig struct {
	Name        string
	Sessions    int
	Concurrency int
}

// LatencyStats summarizes latency percentiles in microseconds.
type LatencyStats struct {
	Count int
	P50   time.Duration
	P95   time.Duration
	P99   time.Duration
	Max   time.Duration
}

// ProfileResult captures measured results for a single scale tier (e.g., 1, 100, 1000).
type ProfileResult struct {
	Profile       ScaleConfig
	DriverMode    string
	Startup       LatencyStats
	Resume        LatencyStats
	PeakActive    ResourceUsage
	AfterSuspend  ResourceUsage
	StartErrors   int
	SuspendErrors int
	ResumeErrors  int
	DeleteErrors  int
	TotalElapsed  time.Duration
}

// TotalErrors returns the sum of all lifecycle errors observed during the profile.
func (r ProfileResult) TotalErrors() int {
	return r.StartErrors + r.SuspendErrors + r.ResumeErrors + r.DeleteErrors
}

// DefaultProfiles returns the required W8-P02 scale tiers (1, 100, 1000 sessions).
func DefaultProfiles() []ScaleConfig {
	return []ScaleConfig{
		{Name: "single", Sessions: 1, Concurrency: 1},
		{Name: "team-100", Sessions: 100, Concurrency: 16},
		{Name: "target-1000", Sessions: 1000, Concurrency: 32},
	}
}

// RunScaleProfile executes Start -> ResourceSnapshot(active) -> Suspend ->
// ResourceSnapshot(idle) -> Resume -> Delete across cfg.Sessions with bounded
// concurrency and returns measured latencies, resource snapshots, and error counts.
func RunScaleProfile(ctx context.Context, driver SessionDriver, cfg ScaleConfig) (ProfileResult, error) {
	if driver == nil {
		return ProfileResult{}, errors.New("session driver is required")
	}
	if cfg.Sessions <= 0 {
		return ProfileResult{}, fmt.Errorf("sessions must be > 0, got %d", cfg.Sessions)
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 1
	}

	res := ProfileResult{
		Profile:    cfg,
		DriverMode: driver.Mode(),
	}
	overallStart := time.Now()

	ids := make([]string, cfg.Sessions)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-sess-%04d", cfg.Name, i)
	}

	// Phase 1: Start all sessions.
	startDurs, startErrs := runBounded(ctx, ids, conc, driver.Start)
	res.Startup = computeLatencyStats(startDurs)
	res.StartErrors = startErrs

	if snap, err := driver.ResourceSnapshot(ctx); err == nil {
		res.PeakActive = snap
	}

	// Phase 2: Suspend all sessions.
	_, suspErrs := runBounded(ctx, ids, conc, driver.Suspend)
	res.SuspendErrors = suspErrs

	if snap, err := driver.ResourceSnapshot(ctx); err == nil {
		res.AfterSuspend = snap
	}

	// Phase 3: Resume all sessions.
	resumeDurs, resumeErrs := runBounded(ctx, ids, conc, driver.Resume)
	res.Resume = computeLatencyStats(resumeDurs)
	res.ResumeErrors = resumeErrs

	// Phase 4: Delete all sessions.
	_, delErrs := runBounded(ctx, ids, conc, driver.Delete)
	res.DeleteErrors = delErrs

	res.TotalElapsed = time.Since(overallStart)
	return res, nil
}

func runBounded(
	ctx context.Context,
	ids []string,
	concurrency int,
	fn func(context.Context, string) error,
) ([]time.Duration, int) {
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	durs := make([]time.Duration, 0, len(ids))
	var errCount atomic.Int64

	for _, id := range ids {
		id := id
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			t0 := time.Now()
			if err := fn(ctx, id); err != nil {
				errCount.Add(1)
				return
			}
			d := time.Since(t0)
			mu.Lock()
			durs = append(durs, d)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return durs, int(errCount.Load())
}

func computeLatencyStats(durs []time.Duration) LatencyStats {
	if len(durs) == 0 {
		return LatencyStats{}
	}
	sorted := slices.Clone(durs)
	slices.Sort(sorted)
	pct := func(p float64) time.Duration {
		idx := int(float64(len(sorted)-1) * p)
		return sorted[idx]
	}
	return LatencyStats{
		Count: len(sorted),
		P50:   pct(0.50),
		P95:   pct(0.95),
		P99:   pct(0.99),
		Max:   sorted[len(sorted)-1],
	}
}

// SimulatedDriver is an in-process deterministic driver used to verify harness
// reproducibility and accounting in CI without fabricating live cluster claims.
type SimulatedDriver struct {
	mu       sync.Mutex
	sessions map[string]string // id -> "active" | "idle"
}

// NewSimulatedDriver returns a fresh in-process SimulatedDriver.
func NewSimulatedDriver() *SimulatedDriver {
	return &SimulatedDriver{sessions: make(map[string]string)}
}

func (d *SimulatedDriver) Mode() string { return "simulated-in-process" }

func (d *SimulatedDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.sessions[id]; exists {
		return fmt.Errorf("session %q already exists", id)
	}
	d.sessions[id] = "active"
	return nil
}

func (d *SimulatedDriver) Suspend(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessions[id] != "active" {
		return fmt.Errorf("session %q not active", id)
	}
	d.sessions[id] = "idle"
	return nil
}

func (d *SimulatedDriver) Resume(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessions[id] != "idle" {
		return fmt.Errorf("session %q not idle", id)
	}
	d.sessions[id] = "active"
	return nil
}

func (d *SimulatedDriver) Delete(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.sessions[id]; !exists {
		return fmt.Errorf("session %q not found", id)
	}
	delete(d.sessions, id)
	return nil
}

func (d *SimulatedDriver) ResourceSnapshot(_ context.Context) (ResourceUsage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var active, idle int
	for _, state := range d.sessions {
		switch state {
		case "active":
			active++
		case "idle":
			idle++
		}
	}
	// Deterministic per-session accounting units (0 live cluster claims).
	return ResourceUsage{
		ActiveSessions: active,
		IdleSessions:   idle,
		CPUmillicores:  int64(active)*100 + int64(idle)*2,
		MemoryMiB:      int64(active)*256 + int64(idle)*8,
	}, nil
}

// NewLiveDriver validates live benchmark prerequisites and fails closed when
// KUBECLAW_PERF_LIVE=1 is not configured with a target cluster context.
func NewLiveDriver() (SessionDriver, error) {
	if os.Getenv("KUBECLAW_PERF_LIVE") != "1" {
		return nil, errors.New("live session scale benchmark disabled: set KUBECLAW_PERF_LIVE=1 and KUBECLAW_KUBE_CONTEXT")
	}
	ctxName := os.Getenv("KUBECLAW_KUBE_CONTEXT")
	if ctxName == "" {
		return nil, errors.New("live session scale benchmark requires KUBECLAW_KUBE_CONTEXT")
	}
	return nil, fmt.Errorf("live reference-cluster driver for context %q requires a provisioned Agent Substrate + gVisor cluster (see docs/benchmarks/sessions.md)", ctxName)
}
