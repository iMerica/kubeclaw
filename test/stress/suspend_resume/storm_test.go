package suspend_resume

import (
	"context"
	"runtime"
	"sync"
	"testing"
)

func TestSuspendResumeStorm_NoStateBleedOrLeak(t *testing.T) {
	store := NewIsolatedSessionStore()
	beforeGoroutines := runtime.NumGoroutine()

	cfg := StormConfig{Workers: 64, Rounds: 5}
	rep, err := RunStorm(context.Background(), store, cfg)
	if err != nil {
		t.Fatalf("RunStorm: %v", err)
	}

	wantCycles := cfg.Workers * cfg.Rounds
	if rep.CompletedCycles != wantCycles {
		t.Fatalf("completed cycles = %d, want %d", rep.CompletedCycles, wantCycles)
	}
	if rep.Errors != 0 {
		t.Fatalf("expected 0 lifecycle errors, got %d", rep.Errors)
	}
	if rep.StateBleeds != 0 {
		t.Fatalf("detected %d cross-session state bleeds", rep.StateBleeds)
	}
	if rep.FinalActive != 0 || rep.FinalIdle != 0 || rep.FinalState != 0 {
		t.Fatalf("resource leak after storm: active=%d idle=%d stateEntries=%d",
			rep.FinalActive, rep.FinalIdle, rep.FinalState)
	}
	if rep.PeakHandles > cfg.Workers {
		t.Fatalf("peak handles = %d exceeded worker bound %d", rep.PeakHandles, cfg.Workers)
	}

	afterGoroutines := runtime.NumGoroutine()
	if delta := afterGoroutines - beforeGoroutines; delta > 4 {
		t.Fatalf("unbounded goroutine growth: before=%d after=%d delta=%d", beforeGoroutines, afterGoroutines, delta)
	}

	t.Logf("storm passed: cycles=%d peakHandles=%d finalHandles=0 goroutineDelta=%d",
		rep.CompletedCycles, rep.PeakHandles, afterGoroutines-beforeGoroutines)
}

// leakySharedStore intentionally shares a single state map across all sessions
// to verify that RunStorm reliably detects cross-session state bleed.
type leakySharedStore struct {
	*IsolatedSessionStore
	sharedMu sync.Mutex
	shared   map[string]string
}

func (l *leakySharedStore) WriteState(_ context.Context, _, key, value string) error {
	l.sharedMu.Lock()
	defer l.sharedMu.Unlock()
	l.shared[key] = value
	return nil
}

func (l *leakySharedStore) ReadState(_ context.Context, _, key string) (string, error) {
	l.sharedMu.Lock()
	defer l.sharedMu.Unlock()
	return l.shared[key], nil
}

func TestSuspendResumeStorm_DetectsStateBleed(t *testing.T) {
	buggy := &leakySharedStore{
		IsolatedSessionStore: NewIsolatedSessionStore(),
		shared:               make(map[string]string),
	}
	rep, err := RunStorm(context.Background(), buggy, StormConfig{Workers: 16, Rounds: 4})
	if err != nil {
		t.Fatalf("RunStorm: %v", err)
	}
	if rep.StateBleeds == 0 {
		t.Fatal("expected storm harness to detect state bleed on shared-state store, got 0")
	}
}
