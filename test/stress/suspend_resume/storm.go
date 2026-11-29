package suspend_resume

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// SessionLifecycle abstracts intent-level session lifecycle and per-session
// state operations for suspend/resume storm testing.
type SessionLifecycle interface {
	Create(ctx context.Context, sessionID string) error
	WriteState(ctx context.Context, sessionID, key, value string) error
	ReadState(ctx context.Context, sessionID, key string) (string, error)
	Suspend(ctx context.Context, sessionID string) error
	Resume(ctx context.Context, sessionID string) error
	Delete(ctx context.Context, sessionID string) error
	LiveHandles() (active, idle, totalStateEntries int)
}

// StormConfig configures a concurrent suspend/resume lifecycle storm.
type StormConfig struct {
	Workers int
	Rounds  int
}

// StormReport summarizes storm execution, state-bleed checks, and cleanup.
type StormReport struct {
	CompletedCycles int
	Errors          int
	StateBleeds     int
	PeakHandles     int
	FinalActive     int
	FinalIdle       int
	FinalState      int
}

// RunStorm executes cfg.Workers concurrent goroutines, each running cfg.Rounds
// of Create -> WriteState(canary) -> Suspend -> Resume -> ReadState(verify) -> Delete.
func RunStorm(ctx context.Context, store SessionLifecycle, cfg StormConfig) (StormReport, error) {
	if store == nil {
		return StormReport{}, errors.New("session lifecycle store is required")
	}
	if cfg.Workers <= 0 || cfg.Rounds <= 0 {
		return StormReport{}, fmt.Errorf("workers (%d) and rounds (%d) must be > 0", cfg.Workers, cfg.Rounds)
	}

	var (
		completed   atomic.Int64
		errCount    atomic.Int64
		bleedCount  atomic.Int64
		peakHandles atomic.Int64
		wg          sync.WaitGroup
	)

	updatePeak := func() {
		a, i, _ := store.LiveHandles()
		cur := int64(a + i)
		for {
			prev := peakHandles.Load()
			if cur <= prev || peakHandles.CompareAndSwap(prev, cur) {
				break
			}
		}
	}

	for w := 0; w < cfg.Workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < cfg.Rounds; r++ {
				if ctx.Err() != nil {
					errCount.Add(1)
					return
				}
				id := fmt.Sprintf("w%03d-r%03d", w, r)
				canary := fmt.Sprintf("canary-%s-secret", id)

				if err := store.Create(ctx, id); err != nil {
					errCount.Add(1)
					continue
				}
				updatePeak()

				if err := store.WriteState(ctx, id, "token", canary); err != nil {
					errCount.Add(1)
					_ = store.Delete(ctx, id)
					continue
				}
				if err := store.Suspend(ctx, id); err != nil {
					errCount.Add(1)
					_ = store.Delete(ctx, id)
					continue
				}
				if err := store.Resume(ctx, id); err != nil {
					errCount.Add(1)
					_ = store.Delete(ctx, id)
					continue
				}
				got, err := store.ReadState(ctx, id, "token")
				if err != nil {
					errCount.Add(1)
				} else if got != canary {
					bleedCount.Add(1)
				}
				if err := store.Delete(ctx, id); err != nil {
					errCount.Add(1)
					continue
				}
				completed.Add(1)
			}
		}()
	}
	wg.Wait()

	finalActive, finalIdle, finalState := store.LiveHandles()
	return StormReport{
		CompletedCycles: int(completed.Load()),
		Errors:          int(errCount.Load()),
		StateBleeds:     int(bleedCount.Load()),
		PeakHandles:     int(peakHandles.Load()),
		FinalActive:     finalActive,
		FinalIdle:       finalIdle,
		FinalState:      finalState,
	}, nil
}

type sessionRecord struct {
	state  string // "active" | "idle"
	values map[string]string
}

// IsolatedSessionStore is a thread-safe in-process SessionLifecycle with strict
// per-session state isolation and full cleanup on Delete.
type IsolatedSessionStore struct {
	mu       sync.Mutex
	sessions map[string]*sessionRecord
}

// NewIsolatedSessionStore creates an empty IsolatedSessionStore.
func NewIsolatedSessionStore() *IsolatedSessionStore {
	return &IsolatedSessionStore{sessions: make(map[string]*sessionRecord)}
}

func (s *IsolatedSessionStore) Create(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[id]; exists {
		return fmt.Errorf("session %q already exists", id)
	}
	s.sessions[id] = &sessionRecord{
		state:  "active",
		values: make(map[string]string),
	}
	return nil
}

func (s *IsolatedSessionStore) WriteState(_ context.Context, id, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok || rec.state != "active" {
		return fmt.Errorf("session %q not active", id)
	}
	rec.values[key] = value
	return nil
}

func (s *IsolatedSessionStore) ReadState(_ context.Context, id, key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok || rec.state != "active" {
		return "", fmt.Errorf("session %q not active", id)
	}
	v, exists := rec.values[key]
	if !exists {
		return "", fmt.Errorf("key %q not found in session %q", key, id)
	}
	return v, nil
}

func (s *IsolatedSessionStore) Suspend(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok || rec.state != "active" {
		return fmt.Errorf("session %q not active", id)
	}
	rec.state = "idle"
	return nil
}

func (s *IsolatedSessionStore) Resume(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok || rec.state != "idle" {
		return fmt.Errorf("session %q not idle", id)
	}
	rec.state = "active"
	return nil
}

func (s *IsolatedSessionStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return fmt.Errorf("session %q not found", id)
	}
	delete(s.sessions, id)
	return nil
}

func (s *IsolatedSessionStore) LiveHandles() (active, idle, totalStateEntries int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.sessions {
		if rec.state == "active" {
			active++
		} else {
			idle++
		}
		totalStateEntries += len(rec.values)
	}
	return active, idle, totalStateEntries
}
