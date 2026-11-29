package sessions

import (
	"context"
	"testing"
)

func TestSessionScaleProfiles_Reproducible(t *testing.T) {
	ctx := context.Background()

	for _, profile := range DefaultProfiles() {
		profile := profile
		t.Run(profile.Name, func(t *testing.T) {
			driver := NewSimulatedDriver()
			res, err := RunScaleProfile(ctx, driver, profile)
			if err != nil {
				t.Fatalf("RunScaleProfile(%s): %v", profile.Name, err)
			}
			if res.TotalErrors() != 0 {
				t.Fatalf("expected 0 lifecycle errors, got %d (start=%d suspend=%d resume=%d delete=%d)",
					res.TotalErrors(), res.StartErrors, res.SuspendErrors, res.ResumeErrors, res.DeleteErrors)
			}
			if res.Startup.Count != profile.Sessions {
				t.Fatalf("startup count = %d, want %d", res.Startup.Count, profile.Sessions)
			}
			if res.Resume.Count != profile.Sessions {
				t.Fatalf("resume count = %d, want %d", res.Resume.Count, profile.Sessions)
			}
			if res.PeakActive.ActiveSessions != profile.Sessions || res.PeakActive.IdleSessions != 0 {
				t.Fatalf("peak active snapshot = %+v, want %d active / 0 idle", res.PeakActive, profile.Sessions)
			}
			if res.AfterSuspend.ActiveSessions != 0 || res.AfterSuspend.IdleSessions != profile.Sessions {
				t.Fatalf("after suspend snapshot = %+v, want 0 active / %d idle", res.AfterSuspend, profile.Sessions)
			}

			snap, err := driver.ResourceSnapshot(ctx)
			if err != nil {
				t.Fatalf("final snapshot: %v", err)
			}
			if snap.ActiveSessions != 0 || snap.IdleSessions != 0 {
				t.Fatalf("expected 0 sessions remaining after delete, got %+v", snap)
			}

			t.Logf("profile=%s mode=%s sessions=%d startup(p50=%s p95=%s p99=%s) resume(p50=%s p95=%s p99=%s) total=%s",
				profile.Name, res.DriverMode, profile.Sessions,
				res.Startup.P50, res.Startup.P95, res.Startup.P99,
				res.Resume.P50, res.Resume.P95, res.Resume.P99,
				res.TotalElapsed)
		})
	}
}

func TestLiveDriver_FailsClosedWithoutPrerequisites(t *testing.T) {
	t.Setenv("KUBECLAW_PERF_LIVE", "")
	if _, err := NewLiveDriver(); err == nil {
		t.Fatal("expected NewLiveDriver to fail closed when KUBECLAW_PERF_LIVE is unset")
	}

	t.Setenv("KUBECLAW_PERF_LIVE", "1")
	t.Setenv("KUBECLAW_KUBE_CONTEXT", "")
	if _, err := NewLiveDriver(); err == nil {
		t.Fatal("expected NewLiveDriver to fail closed when KUBECLAW_KUBE_CONTEXT is empty")
	}
}

func BenchmarkSessionScale100(b *testing.B) {
	ctx := context.Background()
	cfg := ScaleConfig{Name: "bench-100", Sessions: 100, Concurrency: 16}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		driver := NewSimulatedDriver()
		res, err := RunScaleProfile(ctx, driver, cfg)
		if err != nil {
			b.Fatalf("RunScaleProfile: %v", err)
		}
		if res.TotalErrors() != 0 {
			b.Fatalf("unexpected errors: %d", res.TotalErrors())
		}
	}
}
