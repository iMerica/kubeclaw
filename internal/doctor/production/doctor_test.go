package production

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func healthyProbes() Probes {
	return Probes{
		Prep: func(context.Context) ([]string, error) { return nil, nil },
		Runtime: func(_ context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
			return backend.RuntimeStatus{Ref: ref, State: backend.WorkloadStateRunning, Ready: true, SandboxVerified: true}, nil
		},
		Policy:     func(context.Context, *intent.OpenClawIntent) error { return nil },
		Credential: func(context.Context, *intent.OpenClawIntent) error { return nil },
		Model: func(_ context.Context, ref backend.WorkloadRef) (backend.GatewayStatus, error) {
			return backend.GatewayStatus{Ref: ref, Ready: true, StrictAuthVerified: true, DirectEgressBlocked: true}, nil
		},
		OpenClaw: func(context.Context) error { return nil },
		Placement: func(context.Context) (map[string]string, error) {
			return map[string]string{"workerPod": "worker-private"}, nil
		},
	}
}

func TestDoctorDistinguishesPlacementFromHealth(t *testing.T) {
	in := &intent.OpenClawIntent{Name: "example", Namespace: "team", Credentials: []intent.CredentialIntent{{Name: "provider"}}}
	for _, tc := range []struct {
		name    string
		change  func(*Probes)
		verdict Health
		fix     string
	}{
		{"healthy", func(*Probes) {}, HealthHealthy, ""},
		{"placement unavailable", func(p *Probes) { p.Placement = nil }, HealthHealthy, ""},
		{"policy unverified", func(p *Probes) {
			p.Policy = func(context.Context, *intent.OpenClawIntent) error { return backend.ErrPolicyViolation }
		}, HealthUnhealthy, FixPolicy},
		{"isolation unknown", func(p *Probes) {
			p.Runtime = func(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
				return backend.RuntimeStatus{State: backend.WorkloadStateRunning, Ready: true}, nil
			}
		}, HealthUnhealthy, FixRedeploy},
		{"capability unsupported", func(p *Probes) {
			p.Prep = func(context.Context) ([]string, error) { return nil, backend.ErrCapabilityUnsupported }
		}, HealthUnknown, FixClusterUnk},
		{"missing credentials", func(p *Probes) {
			p.Credential = func(context.Context, *intent.OpenClawIntent) error { return errors.New("private backend details") }
		}, HealthUnhealthy, FixCredential},
		{"model unavailable", func(p *Probes) { p.Model = nil }, HealthUnknown, FixGeneric},
		{"missing workload", func(p *Probes) {
			p.Runtime = func(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
				return backend.RuntimeStatus{}, backend.ErrNotFound
			}
			p.OpenClaw = func(context.Context) error { t.Fatal("probed missing gateway"); return nil }
		}, HealthUnhealthy, FixDeploy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := healthyProbes()
			tc.change(&p)
			for _, advanced := range []bool{false, true} {
				report := (&Doctor{p}).Diagnose(context.Background(), in, advanced)
				if report.Overall != tc.verdict {
					t.Fatalf("advanced=%v verdict %s, want %s: %+v", advanced, report.Overall, tc.verdict, report.Checks)
				}
				var out bytes.Buffer
				Render(&out, report)
				if tc.fix != "" && !strings.Contains(out.String(), tc.fix) {
					t.Errorf("missing remediation %q: %s", tc.fix, &out)
				}
				if !advanced && (strings.Contains(out.String(), "private") || strings.Contains(out.String(), "workerPod")) {
					t.Errorf("default output leaked details: %s", &out)
				}
				if advanced && p.Placement != nil && !strings.Contains(out.String(), "worker-private") {
					t.Errorf("advanced output missing placement: %s", &out)
				}
			}
		})
	}
}
