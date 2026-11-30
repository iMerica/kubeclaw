package production

import (
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestValidateSandboxBoundaryFailClosed(t *testing.T) {
	okPreflight := backend.PreflightResult{
		Target: intent.TargetKubernetes,
		Ready:  true,
	}

	if err := ValidateSandboxBoundary(DefaultProductionSandboxBoundary(), okPreflight); err != nil {
		t.Fatalf("default boundary should pass: %v", err)
	}

	cases := []struct {
		name      string
		mutate    func(*SandboxBoundarySpec)
		preflight backend.PreflightResult
	}{
		{"runc fallback", func(s *SandboxBoundarySpec) { s.SandboxClass = "runc" }, okPreflight},
		{"empty sandboxClass", func(s *SandboxBoundarySpec) { s.SandboxClass = "" }, okPreflight},
		{"privileged", func(s *SandboxBoundarySpec) { s.Privileged = true }, okPreflight},
		{"caps not dropped", func(s *SandboxBoundarySpec) { s.DropAllCapabilities = false }, okPreflight},
		{"hostPID", func(s *SandboxBoundarySpec) { s.HostPID = true }, okPreflight},
		{"hostNetwork", func(s *SandboxBoundarySpec) { s.HostNetwork = true }, okPreflight},
		{"hostPath mount", func(s *SandboxBoundarySpec) { s.HostPathMounts = []string{"/var/run/docker.sock"} }, okPreflight},
		{"redundant openshell", func(s *SandboxBoundarySpec) { s.ExternalSandboxDriver = "openshell" }, okPreflight},
		{"failed preflight", func(s *SandboxBoundarySpec) {}, backend.PreflightResult{Target: intent.TargetKubernetes, Ready: false}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultProductionSandboxBoundary()
			tc.mutate(&s)
			if err := ValidateSandboxBoundary(s, tc.preflight); !errors.Is(err, ErrSandboxBoundaryViolation) {
				t.Fatalf("expected ErrSandboxBoundaryViolation for %s, got %v", tc.name, err)
			}
		})
	}
}
