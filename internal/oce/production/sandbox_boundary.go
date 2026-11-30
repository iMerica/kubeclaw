package production

import (
	"errors"
	"fmt"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// ErrSandboxBoundaryViolation is returned when a production workload attempts
// to weaken gVisor isolation or fall back to a weaker runtime (fail closed).
var ErrSandboxBoundaryViolation = errors.New("production sandbox boundary violation")

// SandboxBoundarySpec captures the single-owner confinement posture for a
// production OCE + Agent Substrate workload.
type SandboxBoundarySpec struct {
	SandboxClass          string
	Privileged            bool
	DropAllCapabilities   bool
	HostPID               bool
	HostNetwork           bool
	HostPathMounts        []string
	ExternalSandboxDriver string
}

// DefaultProductionSandboxBoundary returns the hardened gVisor confinement posture.
func DefaultProductionSandboxBoundary() SandboxBoundarySpec {
	return SandboxBoundarySpec{
		SandboxClass:          "gvisor",
		Privileged:            false,
		DropAllCapabilities:   true,
		HostPID:               false,
		HostNetwork:           false,
		ExternalSandboxDriver: "kubeclaw-gvisor",
	}
}

// ValidateSandboxBoundary enforces that production agents retain gVisor
// isolation with zero fallback to runc, zero privilege escalation, zero host
// namespace/filesystem escapes, and single-owner confinement.
func ValidateSandboxBoundary(spec SandboxBoundarySpec, preflight backend.PreflightResult) error {
	if !preflight.Ready || len(preflight.FailedRequired()) > 0 {
		return fmt.Errorf("%w: cluster preflight not ready for gVisor sandboxing", ErrSandboxBoundaryViolation)
	}
	if spec.SandboxClass != "gvisor" {
		return fmt.Errorf("%w: sandboxClass %q forbidden in production (must be \"gvisor\"; never fall back to runc)", ErrSandboxBoundaryViolation, spec.SandboxClass)
	}
	if spec.Privileged {
		return fmt.Errorf("%w: privileged execution is forbidden", ErrSandboxBoundaryViolation)
	}
	if !spec.DropAllCapabilities {
		return fmt.Errorf("%w: capabilities.drop: [ALL] is mandatory", ErrSandboxBoundaryViolation)
	}
	if spec.HostPID || spec.HostNetwork {
		return fmt.Errorf("%w: hostPID and hostNetwork are forbidden", ErrSandboxBoundaryViolation)
	}
	if len(spec.HostPathMounts) > 0 {
		return fmt.Errorf("%w: hostPath mounts are forbidden: %v", ErrSandboxBoundaryViolation, spec.HostPathMounts)
	}
	if err := ValidateDriverComposition(spec.ExternalSandboxDriver); err != nil {
		return fmt.Errorf("%w: %v", ErrSandboxBoundaryViolation, err)
	}
	return nil
}
