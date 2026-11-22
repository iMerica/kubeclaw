package v1alpha1

import "fmt"

// RuntimeTarget identifies where an OpenClaw workload is placed.
// +kubebuilder:validation:Enum=local;kubernetes
type RuntimeTarget string

const (
	// RuntimeTargetLocal runs OpenClaw in a local isolated sandbox.
	RuntimeTargetLocal RuntimeTarget = "local"
	// RuntimeTargetKubernetes runs OpenClaw on a production Kubernetes cluster.
	RuntimeTargetKubernetes RuntimeTarget = "kubernetes"
)

// IsolationLevel identifies the required workload isolation posture.
// +kubebuilder:validation:Enum=sandboxed;strict
type IsolationLevel string

const (
	// IsolationLevelSandboxed requires kernel-level sandbox isolation (fail-closed).
	IsolationLevelSandboxed IsolationLevel = "sandboxed"
	// IsolationLevelStrict requires kernel-level sandbox isolation and forbids unsafe opt-ins.
	IsolationLevelStrict IsolationLevel = "strict"
)

// RuntimeSpec defines placement intent for OpenClaw.
type RuntimeSpec struct {
	// Target selects the execution environment (local or kubernetes).
	// +kubebuilder:default=local
	// +optional
	Target RuntimeTarget `json:"target,omitempty" yaml:"target,omitempty"`
}

// IsolationSpec defines backend-neutral workload isolation intent.
type IsolationSpec struct {
	// Level selects the required isolation posture.
	// +kubebuilder:default=sandboxed
	// +optional
	Level IsolationLevel `json:"level,omitempty" yaml:"level,omitempty"`
}

// ScaleSpec defines readiness and session concurrency intent.
type ScaleSpec struct {
	// MinReady is the minimum number of ready OpenClaw instances.
	// +kubebuilder:validation:Minimum=0
	// +optional
	MinReady *int32 `json:"minReady,omitempty" yaml:"minReady,omitempty"`

	// MaxSessions is the maximum number of concurrent sessions permitted.
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxSessions *int32 `json:"maxSessions,omitempty" yaml:"maxSessions,omitempty"`

	// IdleSuspend enables suspending idle instances. Defaults to false (explicit opt-in)
	// because OpenClaw holds singleton WebSocket and messaging-channel sessions that sever on suspend.
	// +kubebuilder:default=false
	// +optional
	IdleSuspend *bool `json:"idleSuspend,omitempty" yaml:"idleSuspend,omitempty"`
}

// CapabilityErrorReason identifies why a runtime, isolation, or scale configuration is unsupported.
type CapabilityErrorReason string

const (
	// CapabilityErrorUnsupportedTarget indicates an unrecognized or unsupported runtime target.
	CapabilityErrorUnsupportedTarget CapabilityErrorReason = "UnsupportedTarget"
	// CapabilityErrorUnsupportedIsolation indicates an unrecognized or non-sandboxed isolation level.
	CapabilityErrorUnsupportedIsolation CapabilityErrorReason = "UnsupportedIsolation"
	// CapabilityErrorInvalidScale indicates invalid scale bounds.
	CapabilityErrorInvalidScale CapabilityErrorReason = "InvalidScale"
	// CapabilityErrorIncompatibleCombination indicates an unsupported combination of runtime, isolation, and scale settings.
	CapabilityErrorIncompatibleCombination CapabilityErrorReason = "IncompatibleCombination"
)

// CapabilityError indicates an unsupported or incompatible runtime, isolation, or scale configuration.
type CapabilityError struct {
	Reason  CapabilityErrorReason
	Field   string
	Message string
}

// Error implements the error interface.
func (e *CapabilityError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s (%s): %s", e.Reason, e.Field, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Reason, e.Message)
}

// ValidateRuntimeSpec validates runtime target, isolation posture, and scale settings,
// returning a *CapabilityError for unsupported or incompatible combinations.
func ValidateRuntimeSpec(rt RuntimeSpec, iso IsolationSpec, scale ScaleSpec) error {
	target := rt.Target
	if target == "" {
		target = RuntimeTargetLocal
	}
	switch target {
	case RuntimeTargetLocal, RuntimeTargetKubernetes:
	default:
		return &CapabilityError{
			Reason:  CapabilityErrorUnsupportedTarget,
			Field:   "spec.runtime.target",
			Message: fmt.Sprintf("unsupported runtime target %q; expected %q or %q", target, RuntimeTargetLocal, RuntimeTargetKubernetes),
		}
	}

	level := iso.Level
	if level == "" {
		level = IsolationLevelSandboxed
	}
	switch level {
	case IsolationLevelSandboxed, IsolationLevelStrict:
	default:
		return &CapabilityError{
			Reason:  CapabilityErrorUnsupportedIsolation,
			Field:   "spec.isolation.level",
			Message: fmt.Sprintf("unsupported isolation level %q; fail-closed requires %q or %q", level, IsolationLevelSandboxed, IsolationLevelStrict),
		}
	}

	if scale.MinReady != nil && *scale.MinReady < 0 {
		return &CapabilityError{
			Reason:  CapabilityErrorInvalidScale,
			Field:   "spec.scale.minReady",
			Message: fmt.Sprintf("minReady (%d) must be >= 0", *scale.MinReady),
		}
	}

	if scale.MaxSessions != nil && *scale.MaxSessions < 1 {
		return &CapabilityError{
			Reason:  CapabilityErrorInvalidScale,
			Field:   "spec.scale.maxSessions",
			Message: fmt.Sprintf("maxSessions (%d) must be >= 1", *scale.MaxSessions),
		}
	}

	if scale.MinReady != nil && scale.MaxSessions != nil && *scale.MinReady > *scale.MaxSessions {
		return &CapabilityError{
			Reason:  CapabilityErrorInvalidScale,
			Field:   "spec.scale",
			Message: fmt.Sprintf("minReady (%d) cannot exceed maxSessions (%d)", *scale.MinReady, *scale.MaxSessions),
		}
	}

	if scale.IdleSuspend != nil && *scale.IdleSuspend && scale.MinReady != nil && *scale.MinReady >= 1 {
		return &CapabilityError{
			Reason:  CapabilityErrorIncompatibleCombination,
			Field:   "spec.scale.idleSuspend",
			Message: fmt.Sprintf("idleSuspend cannot be true when minReady (%d) >= 1", *scale.MinReady),
		}
	}

	return nil
}
