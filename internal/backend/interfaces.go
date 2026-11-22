package backend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Component identifies the backend subsystem associated with an error or operation.
type Component string

const (
	ComponentRuntime       Component = "runtime"
	ComponentNetworkPolicy Component = "network"
	ComponentCredentials   Component = "credentials"
	ComponentModelGateway  Component = "model-gateway"
	ComponentStorage       Component = "storage"
	ComponentTelemetry     Component = "telemetry"
	ComponentRegistry      Component = "registry"
	ComponentPreflight     Component = "preflight"
)

// ErrorCode classifies backend errors in a stable, machine-readable taxonomy.
type ErrorCode string

const (
	ErrorCodeNotFound              ErrorCode = "NotFound"
	ErrorCodeBackendUnavailable    ErrorCode = "BackendUnavailable"
	ErrorCodeCapabilityUnsupported ErrorCode = "CapabilityUnsupported"
	ErrorCodePolicyViolation       ErrorCode = "PolicyViolation"
	ErrorCodeConflict              ErrorCode = "Conflict"
	ErrorCodeTransient             ErrorCode = "Transient"
)

var (
	// ErrNotFound indicates a requested backend or managed workload resource does not exist.
	ErrNotFound = errors.New("backend resource not found")

	// ErrBackendUnavailable indicates the target backend or a required prerequisite is unavailable.
	ErrBackendUnavailable = errors.New("backend unavailable")

	// ErrCapabilityUnsupported indicates the target backend cannot enforce a requested capability.
	// It wraps intent.ErrCapability so callers checking either sentinel fail closed consistently.
	ErrCapabilityUnsupported = fmt.Errorf("backend capability unsupported: %w", intent.ErrCapability)

	// ErrPolicyViolation indicates a security invariant or policy rule was violated.
	ErrPolicyViolation = errors.New("backend policy violation")

	// ErrConflict indicates a state or registration conflict.
	ErrConflict = errors.New("backend conflict")

	// ErrTransient indicates a temporary failure eligible for retry with backoff.
	ErrTransient = errors.New("transient backend error")
)

// BackendError is a structured, backend-neutral error returned by backend
// implementations and the registry. It supports errors.Is and errors.As
// inspection without exposing secrets or backend-private internals.
type BackendError struct {
	Target      intent.RuntimeTarget
	Component   Component
	Code        ErrorCode
	Message     string
	Remediation string
	Cause       error
}

// NewError constructs a structured BackendError.
func NewError(
	target intent.RuntimeTarget,
	component Component,
	code ErrorCode,
	message string,
	remediation string,
	cause error,
) *BackendError {
	return &BackendError{
		Target:      target,
		Component:   component,
		Code:        code,
		Message:     message,
		Remediation: remediation,
		Cause:       cause,
	}
}

// Error formats the BackendError cleanly for logs, status conditions, and CLI output.
func (e *BackendError) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("backend error")
	if e.Code != "" {
		b.WriteString(" [")
		b.WriteString(string(e.Code))
		b.WriteString("]")
	}
	if e.Target != "" || e.Component != "" {
		b.WriteString(" (")
		if e.Target != "" {
			b.WriteString("target=")
			b.WriteString(string(e.Target))
		}
		if e.Target != "" && e.Component != "" {
			b.WriteString(", ")
		}
		if e.Component != "" {
			b.WriteString("component=")
			b.WriteString(string(e.Component))
		}
		b.WriteString(")")
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.Cause != nil && !strings.Contains(e.Message, e.Cause.Error()) {
		b.WriteString(": ")
		b.WriteString(e.Cause.Error())
	}
	if e.Remediation != "" {
		b.WriteString(" (remediation: ")
		b.WriteString(e.Remediation)
		b.WriteString(")")
	}
	return b.String()
}

// Unwrap exposes the taxonomy sentinel error and optional underlying cause for
// errors.Is and errors.As matching.
func (e *BackendError) Unwrap() []error {
	if e == nil {
		return nil
	}
	var errs []error
	if sentinel := sentinelForCode(e.Code); sentinel != nil {
		errs = append(errs, sentinel)
	}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

func sentinelForCode(code ErrorCode) error {
	switch code {
	case ErrorCodeNotFound:
		return ErrNotFound
	case ErrorCodeBackendUnavailable:
		return ErrBackendUnavailable
	case ErrorCodeCapabilityUnsupported:
		return ErrCapabilityUnsupported
	case ErrorCodePolicyViolation:
		return ErrPolicyViolation
	case ErrorCodeConflict:
		return ErrConflict
	case ErrorCodeTransient:
		return ErrTransient
	default:
		return nil
	}
}

// IsFailClosed reports whether err represents a terminal fail-closed rejection
// (capability unsupported, policy violation, or intent validation failure).
func IsFailClosed(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrCapabilityUnsupported) ||
		errors.Is(err, intent.ErrCapability) ||
		errors.Is(err, ErrPolicyViolation) ||
		errors.Is(err, intent.ErrValidation)
}

// IsRetryable reports whether err represents a temporary failure that callers
// should retry with backoff rather than treating as terminal.
func IsRetryable(err error) bool {
	if err == nil || IsFailClosed(err) {
		return false
	}
	return errors.Is(err, ErrTransient) || errors.Is(err, ErrBackendUnavailable)
}

// IsValidTarget reports whether target is a recognized KubeClaw runtime target.
func IsValidTarget(target intent.RuntimeTarget) bool {
	return target == intent.TargetLocal || target == intent.TargetKubernetes
}

// WorkloadState summarizes the observed lifecycle state of a managed workload.
type WorkloadState string

const (
	WorkloadStatePending      WorkloadState = "Pending"
	WorkloadStateProvisioning WorkloadState = "Provisioning"
	WorkloadStateRunning      WorkloadState = "Running"
	WorkloadStateSuspended    WorkloadState = "Suspended"
	WorkloadStateDegraded     WorkloadState = "Degraded"
	WorkloadStateFailed       WorkloadState = "Failed"
	WorkloadStateNotFound     WorkloadState = "NotFound"
)

// WorkloadRef identifies a single OpenClaw workload across all backend contracts.
type WorkloadRef struct {
	Namespace  string
	Name       string
	Generation int64
	Target     intent.RuntimeTarget
}

// WorkloadRefFromIntent derives a WorkloadRef from a normalized OpenClawIntent.
func WorkloadRefFromIntent(in *intent.OpenClawIntent) WorkloadRef {
	if in == nil {
		return WorkloadRef{}
	}
	return WorkloadRef{
		Namespace:  in.Namespace,
		Name:       in.Name,
		Generation: in.Generation,
		Target:     in.Runtime.Target,
	}
}

// Key returns the canonical "namespace/name" or "name" identifier for this workload.
func (r WorkloadRef) Key() string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

// Validate checks that WorkloadRef contains a non-empty name and valid target if set.
func (r WorkloadRef) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return NewError(r.Target, ComponentRuntime, ErrorCodePolicyViolation,
			"workload reference name must not be empty",
			"provide a non-empty workload name",
			intent.ErrValidation,
		)
	}
	if r.Target != "" && !IsValidTarget(r.Target) {
		return NewError(r.Target, ComponentRuntime, ErrorCodePolicyViolation,
			fmt.Sprintf("invalid runtime target %q", r.Target),
			"use runtime target 'local' or 'kubernetes'",
			intent.ErrValidation,
		)
	}
	return nil
}

// ApplyOptions carries backend-neutral execution parameters for Ensure/Apply operations.
type ApplyOptions struct {
	// DryRun validates and plans without mutating backend state.
	DryRun bool
	// ForceReconcile requests full reconciliation even when generation is unchanged.
	ForceReconcile bool
	// OwnershipLabels attaches backend-neutral ownership metadata to managed resources.
	OwnershipLabels map[string]string
	// PropagationTimeout overrides the default wait budget for policy convergence.
	PropagationTimeout time.Duration
}

// DeleteOptions carries backend-neutral execution parameters for Delete operations.
type DeleteOptions struct {
	// Force continues cleanup when some managed resources are already missing or degraded.
	Force bool
	// RetainStorage optionally overrides workload storage retention behavior during delete.
	RetainStorage *bool
	// GracePeriod bounds graceful workload shutdown prior to forced termination.
	GracePeriod time.Duration
}

// PreflightCheck reports the outcome of a single host or cluster prerequisite check.
type PreflightCheck struct {
	Name        string
	Passed      bool
	Required    bool
	Message     string
	Remediation string
}

// PreflightResult aggregates fail-closed prerequisite verification for a target backend.
type PreflightResult struct {
	Target  intent.RuntimeTarget
	Ready   bool
	Checks  []PreflightCheck
	Checked time.Time
}

// FailedRequired returns all required preflight checks that did not pass.
func (r PreflightResult) FailedRequired() []PreflightCheck {
	var failed []PreflightCheck
	for _, check := range r.Checks {
		if check.Required && !check.Passed {
			failed = append(failed, check)
		}
	}
	return failed
}

// RuntimeStatus captures observed runtime lifecycle and sandbox isolation state.
type RuntimeStatus struct {
	Ref                WorkloadRef
	State              WorkloadState
	Ready              bool
	SandboxVerified    bool
	Endpoint           string
	ActiveSessions     int32
	BrowserReady       bool
	ObservedGeneration int64
	Message            string
	Warnings           []string
	Conditions         []metav1.Condition
}

// PolicyStatus captures observed default-deny egress policy enforcement state.
type PolicyStatus struct {
	Ref                 WorkloadRef
	Enforced            bool
	DefaultDenyVerified bool
	AllowedRuleCount    int
	DeniedRuleCount     int
	Converged           bool
	ObservedGeneration  int64
	Message             string
	Warnings            []string
}

// CredentialStatus captures observed credential mediation and validation state.
type CredentialStatus struct {
	Ref                WorkloadRef
	Mediated           bool
	UnsafeEnvActive    bool
	BoundCount         int
	GatewayBoundCount  int
	ValidatedSources   bool
	ObservedGeneration int64
	Message            string
	Warnings           []string
}

// GatewayStatus captures observed model gateway reachability and governance posture.
type GatewayStatus struct {
	Ref                 WorkloadRef
	Ready               bool
	Endpoint            string
	StrictAuthVerified  bool
	DirectEgressBlocked bool
	Provider            intent.ModelProvider
	AllowedModels       []string
	ObservedGeneration  int64
	Message             string
	Warnings            []string
}

// StorageStatus captures observed durable storage state and active durability tier.
type StorageStatus struct {
	Ref                 WorkloadRef
	Ready               bool
	DurabilityTier      v1alpha1.DurabilityTier
	DegradedDurability  bool
	ZeroSecretsVerified bool
	Retention           intent.RetentionPolicy
	SizeBytes           int64
	ObservedGeneration  int64
	Message             string
	Warnings            []string
}

// TelemetryConfig describes backend-neutral OpenTelemetry OTLP export configuration.
type TelemetryConfig struct {
	Enabled        bool
	Endpoint       string
	Protocol       string
	ServiceName    string
	ResourceAttrs  map[string]string
	TracesEnabled  bool
	MetricsEnabled bool
	LogsEnabled    bool
}

// TelemetryStatus captures observed telemetry export wiring state.
type TelemetryStatus struct {
	Ref            WorkloadRef
	Configured     bool
	Endpoint       string
	Protocol       string
	TracesEnabled  bool
	MetricsEnabled bool
	LogsEnabled    bool
	Message        string
	Warnings       []string
}

// RuntimeBackend manages isolated workload execution, health, preflight, and lifecycle.
type RuntimeBackend interface {
	// Preflight verifies required host or cluster isolation and networking prerequisites fail-closed.
	Preflight(ctx context.Context) (PreflightResult, error)

	// Ensure creates or reconciles the isolated OpenClaw runtime and any enabled tool sandboxes.
	Ensure(ctx context.Context, desired *intent.OpenClawIntent, opts ApplyOptions) (RuntimeStatus, error)

	// Delete removes the managed workload runtime cleanly and idempotently.
	Delete(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error

	// Suspend pauses an active workload if supported; returns ErrCapabilityUnsupported otherwise.
	Suspend(ctx context.Context, ref WorkloadRef) (RuntimeStatus, error)

	// Resume reactivates a suspended workload if supported; returns ErrCapabilityUnsupported otherwise.
	Resume(ctx context.Context, ref WorkloadRef) (RuntimeStatus, error)

	// Status inspects current runtime lifecycle state and health.
	Status(ctx context.Context, ref WorkloadRef) (RuntimeStatus, error)
}

// NetworkPolicyBackend enforces default-deny outbound network policy for managed workloads.
type NetworkPolicyBackend interface {
	// ApplyPolicy compiles and enforces outbound network rules for the workload.
	ApplyPolicy(ctx context.Context, desired *intent.OpenClawIntent, opts ApplyOptions) (PolicyStatus, error)

	// DeletePolicy removes workload-scoped outbound network policy rules idempotently.
	DeletePolicy(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error

	// VerifyEnforcement checks whether default-deny policy enforcement is active and converged.
	VerifyEnforcement(ctx context.Context, ref WorkloadRef) (PolicyStatus, error)
}

// CredentialBackend validates secret references and reconciles mediated credential bindings.
type CredentialBackend interface {
	// ValidateSources verifies that all referenced secret sources exist and are permitted
	// without exposing secret material in errors or logs.
	ValidateSources(ctx context.Context, desired *intent.OpenClawIntent) error

	// BindCredentials reconciles mediated, gateway, or opted-in environment credential bindings.
	BindCredentials(ctx context.Context, desired *intent.OpenClawIntent, opts ApplyOptions) (CredentialStatus, error)

	// UnbindCredentials removes workload-scoped credential bindings idempotently.
	UnbindCredentials(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error
}

// ModelGatewayBackend reconciles model routing, authentication, allowlists, fallbacks, and rate limits.
type ModelGatewayBackend interface {
	// ReconcileGateway configures model gateway governance for the workload.
	ReconcileGateway(ctx context.Context, desired *intent.OpenClawIntent, opts ApplyOptions) (GatewayStatus, error)

	// DeleteGateway removes workload-scoped model gateway configuration idempotently.
	DeleteGateway(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error

	// GatewayStatus inspects gateway endpoint reachability and fail-closed auth health.
	GatewayStatus(ctx context.Context, ref WorkloadRef) (GatewayStatus, error)
}

// StorageBackend provisions and manages durable workspace and state storage tiers.
type StorageBackend interface {
	// EnsureStorage provisions and attaches durable storage according to the persistence contract.
	EnsureStorage(ctx context.Context, desired *intent.OpenClawIntent, opts ApplyOptions) (StorageStatus, error)

	// DeleteStorage removes workload storage according to retention policy and delete options.
	DeleteStorage(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error

	// DurabilityTier reports the active backend-neutral durability tier for the workload.
	DurabilityTier(ctx context.Context, ref WorkloadRef) (v1alpha1.DurabilityTier, error)
}

// TelemetryBackend configures backend-neutral OpenTelemetry OTLP export for managed workloads.
type TelemetryBackend interface {
	// ConfigureTelemetry applies OTLP telemetry export wiring for the workload.
	ConfigureTelemetry(ctx context.Context, desired *intent.OpenClawIntent, cfg TelemetryConfig, opts ApplyOptions) (TelemetryStatus, error)

	// DeleteTelemetry removes workload-scoped telemetry wiring idempotently.
	DeleteTelemetry(ctx context.Context, ref WorkloadRef, opts DeleteOptions) error
}

// Backend composes the six backend-neutral contracts under a single target-scoped
// implementation registered in Registry.
type Backend interface {
	// Target returns the runtime placement target handled by this backend.
	Target() intent.RuntimeTarget

	// Name returns a stable, human-readable identifier for this backend implementation.
	Name() string

	// Capabilities returns the declared capability matrix used for fail-closed negotiation.
	Capabilities(ctx context.Context) (Capabilities, error)

	Runtime() RuntimeBackend
	NetworkPolicy() NetworkPolicyBackend
	Credentials() CredentialBackend
	ModelGateway() ModelGatewayBackend
	Storage() StorageBackend
	Telemetry() TelemetryBackend
}

// Provider is an alias for Backend for callers modeling pluggable target providers.
type Provider = Backend
