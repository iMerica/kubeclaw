package schema

import (
	"errors"
	"fmt"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

// TargetPortable validates that a network policy uses only the portable
// intersection supported across both local and Kubernetes runtime targets.
const TargetPortable v1alpha1.RuntimeTarget = "portable"

var (
	// ErrCapability indicates a requested policy feature cannot be enforced
	// by the selected runtime target and must fail closed.
	ErrCapability = errors.New("unsupported backend capability")

	// ErrValidation indicates a schema or security-invariant violation that is
	// invalid across all runtime targets.
	ErrValidation = errors.New("network policy validation error")
)

// CapabilityError reports a specific field that the target runtime cannot enforce.
type CapabilityError struct {
	Target  v1alpha1.RuntimeTarget
	Field   string
	Message string
}

func (e *CapabilityError) Error() string {
	return fmt.Sprintf("capability error [%s] %s: %s", e.Target, e.Field, e.Message)
}

func (e *CapabilityError) Unwrap() error {
	return ErrCapability
}

// ValidationError reports a specific field that violates the portable schema
// or security invariants.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("validation error %s: %s", e.Field, e.Message)
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}
