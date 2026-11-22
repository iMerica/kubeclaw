package intent

import (
	"errors"
	"fmt"
)

var (
	// ErrCapability indicates a requested workload capability or policy cannot be
	// satisfied or enforced by the selected runtime target (fail-closed).
	ErrCapability = errors.New("unsupported capability")

	// ErrValidation indicates an invalid specification or security-invariant
	// violation across all runtime targets.
	ErrValidation = errors.New("intent validation error")
)

// CapabilityError reports a fail-closed capability rejection while preserving
// the underlying typed error for errors.Is and errors.As inspection.
type CapabilityError struct {
	Target  RuntimeTarget
	Field   string
	Message string
	Cause   error
}

func (e *CapabilityError) Error() string {
	if e.Target != "" && e.Field != "" {
		return fmt.Sprintf("capability error [%s] %s: %s", e.Target, e.Field, e.Message)
	}
	if e.Field != "" {
		return fmt.Sprintf("capability error %s: %s", e.Field, e.Message)
	}
	return fmt.Sprintf("capability error: %s", e.Message)
}

func (e *CapabilityError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrCapability, e.Cause}
	}
	return []error{ErrCapability}
}

// ValidationError reports a schema or security-invariant validation failure
// while preserving the underlying typed error for errors.Is and errors.As inspection.
type ValidationError struct {
	Field   string
	Message string
	Cause   error
}

func (e *ValidationError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("validation error %s: %s", e.Field, e.Message)
	}
	return fmt.Sprintf("validation error: %s", e.Message)
}

func (e *ValidationError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrValidation, e.Cause}
	}
	return []error{ErrValidation}
}
