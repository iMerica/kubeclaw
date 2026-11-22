package backend

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/intent"
)

// Registry stores target-scoped Backend implementations and provides
// thread-safe registration and lookup without leaking target implementations
// into shared control-plane packages.
type Registry struct {
	mu       sync.RWMutex
	backends map[intent.RuntimeTarget]Backend
}

// NewRegistry returns an initialized, empty Backend Registry.
func NewRegistry() *Registry {
	return &Registry{
		backends: make(map[intent.RuntimeTarget]Backend),
	}
}

// Register adds b to the registry for b.Target(). It fails closed if b is nil,
// declares an invalid target or empty name, omits any required sub-backend, or
// duplicates an already registered target.
func (r *Registry) Register(b Backend) error {
	if r == nil {
		return NewError("", ComponentRegistry, ErrorCodePolicyViolation,
			"registry must not be nil",
			"initialize Registry with NewRegistry()",
			intent.ErrValidation,
		)
	}
	if err := validateBackendRegistration(b); err != nil {
		return err
	}

	target := b.Target()

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.backends == nil {
		r.backends = make(map[intent.RuntimeTarget]Backend)
	}
	if existing, exists := r.backends[target]; exists {
		return NewError(target, ComponentRegistry, ErrorCodeConflict,
			fmt.Sprintf("backend already registered for target %q (existing=%q, new=%q)", target, existing.Name(), b.Name()),
			"register at most one backend per runtime target",
			nil,
		)
	}

	r.backends[target] = b
	return nil
}

// MustRegister calls Register(b) and panics if registration fails.
func (r *Registry) MustRegister(b Backend) {
	if err := r.Register(b); err != nil {
		panic(err)
	}
}

// Get retrieves the Backend registered for target. It returns ErrPolicyViolation
// for invalid targets and ErrNotFound if no backend is registered for target.
func (r *Registry) Get(target intent.RuntimeTarget) (Backend, error) {
	if !IsValidTarget(target) {
		return nil, NewError(target, ComponentRegistry, ErrorCodePolicyViolation,
			fmt.Sprintf("invalid runtime target %q", target),
			"use runtime target 'local' or 'kubernetes'",
			intent.ErrValidation,
		)
	}
	if r == nil {
		return nil, NewError(target, ComponentRegistry, ErrorCodeNotFound,
			fmt.Sprintf("no backend registered for target %q", target),
			"initialize and populate Registry before lookup",
			nil,
		)
	}

	r.mu.RLock()
	b, ok := r.backends[target]
	r.mu.RUnlock()

	if !ok {
		return nil, NewError(target, ComponentRegistry, ErrorCodeNotFound,
			fmt.Sprintf("no backend registered for target %q", target),
			fmt.Sprintf("register a %q backend in the registry before reconciling", target),
			nil,
		)
	}
	return b, nil
}

// Has reports whether a Backend is registered for target.
func (r *Registry) Has(target intent.RuntimeTarget) bool {
	if r == nil || !IsValidTarget(target) {
		return false
	}
	r.mu.RLock()
	_, ok := r.backends[target]
	r.mu.RUnlock()
	return ok
}

// Targets returns all registered runtime targets in deterministic sorted order.
func (r *Registry) Targets() []intent.RuntimeTarget {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	targets := make([]intent.RuntimeTarget, 0, len(r.backends))
	for t := range r.backends {
		targets = append(targets, t)
	}
	r.mu.RUnlock()

	slices.Sort(targets)
	return targets
}

// List returns all registered Backends in deterministic order sorted by Target().
func (r *Registry) List() []Backend {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	targets := make([]intent.RuntimeTarget, 0, len(r.backends))
	for t := range r.backends {
		targets = append(targets, t)
	}
	slices.Sort(targets)

	out := make([]Backend, 0, len(targets))
	for _, t := range targets {
		out = append(out, r.backends[t])
	}
	r.mu.RUnlock()
	return out
}

func validateBackendRegistration(b Backend) error {
	if b == nil {
		return NewError("", ComponentRegistry, ErrorCodePolicyViolation,
			"backend must not be nil",
			"pass a non-nil Backend implementation to Register",
			intent.ErrValidation,
		)
	}

	target := b.Target()
	if !IsValidTarget(target) {
		return NewError(target, ComponentRegistry, ErrorCodePolicyViolation,
			fmt.Sprintf("invalid runtime target %q", target),
			"return intent.TargetLocal or intent.TargetKubernetes from Target()",
			intent.ErrValidation,
		)
	}

	if strings.TrimSpace(b.Name()) == "" {
		return NewError(target, ComponentRegistry, ErrorCodePolicyViolation,
			"backend name must not be empty",
			"return a non-empty identifier from Name()",
			intent.ErrValidation,
		)
	}

	if b.Runtime() == nil {
		return missingComponentErr(target, ComponentRuntime)
	}
	if b.NetworkPolicy() == nil {
		return missingComponentErr(target, ComponentNetworkPolicy)
	}
	if b.Credentials() == nil {
		return missingComponentErr(target, ComponentCredentials)
	}
	if b.ModelGateway() == nil {
		return missingComponentErr(target, ComponentModelGateway)
	}
	if b.Storage() == nil {
		return missingComponentErr(target, ComponentStorage)
	}
	if b.Telemetry() == nil {
		return missingComponentErr(target, ComponentTelemetry)
	}
	return nil
}

func missingComponentErr(target intent.RuntimeTarget, comp Component) error {
	return NewError(target, ComponentRegistry, ErrorCodePolicyViolation,
		fmt.Sprintf("backend is missing required %s sub-backend", comp),
		fmt.Sprintf("return a non-nil %s implementation from Backend", comp),
		intent.ErrValidation,
	)
}
