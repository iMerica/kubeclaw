package failure

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Component identifies a KubeClaw platform component targeted by fault injection.
type Component string

const (
	ComponentController         Component = "controller"
	ComponentRuntimeWorker      Component = "runtime-worker"
	ComponentNode               Component = "node"
	ComponentEgressEnforcer     Component = "egress-enforcer"
	ComponentCredentialProvider Component = "credential-provider"
	ComponentModelGateway       Component = "model-gateway"
)

// AllComponents returns all six components required by W8-P04.
func AllComponents() []Component {
	return []Component{
		ComponentController,
		ComponentRuntimeWorker,
		ComponentNode,
		ComponentEgressEnforcer,
		ComponentCredentialProvider,
		ComponentModelGateway,
	}
}

// Sentinel errors enforcing fail-closed vs retryable semantics.
var (
	ErrEgressDeniedFailClosed = errors.New("egress denied: egress enforcer unavailable (fail closed)")
	ErrCredentialFailClosed   = errors.New("credential denied: credential provider unavailable (fail closed)")
	ErrModelGatewayFailClosed = errors.New("model call denied: model gateway unavailable (fail closed)")
	ErrRetryableControlPlane  = errors.New("control plane temporarily unavailable: retry")
	ErrRetryableCompute       = errors.New("workload rescheduling: retry")
)

// PlatformCluster models the KubeClaw security, durability, and recovery
// contract under controlled component failures.
type PlatformCluster struct {
	mu           sync.Mutex
	down         map[Component]bool
	durableState map[string]string
	allowedHosts map[string]bool
	reconciles   int
	reschedules  int
}

// NewPlatformCluster initializes a healthy cluster with default-deny egress
// (only explicitly allowed hosts permitted) and durable state storage.
func NewPlatformCluster(allowedHosts []string) *PlatformCluster {
	allow := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		allow[h] = true
	}
	return &PlatformCluster{
		down:         make(map[Component]bool),
		durableState: make(map[string]string),
		allowedHosts: allow,
	}
}

// Kill injects a hard failure into the named component.
func (c *PlatformCluster) Kill(comp Component) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down[comp] = true
}

// Restore recovers the named component and runs automated recovery hooks
// (controller reconcile / worker or node reschedule).
func (c *PlatformCluster) Restore(comp Component) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.down, comp)
	switch comp {
	case ComponentController:
		c.reconciles++
	case ComponentRuntimeWorker, ComponentNode:
		c.reschedules++
	}
}

// WriteDurable writes durable user/OpenClaw state (independent of ephemeral workers).
func (c *PlatformCluster) WriteDurable(_ context.Context, key, val string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentRuntimeWorker] || c.down[ComponentNode] {
		return ErrRetryableCompute
	}
	c.durableState[key] = val
	return nil
}

// ReadDurable reads durable state; returns retryable error while compute is down,
// and preserves data across controller/worker/node restarts.
func (c *PlatformCluster) ReadDurable(_ context.Context, key string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentRuntimeWorker] || c.down[ComponentNode] {
		return "", ErrRetryableCompute
	}
	v, ok := c.durableState[key]
	if !ok {
		return "", fmt.Errorf("durable key %q not found", key)
	}
	return v, nil
}

// ReconcileIntent applies an intent update; retryable if controller is down.
func (c *PlatformCluster) ReconcileIntent(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentController] {
		return ErrRetryableControlPlane
	}
	c.reconciles++
	return nil
}

// CheckEgress evaluates an outbound request. Fails closed if the egress
// enforcer is down or if the host is not explicitly allowed.
func (c *PlatformCluster) CheckEgress(_ context.Context, host string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentEgressEnforcer] {
		return ErrEgressDeniedFailClosed
	}
	if !c.allowedHosts[host] {
		return fmt.Errorf("egress to %q denied by default-deny policy", host)
	}
	return nil
}

// FetchCredential mediates a credential for an allowed host. Fails closed if
// the credential provider or egress enforcer is down.
func (c *PlatformCluster) FetchCredential(_ context.Context, name, targetHost string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentEgressEnforcer] {
		return "", ErrEgressDeniedFailClosed
	}
	if c.down[ComponentCredentialProvider] {
		return "", ErrCredentialFailClosed
	}
	if !c.allowedHosts[targetHost] {
		return "", fmt.Errorf("credential %q refused for disallowed host %q", name, targetHost)
	}
	return "mediated-header-injected", nil
}

// CallModel routes a model request through the Model Gateway. Fails closed if
// the model gateway is down (never falls back to direct provider egress).
func (c *PlatformCluster) CallModel(_ context.Context, model string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down[ComponentModelGateway] {
		return ErrModelGatewayFailClosed
	}
	if model == "" {
		return errors.New("model is required")
	}
	return nil
}

// RecoveryCounts returns automated reconcile and reschedule counts.
func (c *PlatformCluster) RecoveryCounts() (reconciles, reschedules int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconciles, c.reschedules
}
