package telemetry

import (
	"context"
	"fmt"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Compile-time check that Telemetry satisfies backend.TelemetryBackend.
var _ backend.TelemetryBackend = (*Telemetry)(nil)

// Options configures the production Kubernetes OpenTelemetry backend.
type Options struct {
	// Applier persists workload telemetry ConfigMaps (defaults to MemoryApplier).
	Applier Applier
	// AllowPlaintextNonClusterHTTP permits http:// to non-cluster endpoints when explicitly requested.
	// Defaults to false (fail-closed: external endpoints must use https://).
	AllowPlaintextNonClusterHTTP bool
	// HeaderSecretRefs binds optional Secret-backed OTLP export headers (never literal tokens).
	HeaderSecretRefs []HeaderSecretRef
	// ExtraSecretCanaries lists synthetic test secret canaries that must never leak.
	ExtraSecretCanaries []string
	// Sink receives normalized audit/security telemetry signals emitted on configuration changes.
	Sink Sink
}

// Telemetry implements backend.TelemetryBackend for Kubernetes using OpenTelemetry
// OTLP (4317 gRPC / 4318 HTTP) and gen_ai.* semantic conventions without requiring
// ClickStack, HyperDX, or any bundled storage UI (ADR-014, W4-P09).
type Telemetry struct {
	applier                      Applier
	allowPlaintextNonClusterHTTP bool
	headerSecretRefs             []HeaderSecretRef
	extraSecretCanaries          []string
	sink                         Sink
}

// New constructs a validated production Telemetry backend.
func New(opts Options) (*Telemetry, error) {
	if err := ValidateHeaderSecretRefs(opts.HeaderSecretRefs, opts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}
	applier := opts.Applier
	if applier == nil {
		applier = NewMemoryApplier()
	}
	sink := opts.Sink
	if sink == nil {
		sink = NoopSink{}
	}
	return &Telemetry{
		applier:                      applier,
		allowPlaintextNonClusterHTTP: opts.AllowPlaintextNonClusterHTTP,
		headerSecretRefs:             opts.HeaderSecretRefs,
		extraSecretCanaries:          opts.ExtraSecretCanaries,
		sink:                         sink,
	}, nil
}

// ConfigureTelemetry validates OTLP export settings, renders secret-free workload
// telemetry configuration with stable openclaw.* and gen_ai.* attributes, and
// applies it idempotently via the configured Applier.
func (t *Telemetry) ConfigureTelemetry(
	ctx context.Context,
	desired *intent.OpenClawIntent,
	cfg backend.TelemetryConfig,
	opts backend.ApplyOptions,
) (backend.TelemetryStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.TelemetryStatus{}, wrapTransient("configure telemetry", err)
	}
	if desired == nil {
		return backend.TelemetryStatus{}, policyErr("desired intent must not be nil", "provide a normalized OpenClawIntent")
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.TelemetryStatus{}, err
	}

	valOpts := ValidationOptions{
		AllowPlaintextNonClusterHTTP: t.allowPlaintextNonClusterHTTP,
		ExtraSecretCanaries:          t.extraSecretCanaries,
	}

	workloadCfg, err := BuildWorkloadTelemetryConfig(desired, cfg, t.headerSecretRefs, opts, valOpts)
	if err != nil {
		return backend.TelemetryStatus{}, err
	}

	var warnings []string
	if cfg.Enabled {
		parsed, _, err := ValidateConfig(cfg, valOpts)
		if err != nil {
			return backend.TelemetryStatus{}, err
		}
		if parsed.Plaintext && !parsed.ClusterLocal {
			warnings = append(warnings, fmt.Sprintf("Plaintext HTTP OTLP endpoint %q targeting non-cluster host %q is explicitly allowed.", parsed.Raw, parsed.Host))
		}
	}

	msg := "OpenTelemetry OTLP export configured."
	if !cfg.Enabled {
		msg = "OpenTelemetry OTLP export disabled."
	}

	status := backend.TelemetryStatus{
		Ref:            ref,
		Configured:     cfg.Enabled,
		Endpoint:       workloadCfg.Endpoint,
		Protocol:       workloadCfg.Protocol,
		TracesEnabled:  cfg.Enabled && cfg.TracesEnabled,
		MetricsEnabled: cfg.Enabled && cfg.MetricsEnabled,
		LogsEnabled:    cfg.Enabled && cfg.LogsEnabled,
		Message:        msg,
		Warnings:       warnings,
	}

	if err := ValidateNoSecretLeaks(status.Message+" "+status.Endpoint, t.extraSecretCanaries...); err != nil {
		return backend.TelemetryStatus{}, err
	}

	if !opts.DryRun {
		if !cfg.Enabled {
			if err := t.applier.Delete(ctx, ref); err != nil {
				return backend.TelemetryStatus{}, err
			}
		} else if err := t.applier.Apply(ctx, ref, workloadCfg, status); err != nil {
			return backend.TelemetryStatus{}, err
		}
		emitter := NewEmitter(ref, t.sink, t.extraSecretCanaries...)
		state := backend.WorkloadStateProvisioning
		if s := strings.TrimSpace(workloadCfg.ResourceAttrs[AttrRuntimeState]); s != "" {
			state = backend.WorkloadState(s)
		}
		_ = emitter.EmitRuntimeState(ctx, state, msg)
	}

	return status, nil
}

// DeleteTelemetry removes workload-scoped telemetry wiring idempotently.
func (t *Telemetry) DeleteTelemetry(ctx context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("delete telemetry", err)
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	return t.applier.Delete(ctx, ref)
}

// Status inspects the persisted telemetry configuration for ref.
func (t *Telemetry) Status(ctx context.Context, ref backend.WorkloadRef) (backend.TelemetryStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.TelemetryStatus{}, wrapTransient("get telemetry status", err)
	}
	if err := ref.Validate(); err != nil {
		return backend.TelemetryStatus{}, err
	}
	stored, err := t.applier.Get(ctx, ref)
	if err != nil {
		return backend.TelemetryStatus{Ref: ref}, err
	}
	return cloneTelemetryStatus(stored.Status), nil
}
