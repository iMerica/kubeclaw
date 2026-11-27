package telemetry

import (
	"context"
	"fmt"
	"slices"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Compile-time check that Telemetry satisfies backend.TelemetryBackend.
var _ backend.TelemetryBackend = (*Telemetry)(nil)

// Options configures the production Kubernetes OpenTelemetry backend.
type Options struct {
	// Applier persists workload telemetry ConfigMaps (defaults to MemoryApplier).
	Applier Applier
	// AllowPlaintextNonClusterHTTP permits http:// to non-cluster endpoints when explicitly
	// requested. Defaults to false (external endpoints must use https://).
	AllowPlaintextNonClusterHTTP bool
	// ClusterServiceNamespaces overrides DefaultClusterServiceNamespaces for "<svc>.<ns>" endpoints.
	ClusterServiceNamespaces []string
	// HeaderSecretRefs binds optional Secret-backed OTLP export headers (never literal tokens).
	HeaderSecretRefs []HeaderSecretRef
	// ExtraSecretCanaries lists literal values that must never appear in telemetry output.
	ExtraSecretCanaries []string
}

// Telemetry implements backend.TelemetryBackend for Kubernetes using OpenTelemetry
// OTLP (4317 gRPC / 4318 HTTP) and gen_ai.* semantic conventions without requiring
// ClickStack, HyperDX, or any bundled storage UI (ADR-014, W4-P09).
type Telemetry struct {
	applier          Applier
	valOpts          ValidationOptions
	headerSecretRefs []HeaderSecretRef
}

// New constructs a validated production Telemetry backend.
func New(opts Options) (*Telemetry, error) {
	if err := ValidateHeaderSecretRefs(opts.HeaderSecretRefs, opts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}
	for _, ns := range opts.ClusterServiceNamespaces {
		if !rfc1123LabelRegex.MatchString(ns) {
			return nil, policyErr("ClusterServiceNamespaces entries must be RFC 1123 namespace names", "use lowercase namespace names")
		}
	}
	applier := opts.Applier
	if applier == nil {
		applier = NewMemoryApplier()
	}
	return &Telemetry{
		applier: applier,
		valOpts: ValidationOptions{
			AllowPlaintextNonClusterHTTP: opts.AllowPlaintextNonClusterHTTP,
			ClusterServiceNamespaces:     slices.Clone(opts.ClusterServiceNamespaces),
			ExtraSecretCanaries:          slices.Clone(opts.ExtraSecretCanaries),
		},
		headerSecretRefs: slices.Clone(opts.HeaderSecretRefs),
	}, nil
}

// ConfigureTelemetry validates OTLP export settings, renders secret-free workload
// telemetry configuration with stable openclaw.* and gen_ai.* attributes, and
// applies it idempotently via the configured Applier. Disabling telemetry removes
// the workload wiring.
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
	if ref.Target != intent.TargetKubernetes {
		return backend.TelemetryStatus{}, backend.NewError(
			ref.Target,
			backend.ComponentTelemetry,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes telemetry backend cannot serve runtime target %q", ref.Target),
			"use the telemetry backend registered for this runtime target",
			backend.ErrCapabilityUnsupported,
		)
	}
	if desired.Namespace == "" {
		return backend.TelemetryStatus{}, policyErr("desired intent namespace must not be empty", "set the OpenClaw namespace")
	}

	workloadCfg, err := BuildWorkloadTelemetryConfig(desired, cfg, t.headerSecretRefs, opts, t.valOpts)
	if err != nil {
		return backend.TelemetryStatus{}, err
	}

	var warnings []string
	if cfg.Enabled {
		parsed, _, err := ValidateConfig(cfg, t.valOpts)
		if err != nil {
			return backend.TelemetryStatus{}, err
		}
		if parsed.Plaintext && !parsed.ClusterLocal {
			warnings = append(warnings, fmt.Sprintf("Plaintext HTTP OTLP export to non-cluster host %q is explicitly allowed.", parsed.Host))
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

	if opts.DryRun {
		return status, nil
	}
	if !cfg.Enabled {
		if err := t.applier.Delete(ctx, ref); err != nil {
			return backend.TelemetryStatus{}, err
		}
		return status, nil
	}
	if err := t.applier.Apply(ctx, ref, workloadCfg, status); err != nil {
		return backend.TelemetryStatus{}, err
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
