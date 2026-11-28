package browser

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Backend manages the production Kubernetes Separate Brokered Browser Sandbox lifecycle
// (ADR-012 / C-08 / NT-10 / NT-11), enforcing fail-closed gVisor preflight, preferring the
// Agent Substrate Actor topology, and never falling back to runc or silent --no-sandbox.
type Backend struct {
	cfg              Config
	client           BrowserClient
	preflightChecker *bootstrap.PreflightChecker
	runtimeProbe     BrowserRuntimeProbe
	now              func() time.Time
}

// New validates configuration fail-closed and constructs a production browser Backend.
func New(cfg Config) (*Backend, error) {
	normCfg, err := normalizeAndValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	nowFn := normCfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var checker *bootstrap.PreflightChecker
	if normCfg.ClusterProbe != nil {
		checker = bootstrap.NewPreflightChecker(normCfg.ClusterProbe)
	} else {
		checker = bootstrap.NewPreflightChecker(nil)
	}

	return &Backend{
		cfg:              normCfg,
		client:           normCfg.Client,
		preflightChecker: checker,
		runtimeProbe:     normCfg.RuntimeProbe,
		now:              nowFn,
	}, nil
}

// Capabilities evaluates live cluster gVisor availability fail-closed and emits an explicit
// CapabilityReport. If gVisor is unavailable, browser support is disabled fail-closed
// (never falling back to runc or silent --no-sandbox).
//
// C-08 live proof of Chromium 159 without --no-sandbox + /dev/shm: 512Mi + co-located :9443
// CDP Broker inside an ateworker-gvisor ActorTemplate is explicitly reported as deferred to
// W4-P10 (no fabricated live proof results).
func (b *Backend) Capabilities(ctx context.Context) (CapabilityReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return CapabilityReport{}, ctx.Err()
	}

	report := CapabilityReport{
		Supported:              false,
		PreferredTopology:      TopologyRuntimeClassPod,
		ActiveTopology:         b.cfg.Topology,
		SandboxVerified:        false,
		SeparateSandbox:        true,
		WithoutNoSandbox:       true,
		FallbackRuncAllowed:    false,
		SilentNoSandboxAllowed: false,
		BrokerPort:             BrokerPort,
		RawCDPExposed:          false,
		AtenetEgressRouting:    b.cfg.Topology == TopologySubstrateActor || b.cfg.AtenetEgressRoutingAsserted,
		LiveC08ProofStatus:     LiveC08ProofStatusDeferred,
		LiveC08ProofNote:       "C-08 live proof of Chromium 159 without --no-sandbox + /dev/shm: 512Mi + co-located :9443 CDP Broker inside an ateworker-gvisor ActorTemplate is deferred to W4-P10",
		CheckedAt:              b.now().UTC(),
	}

	switch b.cfg.Topology {
	case TopologySubstrateActor:
		pfRes, pfErr := b.preflightChecker.Preflight(ctx)
		report.Checks = pfRes.Checks
		if pfErr != nil || !pfRes.Ready {
			report.Supported = false
			report.SandboxVerified = false
			report.Reason = "gVisor Agent Substrate sandbox unavailable; browser capability disabled fail-closed (never falling back to runc or --no-sandbox)"
			report.Remediation = "provision Agent Substrate v1.0.1 with gVisor SandboxConfig (gvisor-default), certificates.k8s.io/v1beta1, proxy_arp=1, and CNI NetworkPolicy enforcement, or set spec.tools.browser=false"
			if pfErr != nil {
				return report, backend.NewError(
					intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("%s: %v", report.Reason, pfErr),
					report.Remediation,
					pfErr,
				)
			}
			return report, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				report.Reason,
				report.Remediation,
				nil,
			)
		}
		report.Supported = true
		report.SandboxVerified = true
		report.AtenetEgressRouting = true
		report.Reason = "gVisor Agent Substrate sandbox verified; Separate Brokered Browser Sandbox ready (C-08 live ActorTemplate proof deferred to W4-P10)"
		return report, nil

	case TopologyRuntimeClassPod:
		if !b.cfg.AtenetEgressRoutingAsserted {
			report.Reason = "alternative RuntimeClass:gvisor Pod topology requires atenet-egress routing assertion (fail-closed)"
			report.Remediation = "use preferred TopologySubstrateActor or assert atenet-egress routing"
			return report, backend.NewError(
				intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeCapabilityUnsupported,
				report.Reason, report.Remediation, nil,
			)
		}
		if b.runtimeProbe == nil {
			report.Checks = []backend.PreflightCheck{{
				Name:        "gvisor-runtimeclass",
				Passed:      false,
				Required:    true,
				Message:     "BrowserRuntimeProbe is not configured for RuntimeClass:gvisor verification",
				Remediation: "configure BrowserRuntimeProbe or use preferred TopologySubstrateActor",
			}}
			report.Reason = "gVisor RuntimeClass unavailable; browser disabled fail-closed (never runc)"
			report.Remediation = "configure node.k8s.io/v1 RuntimeClass 'gvisor' (handler: runsc) and verify atenet-egress routing"
			return report, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				report.Reason, report.Remediation, nil,
			)
		}
		st, err := b.runtimeProbe.CheckGVisorRuntimeClass(ctx)
		if err != nil {
			report.Reason = fmt.Sprintf("failed to verify RuntimeClass:gvisor: %v", err)
			report.Remediation = "ensure Kubernetes API connectivity and RuntimeClass 'gvisor'"
			return report, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				report.Reason, report.Remediation, err,
			)
		}
		rcPassed := st.RuntimeClassPresent && st.RuntimeClassName == GVisorRuntimeClassName && st.RuntimeClassHandler == GVisorRuntimeHandler
		egressPassed := st.AtenetEgressRoutingActive
		report.Checks = []backend.PreflightCheck{
			{
				Name:        "gvisor-runtimeclass",
				Passed:      rcPassed,
				Required:    true,
				Message:     fmt.Sprintf("RuntimeClass %q present=%v handler=%q", st.RuntimeClassName, st.RuntimeClassPresent, st.RuntimeClassHandler),
				Remediation: "install runsc (gVisor 20261102.0) and apply node.k8s.io/v1 RuntimeClass 'gvisor' (handler: runsc)",
			},
			{
				Name:        "atenet-egress-routing",
				Passed:      egressPassed,
				Required:    true,
				Message:     fmt.Sprintf("atenet-egress routing active=%v", st.AtenetEgressRoutingActive),
				Remediation: "assert active atenet-egress routing for browser Pods or switch to preferred TopologySubstrateActor",
			},
		}
		if !rcPassed || !egressPassed {
			report.Reason = "RuntimeClass:gvisor or atenet-egress routing unavailable; browser disabled fail-closed (never runc, never --no-sandbox)"
			report.Remediation = "provision RuntimeClass:gvisor + atenet-egress routing or set spec.tools.browser=false"
			return report, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				report.Reason, report.Remediation, nil,
			)
		}
		report.Supported = true
		report.SandboxVerified = true
		report.AtenetEgressRouting = true
		report.Reason = "RuntimeClass:gvisor and atenet-egress routing verified (C-08 live ActorTemplate proof deferred to W4-P10)"
		return report, nil

	default:
		report.Reason = fmt.Sprintf("unsupported browser topology %q", b.cfg.Topology)
		return report, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			report.Reason, "use TopologySubstrateActor (preferred)", nil,
		)
	}
}

// Ensure reconciles the production Separate Brokered Browser Sandbox for desired.
//   - When desired.Tools.Browser is false: launches NOTHING and cleans up any previously active
//     browser sandbox for this workload idempotently.
//   - When desired.Tools.Browser is true: verifies gVisor sandbox availability fail-closed,
//     compiles and statically audits (NT-10) the spec, and applies it via BrowserClient.
func (b *Backend) Ensure(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (BrowserStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return BrowserStatus{}, ctx.Err()
	}
	if desired == nil {
		return BrowserStatus{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"desired OpenClaw intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return BrowserStatus{}, err
	}

	// tools.browser=false launches NOTHING (and tears down any stale browser sandbox if present).
	if !desired.Tools.Browser {
		if !opts.DryRun && b.client != nil {
			if _, err := b.client.GetBrowserStatus(ctx, ref); err == nil {
				if delErr := b.client.DeleteBrowser(ctx, ref); delErr != nil {
					return BrowserStatus{}, delErr
				}
			} else if !errors.Is(err, backend.ErrNotFound) {
				return BrowserStatus{}, err
			}
		}
		return BrowserStatus{
			Ref:                ref,
			Enabled:            false,
			Ready:              true,
			Topology:           b.cfg.Topology,
			ObservedGeneration: desired.Generation,
			LiveC08ProofStatus: LiveC08ProofStatusDeferred,
			Message:            "browser disabled (tools.browser=false); zero browser resources launched",
		}, nil
	}

	// Fail closed if gVisor sandbox is unavailable (never runc, never silent --no-sandbox).
	capReport, err := b.Capabilities(ctx)
	if err != nil || !capReport.Supported || !capReport.SandboxVerified {
		if err == nil {
			err = backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				"gVisor sandbox unavailable; refusing to deploy browser (no runc fallback)",
				"enable gVisor sandbox prerequisites or set spec.tools.browser=false",
				nil,
			)
		}
		return BrowserStatus{
			Ref:                ref,
			Enabled:            true,
			Ready:              false,
			Topology:           b.cfg.Topology,
			SandboxVerified:    false,
			ObservedGeneration: desired.Generation,
			LiveC08ProofStatus: LiveC08ProofStatusDeferred,
			Message:            capReport.Reason,
		}, err
	}

	compiled, err := Compile(desired, b.cfg, opts)
	if err != nil {
		return BrowserStatus{}, err
	}

	if opts.DryRun {
		return BrowserStatus{
			Ref:                ref,
			Enabled:            true,
			Ready:              true,
			Topology:           compiled.Topology,
			SandboxVerified:    true,
			BrokerEndpoint:     compiled.Session.BrokerEndpoint,
			SessionID:          compiled.Session.SessionID,
			ObservedGeneration: desired.Generation,
			LiveC08ProofStatus: LiveC08ProofStatusDeferred,
			Message:            fmt.Sprintf("dry-run validated browser sandbox (%s, broker %s)", compiled.Topology, compiled.Session.BrokerEndpoint),
			Warnings:           []string{compiled.LiveC08ProofNote},
		}, nil
	}

	if b.client == nil {
		return BrowserStatus{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"browser client is not configured",
			"provide a BrowserClient in Config",
			nil,
		)
	}
	return b.client.ApplyBrowser(ctx, compiled)
}

// Delete removes the workload's browser sandbox idempotently.
func (b *Backend) Delete(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	if b.client == nil {
		return nil
	}
	err := b.client.DeleteBrowser(ctx, ref)
	if errors.Is(err, backend.ErrNotFound) {
		return nil
	}
	return err
}

// Status inspects current browser sandbox state for ref.
func (b *Backend) Status(ctx context.Context, ref backend.WorkloadRef) (BrowserStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return BrowserStatus{}, ctx.Err()
	}
	if err := ref.Validate(); err != nil {
		return BrowserStatus{}, err
	}
	if b.client == nil {
		return BrowserStatus{Ref: ref, Enabled: false, Ready: false}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"browser client is not configured",
			"provide a BrowserClient in Config",
			nil,
		)
	}
	return b.client.GetBrowserStatus(ctx, ref)
}

// BrowserCDPURL returns the browser.cdpUrl that substrate / the W4-P10 composer renders into
// openclaw.json (internal/openclaw RenderOptions.BrowserCDPURL) for ref:
// http://<broker svc>.<ns>.svc.cluster.local:9443/s/<capability>/. The value is a secret: never log
// it, and re-read it after every Ensure because the capability rotates when the broker Pod is
// recreated. Fails closed when the browser is not running or the capability is unknown.
func (b *Backend) BrowserCDPURL(ctx context.Context, ref backend.WorkloadRef) (string, error) {
	if err := ref.Validate(); err != nil {
		return "", err
	}
	if b.client == nil {
		return "", backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			"browser client is not configured", "provide a BrowserClient in Config", nil,
		)
	}
	return b.client.BrowserCDPURL(ctx, ref)
}
