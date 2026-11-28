// Package docker implements local (Docker sandbox backed) status and doctor probes. Normal output
// uses KubeClaw terminology only; Advanced mode additionally exposes underlying sandbox details.
// Every probe fails closed: a missing or erroring probe is reported Unknown, never Healthy.
package docker

import (
	"context"
	"fmt"
	"sort"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	"github.com/iMerica/kubeclaw/internal/backend/docker/tools"
)

// Health is the outcome of a single check.
type Health string

const (
	HealthHealthy   Health = StatusHealthy
	HealthDegraded  Health = StatusDegraded
	HealthUnhealthy Health = StatusUnhealthy
	HealthUnknown   Health = StatusUnknown
)

// Check is one diagnostic line. Details is only populated in Advanced mode.
type Check struct {
	ID          string
	Title       string
	Health      Health
	Message     string
	Remediation string
	Details     map[string]string
}

// Report is the full diagnosis.
type Report struct {
	Workload string
	Overall  Health
	Advanced bool
	Checks   []Check
	// detailsRedacted is set only by Diagnose; Render prints Details only when it is true.
	detailsRedacted bool
}

// RuntimeProbe is satisfied by runtime.Backend.
type RuntimeProbe interface {
	Preflight(ctx context.Context) (backend.PreflightResult, error)
	Status(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error)
}

// PolicyProbe is satisfied by network.Backend.
type PolicyProbe interface {
	VerifyEnforcement(ctx context.Context, ref backend.WorkloadRef) (backend.PolicyStatus, error)
}

// CredentialProbe reports observed credential state. credential.Backend has no read-only status
// method yet (carry-item), so the composer must inject one (e.g. last BindCredentials result).
type CredentialProbe interface {
	CredentialStatus(ctx context.Context, ref backend.WorkloadRef) (backend.CredentialStatus, error)
}

// GatewayProbe is satisfied by openclaw.Launcher.
type GatewayProbe interface {
	Status(ctx context.Context, ref backend.WorkloadRef) (openclaw.GatewayStatus, error)
}

// ToolsProbe is satisfied by tools.Manager.
type ToolsProbe interface {
	Status(ctx context.Context, ref backend.WorkloadRef) (tools.ToolsStatus, error)
}

// IdentityProbe returns underlying sandbox identifiers (sandbox names, container IDs) for
// Advanced mode only. No backend exposes these yet (carry-item); it is optional.
type IdentityProbe interface {
	SandboxIdentifiers(ctx context.Context, ref backend.WorkloadRef) (map[string]string, error)
}

// Doctor runs local probes. Nil probes are reported Unknown.
type Doctor struct {
	Runtime    RuntimeProbe
	Policy     PolicyProbe
	Credential CredentialProbe
	Gateway    GatewayProbe
	Tools      ToolsProbe
	Identity   IdentityProbe
	// Secrets are exact values to scrub from all output in addition to pattern redaction.
	Secrets []string
}

const identifiersID = "identifiers"

// Options controls output.
type Options struct {
	Advanced bool
}

// Diagnose runs every check for ref.
func (d *Doctor) Diagnose(ctx context.Context, ref backend.WorkloadRef, opts Options) Report {
	r := &redactor{secrets: d.Secrets}
	rep := Report{Workload: ref.Key(), Advanced: opts.Advanced}
	add := func(c Check) {
		if !opts.Advanced {
			c.Details = nil
		} else {
			red := make(map[string]string, len(c.Details))
			for k, v := range c.Details {
				red[r.redact(k)] = r.redact(v) // keys may carry backend-provided names
			}
			if c.Details == nil {
				red = nil
			}
			c.Details = red
		}
		rep.Checks = append(rep.Checks, c)
	}

	add(d.checkRuntime(ctx))
	add(d.checkSandbox(ctx, ref))
	add(d.checkPolicy(ctx, ref))
	add(d.checkCredential(ctx, ref))
	add(d.checkGateway(ctx, ref))
	for _, c := range d.checkTools(ctx, ref) {
		add(c)
	}
	if opts.Advanced {
		add(d.checkIdentity(ctx, ref))
	}
	rep.Overall = rollup(rep.Checks)
	rep.detailsRedacted = opts.Advanced
	return rep
}

func rollup(cs []Check) Health {
	if len(cs) == 0 {
		return HealthUnknown
	}
	out := HealthHealthy
	rank := map[Health]int{HealthHealthy: 0, HealthDegraded: 1, HealthUnknown: 2, HealthUnhealthy: 3}
	for _, c := range cs {
		if c.ID == identifiersID {
			continue // informational, Advanced-only; must not change the verdict between modes
		}
		r, ok := rank[c.Health]
		if !ok {
			return HealthUnknown
		}
		if r > rank[out] {
			out = c.Health
		}
	}
	return out
}

func unknown(id, title string, err error) Check {
	c := Check{ID: id, Title: title, Health: HealthUnknown, Message: MsgProbeMissing, Remediation: RemediationGeneric}
	if err != nil {
		c.Message = MsgProbeFailed
		c.Details = map[string]string{"error": err.Error()}
	}
	return c
}

func details(msg string, warnings []string, kv ...string) map[string]string {
	m := map[string]string{}
	if msg != "" {
		m["message"] = msg
	}
	for i, w := range warnings {
		m[fmt.Sprintf("warning.%d", i)] = w
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func (d *Doctor) checkRuntime(ctx context.Context) Check {
	const id = "runtime"
	if d.Runtime == nil {
		return unknown(id, CheckTitleRuntime, nil)
	}
	res, err := d.Runtime.Preflight(ctx)
	if err != nil {
		return unknown(id, CheckTitleRuntime, err)
	}
	failed := res.FailedRequired()
	det := map[string]string{}
	for _, c := range res.Checks {
		det["preflight."+c.Name] = fmt.Sprintf("passed=%t required=%t %s", c.Passed, c.Required, c.Message)
	}
	if !res.Ready || len(failed) > 0 || len(res.Checks) == 0 {
		return Check{ID: id, Title: CheckTitleRuntime, Health: HealthUnhealthy, Message: MsgRuntimeNotReady, Remediation: RemediationRuntime, Details: det}
	}
	return Check{ID: id, Title: CheckTitleRuntime, Health: HealthHealthy, Message: MsgRuntimeReady, Details: det}
}

func (d *Doctor) checkSandbox(ctx context.Context, ref backend.WorkloadRef) Check {
	const id = "sandbox"
	if d.Runtime == nil {
		return unknown(id, CheckTitleSandbox, nil)
	}
	st, err := d.Runtime.Status(ctx, ref)
	if err != nil {
		return unknown(id, CheckTitleSandbox, err)
	}
	det := details(st.Message, st.Warnings, "state", string(st.State), "endpoint", st.Endpoint)
	if st.Ready && st.SandboxVerified && st.State == backend.WorkloadStateRunning {
		return Check{ID: id, Title: CheckTitleSandbox, Health: HealthHealthy, Message: MsgSandboxReady, Details: det}
	}
	return Check{ID: id, Title: CheckTitleSandbox, Health: HealthUnhealthy, Message: MsgSandboxNotReady, Remediation: RemediationGeneric, Details: det}
}

func (d *Doctor) checkPolicy(ctx context.Context, ref backend.WorkloadRef) Check {
	const id = "policy"
	if d.Policy == nil {
		return unknown(id, CheckTitlePolicy, nil)
	}
	st, err := d.Policy.VerifyEnforcement(ctx, ref)
	if err != nil {
		return unknown(id, CheckTitlePolicy, err)
	}
	det := details(st.Message, st.Warnings,
		"allowedRules", fmt.Sprint(st.AllowedRuleCount), "deniedRules", fmt.Sprint(st.DeniedRuleCount),
		"converged", fmt.Sprint(st.Converged))
	if st.Enforced && st.DefaultDenyVerified && st.Converged {
		return Check{ID: id, Title: CheckTitlePolicy, Health: HealthHealthy, Message: MsgPolicyReady, Details: det}
	}
	return Check{ID: id, Title: CheckTitlePolicy, Health: HealthUnhealthy, Message: MsgPolicyNotReady, Remediation: RemediationGeneric, Details: det}
}

func (d *Doctor) checkCredential(ctx context.Context, ref backend.WorkloadRef) Check {
	const id = "credentials"
	if d.Credential == nil {
		return unknown(id, CheckTitleCredential, nil)
	}
	st, err := d.Credential.CredentialStatus(ctx, ref)
	if err != nil {
		return unknown(id, CheckTitleCredential, err)
	}
	det := details(st.Message, st.Warnings, "bound", fmt.Sprint(st.BoundCount), "gatewayBound", fmt.Sprint(st.GatewayBoundCount))
	switch {
	case !st.ValidatedSources || (!st.Mediated && !st.UnsafeEnvActive):
		return Check{ID: id, Title: CheckTitleCredential, Health: HealthUnhealthy, Message: MsgCredNotReady, Remediation: RemediationCredential, Details: det}
	case st.UnsafeEnvActive:
		// C-03: unsafe env credentials surface as Degraded, never Healthy.
		return Check{ID: id, Title: CheckTitleCredential, Health: HealthDegraded, Message: MsgCredUnsafeEnv, Remediation: RemediationCredential, Details: det}
	default:
		return Check{ID: id, Title: CheckTitleCredential, Health: HealthHealthy, Message: MsgCredReady, Details: det}
	}
}

func (d *Doctor) checkGateway(ctx context.Context, ref backend.WorkloadRef) Check {
	const id = "openclaw"
	if d.Gateway == nil {
		return unknown(id, CheckTitleOpenClaw, nil)
	}
	st, err := d.Gateway.Status(ctx, ref)
	if err != nil {
		return unknown(id, CheckTitleOpenClaw, err)
	}
	det := details(st.Message, st.Warnings, "state", string(st.State), "endpoint", st.Endpoint,
		"authMode", st.AuthMode, "configSHA256", st.ConfigSHA256)
	if st.Ready && st.Healthy && st.SandboxVerified && st.State == backend.WorkloadStateRunning {
		return Check{ID: id, Title: CheckTitleOpenClaw, Health: HealthHealthy, Message: MsgOpenClawReady, Details: det}
	}
	return Check{ID: id, Title: CheckTitleOpenClaw, Health: HealthUnhealthy, Message: MsgOpenClawNotReady, Remediation: RemediationGeneric, Details: det}
}

func (d *Doctor) checkTools(ctx context.Context, ref backend.WorkloadRef) []Check {
	if d.Tools == nil {
		return []Check{unknown("tools", CheckTitleTools, nil)}
	}
	st, err := d.Tools.Status(ctx, ref)
	if err != nil {
		return []Check{unknown("tools", CheckTitleTools, err)}
	}
	// The placeholder is non-secret but is still scrubbed; the token itself is never in ToolsStatus.
	det := details(st.Message, st.Warnings, "shell", fmt.Sprint(st.ShellEnabled), "git", fmt.Sprint(st.GitEnabled))
	// A nil error alone is not proof: the status must be for this workload and actually observed.
	if st.Ref.Key() != ref.Key() || st.ObservedGeneration <= 0 {
		c := unknown("tools", CheckTitleTools, nil)
		c.Details = det
		return []Check{c, {ID: "browser", Title: CheckTitleBrowser, Health: HealthUnknown, Message: MsgProbeMissing, Remediation: RemediationGeneric}}
	}
	out := []Check{{ID: "tools", Title: CheckTitleTools, Health: HealthHealthy, Message: MsgToolsReady, Details: det}}
	b := Check{ID: "browser", Title: CheckTitleBrowser}
	switch {
	case !st.BrowserEnabled:
		b.Health, b.Message = HealthHealthy, MsgBrowserDisabled
	case st.BrowserReady && st.BrowserSandboxVerified && st.NoSandboxForbidden && st.BrowserBrokerEndpoint != "":
		b.Health, b.Message = HealthHealthy, MsgBrowserReady
	default:
		b.Health, b.Message, b.Remediation = HealthUnhealthy, MsgBrowserNotReady, RemediationGeneric
	}
	if st.BrowserEnabled {
		b.Details = details("", nil, "brokerEndpoint", st.BrowserBrokerEndpoint,
			"brokerSandboxEndpoint", st.BrowserBrokerSandboxEndpoint, "brokerTokenEnv", st.BrowserBrokerTokenEnv,
			"brokerTokenPlaceholder", st.BrowserBrokerTokenPlaceholder)
	}
	return append(out, b)
}

func (d *Doctor) checkIdentity(ctx context.Context, ref backend.WorkloadRef) Check {
	c := Check{ID: identifiersID, Title: "Sandbox identifiers", Health: HealthHealthy}
	if d.Identity == nil {
		// Informational only; absence does not mark anything healthy that was not.
		c.Health, c.Message = HealthUnknown, MsgProbeMissing
		return c
	}
	ids, err := d.Identity.SandboxIdentifiers(ctx, ref)
	if err != nil {
		return unknown(c.ID, c.Title, err)
	}
	c.Details = map[string]string{}
	keys := make([]string, 0, len(ids))
	for k := range ids {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c.Details[k] = ids[k]
	}
	return c
}
