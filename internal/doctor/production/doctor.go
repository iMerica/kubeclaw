// Package production diagnoses a deployed KubeClaw workload. Each probe is optional; a missing
// or failing probe yields an unknown check (fail closed), never a healthy one.
package production

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/doctor/logtext"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/tui"
)

// Health is a check or report verdict.
type Health string

const (
	HealthHealthy   Health = StatusHealthy
	HealthDegraded  Health = StatusDegraded
	HealthUnhealthy Health = StatusUnhealthy
	HealthUnknown   Health = StatusUnknown
)

// Check is one diagnostic result.
type Check struct {
	ID, Title   string
	Health      Health
	Message     string
	Remediation string
	Details     map[string]string // advanced only
}

// Report is a full diagnosis.
type Report struct {
	Workload string
	Overall  Health
	Advanced bool
	Checks   []Check
}

// Probes are the read-only views of the production backend the doctor uses.
type Probes struct {
	// Prep returns the pending cluster preparation changes; ErrCapabilityUnsupported means
	// preparation cannot be verified on this cluster.
	Prep       func(ctx context.Context) ([]string, error)
	Runtime    func(ctx context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error)
	Policy     func(ctx context.Context, in *intent.OpenClawIntent) error
	Credential func(ctx context.Context, in *intent.OpenClawIntent) error
	Model      func(ctx context.Context, ref backend.WorkloadRef) (backend.GatewayStatus, error)
	// OpenClaw checks the OpenClaw Gateway health endpoint.
	OpenClaw func(ctx context.Context) error
	// Placement returns implementation IDs (advanced only).
	Placement func(ctx context.Context) (map[string]string, error)
}

// Doctor diagnoses one workload.
type Doctor struct{ Probes }

// Diagnose runs every check. Checks after a missing workload report what is known.
func (d *Doctor) Diagnose(ctx context.Context, in *intent.OpenClawIntent, advanced bool) Report {
	ref := backend.WorkloadRefFromIntent(in)
	rep := Report{Workload: in.Namespace + "/" + in.Name, Advanced: advanced}
	add := func(c Check) {
		if !advanced {
			c.Details = nil
		}
		rep.Checks = append(rep.Checks, c)
	}
	add(d.checkPrep(ctx))
	wl, rs := d.checkWorkload(ctx, ref)
	add(wl)
	deployed := wl.Health != HealthUnknown && rs.State != backend.WorkloadStateNotFound && rs.State != ""
	if deployed {
		add(sandbox(rs))
		add(d.checkPolicy(ctx, in))
	}
	add(d.checkCredential(ctx, in))
	if deployed {
		add(d.checkModel(ctx, in, ref))
		add(d.checkOpenClaw(ctx, rs))
	}
	if advanced {
		add(d.checkPlacement(ctx))
	}
	rep.Overall = Rollup(rep.Checks)
	return rep
}

// Rollup: any unhealthy -> unhealthy; any unknown -> unknown; any degraded -> degraded.
func Rollup(cs []Check) Health {
	if len(cs) == 0 {
		return HealthUnknown
	}
	rank := map[Health]int{HealthHealthy: 0, HealthDegraded: 1, HealthUnknown: 2, HealthUnhealthy: 3}
	worst := HealthHealthy
	for _, c := range cs {
		if c.ID == "placement" {
			continue
		}
		if rank[c.Health] > rank[worst] {
			worst = c.Health
		}
	}
	return worst
}

func unknown(id, title string, err error, fix string) Check {
	msg := MsgProbeMissing
	var d map[string]string
	if err != nil {
		msg, d = MsgProbeFailed, map[string]string{"error": err.Error()}
	}
	return Check{ID: id, Title: title, Health: HealthUnknown, Message: msg, Remediation: fix, Details: d}
}

func (d *Doctor) checkPrep(ctx context.Context) Check {
	if d.Prep == nil {
		return unknown("cluster", TitleCluster, nil, FixGeneric)
	}
	ch, err := d.Prep(ctx)
	switch {
	case errors.Is(err, backend.ErrCapabilityUnsupported) || errors.Is(err, intent.ErrCapability):
		return Check{ID: "cluster", Title: TitleCluster, Health: HealthUnknown, Message: MsgClusterUnknown, Remediation: FixClusterUnk, Details: map[string]string{"error": err.Error()}}
	case err != nil:
		return unknown("cluster", TitleCluster, err, FixGeneric)
	case len(ch) > 0:
		det := map[string]string{}
		for i, c := range ch {
			det[fmt.Sprintf("change%d", i+1)] = c
		}
		return Check{ID: "cluster", Title: TitleCluster, Health: HealthUnhealthy, Message: MsgClusterPending, Remediation: FixCluster, Details: det}
	}
	return Check{ID: "cluster", Title: TitleCluster, Health: HealthHealthy, Message: MsgClusterReady}
}

func (d *Doctor) checkWorkload(ctx context.Context, ref backend.WorkloadRef) (Check, backend.RuntimeStatus) {
	if d.Runtime == nil {
		return unknown("workload", TitleWorkload, nil, FixGeneric), backend.RuntimeStatus{}
	}
	st, err := d.Runtime(ctx, ref)
	if errors.Is(err, backend.ErrNotFound) || (err == nil && st.State == backend.WorkloadStateNotFound) {
		st.State = backend.WorkloadStateNotFound
		return Check{ID: "workload", Title: TitleWorkload, Health: HealthUnhealthy, Message: MsgWorkloadMissing, Remediation: FixDeploy}, st
	}
	if err != nil {
		return unknown("workload", TitleWorkload, err, FixGeneric), backend.RuntimeStatus{}
	}
	det := map[string]string{"state": string(st.State)}
	if st.Message != "" {
		det["message"] = st.Message
	}
	if !st.Ready {
		return Check{ID: "workload", Title: TitleWorkload, Health: HealthUnhealthy, Message: MsgWorkloadDown, Remediation: FixRedeploy, Details: det}, st
	}
	return Check{ID: "workload", Title: TitleWorkload, Health: HealthHealthy, Message: MsgWorkloadReady, Details: det}, st
}

func sandbox(st backend.RuntimeStatus) Check {
	if st.SandboxVerified {
		return Check{ID: "sandbox", Title: TitleSandbox, Health: HealthHealthy, Message: MsgSandboxReady}
	}
	return Check{ID: "sandbox", Title: TitleSandbox, Health: HealthUnhealthy, Message: MsgSandboxNot, Remediation: FixRedeploy}
}

func (d *Doctor) checkPolicy(ctx context.Context, in *intent.OpenClawIntent) Check {
	if d.Policy == nil {
		return unknown("policy", TitlePolicy, nil, FixPolicy)
	}
	if err := d.Policy(ctx, in); err != nil {
		if errors.Is(err, backend.ErrPolicyViolation) || errors.Is(err, backend.ErrNotFound) {
			return Check{ID: "policy", Title: TitlePolicy, Health: HealthUnhealthy, Message: MsgPolicyNot, Remediation: FixPolicy, Details: map[string]string{"error": err.Error()}}
		}
		return unknown("policy", TitlePolicy, err, FixPolicy)
	}
	return Check{ID: "policy", Title: TitlePolicy, Health: HealthHealthy, Message: MsgPolicyReady}
}

func (d *Doctor) checkCredential(ctx context.Context, in *intent.OpenClawIntent) Check {
	if len(in.Credentials) == 0 {
		return Check{ID: "credentials", Title: TitleCredential, Health: HealthHealthy, Message: MsgCredNone}
	}
	if d.Credential == nil {
		return unknown("credentials", TitleCredential, nil, FixGeneric)
	}
	if err := d.Credential(ctx, in); err != nil {
		return Check{ID: "credentials", Title: TitleCredential, Health: HealthUnhealthy, Message: MsgCredNot, Remediation: FixCredential, Details: map[string]string{"error": err.Error()}}
	}
	return Check{ID: "credentials", Title: TitleCredential, Health: HealthHealthy, Message: MsgCredReady}
}

func (d *Doctor) checkModel(ctx context.Context, in *intent.OpenClawIntent, ref backend.WorkloadRef) Check {
	if in.Model.Gateway.UnsafeAllowDirectEgress {
		return Check{ID: "model", Title: TitleModel, Health: HealthDegraded, Message: MsgModelDirect}
	}
	if d.Model == nil {
		return unknown("model", TitleModel, nil, FixGeneric)
	}
	st, err := d.Model(ctx, ref)
	if err != nil {
		return unknown("model", TitleModel, err, FixModel)
	}
	det := map[string]string{"provider": string(st.Provider)}
	if st.Message != "" {
		det["message"] = st.Message
	}
	if st.Ready && st.StrictAuthVerified {
		return Check{ID: "model", Title: TitleModel, Health: HealthHealthy, Message: MsgModelReady, Details: det}
	}
	return Check{ID: "model", Title: TitleModel, Health: HealthUnhealthy, Message: MsgModelNot, Remediation: FixModel, Details: det}
}

func (d *Doctor) checkOpenClaw(ctx context.Context, rs backend.RuntimeStatus) Check {
	if !rs.Ready {
		return Check{ID: "openclaw", Title: TitleOpenClaw, Health: HealthUnhealthy, Message: MsgOpenClawNot, Remediation: FixOpenClaw}
	}
	if d.OpenClaw == nil {
		return unknown("openclaw", TitleOpenClaw, nil, FixGeneric)
	}
	if err := d.OpenClaw(ctx); err != nil {
		return Check{ID: "openclaw", Title: TitleOpenClaw, Health: HealthUnhealthy, Message: MsgOpenClawNot, Remediation: FixOpenClaw, Details: map[string]string{"error": err.Error()}}
	}
	return Check{ID: "openclaw", Title: TitleOpenClaw, Health: HealthHealthy, Message: MsgOpenClawReady}
}

func (d *Doctor) checkPlacement(ctx context.Context) Check {
	if d.Placement == nil {
		return unknown("placement", TitlePlacement, nil, "")
	}
	ids, err := d.Placement(ctx)
	if err != nil && len(ids) == 0 {
		return unknown("placement", TitlePlacement, err, "")
	}
	return Check{ID: "placement", Title: TitlePlacement, Health: HealthHealthy, Message: MsgPlacement, Details: ids}
}

// Render writes a styled, human-readable report using the KubeClaw TUI palette;
// details appear only in advanced mode.
func Render(w io.Writer, rep Report) {
	const renderWidth = 50
	fmt.Fprintln(w, tui.RenderLogo())
	header := "KubeClaw Doctor"
	if rep.Workload != "" {
		header += " (" + rep.Workload + ")"
	}
	fmt.Fprintln(w, tui.RenderSection(header, renderWidth))

	var passed, failed, warned int
	for _, c := range rep.Checks {
		switch c.Health {
		case HealthHealthy:
			passed++
		case HealthUnhealthy:
			failed++
		default:
			warned++
		}
		fmt.Fprintln(w, tui.RenderSection(c.Title, renderWidth))
		fmt.Fprintf(w, "  %s %s\n", prodBadge(c.Health), c.Message)
		if c.Remediation != "" && c.Health != HealthHealthy {
			fmt.Fprintf(w, "           %s\n", tui.Muted.Render("↳ "+c.Remediation))
		}
		if !rep.Advanced {
			continue
		}
		keys := make([]string, 0, len(c.Details))
		for k := range c.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "           %s\n", tui.Muted.Render(fmt.Sprintf("%s: %s", logtext.Redact(k), logtext.Redact(c.Details[k]))))
		}
	}
	fmt.Fprintf(w, "\n%s\n", tui.RenderHR(renderWidth))
	fmt.Fprintf(w, "  %s %d passed  %s %d failed  %s %d warning(s)\n",
		tui.Success.Render("●"), passed,
		tui.Error.Render("●"), failed,
		tui.Warning.Render("●"), warned,
	)
}

func prodBadge(h Health) string {
	switch h {
	case HealthHealthy:
		return tui.BadgePass
	case HealthUnhealthy:
		return tui.BadgeFail
	default:
		return tui.BadgeWarn
	}
}
