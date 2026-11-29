// Package promotion compares a KubeClaw intent as authored for local dev against
// production (Kubernetes) semantics and capabilities, without requiring any
// backend-specific config translation from the user.
package promotion

import (
	"errors"
	"fmt"
	"strings"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
)

// Diff describes one semantic mapping between local and production for the same config.
type Diff struct {
	Area  string // e.g. Runtime, Persistence, Model route
	Local string
	Prod  string
	Same  bool // true when semantics are identical across backends
}

// Gap describes a blocking capability difference where production cannot enforce
// the requested intent (fail closed, exit 2).
type Gap struct {
	Field       string
	Reason      string
	Remediation string
}

// Report is the complete local-to-production comparison for a workload intent.
type Report struct {
	Workload string
	Changes  []Diff
	Gaps     []Gap
	Prep     []string
}

// Portable reports whether the intent can be enforced in production with zero
// blocking capability gaps.
func (r Report) Portable() bool {
	return len(r.Gaps) == 0
}

// Compare evaluates a normalized intent for local-to-production promotion.
// It never mutates the intent or any external state.
func Compare(in *intent.OpenClawIntent, prep []string) Report {
	if in == nil {
		return Report{}
	}
	r := Report{
		Workload: in.Name,
		Prep:     append([]string(nil), prep...),
	}

	// 1. Runtime / isolation
	if in.Isolation.Level == intent.IsolationStrict {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelRuntime,
			Local: LocalRuntimeStrict,
			Prod:  ProdRuntimeStrict,
		})
	} else {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelRuntime,
			Local: LocalRuntimeSandboxed,
			Prod:  ProdRuntimeSandboxed,
		})
	}

	// 2. Persistence
	if in.Persistence.Enabled {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelPersistence,
			Local: LocalPersistence(in.Persistence.Size),
			Prod:  ProdPersistence(in.Persistence.Size, string(in.Persistence.Retention)),
		})
	} else {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelPersistence,
			Local: PersistenceDisabled,
			Prod:  PersistenceDisabled,
			Same:  true,
		})
	}

	// 3. Model route
	if in.Model.Gateway.UnsafeAllowDirectEgress {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelModel,
			Local: ModelUnsafeDirect,
			Prod:  ModelUnsafeDirect,
			Same:  true,
		})
	} else {
		r.Changes = append(r.Changes, Diff{
			Area:  LabelModel,
			Local: LocalModelDirect,
			Prod:  ProdModelGateway(string(in.Model.Provider), in.Model.Model),
		})
	}

	// 4. Egress
	egress := EgressSummary(len(in.Network.Allow))
	r.Changes = append(r.Changes, Diff{
		Area:  LabelEgress,
		Local: egress,
		Prod:  egress,
		Same:  true,
	})

	// 5. Credentials
	var mediated, gateway, env int
	for _, c := range in.Credentials {
		switch c.Expose {
		case intent.CredentialExposeMediated:
			mediated++
		case intent.CredentialExposeGateway:
			gateway++
		case intent.CredentialExposeEnv:
			env++
			r.Gaps = append(r.Gaps, GapEnvCredential(c.Name))
		}
	}
	localCreds := LocalCreds(mediated, gateway, env)
	prodCreds := ProdCreds(mediated, gateway, env)
	r.Changes = append(r.Changes, Diff{
		Area:  LabelCredentials,
		Local: localCreds,
		Prod:  prodCreds,
		Same:  localCreds == prodCreds,
	})

	// 6. Tools
	localTools := formatTools(in.Tools)
	prodTools := ProdTools(in.Tools.Shell, in.Tools.Git, in.Tools.Browser)
	r.Changes = append(r.Changes, Diff{
		Area:  LabelTools,
		Local: localTools,
		Prod:  prodTools,
		Same:  localTools == prodTools,
	})

	// 7. Scale
	r.Changes = append(r.Changes, Diff{
		Area:  LabelScale,
		Local: LocalScaleSingle,
		Prod:  ProdScale(in.Scale.MinReady, in.Scale.MaxSessions),
	})

	// 8. Network extensions (local-only features that cannot be enforced in production)
	if ext := in.Network.Extensions; ext != nil {
		if len(ext.Deny) > 0 {
			r.Gaps = append(r.Gaps, GapExplicitDeny(len(ext.Deny)))
		}
		if len(ext.HTTPConstraints) > 0 {
			r.Gaps = append(r.Gaps, GapLocalExtensions("HTTP method/path filters"))
		}
		if len(ext.CIDRs) > 0 {
			r.Gaps = append(r.Gaps, GapLocalExtensions("IP/CIDR rules"))
		}
		if ext.AllowWebSocketOnHTTP {
			r.Gaps = append(r.Gaps, GapLocalExtensions("WebSocket over HTTP/HTTPS allow rule"))
		}
	}

	// 9. C-02 direct provider egress check
	if _, err := policy.CheckDirectProviderEgress(in); err != nil {
		var de *policy.DirectEgressError
		if errors.As(err, &de) {
			r.Gaps = append(r.Gaps, GapDirectProviderEgress(de.Message, de.Remediation))
		} else {
			r.Gaps = append(r.Gaps, GapDirectProviderEgress(err.Error(), ""))
		}
	}

	return r
}

func formatTools(t intent.ToolsIntent) string {
	var on []string
	if t.Shell {
		on = append(on, "shell")
	}
	if t.Git {
		on = append(on, "git")
	}
	if t.Browser {
		on = append(on, "browser")
	}
	if len(on) == 0 {
		return ToolsNone
	}
	return strings.Join(on, ", ")
}

// Format renders a Report as human-readable text for CLI output.
func Format(r Report) string {
	var b strings.Builder
	b.WriteString(SectionDiff)
	for _, c := range r.Changes {
		if c.Same {
			fmt.Fprintf(&b, "\n  %-12s %s %s", c.Area, c.Prod, SameSuffix)
		} else {
			fmt.Fprintf(&b, "\n  %-12s %s%s%s", c.Area, c.Local, Arrow, c.Prod)
		}
	}
	if len(r.Gaps) > 0 {
		b.WriteString("\n\n")
		b.WriteString(SectionGaps)
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "\n  - %s: %s", g.Field, g.Reason)
			if g.Remediation != "" {
				fmt.Fprintf(&b, "\n    fix: %s", g.Remediation)
			}
		}
	}
	if len(r.Prep) > 0 {
		b.WriteString("\n\n")
		b.WriteString(SectionPrep)
		for _, p := range r.Prep {
			fmt.Fprintf(&b, "\n  - %s", p)
		}
	}
	return b.String()
}
