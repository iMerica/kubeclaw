package docker

import (
	"fmt"
	"io"
	"sort"

	"github.com/iMerica/kubeclaw/internal/tui"
)

const renderWidth = 50

// Render writes a styled, human-readable doctor report using the KubeClaw TUI palette.
// Details are printed only in Advanced mode and are already redacted by Diagnose; Render
// redacts again defensively.
func Render(w io.Writer, rep Report, secrets ...string) error {
	r := &redactor{secrets: secrets}
	if _, err := fmt.Fprintln(w, tui.RenderLogo()); err != nil {
		return err
	}
	header := "KubeClaw Doctor"
	if rep.Workload != "" {
		header += " (" + rep.Workload + ")"
	}
	fmt.Fprintln(w, tui.RenderSection(header, renderWidth))

	var passed, failed, warned int
	var hasGenericHint bool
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
		fmt.Fprintf(w, "  %s %s\n", healthBadge(c.Health), r.redact(c.Message))

		if c.Remediation != "" && c.Health != HealthHealthy {
			if c.Remediation == RemediationGeneric {
				hasGenericHint = true
			} else {
				fmt.Fprintf(w, "           %s\n", tui.Muted.Render("↳ "+c.Remediation))
			}
		}

		if !rep.Advanced || !rep.detailsRedacted {
			continue
		}
		keys := make([]string, 0, len(c.Details))
		for k := range c.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "           %s\n", tui.Muted.Render(fmt.Sprintf("%s: %s", r.redact(k), r.redact(c.Details[k]))))
		}
	}

	fmt.Fprintf(w, "\n%s\n", tui.RenderHR(renderWidth))
	fmt.Fprintf(w, "  %s %d passed  %s %d failed  %s %d warning(s)\n",
		tui.Success.Render("●"), passed,
		tui.Error.Render("●"), failed,
		tui.Warning.Render("●"), warned,
	)
	if hasGenericHint && !rep.Advanced {
		fmt.Fprintf(w, "  %s\n", tui.Muted.Render("↳ "+RemediationGeneric))
	}
	return nil
}

func healthBadge(h Health) string {
	switch h {
	case HealthHealthy:
		return tui.BadgePass
	case HealthUnhealthy:
		return tui.BadgeFail
	default:
		return tui.BadgeWarn
	}
}
