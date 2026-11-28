package docker

import (
	"fmt"
	"io"
	"sort"
)

// Render writes a human-readable report. Details are printed only in Advanced mode and are
// already redacted by Diagnose; Render redacts again defensively.
func Render(w io.Writer, rep Report, secrets ...string) error {
	r := &redactor{secrets: secrets}
	if _, err := fmt.Fprintf(w, "%s: %s\n", rep.Workload, rep.Overall); err != nil {
		return err
	}
	for _, c := range rep.Checks {
		fmt.Fprintf(w, "[%s] %s: %s\n", c.Health, c.Title, r.redact(c.Message))
		if c.Remediation != "" {
			fmt.Fprintf(w, "    %s\n", c.Remediation)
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
			fmt.Fprintf(w, "    %s: %s\n", r.redact(k), r.redact(c.Details[k]))
		}
	}
	return nil
}
