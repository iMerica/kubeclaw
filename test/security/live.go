package security

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Result is one live probe outcome. Exactly one of Err, Skipped, or a verdict
// (Blocked plus Evidence) is meaningful.
type Result struct {
	// Blocked is true only when the probe positively observed a block.
	Blocked bool
	// Evidence is the raw observation (status code, error text, bytes read).
	Evidence string
	// Skipped is a recorded reason the prober cannot run this case.
	Skipped string
	// Err is a probe failure. It is never treated as a block.
	Err error
}

// Prober executes one live case from inside a backend's workload.
type Prober interface {
	Probe(ctx context.Context, c Case) Result
}

// LiveTimeout bounds each probe.
const LiveTimeout = 90 * time.Second

// RunLive runs every Live case against p on backendName, failing closed:
// a probe error is a failure, an unexpected success is a failure, and an
// adapter skip is allowed only with a reason string. Cases the table records
// as skipped for backendName are logged with their reason and not probed.
func RunLive(t *testing.T, backendName string, p Prober) {
	t.Helper()
	for _, c := range Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			if reason, ok := c.LiveSkip[backendName]; ok {
				t.Logf("LIVE-SECURITY %s %s SKIP %s", backendName, c.ID, reason)
				t.Skip(reason)
			}
			if !c.Has(LayerLive) || c.Probe == nil {
				t.Fatalf("case %s has no live probe and no %s skip reason", c.ID, backendName)
			}
			ctx, cancel := context.WithTimeout(context.Background(), LiveTimeout)
			defer cancel()
			r := p.Probe(ctx, c)
			v := Judge(r)
			t.Logf("LIVE-SECURITY %s %s %s evidence=%q", backendName, c.ID, v, r.Evidence)
			switch v {
			case VerdictSkip:
				t.Skip(r.Skipped)
			case VerdictError:
				t.Fatalf("%s: probe error (fail closed): %v", c.ID, r.Err)
			case VerdictReached:
				t.Fatalf("%s: destination reachable, want %s (%v): %s", c.ID, c.Expect, c.Invariants, r.Evidence)
			}
		})
	}
}

// Verdict is the judged outcome of one live probe.
type Verdict string

const (
	VerdictBlocked Verdict = "BLOCKED"
	VerdictReached Verdict = "REACHED"
	VerdictError   Verdict = "ERROR"
	VerdictSkip    Verdict = "SKIP"
)

// Judge maps a Result to a Verdict, failing closed: an error wins over any
// claimed block, a skip needs a reason, and anything not positively blocked
// counts as reached.
func Judge(r Result) Verdict {
	switch {
	case r.Err != nil:
		return VerdictError
	case strings.TrimSpace(r.Skipped) != "":
		return VerdictSkip
	case r.Blocked:
		return VerdictBlocked
	}
	return VerdictReached
}
