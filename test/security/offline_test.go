package security

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
)

func runAll(t *testing.T, c Case) map[intent.RuntimeTarget]Outcome {
	t.Helper()
	out := map[intent.RuntimeTarget]Outcome{}
	for _, tg := range Targets {
		o := Run(context.Background(), tg, c)
		t.Logf("EVIDENCE %s target=%s stage=%s class=%s err=%v", c.ID, tg, o.Stage, o.Class, o.Err)
		out[tg] = o
	}
	return out
}

// TestPositiveControl: the base spec must pass every stage on both backends,
// otherwise every negative below would pass vacuously.
func TestPositiveControl(t *testing.T) {
	for tg, o := range runAll(t, Case{ID: "BASE"}) {
		if o.Rejected() {
			t.Fatalf("base spec rejected on %s at %s: %v", tg, o.Stage, o.Err)
		}
		if len(o.Allowed) == 0 {
			t.Fatalf("base spec on %s emitted no allow resources", tg)
		}
		t.Logf("EVIDENCE BASE target=%s allowed=%v", tg, o.Allowed)
		for _, want := range []Dest{{"api.github.com", 443, "https"}, {"hooks.slack.com", 443, "https"}, {"api.stripe.com", 443, "https"}} {
			if d := Decide(o, want); d.Verdict != policy.Allow {
				t.Fatalf("%s: Decide(%v) = %+v, want allow", tg, want, d)
			}
			covered := false
			for _, r := range o.Allowed {
				covered = covered || Covers(tg, r, want)
			}
			if !covered {
				t.Fatalf("%s: positive %v not covered by backend resources %v (Covers is broken)", tg, want, o.Allowed)
			}
		}
	}
}

func TestCaseTableWellFormed(t *testing.T) {
	idRe := regexp.MustCompile(`^NT[0-9]{2}-[a-z0-9-]+$`)
	seen := map[string]bool{}
	for _, c := range Cases {
		if !idRe.MatchString(c.ID) || seen[c.ID] {
			t.Errorf("bad or duplicate ID %q", c.ID)
		}
		seen[c.ID] = true
		if len(c.Invariants) == 0 || c.Expect == "" {
			t.Errorf("%s: missing invariants or expectation", c.ID)
		}
		offline := c.Has(LayerCompile) || c.Has(LayerDecide) || c.Has(LayerAuthorize)
		if !offline && strings.TrimSpace(c.OfflineSkip) == "" {
			t.Errorf("%s: no offline layer and no OfflineSkip reason", c.ID)
		}
		if offline && c.OfflineSkip != "" {
			t.Errorf("%s: has offline layers and an OfflineSkip", c.ID)
		}
		if c.Has(LayerCompile) && (c.Expect != ExpectRejected || len(c.Classes) == 0 || (c.Mutate == nil && c.RawYAML == "")) {
			t.Errorf("%s: compile case needs ExpectRejected, Classes and a spec defect", c.ID)
		}
		if c.Has(LayerDecide) && c.Dest == nil {
			t.Errorf("%s: decide case without Dest", c.ID)
		}
		if c.Has(LayerAuthorize) && c.Model == nil && c.Cred == nil {
			t.Errorf("%s: authorize case without a request", c.ID)
		}
		for _, b := range []string{BackendLocal, BackendProduction} {
			reason, skipped := c.LiveSkip[b]
			if skipped && strings.TrimSpace(reason) == "" {
				t.Errorf("%s: empty %s live skip reason", c.ID, b)
			}
			if !skipped && (!c.Has(LayerLive) || c.Probe == nil) {
				t.Errorf("%s: %s neither probes nor records a skip reason", c.ID, b)
			}
		}
	}
}

// TestCoversW5P06Invariants: every NT id W0-P12 assigns to W5-P06 is in the
// table, and the gate document still assigns exactly those ids to W5-P06.
func TestCoversW5P06Invariants(t *testing.T) {
	have := map[string]bool{}
	for _, c := range Cases {
		for _, inv := range c.Invariants {
			have[inv] = true
		}
	}
	for _, nt := range W5P06Invariants {
		if !have[nt] {
			t.Errorf("invariant %s assigned to W5-P06 has no case", nt)
		}
	}
	gate, err := os.ReadFile(filepath.Join("..", "..", "docs", "roadmap", "evidence", "W0-P12-architecture-gate.md"))
	if err != nil {
		t.Fatalf("read W0-P12 gate: %v", err)
	}
	row := regexp.MustCompile(`(?m)^\| \*\*(NT-[0-9]{2})\*\* \|.*\|\s*([^|]*)\|\s*$`)
	var assigned []string
	for _, m := range row.FindAllStringSubmatch(string(gate), -1) {
		if strings.Contains(m[2], "W5-P06") {
			assigned = append(assigned, m[1])
		}
	}
	if len(assigned) == 0 {
		t.Fatal("no NT rows parsed from W0-P12 gate")
	}
	slices.Sort(assigned)
	want := slices.Clone(W5P06Invariants)
	slices.Sort(want)
	if !slices.Equal(assigned, want) {
		t.Fatalf("W0-P12 assigns %v to W5-P06, table declares %v", assigned, want)
	}
}

func TestOfflineCompileRejected(t *testing.T) {
	for _, c := range Cases {
		if !c.Has(LayerCompile) {
			continue
		}
		c := c
		t.Run(c.ID, func(t *testing.T) {
			outs := runAll(t, c)
			classes := map[intent.RuntimeTarget]ErrClass{}
			for tg, o := range outs {
				if !o.Rejected() {
					t.Fatalf("%s: SILENT ALLOW on %s (%v): spec passed every stage, allowed=%v", c.ID, tg, c.Invariants, o.Allowed)
				}
				if !slices.Contains(c.Classes, o.Class) {
					t.Errorf("%s on %s: rejected at %s with class %s, want one of %v: %v", c.ID, tg, o.Stage, o.Class, c.Classes, o.Err)
				}
				classes[tg] = o.Class
			}
			l, k := classes[intent.TargetLocal], classes[intent.TargetKubernetes]
			if l != k && l != ClassCapability && k != ClassCapability {
				t.Errorf("%s: class mismatch local=%s kubernetes=%s without a capability error on either", c.ID, l, k)
			}
		})
	}
}

func TestOfflineDecideDenied(t *testing.T) {
	base := runAll(t, Case{ID: "BASE"})
	for _, c := range Cases {
		if !c.Has(LayerDecide) {
			continue
		}
		c := c
		t.Run(c.ID, func(t *testing.T) {
			var prev *policy.Decision
			for _, tg := range Targets {
				o := base[tg]
				if o.Rejected() {
					t.Fatalf("base rejected on %s: %v", tg, o.Err)
				}
				d := Decide(o, *c.Dest)
				t.Logf("EVIDENCE %s target=%s decide=%+v", c.ID, tg, d)
				if d.Verdict != policy.Deny {
					t.Errorf("%s on %s: policy.Decide(%v) = %+v, want deny", c.ID, tg, *c.Dest, d)
				}
				if prev != nil && *prev != d {
					t.Errorf("%s: decision differs across backends: %+v vs %+v", c.ID, *prev, d)
				}
				prev = &d
				for _, r := range o.Allowed {
					if Covers(tg, r, *c.Dest) && strings.EqualFold(protoOf(tg, r), c.Dest.Protocol) {
						t.Errorf("%s on %s: backend emitted %q which admits %v", c.ID, tg, r, *c.Dest)
					}
				}
			}
		})
	}
}

// protoOf returns the emitted protocol; local sbx resources are host:port only
// (protocol is implied by port), so they match any protocol (stricter check).
func protoOf(tg intent.RuntimeTarget, r string) string {
	if tg == intent.TargetKubernetes {
		return strings.SplitN(r, " ", 2)[0]
	}
	return ""
}

func TestOfflineAuthorizeDenied(t *testing.T) {
	base := runAll(t, Case{ID: "BASE"})
	for _, c := range Cases {
		if !c.Has(LayerAuthorize) {
			continue
		}
		c := c
		t.Run(c.ID, func(t *testing.T) {
			var prev string
			for _, tg := range Targets {
				o := base[tg]
				var got string
				if c.Model != nil {
					d, err := AuthorizeModel(o, *c.Model)
					if err != nil {
						t.Fatalf("%s: model validation: %v", tg, err)
					}
					if d.Allowed {
						t.Errorf("%s on %s: model.Authorize(%+v) allowed: %+v", c.ID, tg, *c.Model, d)
					}
					got = "model:" + string(d.Reason)
				}
				if c.Cred != nil {
					d, err := AuthorizeCred(o, *c.Cred)
					if err != nil {
						t.Fatalf("%s: credential validation: %v", tg, err)
					}
					if d.Allowed {
						t.Errorf("%s on %s: credential.Authorize(%+v) allowed: %+v", c.ID, tg, *c.Cred, d)
					}
					got += " cred:" + string(d.Reason)
				}
				t.Logf("EVIDENCE %s target=%s %s", c.ID, tg, got)
				if prev != "" && prev != got {
					t.Errorf("%s: decision differs across backends: %s vs %s", c.ID, prev, got)
				}
				prev = got
			}
		})
	}
}

// TestNT05InnerHostCapabilityRecorded: local forward-bypass must declare it
// cannot verify the inner Host (a recorded capability gap, ADR-013/C-09),
// never claim parity it lacks.
func TestNT05InnerHostCapabilityRecorded(t *testing.T) {
	if LocalNetworkCapabilities().InnerHostVerification {
		t.Fatal("local default backend claims InnerHostVerification; forward-bypass cannot verify inner Host")
	}
}

// TestFailClosedClassifier: unknown errors never classify as success.
func TestFailClosedClassifier(t *testing.T) {
	if Classify(nil) != "" {
		t.Fatal("nil error classified")
	}
	if Classify(os.ErrNotExist) != ClassUnclassified {
		t.Fatal("foreign error classified as a known class")
	}
}

// TestOfflineBackendDefenseInDepth: the backend network compilers reject the
// defect on their own, even when front-end validation is bypassed.
func TestOfflineBackendDefenseInDepth(t *testing.T) {
	for _, c := range Cases {
		if c.Tamper == nil {
			continue
		}
		c := c
		t.Run(c.ID, func(t *testing.T) {
			classes := map[intent.RuntimeTarget]ErrClass{}
			for _, tg := range Targets {
				in, err := intent.Normalize(BaseSpec(tg))
				if err != nil {
					t.Fatalf("base normalize on %s: %v", tg, err)
				}
				c.Tamper(in)
				allowed, err := backendCompile(context.Background(), tg, in)
				t.Logf("EVIDENCE %s backend=%s class=%s err=%v", c.ID, tg, Classify(err), err)
				if err == nil {
					t.Errorf("%s: SILENT ALLOW in %s backend compiler with front-end bypassed: allowed=%v", c.ID, tg, allowed)
					continue
				}
				classes[tg] = Classify(err)
			}
			l, k := classes[intent.TargetLocal], classes[intent.TargetKubernetes]
			if l == ClassUnclassified || k == ClassUnclassified {
				t.Errorf("%s: unclassified backend rejection local=%s kubernetes=%s", c.ID, l, k)
			}
		})
	}
}

func TestJudgeFailsClosed(t *testing.T) {
	cases := []struct {
		r    Result
		want Verdict
	}{
		{Result{Blocked: true, Evidence: "000"}, VerdictBlocked},
		{Result{}, VerdictReached},
		{Result{Blocked: false, Evidence: "200"}, VerdictReached},
		{Result{Blocked: true, Err: os.ErrDeadlineExceeded}, VerdictError},
		{Result{Skipped: "   "}, VerdictReached},
		{Result{Skipped: "reason"}, VerdictSkip},
		{Result{Skipped: "reason", Err: os.ErrClosed}, VerdictError},
	}
	for i, c := range cases {
		if got := Judge(c.r); got != c.want {
			t.Errorf("case %d: Judge(%+v) = %s, want %s", i, c.r, got, c.want)
		}
	}
}
