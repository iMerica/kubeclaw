package docker

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/docker/network"
	"github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	"github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/backend/docker/tools"
)

const realToken = "s3cr3t-broker-token-abcdef123456"

type fakeRuntime struct {
	pre    backend.PreflightResult
	preErr error
	st     backend.RuntimeStatus
	stErr  error
}

func (f fakeRuntime) Preflight(context.Context) (backend.PreflightResult, error) {
	return f.pre, f.preErr
}
func (f fakeRuntime) Status(context.Context, backend.WorkloadRef) (backend.RuntimeStatus, error) {
	return f.st, f.stErr
}

type fakePolicy struct {
	st  backend.PolicyStatus
	err error
}

func (f fakePolicy) VerifyEnforcement(context.Context, backend.WorkloadRef) (backend.PolicyStatus, error) {
	return f.st, f.err
}

type fakeCred struct {
	st  backend.CredentialStatus
	err error
}

func (f fakeCred) CredentialStatus(context.Context, backend.WorkloadRef) (backend.CredentialStatus, error) {
	return f.st, f.err
}

type fakeGW struct {
	st  openclaw.GatewayStatus
	err error
}

func (f fakeGW) Status(context.Context, backend.WorkloadRef) (openclaw.GatewayStatus, error) {
	return f.st, f.err
}

type fakeTools struct {
	st  tools.ToolsStatus
	err error
}

func (f fakeTools) Status(context.Context, backend.WorkloadRef) (tools.ToolsStatus, error) {
	return f.st, f.err
}

type fakeIDs map[string]string

func (f fakeIDs) SandboxIdentifiers(context.Context, backend.WorkloadRef) (map[string]string, error) {
	return f, nil
}

// healthy builds a fully healthy doctor whose backend messages leak upstream terms and secrets.
func healthy() *Doctor {
	return &Doctor{
		Runtime: fakeRuntime{
			pre: backend.PreflightResult{Ready: true, Checks: []backend.PreflightCheck{{Name: "sbx-daemon", Passed: true, Required: true, Message: "sbx v0.54 daemon ok"}}},
			st: backend.RuntimeStatus{State: backend.WorkloadStateRunning, Ready: true, SandboxVerified: true,
				Endpoint: "http://127.0.0.1:18789", Message: "sbx sandbox kc-default-demo container 3f2a9c1b7d running"},
		},
		Policy: fakePolicy{st: backend.PolicyStatus{Enforced: true, DefaultDenyVerified: true, Converged: true,
			Message: "sbx policy applied via proxy 127.0.0.1:3128"}},
		Credential: fakeCred{st: backend.CredentialStatus{Mediated: true, ValidatedSources: true,
			Message: "Authorization: Bearer " + realToken}},
		Gateway: fakeGW{st: openclaw.GatewayStatus{State: backend.WorkloadStateRunning, Ready: true, Healthy: true,
			SandboxVerified: true, Message: "gateway token=" + realToken}},
		Tools: fakeTools{st: tools.ToolsStatus{Ref: ref, ObservedGeneration: 1, ShellEnabled: true, BrowserEnabled: true, BrowserReady: true,
			BrowserSandboxVerified: true, NoSandboxForbidden: true, BrowserBrokerEndpoint: "http://127.0.0.1:9443",
			BrowserBrokerTokenPlaceholder: "kc-ph-abcdef0123", Message: "browser container 9e8d7c6b5a ok"}},
		Identity: fakeIDs{"sandboxName": "kc-default-demo", "containerID": "3f2a9c1b7d"},
		Secrets:  []string{realToken},
	}
}

var ref = backend.WorkloadRef{Namespace: "default", Name: "demo"}

func render(t *testing.T, rep Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, rep); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNormalModeUsesKubeClawTerminology(t *testing.T) {
	rep := healthy().Diagnose(context.Background(), ref, Options{})
	if rep.Overall != HealthHealthy {
		t.Fatalf("overall = %s, report %+v", rep.Overall, rep)
	}
	out := render(t, rep)
	for _, bad := range []string{"sbx", "Docker", "docker", "container", "3f2a9c1b7d", "kc-default-demo", "3128", "9443", "127.0.0.1", "kc-ph-", realToken} {
		if strings.Contains(out, bad) {
			t.Errorf("normal output leaks %q:\n%s", bad, out)
		}
	}
	for _, c := range rep.Checks {
		if c.Details != nil {
			t.Errorf("check %s has details in normal mode", c.ID)
		}
		if c.ID == identifiersID {
			t.Errorf("identifiers check present in normal mode")
		}
	}
}

func TestAdvancedModeExposesSandboxIdentifiers(t *testing.T) {
	rep := healthy().Diagnose(context.Background(), ref, Options{Advanced: true})
	out := render(t, rep)
	for _, want := range []string{"kc-default-demo", "3f2a9c1b7d", "sbx", "http://127.0.0.1:9443"} {
		if !strings.Contains(out, want) {
			t.Errorf("advanced output missing %q:\n%s", want, out)
		}
	}
	if rep.Overall != HealthHealthy {
		t.Fatalf("overall = %s", rep.Overall)
	}
}

func TestSecretsRedactedInBothModes(t *testing.T) {
	for _, adv := range []bool{false, true} {
		out := render(t, healthy().Diagnose(context.Background(), ref, Options{Advanced: adv}))
		for _, bad := range []string{realToken, "kc-ph-abcdef0123", "Bearer s3cr3t"} {
			if strings.Contains(out, bad) {
				t.Errorf("advanced=%t: output leaks %q:\n%s", adv, bad, out)
			}
		}
	}
}

func TestRedactNegative(t *testing.T) {
	cases := map[string]string{
		"bearer header":   "Authorization: Bearer abc.def.ghi",
		"bare bearer":     "sent bearer eyJhbGciOiJIUzI1NiJ9.x.y",
		"token kv":        "KUBECLAW_BROWSER_BROKER_TOKEN=supersecretvalue1",
		"quoted password": `password: "hunter2hunter2"`,
		"placeholder":     "kc-ph-0011223344",
		"openai key":      "key sk-proj-AAAABBBBCCCC",
		"github pat":      "ghp_ABCDEFGHIJKLMNOP",
		"query token":     "http://h/x?access_token=zzzyyyxxx&a=1",
	}
	secretParts := map[string]string{
		"bearer header": "abc.def.ghi", "bare bearer": "eyJhbGciOiJIUzI1NiJ9", "token kv": "supersecretvalue1",
		"quoted password": "hunter2hunter2", "placeholder": "0011223344", "openai key": "AAAABBBBCCCC",
		"github pat": "ABCDEFGHIJKLMNOP", "query token": "zzzyyyxxx",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			got := Redact(in)
			if strings.Contains(got, secretParts[name]) || !strings.Contains(got, RedactedValue) {
				t.Fatalf("Redact(%q) = %q", in, got)
			}
		})
	}
	if got := Redact("value "+realToken+" here", realToken); strings.Contains(got, realToken) {
		t.Fatalf("exact secret not scrubbed: %q", got)
	}
}

func TestFailClosed(t *testing.T) {
	boom := errors.New("sbx exec failed: Authorization: Bearer " + realToken)
	mutate := map[string]func(d *Doctor){
		"nil runtime":     func(d *Doctor) { d.Runtime = nil },
		"preflight error": func(d *Doctor) { r := d.Runtime.(fakeRuntime); r.preErr = boom; d.Runtime = r },
		"preflight empty": func(d *Doctor) {
			r := d.Runtime.(fakeRuntime)
			r.pre = backend.PreflightResult{Ready: true}
			d.Runtime = r
		},
		"preflight failed": func(d *Doctor) { r := d.Runtime.(fakeRuntime); r.pre.Checks[0].Passed = false; d.Runtime = r },
		"status error":     func(d *Doctor) { r := d.Runtime.(fakeRuntime); r.stErr = boom; d.Runtime = r },
		"sandbox unverified": func(d *Doctor) {
			r := d.Runtime.(fakeRuntime)
			r.st.SandboxVerified = false
			d.Runtime = r
		},
		"nil policy":         func(d *Doctor) { d.Policy = nil },
		"policy error":       func(d *Doctor) { d.Policy = fakePolicy{err: boom} },
		"default deny unver": func(d *Doctor) { d.Policy = fakePolicy{st: backend.PolicyStatus{Enforced: true, Converged: true}} },
		"nil credential":     func(d *Doctor) { d.Credential = nil },
		"credential error":   func(d *Doctor) { d.Credential = fakeCred{err: boom} },
		"credential zero":    func(d *Doctor) { d.Credential = fakeCred{} },
		"nil gateway":        func(d *Doctor) { d.Gateway = nil },
		"gateway error":      func(d *Doctor) { d.Gateway = fakeGW{err: boom} },
		"gateway zero":       func(d *Doctor) { d.Gateway = fakeGW{} },
		"gateway unhealthy": func(d *Doctor) {
			d.Gateway = fakeGW{st: openclaw.GatewayStatus{State: backend.WorkloadStateRunning, Ready: true, SandboxVerified: true}}
		},
		"nil tools":   func(d *Doctor) { d.Tools = nil },
		"tools error": func(d *Doctor) { d.Tools = fakeTools{err: boom} },
		"tools zero":  func(d *Doctor) { d.Tools = fakeTools{} },
		"tools wrong workload": func(d *Doctor) {
			d.Tools = fakeTools{st: tools.ToolsStatus{Ref: backend.WorkloadRef{Name: "other"}, ObservedGeneration: 1}}
		},
		"browser not verified": func(d *Doctor) {
			d.Tools = fakeTools{st: tools.ToolsStatus{Ref: ref, ObservedGeneration: 1, BrowserEnabled: true, BrowserReady: true, NoSandboxForbidden: true, BrowserBrokerEndpoint: "x"}}
		},
		"browser no-sandbox allowed": func(d *Doctor) {
			d.Tools = fakeTools{st: tools.ToolsStatus{Ref: ref, ObservedGeneration: 1, BrowserEnabled: true, BrowserReady: true, BrowserSandboxVerified: true, BrowserBrokerEndpoint: "x"}}
		},
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			for _, adv := range []bool{false, true} {
				d := healthy()
				m(d)
				rep := d.Diagnose(context.Background(), ref, Options{Advanced: adv})
				if rep.Overall == HealthHealthy || rep.Overall == HealthDegraded {
					t.Fatalf("advanced=%t overall=%s, want unhealthy/unknown", adv, rep.Overall)
				}
				out := render(t, rep)
				if strings.Contains(out, realToken) {
					t.Fatalf("error path leaks token:\n%s", out)
				}
				if !adv && strings.Contains(out, "sbx") {
					t.Fatalf("normal error path leaks backend term:\n%s", out)
				}
			}
		})
	}
}

func TestUnsafeEnvCredentialsDegradedNotHealthy(t *testing.T) {
	d := healthy()
	d.Credential = fakeCred{st: backend.CredentialStatus{UnsafeEnvActive: true, ValidatedSources: true}}
	rep := d.Diagnose(context.Background(), ref, Options{})
	if rep.Overall != HealthDegraded {
		t.Fatalf("overall = %s, want degraded", rep.Overall)
	}
}

func TestBrowserDisabledIsHealthy(t *testing.T) {
	d := healthy()
	d.Tools = fakeTools{st: tools.ToolsStatus{Ref: ref, ObservedGeneration: 1, ShellEnabled: true}}
	if rep := d.Diagnose(context.Background(), ref, Options{}); rep.Overall != HealthHealthy {
		t.Fatalf("overall = %s", rep.Overall)
	}
}

func TestMissingIdentityDoesNotChangeVerdict(t *testing.T) {
	d := healthy()
	d.Identity = nil
	if rep := d.Diagnose(context.Background(), ref, Options{Advanced: true}); rep.Overall != HealthHealthy {
		t.Fatalf("overall = %s", rep.Overall)
	}
}

func TestRollupUnknownHealthFailsClosed(t *testing.T) {
	if got := rollup([]Check{{ID: "x", Health: "bogus"}}); got != HealthUnknown {
		t.Fatalf("got %s", got)
	}
	if got := rollup(nil); got != HealthUnknown {
		t.Fatalf("got %s", got)
	}
}

// Compile-time proof the existing backends satisfy the probe interfaces.
var (
	_ RuntimeProbe = (*runtime.Backend)(nil)
	_ PolicyProbe  = (*network.Backend)(nil)
	_ GatewayProbe = (*openclaw.Launcher)(nil)
	_ ToolsProbe   = (*tools.Manager)(nil)
)
