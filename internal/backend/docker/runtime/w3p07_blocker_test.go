package runtime

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// B1: live sbx v0.54 policy JSON (resources array, resource_type, filesystem allow-all).
func TestB1PolicyLiveShapeV054(t *testing.T) {
	for _, f := range []string{"testdata/policy_ls_global_v054.json", "testdata/policy_ls_sandbox_v054.json"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if ok, reason := evaluateDefaultDenyOutput(raw); !ok {
			t.Fatalf("%s: Locked Down host must pass: %s", f, reason)
		}
	}

	fs := `{"id":"default-fs-read-allow-all","name":"default-fs-read-allow-all","scope":"global","resource_type":"filesystem:read","decision":"allow","resources":["**"],"status":"active"}`
	deny := `{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"active"}`
	neg := map[string]string{
		"network allow on ** array":     `{"rules":[` + fs + `,{"id":"x","name":"custom","scope":"global","resource_type":"network","decision":"allow","resources":["**"],"status":"active"},` + deny + `]}`,
		"network allow on * string":     `{"rules":[` + fs + `,{"id":"x","resource_type":"network","decision":"allow","resources":"*","status":"active"},` + deny + `]}`,
		"network allow-all name":        `{"rules":[` + deny + `,{"id":"default-net-allow-all","resource_type":"network","decision":"allow","resources":["example.com"],"status":"active"}]}`,
		"untyped allow on **":           `{"rules":[` + deny + `,{"id":"x","decision":"allow","resources":["**"]}]}`,
		"unknown status allow on **":    `{"rules":[` + deny + `,{"id":"x","resource_type":"network","decision":"allow","resources":["**"],"status":"pending"}]}`,
		"deny inactive":                 `{"rules":[` + fs + `,{"id":"default-deny-all","name":"default-deny-all","resource_type":"network","decision":"deny","resources":["**"],"status":"inactive"}]}`,
		"deny only narrow resources":    `{"rules":[` + fs + `,{"id":"default-deny-all","name":"default-deny-all","resource_type":"network","decision":"deny","resources":["example.com"],"status":"active"}]}`,
		"deny-all typed filesystem":     `{"rules":[{"id":"default-deny-all","name":"default-deny-all","resource_type":"filesystem:read","decision":"deny","resources":["**"],"status":"active"}]}`,
		"only filesystem rules":         `{"rules":[` + fs + `]}`,
		"resources unknown shape fails": `{"rules":[` + fs + `,{"id":"default-deny-all","name":"default-deny-all","resource_type":"network","decision":"deny","resources":42,"status":"active"}]}`,
	}
	for name, payload := range neg {
		t.Run(name, func(t *testing.T) {
			if ok, reason := evaluateDefaultDenyOutput([]byte(payload)); ok {
				t.Fatalf("must fail closed, got pass: %s", reason)
			}
		})
	}
}

func TestB1PreflightPassesWithLiveFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/policy_ls_global_v054.json")
	if err != nil {
		t.Fatal(err)
	}
	runner := newHealthyFakeRunner()
	runner.policyListOut = string(raw)
	b := newTestBackend(t, runner, &fakeProber{virtOK: true, virtDet: "kern.hv_support=1"})
	res, err := b.Preflight(context.Background())
	if err != nil || !res.Ready {
		t.Fatalf("Preflight on Locked Down live fixture failed: %v %+v", err, res)
	}
	if !b.RuntimeCapabilities().Network.DefaultDeny {
		t.Fatal("DefaultDeny must be true after live fixture preflight")
	}
}

// conflictRunner reproduces sbx v0.54 after Stop: inspect omits the port, publish returns 409.
type conflictRunner struct {
	*fakeRunner
	publishBody string
	publishes   []string
}

func (c *conflictRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "port" && spec.Args[1] == "publish" && c.publishBody != "" {
		c.publishes = append(c.publishes, spec.Args[len(spec.Args)-1])
		return CommandResult{Stderr: []byte(c.publishBody), ExitCode: 1}, errors.New("exit status 1")
	}
	return c.fakeRunner.Run(ctx, spec)
}

func setupStopped(t *testing.T, body string, ports []sandboxPortInfo) (*Backend, *conflictRunner, *intent.OpenClawIntent) {
	t.Helper()
	ctx := context.Background()
	cr := &conflictRunner{fakeRunner: newHealthyFakeRunner()}
	cfg := Config{BaseDir: t.TempDir(), Runner: cr, Prober: &fakeProber{virtOK: true, virtDet: "ok"}}
	b := New(cfg)
	_, desired := conformance.CanonicalPortableIntent(t, "personal", intent.TargetLocal)
	if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("initial Ensure: %v", err)
	}
	if _, err := b.Stop(ctx, backend.WorkloadRefFromIntent(desired)); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, sb := range cr.sandboxes {
		sb.Ports = ports
	}
	cr.publishBody = body
	return b, cr, desired
}

const live409 = "error: 409 Conflict: port 127.0.0.1:18789/tcp4 is already published to sandbox port 18789"

func TestB7EnsureAfterStopIdempotent(t *testing.T) {
	b, cr, desired := setupStopped(t, live409, nil)
	st, err := b.Ensure(context.Background(), desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Ensure after Stop with loopback 409 must succeed: %v", err)
	}
	if !st.Ready || st.Endpoint != "http://127.0.0.1:18789" {
		t.Fatalf("unexpected status %+v", st)
	}
	for _, p := range cr.publishes {
		if !strings.HasPrefix(p, "127.0.0.1:") {
			t.Fatalf("publish widened bind: %q", p)
		}
	}

	// Port reported again after start: no publish at all.
	b2, cr2, d2 := setupStopped(t, live409, []sandboxPortInfo{{HostIP: "127.0.0.1", HostPort: 18789, ContainerPort: 18789}})
	if _, err := b2.Ensure(context.Background(), d2, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure with existing loopback publish: %v", err)
	}
	if len(cr2.publishes) != 0 {
		t.Fatalf("expected reuse of existing publish, got %v", cr2.publishes)
	}
}

func TestB7EnsureAfterStopFailsClosed(t *testing.T) {
	cases := map[string]struct {
		body  string
		ports []sandboxPortInfo
	}{
		"409 on wildcard host ip":   {body: "409 Conflict: port 0.0.0.0:18789/tcp4 is already published to sandbox port 18789"},
		"409 on other host port":    {body: "409 Conflict: port 127.0.0.1:18790/tcp4 is already published to sandbox port 18789"},
		"409 on other sandbox port": {body: "409 Conflict: port 127.0.0.1:18789/tcp4 is already published to sandbox port 22"},
		"409 two bindings":          {body: live409 + "; port 0.0.0.0:18789/tcp4 is already published to sandbox port 18789"},
		"non-409 publish error":     {body: "error: daemon unavailable"},
		"existing wildcard publish": {
			body:  live409,
			ports: []sandboxPortInfo{{HostIP: "0.0.0.0", HostPort: 18789, ContainerPort: 18789}},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b, _, desired := setupStopped(t, tc.body, tc.ports)
			if _, err := b.Ensure(context.Background(), desired, backend.ApplyOptions{}); err == nil {
				t.Fatal("Ensure must fail closed")
			}
		})
	}
}

// B9: runtime must not advertise inner-host verification the network backend lacks.
func TestB9InnerHostVerificationFalse(t *testing.T) {
	b := newTestBackend(t, newHealthyFakeRunner(), &fakeProber{virtOK: true, virtDet: "ok"})
	if b.RuntimeCapabilities().Network.InnerHostVerification {
		t.Fatal("InnerHostVerification must be false before preflight")
	}
	if _, err := b.Preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b.RuntimeCapabilities().Network.InnerHostVerification {
		t.Fatal("InnerHostVerification must be false after preflight")
	}
}
