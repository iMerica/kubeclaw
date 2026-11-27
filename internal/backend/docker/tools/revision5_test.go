package tools

import (
	"context"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockeropenclaw "github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func endpointPort(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("port of %q: %v", raw, err)
	}
	return p
}

func newRev5Manager(t *testing.T, cfg Config) (*Manager, *fakeToolsRunner) {
	t.Helper()
	runner := &fakeToolsRunner{}
	cfg.BaseDir, cfg.Runner, cfg.StreamStarter = t.TempDir(), runner, &fakeBrowserStreams{runner: runner}
	m := NewManager(cfg)
	t.Cleanup(m.Close)
	return m, runner
}

// B1: the rendered openclaw.json broker endpoint port equals the port the tools Reconcile
// actually bound, including the ephemeral fallback when the preferred port is squatted.
func TestRev5B1RenderedPortEqualsStatusPort(t *testing.T) {
	squat, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = squat.Close() }()
	squatPort := squat.Addr().(*net.TCPAddr).Port

	m, _ := newRev5Manager(t, Config{BrokerPort: squatPort})
	l := dockeropenclaw.New(dockeropenclaw.Config{BaseDir: t.TempDir(), BrowserBrokerEndpointFunc: m.BrowserBrokerSandboxEndpoint})

	in1 := testToolsIntent("rp1", false, false, true)
	// Launcher before tools reconcile: fail closed, nothing rendered.
	if r, err := l.RenderConfig(in1); err == nil {
		t.Fatalf("rendered before tools reconcile: %q", r.Config.Browser.BrokerEndpoint)
	}

	seen := map[int]bool{}
	for _, in := range []*intent.OpenClawIntent{in1, testToolsIntent("rp2", false, false, true)} {
		st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
		if err != nil || !st.BrowserReady {
			t.Fatalf("reconcile %s: %+v %v", in.Name, st, err)
		}
		statusPort := endpointPort(t, st.BrowserBrokerSandboxEndpoint)
		if statusPort == squatPort {
			t.Fatalf("%s: status names the squatted port %d", in.Name, squatPort)
		}
		if endpointPort(t, st.BrowserBrokerEndpoint) != statusPort {
			t.Fatalf("%s: host and sandbox endpoint ports differ: %+v", in.Name, st)
		}
		rendered, err := l.RenderConfig(in)
		if err != nil {
			t.Fatalf("render %s: %v", in.Name, err)
		}
		got := endpointPort(t, rendered.Config.Browser.BrokerEndpoint)
		if got != statusPort {
			t.Fatalf("%s: openclaw.json broker port %d != status port %d", in.Name, got, statusPort)
		}
		if seen[got] {
			t.Fatalf("%s: two workloads rendered the same broker port %d", in.Name, got)
		}
		seen[got] = true
	}

	// Not ready (deleted) => launcher fails closed again.
	if err := m.Delete(context.Background(), backend.WorkloadRefFromIntent(in1), backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if r, err := l.RenderConfig(in1); err == nil {
		t.Fatalf("rendered after delete: %q", r.Config.Browser.BrokerEndpoint)
	}
}

// B2: re-reconcile with a different allowlist must rebuild and swap the broker.
func TestRev5B2PolicyChangeSwapsBroker(t *testing.T) {
	m, _ := newRev5Manager(t, Config{})
	in := testToolsIntent("swap", false, false, true)
	ref := backend.WorkloadRefFromIntent(in)
	current := func() *CDPBroker {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.tracked[ref.Key()].broker
	}

	in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "example.com", Port: 443, Protocol: "https"}}
	if st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil || !st.BrowserReady {
		t.Fatalf("reconcile 1: %+v %v", st, err)
	}
	b1 := current()
	if got := b1.evaluator.policy.AllowedTargetHosts; !reflect.DeepEqual(got, []string{"example.com"}) {
		t.Fatalf("initial allowlist = %v", got)
	}

	// Unchanged policy reuses the broker.
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if current() != b1 {
		t.Fatal("unchanged policy rebuilt the broker")
	}

	in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "other.org", Port: 443, Protocol: "https"}}
	if st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil || !st.BrowserReady {
		t.Fatalf("reconcile 2: %+v %v", st, err)
	}
	b2 := current()
	if b2 == b1 {
		t.Fatal("allowlist change reused the stale broker")
	}
	if got := b2.evaluator.policy.AllowedTargetHosts; !reflect.DeepEqual(got, []string{"other.org"}) {
		t.Fatalf("AllowedTargetHosts after change = %v, want [other.org]", got)
	}
	b1.sessMu.Lock()
	closed := b1.closed
	b1.sessMu.Unlock()
	if !closed {
		t.Fatal("stale broker not closed after swap")
	}

	// Every other initBroker input moves the fingerprint too.
	base := m.brokerPolicyFingerprint(in, ref, 9443)
	variants := map[string]string{
		"port": m.brokerPolicyFingerprint(in, ref, 9444),
		"ref":  m.brokerPolicyFingerprint(in, backend.WorkloadRef{Name: "x", Namespace: "default"}, 9443),
	}
	rule := *in
	rule.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "other.org", Port: 80, Protocol: "http"}}
	variants["rule"] = m.brokerPolicyFingerprint(&rule, ref, 9443)
	mh := NewManager(Config{AllowedBrokerHosts: []string{"evil:1"}})
	variants["hosts"] = mh.brokerPolicyFingerprint(in, ref, 9443)
	mo := NewManager(Config{AllowedBrokerOrigins: []string{"http://evil"}})
	variants["origins"] = mo.brokerPolicyFingerprint(in, ref, 9443)
	for name, fp := range variants {
		if fp == base || fp == "" {
			t.Fatalf("fingerprint ignores %s", name)
		}
	}
}

// Non-blocking: concurrent Reconcile for one key is serialized; one listener, one token bind.
func TestRev5ConcurrentReconcileSameKey(t *testing.T) {
	m, runner := newRev5Manager(t, Config{})
	in := testToolsIntent("conc", false, false, true)
	var wg sync.WaitGroup
	eps := make([]string, 8)
	for i := range eps {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
			if err != nil || !st.BrowserReady {
				t.Errorf("reconcile %d: %+v %v", i, st, err)
			}
			eps[i] = st.BrowserBrokerEndpoint
		}(i)
	}
	wg.Wait()
	for _, ep := range eps {
		if ep != eps[0] {
			t.Fatalf("concurrent reconciles produced different endpoints: %v", eps)
		}
	}
	runner.mu.Lock()
	binds := 0
	for _, c := range runner.calls {
		if len(c.Args) > 1 && c.Args[0] == "secret" && c.Args[1] == "set-custom" {
			binds++
		}
	}
	runner.mu.Unlock()
	if binds != 1 {
		t.Fatalf("token bound %d times under concurrency, want 1", binds)
	}
}

// Non-blocking: the tunnel binary must equal the configured absolute path, not just its base.
func TestRev5TunnelAuditExactBinary(t *testing.T) {
	inner, err := BuildBrowserTunnelArgs(testContainerID, testNonce)
	if err != nil {
		t.Fatal(err)
	}
	sbxSpec := func(bin, docker string) dockerruntime.CommandSpec {
		return dockerruntime.CommandSpec{Bin: bin, Args: append([]string{"exec", "-i", "--no-input", "kubeclaw-app", docker}, inner...)}
	}
	if err := AuditBrowserTunnelSpec(sbxSpec("/usr/local/bin/sbx", "/usr/bin/docker"), "/usr/local/bin/sbx", "/usr/bin/docker", testContainerID, testNonce); err != nil {
		t.Fatalf("exact configured binaries rejected: %v", err)
	}
	for name, c := range map[string]struct {
		spec              dockerruntime.CommandSpec
		cfgSBX, cfgDocker string
	}{
		"sbx other dir":        {sbxSpec("/tmp/evil/sbx", "docker"), "/usr/local/bin/sbx", "docker"},
		"sbx bare vs absolute": {sbxSpec("sbx", "docker"), "/usr/local/bin/sbx", "docker"},
		"inner docker differs": {sbxSpec("sbx", "/usr/local/bin/docker"), "sbx", "/usr/bin/docker"},
		"direct docker other":  {dockerruntime.CommandSpec{Bin: "/tmp/docker", Args: inner}, "sbx", "/usr/bin/docker"},
		"configured sbx bad":   {sbxSpec("/bin/sh", "docker"), "/bin/sh", "docker"},
		"configured docker bad": {
			dockerruntime.CommandSpec{Bin: "/bin/sh", Args: inner}, "sbx", "/bin/sh",
		},
	} {
		if err := AuditBrowserTunnelSpec(c.spec, c.cfgSBX, c.cfgDocker, testContainerID, testNonce); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
