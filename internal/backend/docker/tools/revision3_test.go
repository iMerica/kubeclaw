package tools

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// Item 1: the broker only talks to the pipe of the container it launched; anything else
// (for example the user's own Chrome) is refused before relay or provisioning.
func TestRev3Item1ForeignUpstreamRefused(t *testing.T) {
	if _, err := NewCDPBroker(BrokerUpstream{}, BrokerPolicy{BearerToken: rev2Token}); err == nil {
		t.Fatal("broker without a container-bound upstream must fail closed")
	}
	if _, err := NewCDPBroker(BrokerUpstream{Dial: func(context.Context) (net.Conn, error) { return nil, errors.New("x") }}, BrokerPolicy{BearerToken: rev2Token}); err == nil {
		t.Fatal("broker without VerifyIdentity must fail closed")
	}

	for name, product := range map[string]string{
		"desktop_chrome": "Chrome/131.0.6778.85",
		"empty_product":  "",
		"lookalike":      "headlesschrome/159",
	} {
		t.Run(name, func(t *testing.T) {
			up := newRev2Upstream(t)
			up.product = product
			b, err := NewCDPBroker(BrokerUpstream{
				Dial:           func(context.Context) (net.Conn, error) { return up.Dial() },
				VerifyIdentity: ExpectBrowserIdentity(),
			}, BrokerPolicy{BearerToken: rev2Token, AllowedHosts: []string{"127.0.0.1:9443"}, ProvisionBrowserContext: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := b.VerifyUpstream(context.Background()); !errors.Is(err, ErrBrokerUpstreamIdentity) {
				t.Fatalf("VerifyUpstream = %v, want ErrBrokerUpstreamIdentity", err)
			}
			ln := newPipeListener("127.0.0.1:9443")
			srv := &http.Server{Handler: b}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = ln.Close(); _ = srv.Close() })

			resp, _, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/abc", newWSKey(), "Upgrade: websocket\r\n"))
			_ = conn.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("WS via foreign upstream: %d, want 502", resp.StatusCode)
			}
			_, frames := up.snapshot()
			if len(frames) != 0 || b.evaluator.SessionContextID() != "" {
				t.Fatalf("relay or provisioning reached a foreign upstream: frames=%v ctx=%q", frames, b.evaluator.SessionContextID())
			}
		})
	}

	// Manager: the tunnel is `docker exec -i <full container id> socat STDIO UNIX-CONNECT:<nonce socket>`.
	runner := &fakeToolsRunner{}
	streams := &fakeBrowserStreams{runner: runner}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: streams})
	defer m.Close()
	in := testToolsIntent("tun", false, false, true)
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	m.mu.Lock()
	nonce := m.tracked[backend.WorkloadRefFromIntent(in).Key()].nonce
	m.mu.Unlock()
	want := []string{"exec", "-i", "--no-input", "kubeclaw-default-tun", "docker", "exec", "-i", testContainerID, "socat", "STDIO", "UNIX-CONNECT:/tmp/kubeclaw-" + nonce + ".sock"}
	if len(streams.specs) == 0 || streams.specs[0].Bin != "sbx" || !slices.Equal(streams.specs[0].Args, want) {
		t.Fatalf("unexpected tunnel spec %+v", streams.specs)
	}

	// Manager: a foreign browser behind the tunnel fails closed, nothing reported ready, container removed.
	runner2 := &fakeToolsRunner{}
	m2 := NewManager(Config{BaseDir: t.TempDir(), Runner: runner2, StreamStarter: &fakeBrowserStreams{runner: runner2, foreignProduct: "Chrome/131.0.6778.85"}})
	defer m2.Close()
	st, err := m2.Reconcile(context.Background(), testToolsIntent("foreign", false, false, true), backend.ApplyOptions{})
	if !errors.Is(err, backend.ErrPolicyViolation) || st.BrowserReady || st.BrowserSandboxVerified {
		t.Fatalf("foreign upstream: status=%+v err=%v", st, err)
	}
	if runner2.browserRunning {
		t.Fatal("browser container left running after identity failure")
	}

	// Tunnel audit rejects every variant other than the pinned form.
	sock := "UNIX-CONNECT:" + BrowserCDPSocketPath(testNonce)
	base := func(args ...string) dockerruntime.CommandSpec {
		return dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "-i", "--no-input", "kubeclaw-default-tun", "docker"}, args...)}
	}
	if err := AuditBrowserTunnelSpec(base("exec", "-i", testContainerID, "socat", "STDIO", sock), "sbx", "docker", testContainerID, testNonce); err != nil {
		t.Fatalf("pinned tunnel rejected: %v", err)
	}
	for name, spec := range map[string]dockerruntime.CommandSpec{
		"container name not id": base("exec", "-i", "kubeclaw-default-tun-browser", "socat", "STDIO", sock),
		"tcp devtools port":     base("exec", "-i", testContainerID, "socat", "STDIO", "TCP4:127.0.0.1:9222"),
		"host-wide address":     base("exec", "-i", testContainerID, "socat", "STDIO", "TCP4:0.0.0.0:9222"),
		"other socket":          base("exec", "-i", testContainerID, "socat", "STDIO", "UNIX-CONNECT:/tmp/other.sock"),
		"wrong nonce":           base("exec", "-i", testContainerID, "socat", "STDIO", "UNIX-CONNECT:"+BrowserCDPSocketPath(strings.Repeat("f", 32))),
		"extra arg":             base("exec", "-i", "-u", "0", testContainerID, "socat", "STDIO", sock),
		"shell":                 base("exec", "-i", testContainerID, "sh", "-c", "socat"),
		"bare tcp dial bin":     {Bin: "nc", Args: []string{"127.0.0.1", "9222"}},
	} {
		if err := AuditBrowserTunnelSpec(spec, "sbx", "docker", testContainerID, testNonce); err == nil {
			t.Fatalf("tunnel variant %q accepted", name)
		}
	}
}

// Item 2: the token reaches the sandbox only through `sbx secret set-custom --value-stdin`; argv,
// env and status carry only the placeholder.
func TestRev3Item2TokenDeliveredViaCredentialProxy(t *testing.T) {
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	in := testToolsIntent("tok", false, false, true)
	st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	token := m.tracked[backend.WorkloadRefFromIntent(in).Key()].broker.evaluator.policy.BearerToken
	m.mu.Unlock()
	if !strings.HasPrefix(token, "kc-cdp-") {
		t.Fatalf("unexpected token %q", token)
	}
	var bind *toolCall
	for i, c := range runner.calls {
		if strings.Contains(strings.Join(c.Args, " "), token) {
			t.Fatalf("token leaked into argv: %v", c.Args)
		}
		if len(c.Args) > 1 && c.Args[0] == "secret" && c.Args[1] == "set-custom" {
			bind = &runner.calls[i]
		}
	}
	if bind == nil {
		t.Fatal("broker token was never delivered")
	}
	joined := strings.Join(bind.Args, " ")
	for _, want := range []string{"--sandbox kubeclaw-default-tok", "--host " + BrokerHostAlias, "--env " + BrokerTokenEnv, "--value-stdin"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("set-custom args %q missing %q", joined, want)
		}
	}
	if !slices.Contains(runner.stdins, token) {
		t.Fatal("token was not delivered on stdin")
	}
	if st.BrowserBrokerTokenPlaceholder != "kc-ph-BrokerTok3n" || st.BrowserBrokerTokenEnv != BrokerTokenEnv ||
		st.BrowserBrokerSandboxEndpoint != "http://host.docker.internal:9443" {
		t.Fatalf("unexpected delivery status %+v", st)
	}
	if strings.Contains(strings.ToLower(st.Message+st.BrowserBrokerTokenPlaceholder), "kc-cdp-") {
		t.Fatalf("status leaked token: %+v", st)
	}
	if err := m.Delete(context.Background(), backend.WorkloadRefFromIntent(in), backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	last := runner.calls[len(runner.calls)-1]
	sawRm := false
	for _, c := range runner.calls {
		if strings.Join(c.Args, " ") == "secret rm -f --no-input --sandbox kubeclaw-default-tok --placeholder kc-ph-BrokerTok3n" {
			sawRm = true
		}
	}
	if !sawRm {
		t.Fatalf("Delete did not unbind the broker token (last call %v)", last.Args)
	}
}

// Item 3: dry-run and failed launches never report ready or verified.
func TestRev3Item3StatusHonesty(t *testing.T) {
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	st, err := m.Reconcile(context.Background(), testToolsIntent("dry", false, false, true), backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.BrowserReady || st.BrowserSandboxVerified || len(runner.calls) != 0 {
		t.Fatalf("dry-run claimed readiness or ran commands: %+v calls=%v", st, runner.calls)
	}
	failing := &fakeToolsRunner{failDockerRun: true}
	m2 := NewManager(Config{BaseDir: t.TempDir(), Runner: failing, StreamStarter: &fakeBrowserStreams{runner: failing}})
	defer m2.Close()
	if st, err := m2.Reconcile(context.Background(), testToolsIntent("fail", false, false, true), backend.ApplyOptions{}); err == nil || st.BrowserReady || st.BrowserSandboxVerified {
		t.Fatalf("failed launch reported %+v err=%v", st, err)
	}
	wrongImg := &fakeToolsRunner{runImage: "chromedp/headless-shell:latest"}
	m3 := NewManager(Config{BaseDir: t.TempDir(), Runner: wrongImg, StreamStarter: &fakeBrowserStreams{runner: wrongImg}})
	defer m3.Close()
	if st, err := m3.Reconcile(context.Background(), testToolsIntent("img", false, false, true), backend.ApplyOptions{}); err == nil || st.BrowserReady {
		t.Fatalf("image mismatch reported %+v err=%v", st, err)
	}
}

// Items 4, 5, 7, 9: static audit additions.
func TestRev3StaticAuditAdditions(t *testing.T) {
	valid := validBrowserArgs()
	if err := AuditBrowserCommandSpec(dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "--no-input", "kubeclaw-app", "docker"}, valid...)}); err != nil {
		t.Fatalf("valid sbx spec rejected: %v", err)
	}
	swap := func(oldV, newV string) []string { return replaceIn(valid, oldV, newV) }
	drop := func(v string) []string {
		var out []string
		for _, a := range valid {
			if a != v {
				out = append(out, a)
			}
		}
		return out
	}
	sec := "seccomp=/opt/kubeclaw/seccomp-chromium.json"
	cases := map[string][]string{
		// Item 4
		"seccomp relative":       swap(sec, "seccomp=seccomp-chromium.json"),
		"seccomp dot relative":   swap(sec, "seccomp=./opt/seccomp-chromium.json"),
		"seccomp unclean":        swap(sec, "seccomp=/opt/kubeclaw//seccomp-chromium.json"),
		"seccomp in .openclaw":   swap(sec, "seccomp=/home/node/.openclaw/seccomp-chromium.json"),
		"seccomp in workspace":   swap(sec, "seccomp=/workspace/seccomp-chromium.json"),
		"seccomp in tmp":         swap(sec, "seccomp=/tmp/seccomp-chromium.json"),
		"seccomp outside VM dir": swap(sec, "seccomp=/etc/seccomp-chromium.json"),
		"seccomp colon relative": swap(sec, "seccomp:seccomp-chromium.json"),
		// Item 5
		"uid without gid": swap("1000:1000", "1000"),
		"gid zero":        swap("1000:1000", "1000:0"),
		"uid name":        swap("1000:1000", "node:node"),
		// Item 7
		"missing pids-limit":  drop("--pids-limit=512"),
		"missing memory":      drop("--memory=1g"),
		"missing memory-swap": drop("--memory-swap=1g"),
		"unlimited pids":      swap("--pids-limit=512", "--pids-limit=-1"),
		"bigger memory":       swap("--memory=1g", "--memory=64g"),
		"swap unlimited":      swap("--memory-swap=1g", "--memory-swap=-1"),
		// Item 9
		"default bridge":        swap("--network=kubeclaw-default-app-bnet", "--network=bridge"),
		"host network":          swap("--network=kubeclaw-default-app-bnet", "--network=host"),
		"gateway netns":         swap("--network=kubeclaw-default-app-bnet", "--network=container:kubeclaw-default-app"),
		"missing network":       drop("--network=kubeclaw-default-app-bnet"),
		"missing proxy":         browserArgsWithChromium(map[string]string{"--proxy-server=" + DefaultBrowserProxyServer: ""}),
		"proxy userinfo":        browserArgsWithChromium(map[string]string{"--proxy-server=" + DefaultBrowserProxyServer: "--proxy-server=http://u:p@proxy:3128"}),
		"proxy socks":           browserArgsWithChromium(map[string]string{"--proxy-server=" + DefaultBrowserProxyServer: "--proxy-server=socks5://proxy:1080"}),
		"loopback bypass kept":  browserArgsWithChromium(map[string]string{"--proxy-bypass-list=" + BrowserProxyBypassList: "--proxy-bypass-list=127.0.0.1"}),
		"missing webrtc policy": browserArgsWithChromium(map[string]string{"--force-webrtc-ip-handling-policy=" + BrowserWebRTCPolicy: ""}),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			spec := dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "--no-input", "kubeclaw-app", "docker"}, args...)}
			if err := AuditBrowserCommandSpec(spec); err == nil {
				t.Fatalf("expected rejection: %s", name)
			}
		})
	}

	// Item 4 at runtime: in-VM profile must match and be non-writable; relative override rejected.
	for name, r := range map[string]*fakeToolsRunner{
		"hash mismatch": {seccompSHA: strings.Repeat("0", 64)},
		"writable":      {seccompWritable: true},
	} {
		m := NewManager(Config{BaseDir: t.TempDir(), Runner: r, StreamStarter: &fakeBrowserStreams{runner: r}})
		if _, err := m.Reconcile(context.Background(), testToolsIntent("sec", false, false, true), backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("%s: got %v, want ErrPolicyViolation", name, err)
		}
		for _, c := range r.calls {
			if slices.Contains(c.Args, "run") {
				t.Fatalf("%s: browser launched despite bad seccomp profile", name)
			}
		}
		m.Close()
	}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: &fakeToolsRunner{}, SeccompContainerPath: "seccomp-chromium.json"})
	if _, err := m.Reconcile(context.Background(), testToolsIntent("rel", false, false, true), backend.ApplyOptions{DryRun: true}); err == nil {
		t.Fatal("relative SeccompContainerPath accepted")
	}
}

// Item 6: oversized or invalid numeric hosts are rejected.
func TestRev3Item6NumericHosts(t *testing.T) {
	// Resolver answers with a public IP, so only host syntax checks can reject these.
	ev := newTestEvaluator(t, func(p *BrokerPolicy) {
		p.Resolver = staticResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	})
	for _, u := range []string{
		"http://99999999999999999999999/",
		"http://1.2.3.99999999999/",
		"http://4294967296/",
		"http://1.2.3.256/",
		"http://example.0x7f/",
		"http://foo.123/",
		"http://0x/",
		"http://a..b/",
		"http://" + strings.Repeat("a", 64) + ".com/",
		"http://exa!mple.com/",
	} {
		if err := ev.EvaluateURL(context.Background(), u); !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("%q should be rejected, got %v", u, err)
		}
	}
	ok := newTestEvaluator(t)
	for _, u := range []string{"https://93.184.216.34/", "https://example.com/"} {
		if err := ok.EvaluateURL(context.Background(), u); err != nil {
			t.Fatalf("%q unexpectedly rejected: %v", u, err)
		}
	}
}

// Item 8: flat sessions work for owned targets only.
func TestRev3Item8FlatSessions(t *testing.T) {
	ctx := context.Background()
	ev := newTestEvaluator(t, func(p *BrokerPolicy) { p.AllowedTargetIDs = []string{"owned-page-1"} })
	if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"owned-page-1","flatten":true}}`)); err != nil {
		t.Fatalf("owned flat attach rejected: %v", err)
	}
	for _, raw := range []string{
		`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"owned-page-1"}}`,
		`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"owned-page-1","flatten":false}}`,
		`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"owned-page-1","flatten":"true"}}`,
		`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"foreign","flatten":true}}`,
		`{"id":1,"method":"Target.attachToTarget","params":{"targetId":"owned-page-1","flatten":true,"windowOpen":true}}`,
		`{"id":1,"method":"Target.detachFromTarget","params":{"sessionId":"foreign"}}`,
		`{"id":1,"method":"Target.detachFromTarget","params":{"targetId":"owned-page-1"}}`,
		`{"id":1,"method":"Page.enable","sessionId":"SESS-OWNED-1"}`,
	} {
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected rejection: %s", raw)
		}
	}

	// Live: create -> attach(flatten) -> command on the returned sessionId; foreign session rejected.
	up := newRev2Upstream(t)
	broker, ln := newRev2Broker(t, up, func(p *BrokerPolicy) { p.ProvisionBrowserContext = true })
	resp, rd, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/abc", newWSKey(), "Upgrade: websocket\r\n"))
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	send := func(raw string) string {
		_ = writeWSFrame(conn, nil, 0x1, true, []byte(raw))
		f, err := readWSFrame(rd, MaxCDPMessageBytes)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return string(f.payload)
	}
	send(`{"id":1,"method":"Target.createTarget","params":{"url":"https://example.com"}}`)
	if out := send(`{"id":2,"method":"Target.attachToTarget","params":{"targetId":"PAGE-OWNED-1","flatten":true}}`); !strings.Contains(out, "SESS-OWNED-1") {
		t.Fatalf("attach response: %s", out)
	}
	if !broker.evaluator.IsOwnedSession("SESS-OWNED-1") {
		t.Fatal("flat session not registered as owned")
	}
	if out := send(`{"id":3,"method":"Page.enable","sessionId":"SESS-OWNED-1"}`); strings.Contains(out, `"error"`) {
		t.Fatalf("owned session command denied: %s", out)
	}
	if out := send(`{"id":4,"method":"Page.enable","sessionId":"SESS-FOREIGN-9"}`); !strings.Contains(out, `"error"`) {
		t.Fatalf("foreign session command allowed: %s", out)
	}
	if out := send(`{"id":5,"method":"Target.detachFromTarget","params":{"sessionId":"SESS-OWNED-1"}}`); strings.Contains(out, `"error"`) {
		t.Fatalf("owned detach denied: %s", out)
	}
}
