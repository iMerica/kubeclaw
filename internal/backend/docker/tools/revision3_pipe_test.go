package tools

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// Addendum (item 9, mandatory): no TCP DevTools listener. Chromium runs with
// --remote-debugging-pipe behind the image's socat, and every TCP DevTools flag is forbidden.
func TestRev3PipeNoTCPDevToolsListener(t *testing.T) {
	sbx := func(args []string) dockerruntime.CommandSpec {
		return dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "--no-input", "kubeclaw-app", "docker"}, args...)}
	}
	if err := AuditBrowserCommandSpec(sbx(validBrowserArgs())); err != nil {
		t.Fatalf("valid pipe launcher rejected: %v", err)
	}
	launcherAt := func(i int, v string) []string {
		a := validBrowserArgs()
		a[len(a)-2+i] = v
		return a
	}
	pipe := "--remote-debugging-pipe"
	exec := validBrowserArgs()[len(validBrowserArgs())-1]
	cases := map[string][]string{
		// The reviewer's escape needs a TCP listener; every way to open or relax one is refused.
		"remote-debugging-port":      withChromiumFlags("--remote-debugging-port=9222"),
		"remote-debugging-port zero": withChromiumFlags("--remote-debugging-port=0"),
		"remote-debugging-address":   withChromiumFlags("--remote-debugging-address=127.0.0.1"),
		"remote-allow-origins":       withChromiumFlags("--remote-allow-origins=*"),
		"remote-allow-origins exact": withChromiumFlags("--remote-allow-origins=http://127.0.0.1:9222"),
		"single-dash port":           withChromiumFlags("-remote-debugging-port=9222"),
		"uppercase port":             withChromiumFlags("--REMOTE-DEBUGGING-PORT=9222"),
		"socket-name":                withChromiumFlags("--remote-debugging-socket-name=x"),
		"missing pipe":               browserArgsWithChromium(map[string]string{pipe: ""}),
		"pipe with value":            browserArgsWithChromium(map[string]string{pipe: "--remote-debugging-pipe=cbor"}),
		"duplicate pipe":             withChromiumFlags(pipe),
		"positional url":             withChromiumFlags("file:///etc/passwd"),
		// Launcher shape.
		"tcp listen":             launcherAt(0, "TCP-LISTEN:9222,fork,max-children=1,mode=600,unlink-early"),
		"world-readable socket":  launcherAt(0, "UNIX-LISTEN:/tmp/kubeclaw-"+testNonce+".sock,fork,max-children=1,mode=666,unlink-early"),
		"unbounded children":     launcherAt(0, "UNIX-LISTEN:/tmp/kubeclaw-"+testNonce+".sock,fork,mode=600,unlink-early"),
		"socket outside tmp":     launcherAt(0, "UNIX-LISTEN:/workspace/kubeclaw-"+testNonce+".sock,fork,max-children=1,mode=600,unlink-early"),
		"bad nonce":              launcherAt(0, "UNIX-LISTEN:/tmp/kubeclaw-xyz.sock,fork,max-children=1,mode=600,unlink-early"),
		"SYSTEM runs a shell":    launcherAt(1, strings.Replace(exec, "EXEC:", "SYSTEM:", 1)),
		"fd wiring changed":      launcherAt(1, strings.Replace(exec, ",fdin=3,fdout=4", ",fdin=0,fdout=1", 1)),
		"extra socat option":     launcherAt(1, exec+",su=root"),
		"unescaped comma option": launcherAt(1, strings.Replace(exec, " --disable-gpu", ",pty --disable-gpu", 1)),
		"unescaped colon":        launcherAt(1, strings.Replace(exec, `http\://`, "http://", 1)),
		"quoted arg":             launcherAt(1, strings.Replace(exec, " --disable-gpu", ` "--disable-gpu"`, 1)),
		"shell binary":           launcherAt(1, strings.Replace(exec, ChromiumBinary, "/bin/sh", 1)),
		"double space":           launcherAt(1, strings.Replace(exec, " --disable-gpu", "  --disable-gpu", 1)),
		"third launcher arg":     append(validBrowserArgs(), "TCP4:127.0.0.1:9222"),
		"entrypoint is chromium": replaceIn(validBrowserArgs(), "socat", ChromiumBinary),
		// <-loopback> must be exactly present.
		"loopback bypass dropped":  browserArgsWithChromium(map[string]string{"--proxy-bypass-list=" + BrowserProxyBypassList: ""}),
		"loopback bypass weakened": browserArgsWithChromium(map[string]string{"--proxy-bypass-list=" + BrowserProxyBypassList: "--proxy-bypass-list=<local>"}),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if err := AuditBrowserCommandSpec(sbx(args)); err == nil {
				t.Fatalf("expected rejection: %v", args[len(args)-2:])
			}
		})
	}

	// The Manager's real launch argv: pipe present, <-loopback> present, no TCP DevTools anywhere.
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	if _, err := m.Reconcile(context.Background(), testToolsIntent("pipe", false, false, true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, c := range runner.calls {
		if j := strings.Join(c.Args, " "); strings.Contains(j, "docker run") {
			run = j
		}
	}
	for _, want := range []string{"--remote-debugging-pipe", "--proxy-bypass-list=<-loopback>", ",fdin=3,fdout=4", "UNIX-LISTEN:/tmp/kubeclaw-"} {
		if !strings.Contains(run, want) {
			t.Fatalf("launch argv missing %q: %s", want, run)
		}
	}
	for _, bad := range []string{"remote-debugging-port", "remote-debugging-address", "remote-allow-origins", "9222", "TCP"} {
		if strings.Contains(run, bad) {
			t.Fatalf("launch argv contains %q: %s", bad, run)
		}
	}
}

// Pipe-mode broker behavior: no HTTP reaches Chromium, no per-page endpoints, one client at a
// time, and NUL framing cannot be injected through JSON strings.
func TestRev3PipeBrokerBehavior(t *testing.T) {
	up := newRev2Upstream(t)
	_, ln := newRev2Broker(t, up, func(p *BrokerPolicy) { p.ProvisionBrowserContext = true; p.AllowedTargetIDs = []string{"P1"} })

	for _, path := range []string{"/json", "/json/list", "/json/protocol", "/json/activate/P1", "/json/close/P1"} {
		resp, _, conn := rawRoundTrip(t, ln, "GET "+path+" HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer "+rev2Token+"\r\n\r\n")
		_ = conn.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %d, want 403", path, resp.StatusCode)
		}
	}
	resp, _, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/page/P1", newWSKey(), "Upgrade: websocket\r\n"))
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/devtools/page: %d, want 403", resp.StatusCode)
	}
	if up.dialCount() != 0 {
		t.Fatalf("HTTP or page requests dialed the pipe %d times", up.dialCount())
	}

	resp, rd, c1 := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/x", newWSKey(), "Upgrade: websocket\r\n"))
	defer func() { _ = c1.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("first client: %d", resp.StatusCode)
	}
	resp2, _, c2 := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/x", newWSKey(), "Upgrade: websocket\r\n"))
	_ = c2.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("second concurrent client: %d, want 409", resp2.StatusCode)
	}

	_ = writeWSFrame(c1, nil, 0x1, true, []byte(`{"id":9,"method":"Runtime.evaluate","params":{"expression":"a\u0000{\"id\":10,\"method\":\"Target.sendMessageToTarget\"}"}}`))
	if _, err := readWSFrame(rd, MaxCDPMessageBytes); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	_, frames := up.snapshot()
	if len(frames) != 1 || !strings.Contains(frames[0], `\u0000`) || strings.Contains(frames[0], "\x00") {
		t.Fatalf("NUL framing injection reached upstream: %q", frames)
	}
}
