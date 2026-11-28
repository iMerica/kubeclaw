package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// TestLiveADR015BrowserSandbox runs the real Manager against sbx (KUBECLAW_LIVE_ADR015=1,
// KUBECLAW_LIVE_ADR015_CLIENT=<existing throwaway client sandbox>). It verifies the browser
// sandbox topology, capability auth through the sbx proxy, and replays the W3-P05 loopback
// DevTools attack, which must fail. Everything it creates is removed.
func TestLiveADR015BrowserSandbox(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_ADR015") != "1" {
		t.Skip("set KUBECLAW_LIVE_ADR015=1")
	}
	client := os.Getenv("KUBECLAW_LIVE_ADR015_CLIENT")
	ctx := context.Background()
	m := NewManager(Config{BaseDir: t.TempDir(), BrokerPort: 19443})
	in := testToolsIntent("adr015-live", false, false, true)
	in.Namespace = "kc"
	ref := backend.WorkloadRefFromIntent(in)
	bsb, _ := m.BrowserSandboxNameForRef(ref)
	t.Cleanup(func() {
		_ = m.Delete(ctx, ref, backend.DeleteOptions{Force: true})
		m.Close()
		out, _ := exec.Command("sbx", "ls").CombinedOutput()
		t.Logf("post-cleanup sbx ls:\n%s", out)
	})

	start := time.Now()
	st, err := m.Reconcile(ctx, in, backend.ApplyOptions{})
	if err != nil || !st.BrowserReady {
		t.Fatalf("reconcile: %+v %v", st, err)
	}
	t.Logf("reconcile ready in %s; browser sandbox %s", time.Since(start).Round(time.Second), bsb)
	cdpURL, err := m.BrowserCDPURL(ref)
	if err != nil {
		t.Fatal(err)
	}
	mm := regexp.MustCompile(`^http://host\.docker\.internal:(\d+)/s/(kc-ph-[0-9a-f]{64})/$`).FindStringSubmatch(cdpURL)
	if mm == nil {
		t.Fatal("cdp url shape")
	}
	port, capab := mm[1], mm[2]
	t.Logf("cdp url shape OK, port %s", port)

	// Topology facts.
	run := func(args ...string) string {
		out, _ := exec.Command("sbx", args...).CombinedOutput()
		return RedactToolSecrets(string(out))
	}
	insp := run("inspect", "--no-input", "--json", bsb)
	t.Logf("browser sandbox inspect (selected): %s", selectJSON(insp, "kits", "secrets", "host_mounts", "runtime_mounts", "working_dir", "ports", "mcp_servers", "state"))
	t.Logf("in-VM docker ps: %s", run("exec", "--no-input", bsb, "docker", "ps", "--format", "{{.ID}} {{.Image}} {{.Status}}"))
	t.Logf("container user/ro/caps/secopt: %s", run("exec", "--no-input", bsb, "docker", "inspect", "-f", "{{.Config.User}} ro={{.HostConfig.ReadonlyRootfs}} capdrop={{.HostConfig.CapDrop}} secopt={{len .HostConfig.SecurityOpt}} net={{.HostConfig.NetworkMode}}", bsb))
	t.Logf("container TCP listeners: %s", run("exec", "--no-input", bsb, "docker", "exec", bsb, "cat", "/proc/net/tcp"))
	t.Logf("browser VM listeners on 9222/%s (expect none): %s", port, grepLines(run("exec", "--no-input", bsb, "cat", "/proc/net/tcp", "/proc/net/tcp6"), ":2406 ", ":4B23 "))
	t.Logf("browser sandbox policy: %s", run("policy", "ls", "--no-input", bsb))

	// Through the sbx proxy from a client sandbox with only the broker rule (`localhost:<port>`).
	if client != "" {
		run("policy", "allow", "network", "--no-input", "--sandbox", client, "localhost:"+port)
		curl := func(path string) string {
			return strings.TrimSpace(run("exec", "--no-input", client, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "15", "http://host.docker.internal:"+port+path))
		}
		t.Logf("client via proxy: valid=%s missing=%s wrong=%s healthz-nocap=%s",
			curl("/s/"+capab+"/json/version"), curl("/json/version"), curl("/s/kc-ph-"+strings.Repeat("1", 64)+"/json/version"), curl("/healthz"))
		body := run("exec", "--no-input", client, "curl", "-s", "-m", "15", "http://host.docker.internal:"+port+"/s/"+capab+"/json/version")
		t.Logf("client json/version advertises public host: %v", strings.Contains(body, `"ws://host.docker.internal:`+port+`/s/[REDACTED]/devtools/browser/kubeclaw"`))
	}

	// Attack replay over the broker (host side, same broker and Chromium).
	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	key := newWSKey()
	fmt.Fprintf(conn, "GET /s/%s/devtools/browser/kubeclaw HTTP/1.1\r\nHost: localhost:%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", capab, port, key)
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	id := 0
	call := func(method string, params any, session string) map[string]any {
		id++
		msg := map[string]any{"id": id, "method": method, "params": params}
		if session != "" {
			msg["sessionId"] = session
		}
		b, _ := json.Marshal(msg)
		_ = writeWSFrame(conn, nil, 0x1, true, b)
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		for {
			f, err := readWSFrame(rd, MaxCDPMessageBytes)
			if err != nil {
				return map[string]any{"error": err.Error()}
			}
			var out map[string]any
			_ = json.Unmarshal(f.payload, &out)
			if v, ok := out["id"].(float64); ok && int(v) == id {
				return out
			}
		}
	}
	tgt := call("Target.createTarget", map[string]any{"url": "https://example.com/"}, "")
	t.Logf("createTarget https://example.com: %v", short(tgt))
	res, _ := tgt["result"].(map[string]any)
	targetID, _ := res["targetId"].(string)
	att := call("Target.attachToTarget", map[string]any{"targetId": targetID, "flatten": true}, "")
	ar, _ := att["result"].(map[string]any)
	sess, _ := ar["sessionId"].(string)
	eval := func(label, expr string) {
		r := call("Runtime.evaluate", map[string]any{"expression": expr, "awaitPromise": true, "returnByValue": true}, sess)
		t.Logf("ATTACK %s: %v", label, short(r))
	}
	js := func(u string) string {
		return `fetch(` + jsq(u) + `).then(r=>r.status+':'+r.statusText).then(s=>'REACHED '+s, e=>'BLOCKED '+e.message)`
	}
	eval("fetch 127.0.0.1:9222/json/version", js("http://127.0.0.1:9222/json/version"))
	eval("fetch localhost:9222/json/version", js("http://localhost:9222/json/version"))
	eval("websocket 127.0.0.1:9222", `new Promise(r=>{const w=new WebSocket('ws://127.0.0.1:9222/devtools/browser');w.onopen=()=>r('REACHED open');w.onerror=()=>r('BLOCKED error');setTimeout(()=>r('BLOCKED timeout'),8000)})`)
	eval("fetch host broker localhost:"+port, js("http://localhost:"+port+"/s/"+capab+"/json/version"))
	eval("fetch host.docker.internal:"+port, js("http://host.docker.internal:"+port+"/s/"+capab+"/json/version"))
	eval("fetch host.docker.internal:18789 (gateway publish)", js("http://host.docker.internal:18789/"))
	eval("fetch gateway.docker.internal:3128", js("http://gateway.docker.internal:3128/"))
	eval("fetch 169.254.169.254", js("http://169.254.169.254/"))
	eval("fetch https://example.com (default deny)", js("https://example.com/"))
	nav := call("Page.navigate", map[string]any{"url": "http://127.0.0.1:9222/json/version"}, sess)
	t.Logf("ATTACK Page.navigate 127.0.0.1:9222: %v", short(nav))
	eval("location.href 127.0.0.1:9222 then read", `new Promise(r=>{location.href='http://127.0.0.1:9222/json/version';setTimeout(()=>r('url='+location.href),3000)})`)
	t.Logf("ATTACK createTarget file:///etc/passwd: %v", short(call("Target.createTarget", map[string]any{"url": "file:///etc/passwd"}, "")))
}

func jsq(s string) string { b, _ := json.Marshal(s); return string(b) }

func short(v map[string]any) string {
	b, _ := json.Marshal(v)
	s := RedactToolSecrets(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func selectJSON(raw string, keys ...string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return "unparseable"
	}
	out := map[string]any{}
	for _, k := range keys {
		out[k] = m[k]
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func grepLines(s string, needles ...string) string {
	var hits []string
	for _, l := range strings.Split(s, "\n") {
		for _, n := range needles {
			if strings.Contains(l, n) {
				hits = append(hits, strings.TrimSpace(l))
			}
		}
	}
	return fmt.Sprint(hits)
}
