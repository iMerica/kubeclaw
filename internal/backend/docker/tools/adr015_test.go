package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

func adr015Manager(t *testing.T, runner *fakeToolsRunner) *Manager {
	t.Helper()
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	t.Cleanup(m.Close)
	return m
}

func get(t *testing.T, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

var cdpURLRegex = regexp.MustCompile(`^http://host\.docker\.internal:([0-9]+)/s/(kc-ph-[0-9a-f]{64})/$`)

func TestADR015CapabilityURLAuth(t *testing.T) {
	runner := &fakeToolsRunner{}
	m := adr015Manager(t, runner)
	inA, inB := testToolsIntent("capa", false, false, true), testToolsIntent("capb", false, false, true)
	stA, err := m.Reconcile(context.Background(), inA, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stB, err := m.Reconcile(context.Background(), inB, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	urlA, err := m.BrowserCDPURL(backend.WorkloadRefFromIntent(inA))
	if err != nil {
		t.Fatal(err)
	}
	urlB, _ := m.BrowserCDPURL(backend.WorkloadRefFromIntent(inB))
	mA, mB := cdpURLRegex.FindStringSubmatch(urlA), cdpURLRegex.FindStringSubmatch(urlB)
	if mA == nil || mB == nil {
		t.Fatal("BrowserCDPURL does not match http://host.docker.internal:<port>/s/<capability>/")
	}
	capA, capB := mA[2], mB[2]
	if capA == capB {
		t.Fatal("two workloads share a capability")
	}
	base := stA.BrowserBrokerEndpoint
	host := map[string]string{"Host": "localhost:" + mA[1]} // what the sbx proxy sends

	t.Run("valid", func(t *testing.T) {
		code, body := get(t, base+"/s/"+capA+"/json/version", host)
		if code != 200 {
			t.Fatalf("valid capability: %d", code)
		}
		var v map[string]string
		_ = json.Unmarshal([]byte(body), &v)
		want := "ws://host.docker.internal:" + mA[1] + "/s/" + capA + "/devtools/browser/kubeclaw"
		if v["webSocketDebuggerUrl"] != want {
			t.Fatalf("ws url not on public host with capability")
		}
	})
	bad := map[string]string{
		"missing":               "/json/version",
		"healthz_without_cap":   "/healthz",
		"wrong":                 "/s/kc-ph-" + strings.Repeat("0", 64) + "/json/version",
		"other_workload":        "/s/" + capB + "/json/version",
		"truncated":             "/s/" + capA[:len(capA)-1] + "/json/version",
		"extended":              "/s/" + capA + "0/json/version",
		"case_changed":          "/s/" + strings.ToUpper(capA) + "/json/version",
		"empty":                 "/s//json/version",
		"no_trailing_segment":   "/s/" + capA,
		"encoded_slash":         "/s/" + capA + "%2Fjson/version",
		"query_instead":         "/json/version?cap=" + capA,
		"short_sbx_placeholder": "/s/kc-ph-cbIMca40cPP6bjWd/json/version",
	}
	for name, p := range bad {
		t.Run(name, func(t *testing.T) {
			code, body := get(t, base+p, host)
			if code == 200 || code == 101 {
				t.Fatalf("%s accepted (%d)", name, code)
			}
			if strings.Contains(body, capA) || strings.Contains(body, capB) {
				t.Fatal("error body echoes a capability")
			}
		})
	}
	t.Run("bearer_header_not_accepted", func(t *testing.T) {
		h := map[string]string{"Host": host["Host"], "Authorization": "Bearer " + capA}
		if code, _ := get(t, base+"/json/version", h); code != http.StatusUnauthorized {
			t.Fatalf("header-only credential: %d", code)
		}
	})
	t.Run("capability_b_on_b_port_only", func(t *testing.T) {
		if code, _ := get(t, stB.BrowserBrokerEndpoint+"/s/"+capA+"/json/version", map[string]string{"Host": "localhost:" + mB[1]}); code != http.StatusUnauthorized {
			t.Fatalf("A's capability on B's broker: %d", code)
		}
	})
	t.Run("stripped_before_policy", func(t *testing.T) {
		// After stripping, /json/list is still denied by the session-scoped policy.
		if code, body := get(t, base+"/s/"+capA+"/json/list", host); code != http.StatusForbidden || strings.Contains(body, capA) {
			t.Fatalf("/json/list after strip: %d", code)
		}
	})
	t.Run("rotation_on_broker_restart", func(t *testing.T) {
		ref := backend.WorkloadRefFromIntent(inA)
		m.mu.Lock()
		_ = m.tracked[ref.Key()].host.ln.Close()
		m.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		if _, err := m.BrowserCDPURL(ref); err == nil {
			t.Fatal("BrowserCDPURL served while listener is down")
		}
		if _, err := m.Reconcile(context.Background(), inA, backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		u2, err := m.BrowserCDPURL(ref)
		if err != nil {
			t.Fatal(err)
		}
		m2 := cdpURLRegex.FindStringSubmatch(u2)
		if m2 == nil || m2[2] == capA {
			t.Fatal("capability not rotated on broker restart")
		}
		if code, _ := get(t, "http://127.0.0.1:"+m2[1]+"/s/"+capA+"/json/version", map[string]string{"Host": "localhost:" + m2[1]}); code != http.StatusUnauthorized {
			t.Fatalf("old capability accepted after rotation: %d", code)
		}
	})
	t.Run("never_in_argv_stdin_or_status", func(t *testing.T) {
		for _, c := range runner.calls {
			if strings.Contains(strings.Join(c.Args, " "), "kc-ph-") && strings.Contains(strings.Join(c.Args, " "), capA[6:20]) {
				t.Fatal("capability in argv")
			}
		}
		st, _ := m.Status(context.Background(), backend.WorkloadRefFromIntent(inB))
		if strings.Contains(strings.Join([]string{st.BrowserBrokerSandboxEndpoint, st.BrowserBrokerEndpoint, st.Message, st.BrowserBrokerTokenPlaceholder}, " "), capB) {
			t.Fatal("capability in status")
		}
	})
}

func TestADR015CapabilityPolicyValidation(t *testing.T) {
	good, _ := NewBrokerCapability()
	if !capabilityRegex.MatchString(good) {
		t.Fatal("minted capability malformed")
	}
	for name, p := range map[string]BrokerPolicy{
		"none":           {},
		"both":           {BearerToken: "kc-cdp-x", Capability: good},
		"short":          {Capability: "kc-ph-abcd"},
		"uppercase":      {Capability: strings.ToUpper(good)},
		"wrong_prefix":   {Capability: "kc-xx-" + good[6:]},
		"trailing_space": {Capability: good + " "},
	} {
		if _, err := NewBrokerEvaluator(p); err == nil {
			t.Fatalf("%s: policy accepted", name)
		}
	}
	if got := RedactToolSecrets("url http://h:1/s/" + good + "/ ph kc-ph-cbIMca40cPP6bjWd"); strings.Contains(got, good) || !strings.Contains(got, "kc-ph-cbIMca40cPP6bjWd") {
		t.Fatalf("redaction: %q", got)
	}
	e, _ := NewBrokerEvaluator(BrokerPolicy{Capability: good})
	if err := e.ValidateCapability(""); err == nil || strings.Contains(err.Error(), good) {
		t.Fatal("empty capability accepted or echoed")
	}
}

func hasCall(calls []toolCall, pred func(toolCall) bool) int {
	for i, c := range calls {
		if pred(c) {
			return i
		}
	}
	return -1
}

func isDockerRun(c toolCall) bool {
	return slices.Contains(c.Args, "docker") && slices.Contains(c.Args, "run")
}

func TestADR015BrowserSandboxCreateAndIsolation(t *testing.T) {
	runner := &fakeToolsRunner{sandboxMissing: true}
	m := adr015Manager(t, runner)
	if _, err := m.Reconcile(context.Background(), testToolsIntent("iso", false, false, true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	ci := hasCall(runner.calls, func(c toolCall) bool { return len(c.Args) > 0 && c.Args[0] == "create" })
	if ci < 0 {
		t.Fatal("browser sandbox not created")
	}
	want := []string{"create", "--no-input", "--no-progress", "--name", "kubeclaw-default-iso-browser", "--memory", DefaultBrowserSandboxMemory, "--static-mcp", "none", dockerruntime.DefaultSBXShellKit}
	if !slices.Equal(runner.calls[ci].Args, want) {
		t.Fatalf("create argv %v (must have no PATH, -p, -e, --mount or -t)", runner.calls[ci].Args)
	}
	// Every docker command targets the browser sandbox, never the OpenClaw sandbox.
	for _, c := range runner.calls {
		if c.Bin == "sbx" && len(c.Args) > 3 && c.Args[0] == "exec" && slices.Contains(c.Args, "docker") && !slices.Contains(c.Args, "kubeclaw-default-iso-browser") {
			t.Fatalf("docker command outside the browser sandbox: %v", c.Args)
		}
	}

	kit := dockerruntime.DefaultSBXShellKit
	cases := map[string]string{
		"secrets":       `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"secrets":[{"name":"K","source":"custom"}]}`,
		"host_mount":    `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"host_mounts":[{"source":"/Users"}]}`,
		"runtime_mount": `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"runtime_mounts":[{"source":"/x"}]}`,
		"workspace":     `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"working_dir":"/ws"}`,
		"ports":         `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"ports":["127.0.0.1:9222:9222/tcp"]}`,
		"wrong_kit":     `{"name":"kubeclaw-default-x-browser","kits":["docker.io/sbx/shell:latest"]}`,
		"extra_kit":     `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `","docker.io/x/mixin@sha256:00"]}`,
		"mcp":           `{"name":"kubeclaw-default-x-browser","kits":["` + kit + `"],"mcp_servers":[{"name":"n"}]}`,
		"other_name":    `{"name":"kubeclaw-default-x","kits":["` + kit + `"]}`,
		"not_json":      `sandbox x`,
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			r := &fakeToolsRunner{sandboxInspect: out}
			mm := adr015Manager(t, r)
			st, err := mm.Reconcile(context.Background(), testToolsIntent("x", false, false, true), backend.ApplyOptions{})
			if err == nil || st.BrowserReady {
				t.Fatal("non-isolated browser sandbox accepted")
			}
			if hasCall(r.calls, isDockerRun) >= 0 {
				t.Fatal("browser launched in a non-isolated sandbox")
			}
		})
	}
}

func TestADR015BrowserSandboxPolicy(t *testing.T) {
	for _, res := range []string{"**", "*", "**:443", "localhost:51234", "localhost", "127.0.0.1:18789", "127.1.2.3", "[::1]:9443", "host.docker.internal:9443", "gateway.docker.internal:3128", "0.0.0.0/0", "::/0", "x.localhost", "LOCALHOST:1"} {
		t.Run(res, func(t *testing.T) {
			r := &fakeToolsRunner{policyRules: `[{"id":"r1","scope":"sandbox:kubeclaw-default-p-browser","decision":"allow","resource_type":"network","resources":["` + res + `"]}]`}
			m := adr015Manager(t, r)
			if _, err := m.Reconcile(context.Background(), testToolsIntent("p", false, false, true), backend.ApplyOptions{}); err == nil {
				t.Fatal("forbidden browser allow accepted")
			}
			if hasCall(r.calls, isDockerRun) >= 0 {
				t.Fatal("browser launched despite forbidden allow")
			}
		})
	}
	t.Run("string_resources_form", func(t *testing.T) {
		r := &fakeToolsRunner{policyRules: `[{"id":"r1","scope":"sandbox:s","decision":"allow","resources":"example.com:443,localhost:9443"}]`}
		if _, err := adr015Manager(t, r).Reconcile(context.Background(), testToolsIntent("p2", false, false, true), backend.ApplyOptions{}); err == nil {
			t.Fatal("comma-joined localhost allow accepted")
		}
	})
	t.Run("workload_allow_ok", func(t *testing.T) {
		r := &fakeToolsRunner{policyRules: `[{"id":"r1","scope":"sandbox:s","decision":"allow","resource_type":"network","resources":["example.com:443"]},{"id":"d","scope":"global","decision":"deny","resources":["**"]}]`}
		if _, err := adr015Manager(t, r).Reconcile(context.Background(), testToolsIntent("p3", false, false, true), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("invalid_json", func(t *testing.T) {
		r := &fakeToolsRunner{policyRules: `nope`}
		if _, err := adr015Manager(t, r).Reconcile(context.Background(), testToolsIntent("p4", false, false, true), backend.ApplyOptions{}); err == nil {
			t.Fatal("unparseable policy accepted")
		}
	})
}

func TestADR015ImagePullWindow(t *testing.T) {
	r := &fakeToolsRunner{imageAbsent: true}
	m := adr015Manager(t, r)
	if _, err := m.Reconcile(context.Background(), testToolsIntent("pull", false, false, true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	allow := hasCall(r.calls, func(c toolCall) bool { return len(c.Args) > 1 && c.Args[0] == "policy" && c.Args[1] == "allow" })
	pull := hasCall(r.calls, func(c toolCall) bool { return slices.Contains(c.Args, "pull") })
	run := hasCall(r.calls, isDockerRun)
	if allow < 0 || pull < allow || run < pull {
		t.Fatalf("order allow=%d pull=%d run=%d", allow, pull, run)
	}
	if !slices.Contains(r.calls[allow].Args, "--sandbox") || !slices.Contains(r.calls[allow].Args, "kubeclaw-default-pull-browser") {
		t.Fatal("pull window not sandbox-scoped")
	}
	removed := 0
	for _, c := range r.calls[pull:run] {
		if len(c.Args) > 1 && c.Args[0] == "policy" && c.Args[1] == "rm" {
			removed++
		}
	}
	if removed != len(DefaultBrowserImagePullHosts) || len(r.addedRules) != 0 {
		t.Fatalf("pull rules not all removed before launch: %d", removed)
	}

	t.Run("stale_rule_fails_closed", func(t *testing.T) {
		r := &fakeToolsRunner{imageAbsent: true, keepRules: true}
		if _, err := adr015Manager(t, r).Reconcile(context.Background(), testToolsIntent("stale", false, false, true), backend.ApplyOptions{}); err == nil {
			t.Fatal("launch with surviving pull rule")
		}
		if hasCall(r.calls, isDockerRun) >= 0 {
			t.Fatal("browser launched with the pull window open")
		}
	})
	t.Run("present_image_no_window", func(t *testing.T) {
		r := &fakeToolsRunner{}
		if _, err := adr015Manager(t, r).Reconcile(context.Background(), testToolsIntent("np", false, false, true), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if hasCall(r.calls, func(c toolCall) bool { return len(c.Args) > 1 && c.Args[0] == "policy" && c.Args[1] == "allow" }) >= 0 {
			t.Fatal("egress opened although the image is present")
		}
	})
}

func TestADR015TunnelBoundToBrowserSandbox(t *testing.T) {
	inner, _ := BuildBrowserTunnelArgs(testContainerID, testNonce)
	for name, sb := range map[string]string{"openclaw_sandbox": "kubeclaw-default-app", "other_browser": "kubeclaw-default-zz-browser"} {
		spec := dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "-i", "--no-input", sb, "docker"}, inner...)}
		dial := tunnelDialer(&fakeBrowserStreams{}, spec, "sbx", "docker", testContainerID, testNonce, "kubeclaw-default-app-browser")
		if _, err := dial(context.Background()); err == nil {
			t.Fatalf("%s: tunnel into the wrong sandbox accepted", name)
		}
	}
	spec := dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "-i", "--no-input", "kubeclaw-default-app-browser", "docker"}, inner...)}
	if _, err := tunnelDialer(&fakeBrowserStreams{}, spec, "sbx", "docker", testContainerID, testNonce, "")(context.Background()); err == nil {
		t.Fatal("tunnel without a tracked browser sandbox accepted")
	}
}

func TestADR015DeleteAndDisableRemoveBrowserSandbox(t *testing.T) {
	r := &fakeToolsRunner{}
	m := adr015Manager(t, r)
	in := testToolsIntent("del", false, false, true)
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	n := len(r.calls)
	if err := m.Delete(context.Background(), backend.WorkloadRefFromIntent(in), backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	after := r.calls[n:]
	if hasCall(after, func(c toolCall) bool {
		return slices.Equal(c.Args, []string{"rm", "--no-input", "--force", "kubeclaw-default-del-browser"})
	}) < 0 {
		t.Fatal("browser sandbox not removed on Delete")
	}
	if hasCall(after, func(c toolCall) bool {
		return len(c.Args) > 0 && c.Args[0] == "rm" && slices.Contains(c.Args, "kubeclaw-default-del")
	}) >= 0 {
		t.Fatal("tools Delete removed the OpenClaw sandbox")
	}
	if hasCall(after, func(c toolCall) bool { return len(c.Args) > 1 && c.Args[0] == "secret" && c.Args[1] == "ls" }) < 0 ||
		hasCall(after, func(c toolCall) bool { return len(c.Args) > 1 && c.Args[0] == "policy" && c.Args[1] == "ls" }) < 0 {
		t.Fatal("no post-rm sweep of sandbox-scoped policy and secrets")
	}
	if _, err := m.BrowserCDPURL(backend.WorkloadRefFromIntent(in)); err == nil {
		t.Fatal("CDP URL served after Delete")
	}

	// Disabling the browser also removes the browser sandbox.
	r2 := &fakeToolsRunner{}
	m2 := adr015Manager(t, r2)
	in2 := testToolsIntent("dis", true, false, true)
	if _, err := m2.Reconcile(context.Background(), in2, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	in2.Tools.Browser = false
	if _, err := m2.Reconcile(context.Background(), in2, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if hasCall(r2.calls, func(c toolCall) bool {
		return slices.Equal(c.Args, []string{"rm", "--no-input", "--force", "kubeclaw-default-dis-browser"})
	}) < 0 {
		t.Fatal("browser sandbox kept after disabling the browser")
	}
}

func TestADR015KeepaliveEndMarksNotReady(t *testing.T) {
	r := &fakeToolsRunner{}
	m := adr015Manager(t, r)
	in := testToolsIntent("ka", false, false, true)
	ref := backend.WorkloadRefFromIntent(in)
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	ka := m.tracked[ref.Key()].keepalive
	m.mu.Unlock()
	if ka == nil {
		t.Fatal("no keepalive session held on the browser sandbox")
	}
	_ = ka.(*keepaliveHolder).c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if st, _ := m.Status(context.Background(), ref); !st.BrowserReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still ready after the browser sandbox session ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := m.BrowserCDPURL(ref); err == nil {
		t.Fatal("CDP URL served while browser sandbox is gone")
	}
}
