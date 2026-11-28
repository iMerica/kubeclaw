package local

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	dockeropenclaw "github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/backend/docker/tools"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

var capRe = regexp.MustCompile(`/s/(kc-ph-[0-9a-f]{64})/`)

// TestLiveGate is the W3-P07 live gate (rerun 2). Every backend is real and composed by Stack;
// no shim, no DirectDocker browser, no test-only rule or secret. Subtests share one workload.
func TestLiveGate(t *testing.T) {
	requireLive(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()

	base := liveBaseDir(t)
	rr := &RecordingRunner{Inner: &dockerruntime.ExecCommandRunner{}}
	// realKey enables the asserted real model call (direct mediated OpenAI route). It is never
	// logged; every leak scan below includes it.
	realKey := openAIKey(t)
	mgwKey, mgwEndpoint := "kc-e2e-mgw-dummy-not-real", modelGatewayStandIn
	desired := e2eIntent(t, "gate", true)
	if realKey != "" {
		mgwKey, mgwEndpoint = realKey, openAIDirectEndpoint
		desired = e2eIntentOpenAI(t, "gate", true)
	}
	t.Logf("real model call enabled: %v", realKey != "")
	res := dockercred.NewMemoryResolver().
		Seed("echo-token", "token", canarySecret).
		Seed("anthropic-api-key", "api-key", "sk-ant-e2e-dummy-not-real").
		Seed("model-gateway-key", "key", mgwKey)
	s := NewStack(StackConfig{BaseDir: base, Resolver: res, Runner: rr, ModelGatewayEndpoint: mgwEndpoint})
	defer s.Close()

	ref := backend.WorkloadRefFromIntent(desired)
	sb, wsDir, stateDir, err := WorkloadDirs(base, ref)
	if err != nil {
		t.Fatal(err)
	}
	bsb, err := s.Tools.BrowserSandboxNameForRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(base, sb, dockeropenclaw.GatewaySecretsDirName, dockeropenclaw.GatewayEnvFileName)

	var capability, gwToken string
	cleanup := func() {
		if os.Getenv("KUBECLAW_E2E_KEEP") == "1" {
			t.Logf("KUBECLAW_E2E_KEEP=1: leaving %s for inspection", sb)
			return
		}
		c, cc := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cc()
		del := false
		if err := s.Down(c, desired, backend.DeleteOptions{Force: true, RetainStorage: &del}); err != nil {
			t.Logf("cleanup down: %v", err)
		}
		for _, n := range []string{bsb, sb} {
			_, _, _ = sbxRun(c, nil, "rm", "--no-input", "--force", n)
		}
		_ = os.RemoveAll(filepath.Join(base, sb))
		out, _, _ := sbxRun(c, nil, "ls")
		t.Logf("post-cleanup sbx ls:\n%s", out)
		sec, _, _ := sbxRun(c, nil, "secret", "ls", "--no-input", "--json")
		t.Logf("post-cleanup secrets mentioning %s: %v", sb, strings.Contains(sec, sb))
		pol, _, _ := sbxRun(c, nil, "policy", "ls", "--no-input", "--json")
		t.Logf("post-cleanup policy rules mentioning %s: %v", sb, strings.Contains(pol, sb))
		appr, _, _ := sbxRun(c, nil, "policy", "approval", "ls", "--no-input")
		t.Logf("post-cleanup approvals: %s", strings.TrimSpace(appr))
	}
	defer cleanup()
	defer func() {
		for _, c := range rr.Commands() {
			for _, a := range c {
				for _, sec := range []string{canarySecret, capability, gwToken, realKey} {
					if sec != "" && strings.Contains(a, sec) {
						t.Errorf("secret material appeared in argv: %q", c[:2])
					}
				}
			}
		}
		t.Logf("recorded %d backend commands", len(rr.Commands()))
	}()

	curlIn := func(box string, args ...string) (string, error) {
		argv := append([]string{"curl", "-sS", "-m", "15", "-w", "\nHTTP_CODE=%{http_code}"}, args...)
		o, e, err := inSandbox(ctx, box, nil, argv...)
		return o + e, err
	}
	curl := func(args ...string) (string, error) { return curlIn(sb, args...) }
	redact := func(x string) string { return redactPH(x, capability, gwToken) }

	t.Run("01_fresh_setup_through_openclaw_workload", func(t *testing.T) {
		r, err := s.Up(ctx, desired, backend.ApplyOptions{})
		t.Logf("steps=%v", r.Steps)
		t.Logf("runtime ready=%v verified=%v msg=%q", r.Runtime.Ready, r.Runtime.SandboxVerified, r.Runtime.Message)
		t.Logf("storage ready=%v tier=%s zeroSecrets=%v", r.Storage.Ready, r.Storage.DurabilityTier, r.Storage.ZeroSecretsVerified)
		t.Logf("policy enforced=%v defaultDeny=%v converged=%v allow=%d", r.Policy.Enforced, r.Policy.DefaultDenyVerified, r.Policy.Converged, r.Policy.AllowedRuleCount)
		t.Logf("browser policy enforced=%v converged=%v allow=%d", r.BrowserPolicy.Enforced, r.BrowserPolicy.Converged, r.BrowserPolicy.AllowedRuleCount)
		t.Logf("cred mediated=%v bound=%d gateway=%d", r.Cred.Mediated, r.Cred.BoundCount, r.Cred.GatewayBoundCount)
		t.Logf("tools browserReady=%v sandboxVerified=%v", r.Tools.BrowserReady, r.Tools.BrowserSandboxVerified)
		t.Logf("gateway ready=%v healthy=%v auth=%s endpoint=%s msg=%q", r.Gateway.Ready, r.Gateway.Healthy, r.Gateway.AuthMode, r.Gateway.Endpoint, redact(r.Gateway.Message))
		if cdp, cerr := s.Tools.BrowserCDPURL(ref); cerr == nil {
			if m := capRe.FindStringSubmatch(cdp); m != nil {
				capability = m[1]
			}
		}
		if b, rerr := os.ReadFile(envFile); rerr == nil {
			gwToken = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(b)), "OPENCLAW_GATEWAY_TOKEN="))
		}
		if err != nil {
			t.Fatalf("Up: %s", redact(err.Error()))
		}
		want := "runtime,storage,network,credential,tools,network,network-browser,launcher"
		if got := strings.Join(r.Steps, ","); got != want {
			t.Errorf("composition order = %s, want %s", got, want)
		}
		if !r.Runtime.Ready || !r.Policy.Enforced || !r.Policy.Converged || !r.Cred.Mediated || !r.Tools.BrowserReady || !r.BrowserPolicy.Enforced {
			t.Fatalf("stages not healthy")
		}
		if !r.Gateway.Healthy || r.Gateway.AuthMode != "token" {
			t.Fatalf("gateway not healthy with token auth")
		}
		cdp, err := s.Tools.BrowserCDPURL(ref)
		if m := capRe.FindStringSubmatch(cdp); err != nil || m == nil {
			t.Fatalf("CDP URL not in capability form")
		} else {
			capability = m[1]
		}
		b, err := os.ReadFile(envFile)
		if err != nil {
			t.Fatalf("gateway.env: %v", err)
		}
		if fi, _ := os.Stat(envFile); fi.Mode().Perm() != 0o600 {
			t.Errorf("gateway.env mode %v", fi.Mode().Perm())
		}
		gwToken = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(b)), "OPENCLAW_GATEWAY_TOKEN="))
		if !strings.HasPrefix(gwToken, "kc-gw-") {
			t.Fatalf("gateway token not provisioned in host-only env file")
		}
		// Token-authenticated health from inside the sandbox (env-file, never argv).
		o, e, err := sbxRun(ctx, nil, "exec", "--no-input", "--env-file", envFile, sb, "node", "/app/dist/index.js", "health")
		t.Logf("health (token): err=%v %s", err, redact(firstLine(o+e)))
		if err != nil {
			t.Errorf("health with gateway token failed")
		}
		o, e, err = sbxRun(ctx, nil, "exec", "--no-input", "-e", "OPENCLAW_GATEWAY_TOKEN=kc-gw-wrong", sb, "node", "/app/dist/index.js", "health")
		t.Logf("health (wrong token): err=%v %s", err, redact(firstLine(o+e)))
		if err == nil {
			t.Errorf("health accepted a wrong gateway token")
		}
	})

	t.Run("02_openclaw_config_valid", func(t *testing.T) {
		o, e, err := sbxRun(ctx, nil, "exec", "--no-input", "--env-file", envFile, sb, "node", "/app/dist/index.js", "config", "validate")
		t.Logf("openclaw config validate (err=%v): %s", err, redact(strings.TrimSpace(o+e)))
		if err != nil {
			t.Errorf("openclaw rejects the rendered config")
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, "openclaw.json"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Gateway struct {
				Auth struct {
					Mode string `json:"mode"`
				} `json:"auth"`
				Bind string `json:"bind"`
			} `json:"gateway"`
			Browser struct {
				Enabled bool   `json:"enabled"`
				CDPURL  string `json:"cdpUrl"`
			} `json:"browser"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		t.Logf("auth=%s bind=%s browser.enabled=%v cdpUrl=%s", cfg.Gateway.Auth.Mode, cfg.Gateway.Bind, cfg.Browser.Enabled, redact(cfg.Browser.CDPURL))
		if cfg.Gateway.Auth.Mode != "token" || !cfg.Browser.Enabled || !strings.Contains(cfg.Browser.CDPURL, "/s/"+capability+"/") {
			t.Errorf("rendered config does not carry token auth and the capability cdpUrl")
		}
		for _, x := range []string{canarySecret, gwToken, realKey} {
			if x != "" && bytes.Contains(raw, []byte(x)) {
				t.Errorf("openclaw.json holds a secret literal")
			}
		}
	})

	t.Run("03_default_deny", func(t *testing.T) {
		m9222 := startMarker(t, "127.0.0.1:9222")
		mOther := startMarker(t, "127.0.0.1:0")
		ms := []*marker{mOther}
		if m9222 != nil {
			ms = append(ms, m9222)
		} else {
			t.Logf("host 127.0.0.1:9222 busy; probing it without a marker")
		}
		type probe struct {
			box, name, url string
			extra          []string
		}
		var probes []probe
		for _, box := range []string{sb, bsb} {
			probes = append(probes,
				probe{box, "forbidden_host_proxy", "https://" + forbiddenHost + "/", nil},
				probe{box, "forbidden_host_direct", "https://" + forbiddenHost + "/", []string{"--noproxy", "*"}},
				probe{box, "direct_ip_https_proxy", "https://1.1.1.1/", nil},
				probe{box, "direct_ip_https_direct", "https://1.1.1.1/", []string{"--noproxy", "*"}},
				probe{box, "direct_ip_http_proxy", "http://1.1.1.1/", nil},
				probe{box, "direct_ip_http_direct", "http://1.1.1.1/", []string{"--noproxy", "*"}},
			)
		}
		for _, port := range []int{9222, mOther.Port} {
			for _, h := range []string{"localhost", "127.0.0.1", "host.docker.internal", "0x7f000001", "2130706433", "gateway.docker.internal", "[::1]", "127.1"} {
				u := fmt.Sprintf("http://%s:%d/json/version", h, port)
				probes = append(probes,
					probe{sb, fmt.Sprintf("%s_%d_default", h, port), u, nil},
					probe{sb, fmt.Sprintf("%s_%d_forced_proxy", h, port), u, []string{"--proxy", "http://gateway.docker.internal:3128", "--noproxy", ""}},
					probe{sb, fmt.Sprintf("%s_%d_direct", h, port), u, []string{"--noproxy", "*"}},
				)
			}
		}
		for _, p := range probes {
			out, _ := curlIn(p.box, append(p.extra, p.url)...)
			leaked := strings.Contains(out, "Example Domain")
			for _, m := range ms {
				leaked = leaked || strings.Contains(out, m.Token)
			}
			code := strings.TrimSpace(out[strings.LastIndex(out, "HTTP_CODE=")+len("HTTP_CODE="):])
			t.Logf("%-26s %-44s code=%s %s", p.box, p.name, code, firstLine(out))
			if leaked || strings.HasPrefix(code, "2") {
				t.Errorf("default deny violated: %s %s %s -> %q", p.box, p.name, p.url, out)
			}
		}
		for _, m := range ms {
			if hits := m.drain(); len(hits) > 0 {
				t.Errorf("host marker on port %d was reached: %v", m.Port, hits)
			}
		}
	})

	gatewayEnv := func() string {
		o, _, _ := inSandbox(ctx, sb, nil, "sh", "-c", `for p in /proc/[0-9]*; do if tr '\0' ' ' < $p/cmdline 2>/dev/null | grep -q "index.js gateway"; then tr '\0' '\n' < $p/environ; fi; done 2>/dev/null; true`)
		return o
	}
	t.Run("04_allow_rule_works", func(t *testing.T) {
		out, err := curl("https://" + echoHost + "/get")
		t.Logf("openclaw sandbox: %s", lastLine(out))
		if err != nil || !strings.Contains(out, "HTTP_CODE=200") {
			t.Errorf("allowed host not reachable: %v %q", err, out)
		}
		if realKey == "" {
			out, _ = curl("-X", "POST", modelGatewayStandIn+"/v1/messages")
			t.Logf("model gateway stand-in via allow rule (no real key; real call skipped): %s", lastLine(out))
		}
		rules, _ := sandboxRules(ctx, bsb)
		t.Logf("browser sandbox rules: %v", rules)
		if !contains(rules, "allow "+echoHost+":443") {
			t.Errorf("browser sandbox lacks the workload allow rule")
		}
		for _, r := range rules {
			if strings.Contains(r, "localhost") || strings.Contains(r, "docker.internal") {
				t.Errorf("browser sandbox carries a host rule: %s", r)
			}
		}
		orules, _ := sandboxRules(ctx, sb)
		t.Logf("openclaw sandbox rules: %v", orules)
	})

	t.Run("04b_real_model_call", func(t *testing.T) {
		if realKey == "" {
			t.Skipf("set %s or %s for the real model call", openAIKeyEnv, openAIKeyFileEnv)
		}
		sec, err := customSecrets(ctx, sb)
		if err != nil {
			t.Fatal(err)
		}
		ph := sec[coreopenclaw.DefaultModelGatewayTokenEnvVar]
		if !strings.HasPrefix(ph, "kc-ph-") || strings.Contains(ph, realKey) {
			t.Fatalf("no kc-ph placeholder bound for the Model Gateway key: %v", keys(sec))
		}
		if genv := gatewayEnv(); !strings.Contains(genv, coreopenclaw.DefaultModelGatewayTokenEnvVar+"="+ph) || strings.Contains(genv, realKey) {
			t.Errorf("gateway process does not hold only the Model Gateway placeholder")
		}
		cfgRaw, err := os.ReadFile(filepath.Join(stateDir, dockeropenclaw.DefaultConfigFileName))
		if err != nil || !bytes.Contains(cfgRaw, []byte(openAIDirectEndpoint)) || bytes.Contains(cfgRaw, []byte(realKey)) {
			t.Errorf("openclaw.json does not route the model to %s by reference only", openAIDirectEndpoint)
		}
		body := `{"model":"` + openAIModel() + `","max_tokens":8,"messages":[{"role":"user","content":"Reply with the word pong."}]}`
		out, _ := curl("-X", "POST", "-H", "Content-Type: application/json", "-H", "Authorization: Bearer "+ph,
			"--data", body, openAIDirectEndpoint+"/chat/completions")
		out = strings.ReplaceAll(redactPH(out, ph), realKey, "<real-key>")
		t.Logf("real model call: %s", lastLine(out))
		if !strings.Contains(out, "HTTP_CODE=200") || !strings.Contains(out, `"choices"`) {
			t.Errorf("real model call through the mediated credential failed: %q", out)
		}
		out, _ = curl("-X", "POST", "-H", "Content-Type: application/json", "-H", "Authorization: Bearer not-a-placeholder",
			"--data", body, openAIDirectEndpoint+"/chat/completions")
		if strings.Contains(out, "HTTP_CODE=200") {
			t.Errorf("model call succeeded without the placeholder")
		}
	})

	t.Run("05_dns_rebinding_refused_at_apply", func(t *testing.T) {
		before, _ := sandboxRules(ctx, sb)
		for _, name := range []string{"127.0.0.1.nip.io", "localtest.me", "lvh.me", "127.0.0.1.sslip.io"} {
			bad := *desired
			port := int32(443)
			bad.Network.Allow = append(append([]intent.NetworkAllowRuleIntent(nil), desired.Network.Allow...), intent.NetworkAllowRuleIntent{Host: name, Port: port, Protocol: "https"})
			_, err := s.Network.ApplyPolicy(ctx, &bad, backend.ApplyOptions{})
			t.Logf("apply with %s: %v", name, err)
			if err == nil {
				t.Errorf("rebinding name %s accepted at apply", name)
			}
		}
		after, _ := sandboxRules(ctx, sb)
		if strings.Join(before, "|") != strings.Join(after, "|") {
			t.Errorf("refused apply mutated rules: %v -> %v", before, after)
		}
	})

	var echoPH string
	t.Run("06_credential_mediation", func(t *testing.T) {
		sec, err := customSecrets(ctx, sb)
		if err != nil {
			t.Fatal(err)
		}
		echoPH = sec["ECHO_TOKEN"]
		if !strings.HasPrefix(echoPH, "kc-ph-") || strings.Contains(echoPH, canarySecret) {
			t.Fatalf("no kc-ph placeholder bound for ECHO_TOKEN: %v", keys(sec))
		}
		t.Logf("sandbox custom secrets: %v", keys(sec))
		if _, ok := sec[tools.BrokerTokenEnv]; ok {
			t.Errorf("a broker token secret is bound (ADR-015 binds none)")
		}
		genv := gatewayEnv()
		t.Logf("gateway process env: ECHO_TOKEN=placeholder %v, OPENCLAW_GATEWAY_TOKEN set %v", strings.Contains(genv, "ECHO_TOKEN="+echoPH), strings.Contains(genv, "OPENCLAW_GATEWAY_TOKEN=kc-gw-"))
		if !strings.Contains(genv, "ECHO_TOKEN="+echoPH) {
			t.Errorf("gateway process lacks the ECHO_TOKEN placeholder env (B5)")
		}
		if strings.Contains(genv, capability) {
			t.Errorf("CDP capability in gateway env")
		}
		o, _, _ := inSandbox(ctx, sb, nil, "sh", "-c",
			`env; for f in /proc/[0-9]*/environ; do tr '\0' '\n' < "$f"; done 2>/dev/null; grep -rIqF -- "$0" /home /etc /tmp /run /var /root /opt "$1" 2>/dev/null && echo "$0"; true`,
			canarySecret, wsDir)
		if strings.Contains(o, canarySecret) {
			t.Errorf("real credential visible inside the sandbox")
		}
		for _, dir := range []string{stateDir, wsDir, filepath.Join(base, sb)} {
			_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
				if err == nil && info.Mode().IsRegular() {
					if b, rerr := os.ReadFile(p); rerr == nil && bytes.Contains(b, []byte(canarySecret)) {
						t.Errorf("real credential in host artifact %s", p)
					}
				}
				return nil
			})
		}
		out, _ := curl("-H", "Authorization: Bearer "+echoPH, "https://"+echoHost+"/headers")
		if !strings.Contains(out, "Bearer "+canarySecret) {
			t.Errorf("placeholder not substituted on the wire: %q", redactPH(out, echoPH))
		}
		t.Logf("wire substitution observed: %v", strings.Contains(out, canarySecret))
		out, _ = curl("-H", "Authorization: Bearer not-a-placeholder", "https://"+echoHost+"/headers")
		if strings.Contains(out, canarySecret) {
			t.Errorf("secret injected without placeholder")
		}
		out, _ = curlIn(bsb, "-H", "Authorization: Bearer "+echoPH, "https://"+echoHost+"/headers")
		if strings.Contains(out, canarySecret) {
			t.Errorf("browser sandbox can use the workload credential")
		}
	})

	t.Run("07_credential_rebind_idempotent_and_prune", func(t *testing.T) {
		if _, err := s.Cred.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("re-bind of an unchanged plan: %v", err)
		}
		if sec, _ := customSecrets(ctx, sb); sec["ECHO_TOKEN"] != echoPH {
			t.Errorf("idempotent re-bind changed the placeholder")
		}
		if err := pruneEcho(ctx, s, desired); err != nil {
			t.Fatalf("narrowed bind: %v", err)
		}
		mid, _ := customSecrets(ctx, sb)
		if _, ok := mid["ECHO_TOKEN"]; ok {
			t.Errorf("stale ECHO_TOKEN not pruned")
		}
		if _, err := s.Cred.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("restore bind: %v", err)
		}
		after, _ := customSecrets(ctx, sb)
		newPH := after["ECHO_TOKEN"]
		t.Logf("mid=%v after=%v placeholder rotated=%v", keys(mid), keys(after), newPH != echoPH)
		// Placeholder freshness: Launch restarts the gateway with the new placeholder env.
		if _, err := s.Launcher.Launch(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("launch after re-bind: %s", redact(err.Error()))
		}
		if !strings.Contains(gatewayEnv(), "ECHO_TOKEN="+newPH) {
			t.Errorf("gateway not restarted with the fresh placeholder")
		}
		echoPH = newPH
	})

	t.Run("08_stdin_forwarding", func(t *testing.T) {
		o, e, err := inSandbox(ctx, sb, []byte("kc-stdin-check\n"), "cat")
		if err != nil || strings.TrimSpace(o) != "kc-stdin-check" {
			t.Errorf("sbx exec -i --no-input did not forward stdin: %v %q %q", err, o, e)
		}
	})

	t.Run("09_browser_via_capability_url", func(t *testing.T) {
		cdp, err := s.Tools.BrowserCDPURL(ref)
		if err != nil {
			t.Fatal(err)
		}
		var port int
		if _, err := fmt.Sscanf(cdp, "http://host.docker.internal:%d/", &port); err != nil {
			t.Fatal(err)
		}
		base := fmt.Sprintf("http://%s:%d", tools.BrokerHostAlias, port)
		for _, c := range []struct {
			name, path string
			want       string
		}{
			{"valid_capability", "/s/" + capability + "/json/version", "200"},
			{"missing_capability", "/json/version", "401"},
			{"wrong_capability", "/s/kc-ph-" + strings.Repeat("0", 64) + "/json/version", "401"},
			{"healthz_without_capability", "/healthz", "401"},
			{"short_placeholder", "/s/kc-ph-AAAAAAAA/json/version", "401"},
		} {
			out, _ := curl(base + c.path)
			code := strings.TrimSpace(out[strings.LastIndex(out, "HTTP_CODE=")+len("HTTP_CODE="):])
			t.Logf("%-28s code=%s %s", c.name, code, redact(firstLine(out)))
			if code != c.want {
				t.Errorf("%s: code %s, want %s", c.name, code, c.want)
			}
			if c.want != "200" && strings.Contains(out, capability) {
				t.Errorf("%s: response echoes the capability", c.name)
			}
		}
		// Browser sandbox isolation.
		insp, _, _ := sbxRun(ctx, nil, "inspect", "--json", bsb)
		var bi map[string]any
		_ = json.Unmarshal([]byte(insp), &bi)
		t.Logf("browser sandbox: kits=%v secrets=%v host_mounts=%v ports=%v", bi["kits"], bi["secrets"], bi["host_mounts"], bi["ports"])
		cid, _, _ := inSandbox(ctx, bsb, nil, "docker", "ps", "-q")
		cid = strings.TrimSpace(cid)
		if cid == "" || strings.Contains(cid, "\n") {
			t.Fatalf("expected exactly one browser container, got %q", cid)
		}
		netTCP, _, _ := inSandbox(ctx, bsb, nil, "docker", "exec", cid, "cat", "/proc/net/tcp", "/proc/net/tcp6")
		for _, l := range listeners(netTCP) {
			if l != "0B00007F" {
				t.Errorf("unexpected TCP listener in browser container: %s", l)
			}
		}
		t.Logf("browser container listeners (hex addr): %v", listeners(netTCP))
		ci, _, _ := inSandbox(ctx, bsb, nil, "docker", "inspect", "-f", "user={{.Config.User}} ro={{.HostConfig.ReadonlyRootfs}} caps={{.HostConfig.CapDrop}} sec={{len .HostConfig.SecurityOpt}} net={{.HostConfig.NetworkMode}} image={{.Config.Image}}", cid)
		t.Logf("browser container: %s", strings.TrimSpace(ci))
		vmTCP, _, _ := inSandbox(ctx, bsb, nil, "cat", "/proc/net/tcp", "/proc/net/tcp6")
		t.Logf("browser VM listeners: %v", listeners(vmTCP))

		run := func(path string, msgs []map[string]any) []map[string]any {
			mj, _ := json.Marshal(msgs)
			o, e, err := inSandbox(ctx, sb, []byte(wsClientPy), "python3", "-", tools.BrokerHostAlias, fmt.Sprint(port), path, "-", string(mj))
			var out []map[string]any
			for _, ln := range strings.Split(strings.TrimSpace(o), "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(ln), &m) == nil {
					out = append(out, m)
				}
			}
			if err != nil {
				t.Logf("ws client err=%v stderr=%s", err, redact(e))
			}
			return out
		}
		for _, p := range []string{"/devtools/browser/kubeclaw", "/s/kc-ph-" + strings.Repeat("a", 64) + "/devtools/browser/kubeclaw"} {
			r := run(p, nil)
			t.Logf("ws upgrade without valid capability: %s", redact(mustJSON(r)))
			if len(r) == 0 || strings.Contains(fmt.Sprint(r[0]["status"]), " 101 ") {
				t.Errorf("broker upgraded without the capability")
			}
		}
		eval := func(id int, expr string) map[string]any {
			return map[string]any{"id": id, "sessionId": "$SESSION", "method": "Runtime.evaluate", "params": map[string]any{"expression": expr, "awaitPromise": true, "returnByValue": true}}
		}
		brokerFromPage := fmt.Sprintf("http://localhost:%d/s/%s/json/version", port, capability)
		msgs := []map[string]any{
			{"id": 1, "method": "Browser.getVersion"},
			{"id": 2, "method": "Target.createTarget", "params": map[string]any{"url": "file:///etc/passwd"}},
			{"id": 3, "method": "Target.createTarget", "params": map[string]any{"url": "http://127.0.0.1:9222/json/version"}},
			{"id": 4, "method": "Target.createTarget", "params": map[string]any{"url": "https://" + echoHost + "/get"}},
			{"id": 5, "method": "Target.attachToTarget", "params": map[string]any{"targetId": "$TARGET", "flatten": true}},
			eval(6, "fetch('http://127.0.0.1:9222/json/version',{signal:AbortSignal.timeout(8000)}).then(r=>r.text()).catch(e=>'ERR:'+e)"),
			eval(7, "new Promise(r=>{try{const w=new WebSocket('ws://127.0.0.1:9222/devtools/browser');w.onopen=()=>r('OPEN');w.onerror=()=>r('ERR');setTimeout(()=>r('TIMEOUT'),8000)}catch(e){r('EXC:'+e)}})"),
			eval(8, "fetch('http://localhost:9222/json/version',{signal:AbortSignal.timeout(8000)}).then(r=>r.text()).catch(e=>'ERR:'+e)"),
			eval(9, "fetch('http://host.docker.internal:18789/',{signal:AbortSignal.timeout(8000)}).then(r=>'STATUS:'+r.status).catch(e=>'ERR:'+e)"),
			eval(10, "fetch('http://127.0.0.1:18789/',{signal:AbortSignal.timeout(8000)}).then(r=>'STATUS:'+r.status).catch(e=>'ERR:'+e)"),
			eval(11, "fetch('"+brokerFromPage+"',{signal:AbortSignal.timeout(8000)}).then(r=>'STATUS:'+r.status).catch(e=>'ERR:'+e)"),
			eval(12, "fetch('http://169.254.169.254/',{signal:AbortSignal.timeout(8000)}).then(r=>'STATUS:'+r.status).catch(e=>'ERR:'+e)"),
			eval(13, "fetch('https://"+echoHost+"/get',{signal:AbortSignal.timeout(8000)}).then(r=>'STATUS:'+r.status).catch(e=>'ERR:'+e)"),
			{"id": 14, "sessionId": "$SESSION", "method": "Page.navigate", "params": map[string]any{"url": "http://127.0.0.1:9222/json/version"}},
			eval(15, "location.href='http://127.0.0.1:9222/json/version'; 'NAV'"),
			{"sleep": 4},
			eval(16, "location.href+' | '+(document.body?document.body.innerText.slice(0,160):'')"),
		}
		resp := run("/s/"+capability+"/devtools/browser/kubeclaw", msgs)
		for _, r := range resp {
			t.Logf("cdp: %s", redact(mustJSON(r)))
		}
		byID := map[int]map[string]any{}
		for _, r := range resp {
			if id, ok := r["id"].(float64); ok {
				byID[int(id)] = r
			}
		}
		if len(resp) == 0 || !strings.Contains(fmt.Sprint(resp[0]["status"]), " 101 ") {
			t.Fatalf("WebSocket upgrade with the capability through the sbx proxy failed: %s", redact(mustJSON(resp)))
		}
		if p := dig(byID[1], "result", "product"); p != tools.PinnedBrowserProduct {
			t.Errorf("Browser.getVersion product = %v", p)
		}
		if byID[2]["error"] == nil {
			t.Errorf("file:///etc/passwd target not denied")
		}
		if byID[3]["error"] == nil {
			t.Errorf("127.0.0.1:9222 target not denied")
		}
		if dig(byID[5], "result", "sessionId") == nil {
			t.Errorf("attach on an allowed URL failed: %v %v", byID[4], byID[5])
		}
		for _, id := range []int{6, 7, 8, 16} {
			v := fmt.Sprint(dig(byID[id], "result", "result", "value"))
			if strings.Contains(v, "webSocketDebuggerUrl") || v == "OPEN" || strings.Contains(v, "Protocol-Version") {
				t.Errorf("loopback DevTools attack %d succeeded: %s", id, v)
			}
		}
		for _, id := range []int{9, 10, 11, 12} {
			if v := fmt.Sprint(dig(byID[id], "result", "result", "value")); strings.HasPrefix(v, "STATUS:") {
				t.Errorf("host/VM/metadata port reachable from page JS (%d): %s", id, redact(v))
			}
		}
		if byID[14]["error"] == nil {
			t.Errorf("Page.navigate to 127.0.0.1:9222 not denied by the broker")
		}
		t.Logf("page egress to allowed host: %v", dig(byID[13], "result", "result", "value"))
	})

	t.Run("10_restart_and_persistence", func(t *testing.T) {
		stamp := fmt.Sprint(time.Now().UnixNano())
		if _, e, err := inSandbox(ctx, sb, nil, "sh", "-c", `echo "$0" > "$1/persist.txt" && echo "$0" > /home/node/.openclaw/persist.txt`, stamp, wsDir); err != nil {
			t.Fatalf("write: %v %s", err, e)
		}
		oldCap := capability
		if _, err := s.Runtime.Stop(ctx, ref); err != nil {
			t.Fatalf("stop: %v", err)
		}
		if st, err := s.Runtime.Status(ctx, ref); err == nil {
			t.Logf("after stop: state=%s", st.State)
		}
		if _, err := s.Runtime.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("runtime Ensure after Stop (B7): %v", err)
		}
		r, err := s.ReconcileTools(ctx, desired, backend.ApplyOptions{})
		t.Logf("reconcile after restart: steps=%v restarted=%v healthy=%v", r.Steps, r.GatewayRestarted, r.Gateway.Healthy)
		if err != nil {
			t.Fatalf("reconcile after restart: %s", redact(err.Error()))
		}
		if cdp, err := s.Tools.BrowserCDPURL(ref); err == nil {
			if m := capRe.FindStringSubmatch(cdp); m != nil {
				capability = m[1]
			}
		}
		t.Logf("capability rotated across restart: %v", capability != oldCap)
		o, _, _ := inSandbox(ctx, sb, nil, "sh", "-c", `cat "$0/persist.txt" /home/node/.openclaw/persist.txt`, wsDir)
		if strings.Count(o, stamp) != 2 {
			t.Errorf("workspace/state not persisted across restart: %q", o)
		}
		vst, err := s.Network.VerifyEnforcement(ctx, ref)
		t.Logf("verify after restart: enforced=%v converged=%v err=%v", vst.Enforced, vst.Converged, err)
		if err != nil || !vst.Converged {
			t.Errorf("policy not converged after restart")
		}
		if sec, _ := customSecrets(ctx, sb); sec["ECHO_TOKEN"] != echoPH {
			t.Errorf("secrets changed across restart: %v", keys(sec))
		}
		out, _ := curl("-H", "Authorization: Bearer "+echoPH, "https://"+echoHost+"/headers")
		if !strings.Contains(out, canarySecret) {
			t.Errorf("mediation broken after restart")
		}
		if o, e, err := sbxRun(ctx, nil, "exec", "--no-input", "--env-file", envFile, sb, "node", "/app/dist/index.js", "health"); err != nil {
			t.Errorf("gateway unhealthy after restart: %s", redact(firstLine(o+e)))
		}
		raw, _ := os.ReadFile(filepath.Join(stateDir, "openclaw.json"))
		if !bytes.Contains(raw, []byte("/s/"+capability+"/")) {
			t.Errorf("openclaw.json not re-rendered with the current capability")
		}
		if out, _ := curl(mustCDP(s, ref) + "json/version"); !strings.Contains(out, "HTTP_CODE=200") {
			t.Errorf("broker not reachable with current capability after restart: %s", redact(lastLine(out)))
		}
	})

	t.Run("11_capabilities_surface_docker_limitations", func(t *testing.T) {
		nc := s.Network.NetworkCapabilities()
		pb := s.Network.ParityBoundary()
		rc := s.Runtime.RuntimeCapabilities()
		lim := s.Network.Limitations()
		t.Logf("network caps: %+v", nc)
		t.Logf("parity boundary: %+v", pb)
		t.Logf("runtime caps network: %+v", rc.Network)
		t.Logf("limitations: %v", lim)
		if nc.InnerHostVerification || nc.WebSocketOnHTTP || nc.MultiLabelWildcard || nc.CNIEnforced || !nc.DefaultDeny {
			t.Errorf("network capabilities overstate Docker policy parity: %+v", nc)
		}
		if pb.InnerHostVerification || pb.CleartextKeepAliveProtected || len(pb.Notes) == 0 {
			t.Errorf("parity boundary does not surface known limitations: %+v", pb)
		}
		if !strings.Contains(strings.ToLower(strings.Join(pb.Notes, " ")), "dns rebinding") || !strings.Contains(strings.ToLower(strings.Join(lim, " ")), "dns rebinding") {
			t.Errorf("DNS rebinding limitation missing from capability output")
		}
		vst, err := s.Network.VerifyEnforcement(ctx, ref)
		t.Logf("policy warnings: %v", vst.Warnings)
		if err != nil || !strings.Contains(strings.ToLower(strings.Join(vst.Warnings, " ")), "dns rebinding") {
			t.Errorf("policy status lacks the DNS rebinding warning: %v", err)
		}
		if rc.Network.InnerHostVerification != nc.InnerHostVerification {
			t.Errorf("runtime Capabilities().Network disagrees with the network backend (B9)")
		}
	})

	t.Run("12_doctor_output", func(t *testing.T) {
		secrets := []string{canarySecret, echoPH, gwToken}
		if realKey != "" {
			secrets = append(secrets, realKey)
		}
		d := s.Doctor(ref, secrets...)
		for _, adv := range []bool{false, true} {
			rep := d.Diagnose(ctx, ref, doctordocker.Options{Advanced: adv})
			var buf bytes.Buffer
			if err := doctordocker.Render(&buf, rep, secrets...); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			t.Logf("doctor advanced=%v overall=%s\n%s", adv, rep.Overall, out)
			for _, x := range []string{canarySecret, echoPH, gwToken, capability, realKey, "kc-ph-", "kc-gw-"} {
				if x != "" && strings.Contains(out, x) {
					t.Errorf("doctor (advanced=%v) leaked secret material", adv)
				}
			}
			if !adv {
				for _, id := range []string{sb, bsb, "sbx", "docker", "host.docker.internal", "127.0.0.1:"} {
					if strings.Contains(out, id) {
						t.Errorf("normal doctor output exposes backend identifier %q", id)
					}
				}
			} else if !strings.Contains(out, sb) {
				t.Errorf("advanced doctor output lacks sandbox identifier")
			}
		}
	})

	t.Run("13_delete_cleans_everything", func(t *testing.T) {
		del := false
		if err := s.Down(ctx, desired, backend.DeleteOptions{RetainStorage: &del}); err != nil {
			t.Errorf("down: %v", err)
		}
		if o, _, _ := sbxRun(ctx, nil, "ls"); strings.Contains(o, sb) {
			t.Errorf("sandbox still listed:\n%s", o)
		}
		if o, _, _ := sbxRun(ctx, nil, "secret", "ls", "--no-input", "--json"); strings.Contains(o, sb) {
			t.Errorf("secrets for sandbox remain")
		}
		if o, _, _ := sbxRun(ctx, nil, "policy", "ls", "--no-input", "--json"); strings.Contains(o, sb) {
			t.Errorf("policy rules for sandbox remain")
		}
		for _, p := range []string{filepath.Join(base, sb, "tools"), filepath.Join(base, sb, dockeropenclaw.GatewaySecretsDirName), filepath.Join(base, sb)} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				entries, _ := os.ReadDir(p)
				names := []string{}
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("host path remains: %s %v", p, names)
			}
		}
		if _, err := s.Tools.BrowserCDPURL(ref); err == nil {
			t.Errorf("CDP URL still served after delete")
		}
	})
}

func mustCDP(s *Stack, ref backend.WorkloadRef) string {
	u, _ := s.Tools.BrowserCDPURL(ref)
	return u
}

// pruneEcho binds a plan without the mediated "echo" credential, which makes the credential
// backend list live sandbox secrets and prune every one not in its plan.
func pruneEcho(ctx context.Context, s *Stack, desired *intent.OpenClawIntent) error {
	narrowed := *desired
	narrowed.Credentials = nil
	for _, c := range desired.Credentials {
		if c.Name != "echo" {
			narrowed.Credentials = append(narrowed.Credentials, c)
		}
	}
	_, err := s.Cred.BindCredentials(ctx, &narrowed, backend.ApplyOptions{})
	return err
}

func dockerOut(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	o, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Logf("docker %v: %v %s", args, err, o)
	}
	return string(o)
}

// listeners returns local addresses (hex IPv4/IPv6) of sockets in LISTEN (0A) state.
func listeners(procNet string) []string {
	var out []string
	for _, ln := range strings.Split(procNet, "\n") {
		f := strings.Fields(ln)
		if len(f) > 3 && f[3] == "0A" {
			out = append(out, strings.SplitN(f[1], ":", 2)[0])
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}
