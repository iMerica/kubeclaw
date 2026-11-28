package openclaw

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

func b5Launcher(t *testing.T, base string, runner *fakeSBXRunner, env func(backend.WorkloadRef) (map[string]string, error)) *Launcher {
	t.Helper()
	l := New(Config{ModelGatewayEndpoint: testModelGW,
		BrowserCDPURLFunc:         testCDPURLFunc,
		GatewayPlaceholderEnvFunc: env,
		BaseDir:                   base,
		Runner:                    runner,
		StartupTimeout:            time.Second,
		PollInterval:              5 * time.Millisecond,
	})
	t.Cleanup(l.Close)
	return l
}

func gatewayExecCalls(r *fakeSBXRunner) [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]string
	for _, c := range r.calls {
		if len(c.Args) > 0 && c.Args[0] == "exec" && slices.Equal(extractExecCommand(c.Args), GatewayArgv()) {
			out = append(out, c.Args)
		}
	}
	return out
}

func allArgv(r *fakeSBXRunner) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, c := range r.calls {
		b.WriteString(strings.Join(c.Args, " "))
		b.WriteString("\n")
	}
	return b.String()
}

// B5: placeholders go on the gateway exec as -e NAME=<placeholder>; the gateway token is
// provisioned through a host-only 0600 --env-file and never appears in argv.
func TestW3P07B5PlaceholderEnvAndGatewayToken(t *testing.T) {
	base := t.TempDir()
	runner := newHealthyFakeRunner()
	env := map[string]string{"ECHO_TOKEN": "kc-ph-echo1234", "KUBECLAW_BROWSER_BROKER_TOKEN": "kc-ph-brok3r00", testModelEnvName: testModelEnvValue}
	l := b5Launcher(t, base, runner, func(backend.WorkloadRef) (map[string]string, error) { return env, nil })
	in := testLocalIntent("b5")
	ref := backend.WorkloadRefFromIntent(in)
	sb, _ := dockerruntime.SandboxNameForRef(ref)
	if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	execs := gatewayExecCalls(runner)
	if len(execs) != 1 {
		t.Fatalf("gateway execs = %v", execs)
	}
	envFile := filepath.Join(base, sb, GatewaySecretsDirName, GatewayEnvFileName)
	joined := strings.Join(execs[0], " ")
	for _, want := range []string{"--env-file " + envFile, "-e ECHO_TOKEN=kc-ph-echo1234", "-e KUBECLAW_BROWSER_BROKER_TOKEN=kc-ph-brok3r00"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("gateway argv %q missing %q", joined, want)
		}
	}
	fi, err := os.Lstat(envFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("env file: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(envFile)
	tok := strings.TrimSpace(strings.TrimPrefix(string(raw), GatewayTokenEnv+"="))
	if !gatewayTokenPattern.MatchString(tok) {
		t.Fatalf("token shape %q", tok)
	}
	argv := allArgv(runner)
	if strings.Contains(argv, tok) || strings.Contains(argv, GatewayTokenEnv+"=") {
		t.Fatal("gateway token leaked into argv")
	}
	if !strings.Contains(argv, "--env-file "+envFile+" "+sb+" node /app/dist/index.js health") {
		t.Fatalf("health probe lacks env file: %s", argv)
	}

	// Token is stable across relaunch; unchanged placeholders do not restart the gateway.
	if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(envFile)
	if string(raw2) != string(raw) || len(gatewayExecCalls(runner)) != 1 {
		t.Fatalf("token rotated or gateway restarted without change")
	}

	// A changed placeholder restarts the gateway with the new value.
	env = map[string]string{"ECHO_TOKEN": "kc-ph-echo5678", "KUBECLAW_BROWSER_BROKER_TOKEN": "kc-ph-brok3r00", testModelEnvName: testModelEnvValue}
	if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// The gateway exec is recorded by a background goroutine; wait for it (test race fix).
	for i := 0; i < 200 && len(gatewayExecCalls(runner)) < 2; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	execs = gatewayExecCalls(runner)
	if len(execs) != 2 || !slices.Contains(execs[1], "ECHO_TOKEN=kc-ph-echo5678") {
		t.Fatalf("gateway not restarted on placeholder change: %v", execs)
	}

	if err := l.DeleteGatewaySecrets(ref); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Dir(envFile)); !os.IsNotExist(err) {
		t.Fatal("gateway secrets dir not removed")
	}
}

// B5 negatives: only kc-ph-* values and non-reserved names ever reach argv.
func TestW3P07B5RejectsNonPlaceholderEnv(t *testing.T) {
	cases := map[string]map[string]string{
		"real secret value":        {"ECHO_TOKEN": "sk-live-0123456789abcdef"},
		"gateway token value":      {"ECHO_TOKEN": "kc-gw-" + strings.Repeat("a", 64)},
		"short placeholder":        {"ECHO_TOKEN": "kc-ph-x"},
		"placeholder with suffix":  {"ECHO_TOKEN": "kc-ph-abcd1234 --x"},
		"placeholder with newline": {"ECHO_TOKEN": "kc-ph-abcd1234\nX=1"},
		"empty value":              {"ECHO_TOKEN": ""},
		"gateway token name":       {GatewayTokenEnv: "kc-ph-abcd1234"},
		"node options":             {"NODE_OPTIONS": "kc-ph-abcd1234"},
		"ld preload":               {"LD_PRELOAD": "kc-ph-abcd1234"},
		"proxy override":           {"HTTPS_PROXY": "kc-ph-abcd1234"},
		"openclaw prefix":          {"OPENCLAW_CONFIG_PATH": "kc-ph-abcd1234"},
		"lowercase name":           {"echo_token": "kc-ph-abcd1234"},
		"name with equals":         {"A=B": "kc-ph-abcd1234"},
		"flag-like name":           {"-e": "kc-ph-abcd1234"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			runner := newHealthyFakeRunner()
			l := b5Launcher(t, t.TempDir(), runner, func(backend.WorkloadRef) (map[string]string, error) { return env, nil })
			if _, err := l.Launch(context.Background(), testLocalIntent("neg"), backend.ApplyOptions{}); err == nil {
				t.Fatal("accepted")
			}
			if len(gatewayExecCalls(runner)) != 0 {
				t.Fatal("gateway launched")
			}
			for _, v := range env {
				if v != "" && strings.Contains(allArgv(runner), v) {
					t.Fatal("value reached argv")
				}
			}
		})
	}
	t.Run("source error", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		l := b5Launcher(t, t.TempDir(), runner, func(backend.WorkloadRef) (map[string]string, error) { return nil, errors.New("boom") })
		if _, err := l.Launch(context.Background(), testLocalIntent("neg"), backend.ApplyOptions{}); err == nil || len(gatewayExecCalls(runner)) != 0 {
			t.Fatal("accepted")
		}
	})
}

// B5 negatives: a tampered or symlinked gateway env file or dir is refused, never followed.
func TestW3P07B5EnvFileTamperFailsClosed(t *testing.T) {
	in := testLocalIntent("tamper")
	sb, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(in))
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte(GatewayTokenEnv+"=kc-gw-"+strings.Repeat("b", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setups := map[string]func(dir string) error{
		"symlink file": func(dir string) error { return os.Symlink(outside, filepath.Join(dir, GatewayEnvFileName)) },
		"world readable": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, GatewayEnvFileName), []byte(GatewayTokenEnv+"=kc-gw-"+strings.Repeat("c", 64)+"\n"), 0o644)
		},
		"extra env": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, GatewayEnvFileName), []byte(GatewayTokenEnv+"=kc-gw-"+strings.Repeat("c", 64)+"\nNODE_OPTIONS=--require=/x\n"), 0o600)
		},
		"weak token": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, GatewayEnvFileName), []byte(GatewayTokenEnv+"=abc\n"), 0o600)
		},
	}
	for name, setup := range setups {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, sb, GatewaySecretsDirName)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := setup(dir); err != nil {
				t.Fatal(err)
			}
			runner := newHealthyFakeRunner()
			l := b5Launcher(t, base, runner, nil)
			if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err == nil || len(gatewayExecCalls(runner)) != 0 {
				t.Fatal("tampered env file accepted")
			}
		})
	}
	t.Run("symlink dir", func(t *testing.T) {
		base := t.TempDir()
		if err := os.MkdirAll(filepath.Join(base, sb), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(outside), filepath.Join(base, sb, GatewaySecretsDirName)); err != nil {
			t.Fatal(err)
		}
		runner := newHealthyFakeRunner()
		l := b5Launcher(t, base, runner, nil)
		if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err == nil {
			t.Fatal("symlinked dir accepted")
		}
		if err := l.DeleteGatewaySecrets(backend.WorkloadRefFromIntent(in)); err == nil {
			t.Fatal("delete followed symlinked dir")
		}
		if _, err := os.Stat(outside); err != nil {
			t.Fatal("outside file removed")
		}
	})
}
