package tools

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type toolCall struct {
	Bin  string
	Args []string
}

type fakeToolsRunner struct {
	mu              sync.Mutex
	calls           []toolCall
	browserRunning  bool
	failGit         bool
	failDockerRun   bool
	userAgent       string
	stdins          []string
	seccompSHA      string // overrides sha256sum output when set
	seccompWritable bool
	runImage        string // overrides inspected image when set
	failSecret      bool
	// ADR-015 browser sandbox fakes.
	sandboxInspect string   // overrides `sbx inspect --json` output for the browser sandbox
	sandboxMissing bool     // first inspect reports not found
	policyRules    string   // overrides `sbx policy ls --json <sb>` rules JSON array
	imageAbsent    bool     // `docker image inspect` fails until a pull
	pullDigests    string   // RepoDigests reported after a pull
	keepRules      bool     // policy rm silently does nothing
	addedRules     []string // ids handed out by policy allow
}

func (f *fakeToolsRunner) lastUserAgent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.userAgent
}

func (f *fakeToolsRunner) Run(_ context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, toolCall{
		Bin:  spec.Bin,
		Args: slices.Clone(spec.Args),
	})
	if len(spec.Stdin) > 0 {
		f.stdins = append(f.stdins, string(spec.Stdin))
	}
	f.mu.Unlock()

	if r, ok := f.browserSandboxFake(spec); ok {
		return r, nil
	} else if r.ExitCode != 0 {
		return r, errors.New("exit status 1")
	}
	if base := filepath.Base(spec.Bin); base == "sbx" && len(spec.Args) > 1 && spec.Args[0] == "secret" {
		if spec.Args[1] == "set-custom" && f.failSecret {
			return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("secret store unavailable")}, errors.New("exit status 1")
		}
		if spec.Args[1] == "set-custom" {
			return dockerruntime.CommandResult{Stdout: []byte("kc-ph-BrokerTok3n\n")}, nil
		}
		return dockerruntime.CommandResult{}, nil
	}

	base := strings.ToLower(filepath.Base(spec.Bin))
	if base == "sh" || base == "bash" || slices.Contains(spec.Args, "-c") {
		return dockerruntime.CommandResult{ExitCode: 125}, errors.New("forbidden shell execution")
	}

	// Unwrap `sbx exec --no-input <sandbox> <cmd...>` if present.
	cmdArgs := spec.Args
	if base == "sbx" && len(cmdArgs) >= 4 && cmdArgs[0] == "exec" {
		for i := 1; i < len(cmdArgs); i++ {
			if cmdArgs[i] == "--no-input" {
				continue
			}
			cmdArgs = cmdArgs[i+1:]
			break
		}
	}

	if len(cmdArgs) == 0 {
		return dockerruntime.CommandResult{ExitCode: 1}, errors.New("empty command")
	}

	switch cmdArgs[0] {
	case "sha256sum":
		f.mu.Lock()
		sum := f.seccompSHA
		f.mu.Unlock()
		if sum == "" {
			sum = embeddedSeccompSHA()
		}
		return dockerruntime.CommandResult{Stdout: []byte(sum + "  " + cmdArgs[1] + "\n")}, nil
	case "test":
		f.mu.Lock()
		w := f.seccompWritable
		f.mu.Unlock()
		if w {
			return dockerruntime.CommandResult{}, nil
		}
		return dockerruntime.CommandResult{ExitCode: 1}, errors.New("exit status 1")
	case "git":
		if f.failGit {
			return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("git error")}, errors.New("git error")
		}
		if len(cmdArgs) >= 2 && cmdArgs[1] == "--version" {
			return dockerruntime.CommandResult{Stdout: []byte("git version 2.39.5\n")}, nil
		}
		return dockerruntime.CommandResult{}, nil

	case "docker":
		if len(cmdArgs) < 2 {
			return dockerruntime.CommandResult{ExitCode: 1}, errors.New("missing docker subcommand")
		}
		switch cmdArgs[1] {
		case "inspect":
			f.mu.Lock()
			running := f.browserRunning
			f.mu.Unlock()
			if !running {
				return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("No such object")}, errors.New("exit status 1")
			}
			f.mu.Lock()
			img := f.runImage
			f.mu.Unlock()
			if img == "" {
				img = DefaultBrowserImage
			}
			return dockerruntime.CommandResult{Stdout: []byte(testContainerID + "|true|" + img + "\n")}, nil
		case "network":
			return dockerruntime.CommandResult{}, nil
		case "run":
			if f.failDockerRun {
				return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("docker run failed")}, errors.New("docker run failed")
			}
			f.mu.Lock()
			f.browserRunning = true
			for _, a := range cmdArgs {
				if strings.HasPrefix(a, "--user-agent=") {
					f.userAgent = strings.TrimPrefix(a, "--user-agent=")
				}
			}
			f.mu.Unlock()
			return dockerruntime.CommandResult{Stdout: []byte(testContainerID + "\n")}, nil
		case "rm":
			f.mu.Lock()
			f.browserRunning = false
			f.mu.Unlock()
			return dockerruntime.CommandResult{}, nil
		}
	}
	return dockerruntime.CommandResult{}, nil
}

func testToolsIntent(name string, shell, git, browser bool) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       name,
		Namespace:  "default",
		Generation: 3,
		Runtime: intent.RuntimeIntent{
			Target: intent.TargetLocal,
		},
		Isolation: intent.IsolationIntent{
			Level: intent.IsolationSandboxed,
		},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "example.com", Port: 443, Protocol: "https"},
			},
		},
		Tools: intent.ToolsIntent{
			Shell:   shell,
			Git:     git,
			Browser: browser,
		},
	}
}

func TestToolsEnablementDisabledLaunchesNothing(t *testing.T) {
	tmp := t.TempDir()
	runner := &fakeToolsRunner{}
	m := NewManager(Config{
		BaseDir: tmp,
		Runner:  runner,
	})
	defer m.Close()

	// All tools disabled => DryRun and live Reconcile launch NOTHING (zero commands).
	disabled := testToolsIntent("notools", false, false, false)
	dry, err := m.Reconcile(context.Background(), disabled, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Reconcile failed: %v", err)
	}
	if dry.ShellEnabled || dry.GitEnabled || dry.BrowserEnabled || dry.BrowserReady {
		t.Fatalf("expected all tools disabled, got %+v", dry)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 commands for disabled tools DryRun, got %+v", runner.calls)
	}

	st, err := m.Reconcile(context.Background(), disabled, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if st.ShellEnabled || st.GitEnabled || st.BrowserEnabled || st.BrowserReady {
		t.Fatalf("expected all tools disabled, got %+v", st)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 commands when all tools are disabled in intent, got %+v", runner.calls)
	}
}

func TestToolsEnablementMatchesIntentMatrix(t *testing.T) {
	cases := []struct {
		name    string
		shell   bool
		git     bool
		browser bool
	}{
		{"shell_only", true, false, false},
		{"git_only", false, true, false},
		{"browser_only", false, false, true},
		{"all_enabled", true, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			runner := &fakeToolsRunner{}
			m := NewManager(Config{
				BaseDir:       tmp,
				Runner:        runner,
				StreamStarter: &fakeBrowserStreams{runner: runner},
			})
			defer m.Close()

			in := testToolsIntent("matrix", tc.shell, tc.git, tc.browser)
			st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("Reconcile failed: %v", err)
			}
			if st.ShellEnabled != tc.shell || st.GitEnabled != tc.git || st.BrowserEnabled != tc.browser {
				t.Fatalf("ToolsStatus mismatch: got shell=%v git=%v browser=%v, want %v/%v/%v",
					st.ShellEnabled, st.GitEnabled, st.BrowserEnabled, tc.shell, tc.git, tc.browser)
			}
			if st.BrowserReady != tc.browser {
				t.Fatalf("BrowserReady = %v, want %v", st.BrowserReady, tc.browser)
			}

			sawGit := false
			sawBrowserRun := false
			for _, c := range runner.calls {
				joined := strings.Join(c.Args, " ")
				if strings.Contains(joined, "git --version") {
					sawGit = true
				}
				if strings.Contains(joined, "docker run") {
					sawBrowserRun = true
					// Every browser run call MUST pass full NT-10 static audit!
					if err := AuditBrowserCommandSpec(dockerruntime.CommandSpec{Bin: c.Bin, Args: c.Args}); err != nil {
						t.Fatalf("launched browser command failed NT-10 audit: %v", err)
					}
				}
			}
			if sawGit != tc.git {
				t.Fatalf("sawGit = %v, want %v", sawGit, tc.git)
			}
			if sawBrowserRun != tc.browser {
				t.Fatalf("sawBrowserRun = %v, want %v", sawBrowserRun, tc.browser)
			}
		})
	}
}

func TestToolsRepresentativeWorkflowAndNoDockerPublicFields(t *testing.T) {
	tmp := t.TempDir()
	runner := &fakeToolsRunner{}
	m := NewManager(Config{
		BaseDir:       tmp,
		Runner:        runner,
		StreamStarter: &fakeBrowserStreams{runner: runner},
	})
	defer m.Close()

	in := testToolsIntent("workflow", true, true, true)
	ref := backend.WorkloadRefFromIntent(in)

	// 1. Reconcile with all tools enabled.
	st, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if !st.BrowserReady || !st.BrowserSandboxVerified || !st.NoSandboxForbidden {
		t.Fatalf("unexpected browser readiness: %+v", st)
	}
	if !strings.HasPrefix(st.BrowserBrokerEndpoint, "http://127.0.0.1:") {
		t.Fatalf("unexpected broker endpoint %q", st.BrowserBrokerEndpoint)
	}

	// 2. Status returns identical neutral status.
	got, err := m.Status(context.Background(), ref)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if got.BrowserBrokerEndpoint != st.BrowserBrokerEndpoint || !got.BrowserReady {
		t.Fatalf("unexpected Status: %+v", got)
	}

	// 3. Toggle browser off -> tears down separate browser container cleanly.
	in.Tools.Browser = false
	st2, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Reconcile(browser=false) failed: %v", err)
	}
	if st2.BrowserEnabled || st2.BrowserReady || runner.browserRunning {
		t.Fatalf("expected browser container removed when disabled: status=%+v running=%v", st2, runner.browserRunning)
	}

	// 4. Delete is idempotent.
	if err := m.Delete(context.Background(), ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := m.Status(context.Background(), ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Status after Delete = %v, want ErrNotFound", err)
	}

	// 5. Verify no Docker/SBX-specific public fields on ToolsStatus or intent.OpenClawIntent.
	for _, typ := range []reflect.Type{reflect.TypeOf(ToolsStatus{}), reflect.TypeOf(intent.OpenClawIntent{})} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "docker") || strings.Contains(name, "sbx") || strings.Contains(name, "container") {
				t.Fatalf("unexpected backend-specific public field %s.%s", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}

func TestNT10BrowserStaticArgvAuditNegativeCases(t *testing.T) {
	validArgs := validBrowserArgs()

	if err := AuditBrowserContainerArgs(validArgs); err != nil {
		t.Fatalf("valid browser args rejected: %v", err)
	}
	if err := AuditBrowserCommandSpec(dockerruntime.CommandSpec{
		Bin:  "sbx",
		Args: append([]string{"exec", "--no-input", "kubeclaw-default-app", "docker"}, validArgs...),
	}); err != nil {
		t.Fatalf("valid sbx-wrapped browser command rejected: %v", err)
	}

	replaceArg := func(oldVal, newVal string) []string {
		cp := slices.Clone(validArgs)
		for i := range cp {
			if cp[i] == oldVal {
				cp[i] = newVal
			}
		}
		return cp
	}
	removeArg := func(target string) []string {
		var out []string
		for _, a := range validArgs {
			if a != target {
				out = append(out, a)
			}
		}
		return out
	}

	negativeCases := []struct {
		name string
		spec dockerruntime.CommandSpec
	}{
		{
			name: "shell binary forbidden C-01",
			spec: dockerruntime.CommandSpec{Bin: "sh", Args: []string{"-c", "docker run ..."}},
		},
		{
			name: "sbx sh -c wrapper forbidden",
			spec: dockerruntime.CommandSpec{Bin: "sbx", Args: []string{"exec", "sb", "sh", "-c", "docker run"}},
		},
		{
			name: "no-sandbox flag forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--no-sandbox")},
		},
		{
			name: "disable-setuid-sandbox forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--disable-setuid-sandbox")},
		},
		{
			name: "run.sh entrypoint forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("socat", "/headless-shell/run.sh")},
		},
		{
			name: "seccomp unconfined forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("seccomp=/opt/kubeclaw/seccomp-chromium.json", "seccomp=unconfined")},
		},
		{
			name: "privileged flag forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "--privileged")},
		},
		{
			name: "cap-add SYS_ADMIN forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "--cap-add=SYS_ADMIN")},
		},
		{
			name: "missing cap-drop=ALL",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: removeArg("--cap-drop=ALL")},
		},
		{
			name: "missing no-new-privileges",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: removeArg("no-new-privileges")},
		},
		{
			name: "missing read-only",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: removeArg("--read-only")},
		},
		{
			name: "missing shm-size=512m",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: removeArg("--shm-size=512m")},
		},
		{
			name: "root user forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", "0:0")},
		},
		{
			name: "host network namespace forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "--network=host")},
		},
		{
			name: "latest image tag forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg(DefaultBrowserImage, "chromedp/headless-shell:latest")},
		},
		{
			name: "0.0.0.0 debugging address forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--remote-debugging-address=0.0.0.0")},
		},
		{
			name: "raw port 9222 published forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-p", "127.0.0.1:9222:9222")},
		},
		{
			name: "0.0.0.0 port publish forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-p", "0.0.0.0:9443:9443")},
		},
		{
			name: "workspace mount forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-v", "/tmp/ws:/workspace")},
		},
		{
			name: "openclaw state mount forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-v", "/tmp/st:/home/node/.openclaw")},
		},
		{
			name: "docker.sock mount forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-v", "/var/run/docker.sock:/var/run/docker.sock")},
		},
		{
			name: "secret env var forbidden",
			spec: dockerruntime.CommandSpec{Bin: "docker", Args: append(slices.Clone(validArgs), "-e", "GITHUB_TOKEN=ghp_1234567890abcdef1234567890")},
		},
	}

	for _, tc := range negativeCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := AuditBrowserCommandSpec(tc.spec); err == nil {
				t.Fatalf("expected NT-10 static audit to reject %s", tc.name)
			}
		})
	}

	// BrowserPolicy intent weakening must also fail closed.
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: &fakeToolsRunner{}})
	badIntent := testToolsIntent("badpolicy", false, false, true)
	badIntent.Tools.BrowserPolicy = &intent.BrowserIsolationIntent{
		SeparateSandbox:            true,
		AllowNoSandbox:             true,
		ReadOnlyRootFilesystem:     true,
		RunAsNonRoot:               true,
		DropAllCapabilities:        true,
		EgressFollowsNetworkPolicy: true,
	}
	if _, err := m.Reconcile(context.Background(), badIntent, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected AllowNoSandbox=true to fail closed with ErrPolicyViolation, got %v", err)
	}
}

func TestSecurityReviewRegressionsAuditAndManager(t *testing.T) {
	validArgs := validBrowserArgs()

	replaceArg := func(oldVal, newVal string) []string {
		cp := slices.Clone(validArgs)
		for i := range cp {
			if cp[i] == oldVal {
				cp[i] = newVal
			}
		}
		return cp
	}
	insertBeforeImage := func(extra ...string) []string {
		idx := slices.Index(validArgs, DefaultBrowserImage)
		out := make([]string, 0, len(validArgs)+len(extra))
		out = append(out, validArgs[:idx]...)
		out = append(out, extra...)
		out = append(out, validArgs[idx:]...)
		return out
	}

	// Finding 7: Exhaustive static-audit bypass regressions.
	bypassCases := []struct {
		name string
		spec dockerruntime.CommandSpec
	}{
		{"arbitrary non-docker/sbx binary", dockerruntime.CommandSpec{Bin: "/usr/bin/python3", Args: validArgs}},
		{"sbx with /bin/sh prefix", dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "--no-input", "kubeclaw-app", "/bin/sh", "-lc", "docker"}, validArgs...)}},
		{"sbx with zsh prefix", dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "kubeclaw-app", "zsh", "-c", "docker"}, validArgs...)}},
		{"sbx with extra -u root flag before docker", dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "-u", "root", "kubeclaw-app", "docker"}, validArgs...)}},
		{"untrusted image followed by pinned image", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("alpine:latest")}},
		{"docker flags placed after image", dockerruntime.CommandSpec{Bin: "docker", Args: []string{"run", DefaultBrowserImage, "--cap-drop=ALL", "--read-only", "--shm-size=512m", "--user", "1000:1000", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=/x/seccomp-chromium.json", "--entrypoint", "/headless-shell/headless-shell", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=9222"}}},
		{"leading whitespace on --user value", dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", " 0:0")}},
		{"leading whitespace --user=0:0 flag", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("  --user=0:0")}},
		{"leading whitespace --security-opt=seccomp=unconfined", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage(" --security-opt=seccomp=unconfined")}},
		{"space-separated --network host", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--network", "host")}},
		{"space-separated --pid host", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--pid", "host")}},
		{"container namespace sharing --ipc=container:agent", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--ipc=container:agent")}},
		{"attached short flag -u0:0", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("-u0:0")}},
		{"attached short flag -v/var/run/docker.sock:/x", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("-v/var/run/docker.sock:/x")}},
		{"attached short flag -p0.0.0.0:9222:9222", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("-p0.0.0.0:9222:9222")}},
		{"publish-all -P", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("-P")}},
		{"--volumes-from", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--volumes-from", "agent")}},
		{"--device", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--device", "/dev/kvm")}},
		{"port range covering 9222", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("-p", "127.0.0.1:9443:9220-9225")}},
		{"--read-only=false override", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--read-only=false")}},
		{"--security-opt no-new-privileges:false", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--security-opt", "no-new-privileges:false")}},
		{"--security-opt apparmor=unconfined", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--security-opt", "apparmor=unconfined")}},
		{"--security-opt label=disable", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--security-opt", "label=disable")}},
		{"--env-file forbidden", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--env-file", "/tmp/plain.env")}},
		{"non-root user 00:0 bypass", dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", "00:0")}},
		{"non-root user +0:0 bypass", dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", "+0:0")}},
		{"non-root user 1000:0 bypass", dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", "1000:0")}},
		{"non-root user 1000:root bypass", dockerruntime.CommandSpec{Bin: "docker", Args: replaceArg("1000:1000", "1000:root")}},
		{"duplicate --user last-wins root", dockerruntime.CommandSpec{Bin: "docker", Args: insertBeforeImage("--user", "0:0")}},
		{"single-dash -no-sandbox", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("-no-sandbox")}},
		{"--disable-setuid-sandbox=true", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--disable-setuid-sandbox=true")}},
		{"--disable-seccomp-filter-sandbox", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--disable-seccomp-filter-sandbox")}},
		{"--disable-namespace-sandbox", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--disable-namespace-sandbox")}},
		{"--no-zygote", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--no-zygote")}},
		{"--single-process", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--single-process")}},
		{"--remote-debugging-address=::", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--remote-debugging-address=::")}},
		{"space-separated --remote-debugging-address 0.0.0.0", dockerruntime.CommandSpec{Bin: "docker", Args: withChromiumFlags("--remote-debugging-address", "0.0.0.0")}},
	}
	for _, tc := range bypassCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := AuditBrowserCommandSpec(tc.spec); err == nil {
				t.Fatalf("expected AuditBrowserCommandSpec to reject %s", tc.name)
			}
		})
	}

	// Finding 6, 9, 10: Manager defaults Resolver != nil, rejects shell binary, stages seccomp outside /home/node/.openclaw,
	// and does not run `docker rm -f` when browser was never enabled.
	tmp := t.TempDir()
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: tmp, Runner: runner})
	defer m.Close()
	if m.cfg.Resolver == nil {
		t.Fatal("expected NewManager to default Resolver to NetHostResolver{}")
	}

	// Shell-only workload must NOT call `docker rm -f` when no browser was ever launched.
	if _, err := m.Reconcile(context.Background(), testToolsIntent("shellonly", true, false, false), backend.ApplyOptions{}); err != nil {
		t.Fatalf("Reconcile(shell only) failed: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 runner calls for shell-only without prior browser, got %+v", runner.calls)
	}

	// Seccomp profile is staged in dedicated non-agent-writable sibling tools dir (not openclaw-state).
	secHost, secCont, err := m.resolveSeccompPaths("kubeclaw-default-app")
	if err != nil {
		t.Fatalf("resolveSeccompPaths failed: %v", err)
	}
	if strings.Contains(secHost, ".openclaw") || strings.Contains(secHost, "openclaw-state") || strings.Contains(secCont, "/home/node/.openclaw") {
		t.Fatalf("seccomp must not be staged inside agent-writable .openclaw: host=%q container=%q", secHost, secCont)
	}

	// Shell SBXBinary or DockerBinary rejected fail-closed.
	badBinMgr := NewManager(Config{BaseDir: tmp, SBXBinary: "/bin/sh", Runner: runner})
	if _, err := badBinMgr.Reconcile(context.Background(), testToolsIntent("badbin", true, false, false), backend.ApplyOptions{}); err == nil {
		t.Fatal("expected shell SBXBinary to be rejected")
	}

	// kc-cdp-* token redaction in tool error messages.
	redacted := RedactToolSecrets("error using kc-cdp-0123456789abcdef0123456789abcdef failed")
	if strings.Contains(redacted, "0123456789abcdef") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected kc-cdp-* token to be redacted, got %q", redacted)
	}
}

// browserSandboxFake answers the ADR-015 browser sandbox commands. ok=false with ExitCode!=0
// signals a failing command; ok=false with ExitCode==0 means "not handled".
func (f *fakeToolsRunner) browserSandboxFake(spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, bool) {
	if filepath.Base(spec.Bin) != "sbx" || len(spec.Args) == 0 {
		return dockerruntime.CommandResult{}, false
	}
	a := spec.Args
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case a[0] == "inspect" && len(a) == 4:
		if f.sandboxMissing {
			f.sandboxMissing = false
			return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("error: sandbox '" + a[3] + "' not found")}, false
		}
		if f.sandboxInspect != "" {
			return dockerruntime.CommandResult{Stdout: []byte(f.sandboxInspect)}, true
		}
		return dockerruntime.CommandResult{Stdout: []byte(`{"name":"` + a[3] + `","kits":["` + dockerruntime.DefaultSBXShellKit + `"],"state":"running","secrets":null,"host_mounts":[],"runtime_mounts":[],"working_dir":"","ports":null,"mcp_servers":[]}`)}, true
	case a[0] == "create":
		return dockerruntime.CommandResult{Stdout: []byte("Created")}, true
	case a[0] == "rm":
		f.browserRunning = false
		return dockerruntime.CommandResult{Stdout: []byte("Removed")}, true
	case a[0] == "policy" && len(a) > 1 && a[1] == "ls":
		rules := f.policyRules
		if rules == "" {
			rules = "[]"
		}
		var live []string
		for _, id := range f.addedRules {
			live = append(live, `{"id":"`+id+`","scope":"sandbox:x","decision":"allow","resource_type":"network","resources":["registry-1.docker.io:443"]}`)
		}
		if len(live) > 0 {
			if rules == "[]" {
				rules = "[" + strings.Join(live, ",") + "]"
			} else {
				rules = strings.TrimSuffix(rules, "]") + "," + strings.Join(live, ",") + "]"
			}
		}
		return dockerruntime.CommandResult{Stdout: []byte(`{"rules":` + rules + `}`)}, true
	case a[0] == "policy" && len(a) > 1 && a[1] == "allow":
		var out []string
		for i := range strings.Split(a[len(a)-1], ",") {
			id := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
			f.addedRules = append(f.addedRules, id)
			out = append(out, "Added rule "+id+" to policy local")
		}
		return dockerruntime.CommandResult{Stdout: []byte(strings.Join(out, "\n"))}, true
	case a[0] == "policy" && len(a) > 1 && a[1] == "rm":
		if !f.keepRules {
			id := a[len(a)-1]
			f.addedRules = slices.DeleteFunc(f.addedRules, func(s string) bool { return s == id })
		}
		return dockerruntime.CommandResult{}, true
	case a[0] == "exec":
		// root staging steps and docker image ops inside the browser sandbox
		inner := a[1:]
		for len(inner) > 0 && strings.HasPrefix(inner[0], "-") {
			if inner[0] == "-u" {
				inner = inner[2:]
				continue
			}
			inner = inner[1:]
		}
		if len(inner) < 2 {
			return dockerruntime.CommandResult{}, false
		}
		cmd := inner[1:]
		switch cmd[0] {
		case "mkdir", "tee", "chmod":
			return dockerruntime.CommandResult{}, true
		case "docker":
			if len(cmd) > 2 && cmd[1] == "image" && cmd[2] == "inspect" {
				if f.imageAbsent {
					return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("No such image")}, false
				}
				return dockerruntime.CommandResult{Stdout: []byte(`["` + DefaultBrowserImage + `"]`)}, true
			}
			if len(cmd) > 1 && cmd[1] == "pull" {
				f.imageAbsent = false
				return dockerruntime.CommandResult{}, true
			}
		}
	}
	return dockerruntime.CommandResult{}, false
}
