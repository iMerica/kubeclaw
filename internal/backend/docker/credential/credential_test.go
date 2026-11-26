package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

type recordedSecretCall struct {
	Bin   string
	Args  []string
	Stdin string
	Env   []string
}

type storedCustomSecret struct {
	Sandbox     string
	Hosts       []string
	Env         string
	Placeholder string
	Value       string
}

type fakeSecretRunner struct {
	mu sync.Mutex

	calls   []recordedSecretCall
	secrets map[string]map[string]storedCustomSecret // sandbox -> placeholder -> entry

	setErr        error
	lsErr         error
	rmErr         error
	echoStdinErr  bool
	keychainValue string
	keychainErr   error
	nextCounter   int
}

func newFakeSecretRunner() *fakeSecretRunner {
	return &fakeSecretRunner{
		secrets: make(map[string]map[string]storedCustomSecret),
	}
}

func (f *fakeSecretRunner) Run(_ context.Context, spec CommandSpec) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, recordedSecretCall{
		Bin:   spec.Bin,
		Args:  slices.Clone(spec.Args),
		Stdin: string(spec.Stdin),
		Env:   slices.Clone(spec.Env),
	})

	if spec.Bin == "security" {
		if f.keychainErr != nil {
			return CommandResult{Stderr: []byte("security: item not found"), ExitCode: 44}, f.keychainErr
		}
		return CommandResult{Stdout: []byte(f.keychainValue + "\n")}, nil
	}

	if len(spec.Args) < 2 || spec.Args[0] != "secret" {
		return CommandResult{Stderr: []byte("unexpected command"), ExitCode: 1}, errors.New("unexpected command")
	}

	switch spec.Args[1] {
	case "set-custom":
		if f.setErr != nil {
			stderr := "set-custom failed"
			if f.echoStdinErr {
				// Simulate a leaky subprocess echoing stdin on stderr to prove Backend redacts it.
				stderr = "set-custom failed for value=" + string(spec.Stdin)
			}
			return CommandResult{Stderr: []byte(stderr), ExitCode: 1}, f.setErr
		}
		sandbox := flagValue(spec.Args, "--sandbox")
		envVar := flagValue(spec.Args, "--env")
		hosts := allFlagValues(spec.Args, "--host")
		f.nextCounter++
		ph := fmt.Sprintf("kc-ph-test%04d", f.nextCounter)
		if f.secrets[sandbox] == nil {
			f.secrets[sandbox] = make(map[string]storedCustomSecret)
		}
		f.secrets[sandbox][ph] = storedCustomSecret{
			Sandbox:     sandbox,
			Hosts:       hosts,
			Env:         envVar,
			Placeholder: ph,
			Value:       string(spec.Stdin),
		}
		return CommandResult{
			Stdout: []byte(fmt.Sprintf("Custom secret configured (placeholder: %s)\n", ph)),
		}, nil

	case "ls":
		if f.lsErr != nil {
			return CommandResult{Stderr: []byte("ls failed"), ExitCode: 1}, f.lsErr
		}
		sandbox := flagValue(spec.Args, "--sandbox")
		var out []secretListEntry
		if sandbox != "" {
			for _, rec := range f.secrets[sandbox] {
				out = append(out, secretListEntry{
					Sandbox:     rec.Sandbox,
					Placeholder: rec.Placeholder,
					Env:         rec.Env,
				})
			}
		} else {
			for _, perSBX := range f.secrets {
				for _, rec := range perSBX {
					out = append(out, secretListEntry{
						Sandbox:     rec.Sandbox,
						Placeholder: rec.Placeholder,
						Env:         rec.Env,
					})
				}
			}
		}
		if len(out) == 0 {
			return CommandResult{Stdout: []byte("[]")}, nil
		}
		b, _ := json.Marshal(out)
		return CommandResult{Stdout: b}, nil

	case "rm":
		if f.rmErr != nil {
			return CommandResult{Stderr: []byte("rm failed"), ExitCode: 1}, f.rmErr
		}
		sandbox := flagValue(spec.Args, "--sandbox")
		ph := flagValue(spec.Args, "--placeholder")
		perSBX := f.secrets[sandbox]
		if perSBX == nil {
			return CommandResult{Stderr: []byte("secret not found"), ExitCode: 1}, errors.New("exit status 1")
		}
		if _, ok := perSBX[ph]; !ok {
			return CommandResult{Stderr: []byte("secret not found"), ExitCode: 1}, errors.New("exit status 1")
		}
		delete(perSBX, ph)
		if len(perSBX) == 0 {
			delete(f.secrets, sandbox)
		}
		return CommandResult{}, nil

	default:
		return CommandResult{Stderr: []byte("unsupported secret subcommand"), ExitCode: 1}, errors.New("unsupported")
	}
}

func flagValue(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func allFlagValues(args []string, flag string) []string {
	var out []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			out = append(out, args[i+1])
		}
	}
	return out
}

// assertNoCanaryLeaks scans all recorded CLI argv, env, status structs, error messages,
// and generated sandbox artifacts for any occurrence of secret canaries (C-01 / ADR-009).
func assertNoCanaryLeaks(
	t *testing.T,
	canaries []string,
	calls []recordedSecretCall,
	errs []error,
	statuses []backend.CredentialStatus,
	artifacts map[string][]byte,
) {
	t.Helper()
	for _, canary := range canaries {
		if canary == "" {
			continue
		}
		for i, c := range calls {
			if strings.Contains(c.Bin, canary) {
				t.Fatalf("SECRET LEAK: canary found in call[%d].Bin: %q", i, c.Bin)
			}
			for j, a := range c.Args {
				if strings.Contains(a, canary) {
					t.Fatalf("SECRET LEAK: canary found in call[%d].Args[%d]: %v", i, j, c.Args)
				}
			}
			for j, e := range c.Env {
				if strings.Contains(e, canary) {
					t.Fatalf("SECRET LEAK: canary found in call[%d].Env[%d]: %v", i, j, c.Env)
				}
			}
		}
		for i, err := range errs {
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Fatalf("SECRET LEAK: canary found in error[%d]: %v", i, err)
			}
		}
		for i, st := range statuses {
			raw, _ := json.Marshal(st)
			if bytes.Contains(raw, []byte(canary)) {
				t.Fatalf("SECRET LEAK: canary found in CredentialStatus[%d]: %s", i, string(raw))
			}
		}
		for name, content := range artifacts {
			if bytes.Contains(content, []byte(canary)) {
				t.Fatalf("SECRET LEAK: canary found in artifact %q: %s", name, string(content))
			}
		}
	}
}

func buildTestIntent(name string) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       name,
		Namespace:  "dev",
		Generation: 4,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
				{Host: "*.slack.com", Port: 443, Protocol: "https"},
				{Host: "internal.example.org", Port: 80, Protocol: "http"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "anthropic",
				Provider:   "default",
				SecretName: "anthropic-api-key",
				SecretKey:  "api-key",
				Expose:     intent.CredentialExposeGateway,
			},
			{
				Name:       "github",
				Provider:   "default",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com", "hooks.slack.com"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "Authorization",
					Prefix:   "Bearer ",
				},
			},
		},
	}
}

func TestBindCredentialsArgvStdinAndHygieneScanner(t *testing.T) {
	ctx := context.Background()
	const (
		ghCanary   = "kc-canary-github-secret-9f8e7d6c5b"
		anthCanary = "kc-canary-anthropic-secret-1a2b3c4d"
	)

	runner := newFakeSecretRunner()
	resolver := NewMemoryResolver().
		Seed("github-token", "token", ghCanary).
		Seed("anthropic-api-key", "api-key", anthCanary)

	b := New(Config{
		Runner:   runner,
		Resolver: resolver,
	})

	desired := buildTestIntent("personal")
	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		t.Fatalf("SandboxNameForRef: %v", err)
	}

	if err := b.ValidateSources(ctx, desired); err != nil {
		t.Fatalf("ValidateSources failed: %v", err)
	}

	// DryRun must validate without calling sbx secret set-custom or mutating stored secrets.
	dryStatus, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun BindCredentials failed: %v", err)
	}
	if !dryStatus.Mediated || dryStatus.UnsafeEnvActive || !dryStatus.ValidatedSources || dryStatus.GatewayBoundCount != 1 || dryStatus.BoundCount != 2 {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("DryRun BindCredentials must not execute sbx secret commands, got %+v", runner.calls)
	}

	st, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BindCredentials failed: %v", err)
	}
	if !st.Mediated || st.UnsafeEnvActive || !st.ValidatedSources {
		t.Fatalf("unexpected CredentialStatus mediation flags: %+v", st)
	}
	if st.BoundCount != 2 || st.GatewayBoundCount != 1 || st.ObservedGeneration != 4 {
		t.Fatalf("unexpected CredentialStatus counts/generation: %+v", st)
	}

	// Verify exact sbx secret set-custom argv and stdin delivery.
	var setCalls []recordedSecretCall
	for _, c := range runner.calls {
		if len(c.Args) >= 2 && c.Args[0] == "secret" && c.Args[1] == "set-custom" {
			setCalls = append(setCalls, c)
		}
	}
	if len(setCalls) != 1 {
		t.Fatalf("expected exactly 1 sbx secret set-custom call (gateway must NOT be passed to sbx), got %d: %+v", len(setCalls), setCalls)
	}
	sc := setCalls[0]
	if sc.Bin != DefaultSBXBinary {
		t.Fatalf("set-custom Bin = %q, want %q", sc.Bin, DefaultSBXBinary)
	}
	wantArgs := []string{
		"secret", "set-custom",
		"--no-input",
		"--sandbox", sandboxName,
		"--host", "api.github.com",
		"--host", "hooks.slack.com",
		"--env", "GITHUB_TOKEN",
		"--placeholder", DefaultPlaceholderTemplate,
		"--value-stdin",
	}
	if !slices.Equal(sc.Args, wantArgs) {
		t.Fatalf("set-custom args = %v, want %v", sc.Args, wantArgs)
	}
	if sc.Stdin != ghCanary {
		t.Fatalf("set-custom Stdin = %q, want %q", sc.Stdin, ghCanary)
	}
	for _, forbiddenFlag := range []string{"--value", "--token", "-t", "--show-error", "--command"} {
		if slices.Contains(sc.Args, forbiddenFlag) {
			t.Fatalf("set-custom args must never include %q: %v", forbiddenFlag, sc.Args)
		}
	}

	// Verify generated sandbox artifact / placeholder env map and v3 kit manifest contain zero canaries.
	placeholders := b.Placeholders(ref)
	if !strings.HasPrefix(placeholders["GITHUB_TOKEN"], "kc-ph-") {
		t.Fatalf("expected kc-ph-* placeholder for GITHUB_TOKEN, got %+v", placeholders)
	}
	kitManifest := dockerruntime.DefaultOpenClawKitManifest(18789)
	kitManifest.Environment = placeholders
	kitYAML, err := dockerruntime.RenderKitManifestYAML(kitManifest)
	if err != nil {
		t.Fatalf("RenderKitManifestYAML: %v", err)
	}
	phJSON, _ := json.Marshal(placeholders)

	assertNoCanaryLeaks(
		t,
		[]string{ghCanary, anthCanary},
		runner.calls,
		nil,
		[]backend.CredentialStatus{dryStatus, st},
		map[string][]byte{
			"kit-spec.yaml":    kitYAML,
			"sandbox-env.json": phJSON,
		},
	)
}

func TestSecretErrorRedactionWhenSubprocessEchoesStdin(t *testing.T) {
	ctx := context.Background()
	const canary = "kc-canary-echoed-secret-00112233"

	runner := newFakeSecretRunner()
	runner.setErr = errors.New("exit status 1")
	runner.echoStdinErr = true

	resolver := NewMemoryResolver().
		Seed("github-token", "token", canary)

	b := New(Config{
		Runner:   runner,
		Resolver: resolver,
	})

	desired := &intent.OpenClawIntent{
		Name:       "redact-test",
		Namespace:  "dev",
		Generation: 1,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "github",
				Provider:   "default",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com"},
				Inject:     &intent.CredentialInjectionIntent{Location: "header", Header: "Authorization", Prefix: "Bearer "},
			},
		},
	}

	_, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{})
	if err == nil {
		t.Fatal("expected BindCredentials to fail when sbx secret set-custom fails")
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted marker in error message, got: %v", err)
	}
	assertNoCanaryLeaks(t, []string{canary}, runner.calls, []error{err}, nil, nil)
}

func TestValidateSourcesAndResolversFailClosed(t *testing.T) {
	ctx := context.Background()
	const (
		envCanary      = "kc-canary-env-val-7788"
		fileCanary     = "kc-canary-file-val-9900"
		keychainCanary = "kc-canary-keychain-val-1122"
	)

	// 1. Missing secret / missing key / empty secret / leaky third-party resolver error.
	t.Run("missing and empty secrets fail closed", func(t *testing.T) {
		desired := buildTestIntent("missing-sec")

		// Completely empty MemoryResolver.
		bEmpty := New(Config{Runner: newFakeSecretRunner(), Resolver: NewMemoryResolver()})
		err := bEmpty.ValidateSources(ctx, desired)
		if !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("ValidateSources missing secret err = %v, want ErrNotFound", err)
		}

		// Present secret name, missing key.
		resPartial := NewMemoryResolver().Seed("anthropic-api-key", "wrong-key", "val")
		bPartial := New(Config{Runner: newFakeSecretRunner(), Resolver: resPartial})
		err = bPartial.ValidateSources(ctx, desired)
		if !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("ValidateSources missing key err = %v, want ErrNotFound", err)
		}

		// Empty secret value fails closed.
		resEmptyVal := NewMemoryResolver().
			Seed("anthropic-api-key", "api-key", "").
			Seed("github-token", "token", "ok")
		bEmptyVal := New(Config{Runner: newFakeSecretRunner(), Resolver: resEmptyVal})
		err = bEmptyVal.ValidateSources(ctx, desired)
		if !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("ValidateSources empty secret err = %v, want intent.ErrValidation", err)
		}

		// Third-party resolver error text is sanitized (never leaks secret canary).
		leakyResolver := SecretResolverFunc(func(_ context.Context, _ SecretQuery) ([]byte, error) {
			return nil, fmt.Errorf("vault response contained secret %s", envCanary)
		})
		bLeaky := New(Config{Runner: newFakeSecretRunner(), Resolver: leakyResolver})
		err = bLeaky.ValidateSources(ctx, desired)
		if !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatalf("ValidateSources third-party error = %v, want ErrBackendUnavailable", err)
		}
		assertNoCanaryLeaks(t, []string{envCanary}, nil, []error{err}, nil, nil)
	})

	// 2. EnvResolver, FileResolver, KeychainResolver, and ChainResolver.
	t.Run("pluggable local resolvers", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "file-sec"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "file-sec", "api-key"), []byte(fileCanary+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Create a symlink to ensure FileResolver rejects symlinks fail-closed.
		if err := os.MkdirAll(filepath.Join(dir, "sym-sec"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "file-sec", "api-key"), filepath.Join(dir, "sym-sec", "api-key")); err != nil {
			t.Fatal(err)
		}

		fakeKC := newFakeSecretRunner()
		fakeKC.keychainValue = keychainCanary

		envMap := map[string]string{
			"KUBECLAW_SECRET_ENV_SEC_TOKEN": envCanary,
		}
		chain := ChainResolver{
			Resolvers: []SecretResolver{
				FileResolver{Dir: dir},
				EnvResolver{LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok }},
				KeychainResolver{Runner: fakeKC, ServicePrefix: "kubeclaw", OS: "darwin"},
			},
		}

		gotFile, err := chain.Resolve(ctx, SecretQuery{CredentialName: "f", SecretName: "file-sec", SecretKey: "api-key"})
		if err != nil || string(gotFile) != fileCanary {
			t.Fatalf("FileResolver got (%q, %v), want (%q, nil)", string(gotFile), err, fileCanary)
		}

		gotEnv, err := chain.Resolve(ctx, SecretQuery{CredentialName: "e", SecretName: "env-sec", SecretKey: "token"})
		if err != nil || string(gotEnv) != envCanary {
			t.Fatalf("EnvResolver got (%q, %v), want (%q, nil)", string(gotEnv), err, envCanary)
		}

		// FileResolver rejects symlinks fail-closed without falling through.
		_, symErr := chain.Resolve(ctx, SecretQuery{CredentialName: "sym", SecretName: "sym-sec", SecretKey: "api-key"})
		if !errors.Is(symErr, backend.ErrPolicyViolation) {
			t.Fatalf("FileResolver symlink error = %v, want ErrPolicyViolation", symErr)
		}

		// KeychainResolver succeeds via argv slice (no shell) when file & env miss.
		fakeKC.keychainErr = nil
		gotKC, err := chain.Resolve(ctx, SecretQuery{CredentialName: "k", SecretName: "kc-sec", SecretKey: "token"})
		if err != nil || string(gotKC) != keychainCanary {
			t.Fatalf("KeychainResolver got (%q, %v), want (%q, nil)", string(gotKC), err, keychainCanary)
		}
		lastCall := fakeKC.calls[len(fakeKC.calls)-1]
		wantKCArgs := []string{"find-generic-password", "-s", "kubeclaw/kc-sec", "-a", "token", "-w"}
		if lastCall.Bin != "security" || !slices.Equal(lastCall.Args, wantKCArgs) {
			t.Fatalf("KeychainResolver invoked (%q, %v), want (security, %v)", lastCall.Bin, lastCall.Args, wantKCArgs)
		}
	})
}

func TestNegativeSecurityCasesC01C03NT08(t *testing.T) {
	ctx := context.Background()
	runner := newFakeSecretRunner()
	resolver := NewMemoryResolver().
		Seed("github-token", "token", "kc-canary-neg-0001").
		Seed("legacy-secret", "token", "kc-canary-neg-0002")
	b := New(Config{Runner: runner, Resolver: resolver})

	capCases := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
	}{
		{
			name: "kubernetes target rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Runtime.Target = intent.TargetKubernetes
			},
		},
		{
			name: "ADR-009 inject.location query rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Location = "query"
			},
		},
		{
			name: "ADR-009 inject.location body rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Location = "body"
			},
		},
		{
			name: "NT-08 host not covered by network.allow rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"evil.attacker.example"}
			},
		},
		{
			name: "ADR-009 credential host covered only by protocol tls rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{
					{Host: "api.github.com", Port: 443, Protocol: "tls"},
				}
				in.Credentials[1].Hosts = []string{"api.github.com"}
			},
		},
		{
			name: "C-01 bare wildcard in network.allow does not cover credential host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{
					{Host: "*", Port: 443, Protocol: "https"},
				}
				in.Credentials[1].Hosts = []string{"api.github.com"}
			},
		},
		{
			name: "wildcard apex mismatch rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{
					{Host: "*.slack.com", Port: 443, Protocol: "https"},
				}
				in.Credentials[1].Hosts = []string{"slack.com"}
			},
		},
		{
			name: "wildcard nested subdomain mismatch rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{
					{Host: "*.slack.com", Port: 443, Protocol: "https"},
				}
				in.Credentials[1].Hosts = []string{"a.b.slack.com"}
			},
		},
		{
			name: "multi-label wildcard ** rejected fail-closed",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"**.github.com"}
			},
		},
	}

	for _, tc := range capCases {
		t.Run(tc.name, func(t *testing.T) {
			in := buildTestIntent("cap-neg")
			tc.mutate(in)
			err := b.ValidateSources(ctx, in)
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("%s: err = %v, want ErrCapabilityUnsupported + intent.ErrCapability", tc.name, err)
			}
			if !backend.IsFailClosed(err) {
				t.Fatalf("%s: backend.IsFailClosed(%v) = false, want true", tc.name, err)
			}
			assertNoCanaryLeaks(t, []string{"kc-canary-neg-0001", "kc-canary-neg-0002"}, runner.calls, []error{err}, nil, nil)
		})
	}

	policyCases := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
	}{
		{
			name: "C-01 invalid RFC 7230 header name",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Header = "X-Bad Header: injected"
			},
		},
		{
			name: "C-01 CRLF in header prefix",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Prefix = "Bearer \r\nX-Injected: evil"
			},
		},
		{
			name: "C-01 non-POSIX env var name",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Env = "github_token;rm -rf /"
			},
		},
		{
			name: "C-01 shell metacharacter in workload name",
			mutate: func(in *intent.OpenClawIntent) {
				in.Name = "bad;id"
			},
		},
		{
			name: "C-01 path traversal in secretName",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].SecretName = "../etc/passwd"
			},
		},
		{
			name: "C-03 expose env without unsafeAllowEnv opt-in",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials = []intent.CredentialIntent{
					{
						Name:           "legacy",
						Provider:       "default",
						SecretName:     "legacy-secret",
						SecretKey:      "token",
						Expose:         intent.CredentialExposeEnv,
						Env:            "LEGACY_TOKEN",
						UnsafeAllowEnv: false,
					},
				}
			},
		},
		{
			name: "C-03 expose env forbidden under strict isolation",
			mutate: func(in *intent.OpenClawIntent) {
				in.Isolation.Level = intent.IsolationStrict
				in.Credentials = []intent.CredentialIntent{
					{
						Name:           "legacy",
						Provider:       "default",
						SecretName:     "legacy-secret",
						SecretKey:      "token",
						Expose:         intent.CredentialExposeEnv,
						Env:            "LEGACY_TOKEN",
						UnsafeAllowEnv: true,
					},
				}
			},
		},
		{
			name: "network.default allow rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Default = "allow"
			},
		},
	}

	for _, tc := range policyCases {
		t.Run(tc.name, func(t *testing.T) {
			in := buildTestIntent("policy-neg")
			tc.mutate(in)
			_, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !backend.IsFailClosed(err) {
				t.Fatalf("%s: backend.IsFailClosed(%v) = false, want true", tc.name, err)
			}
			assertNoCanaryLeaks(t, []string{"kc-canary-neg-0001", "kc-canary-neg-0002"}, runner.calls, []error{err}, nil, nil)
		})
	}
	if len(runner.calls) != 0 {
		t.Fatalf("negative validation tests must fail before calling sbx, got %d calls", len(runner.calls))
	}
}

func TestC03UnsafeEnvActiveStatusAndNoSBXLeak(t *testing.T) {
	ctx := context.Background()
	const legacyCanary = "kc-canary-unsafe-env-445566"

	runner := newFakeSecretRunner()
	resolver := NewMemoryResolver().
		Seed("anthropic-api-key", "api-key", "kc-canary-anth-0099").
		Seed("github-token", "token", "kc-canary-gh-112233").
		Seed("legacy-secret", "token", legacyCanary)
	b := New(Config{Runner: runner, Resolver: resolver})

	in := buildTestIntent("unsafe-env-app")
	in.Credentials = append(in.Credentials, intent.CredentialIntent{
		Name:                           "legacy",
		Provider:                       "default",
		SecretName:                     "legacy-secret",
		SecretKey:                      "token",
		Expose:                         intent.CredentialExposeEnv,
		Env:                            "LEGACY_TOKEN",
		UnsafeAllowEnv:                 true,
		IncompatibleWithMemorySnapshot: true,
	})

	st, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BindCredentials with opted-in unsafe env failed: %v", err)
	}
	if st.Mediated {
		t.Fatal("CredentialStatus.Mediated = true, want false when expose=env is active (C-03)")
	}
	if !st.UnsafeEnvActive {
		t.Fatal("CredentialStatus.UnsafeEnvActive = false, want true (C-03)")
	}
	if st.BoundCount != 3 || st.GatewayBoundCount != 1 {
		t.Fatalf("unexpected counts: BoundCount=%d GatewayBoundCount=%d", st.BoundCount, st.GatewayBoundCount)
	}
	if len(st.Warnings) == 0 {
		t.Fatal("expected explicit warning when unsafe expose=env is active")
	}

	assertNoCanaryLeaks(t, []string{legacyCanary, "kc-canary-gh-112233"}, runner.calls, nil, []backend.CredentialStatus{st}, nil)
}

func TestDeterministicCleanupStalePruningAndIdempotency(t *testing.T) {
	ctx := context.Background()
	const canary = "kc-canary-cleanup-010203"

	runner := newFakeSecretRunner()
	// Seed an unrelated global and another sandbox's secret to prove UnbindCredentials never touches them.
	runner.secrets["global"] = map[string]storedCustomSecret{
		"kc-ph-global01": {Sandbox: "global", Placeholder: "kc-ph-global01", Env: "GLOBAL_KEY", Value: "global-secret"},
	}
	runner.secrets["kubeclaw-dev-other"] = map[string]storedCustomSecret{
		"kc-ph-other01": {Sandbox: "kubeclaw-dev-other", Placeholder: "kc-ph-other01", Env: "OTHER_KEY", Value: "other-secret"},
	}
	// Seed a stale custom secret for our sandbox before BindCredentials runs.
	runner.secrets["kubeclaw-dev-cleanup-app"] = map[string]storedCustomSecret{
		"kc-ph-stale001": {Sandbox: "kubeclaw-dev-cleanup-app", Placeholder: "kc-ph-stale001", Env: "OLD_TOKEN", Value: "old"},
	}

	resolver := NewMemoryResolver().
		Seed("anthropic-api-key", "api-key", "anth-val").
		Seed("github-token", "token", canary)
	b := New(Config{Runner: runner, Resolver: resolver})

	desired := buildTestIntent("cleanup-app")
	ref := backend.WorkloadRefFromIntent(desired)

	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials failed: %v", err)
	}
	if _, stillStale := runner.secrets["kubeclaw-dev-cleanup-app"]["kc-ph-stale001"]; stillStale {
		t.Fatal("expected BindCredentials to prune stale placeholder kc-ph-stale001")
	}
	if len(runner.secrets["kubeclaw-dev-cleanup-app"]) != 1 {
		t.Fatalf("expected 1 active secret for sandbox, got %+v", runner.secrets["kubeclaw-dev-cleanup-app"])
	}

	// Verify UnbindCredentials removes sandbox secrets with --sandbox and --placeholder,
	// preserves global and other sandbox secrets, and is idempotent.
	if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials failed: %v", err)
	}
	if len(runner.secrets["kubeclaw-dev-cleanup-app"]) != 0 {
		t.Fatalf("expected 0 secrets remaining for sandbox, got %+v", runner.secrets["kubeclaw-dev-cleanup-app"])
	}
	if len(runner.secrets["global"]) != 1 || len(runner.secrets["kubeclaw-dev-other"]) != 1 {
		t.Fatalf("UnbindCredentials touched unrelated scopes: global=%+v other=%+v",
			runner.secrets["global"], runner.secrets["kubeclaw-dev-other"])
	}

	// Second UnbindCredentials call succeeds idempotently even with zero secrets left.
	if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent UnbindCredentials failed: %v", err)
	}

	// Untrusted ls output containing a flag-like placeholder is rejected fail-closed (C-01).
	badListRunner := &customOutputRunner{
		fakeSecretRunner: runner,
		lsStdout:         `[{"sandbox":"kubeclaw-dev-cleanup-app","placeholder":"--all"}]`,
	}
	bBadList := New(Config{Runner: badListRunner, Resolver: resolver})
	if err := bBadList.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("expected flag-like placeholder from ls to fail closed with ErrValidation, got %v", err)
	}

	// exec.ErrNotFound must return ErrBackendUnavailable, NOT ErrNotFound.
	missingBin := New(Config{Runner: &missingBinSecretRunner{}, Resolver: resolver})
	err := missingBin.UnbindCredentials(ctx, ref, backend.DeleteOptions{})
	if !errors.Is(err, backend.ErrBackendUnavailable) || errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("UnbindCredentials with exec.ErrNotFound = %v, want ErrBackendUnavailable", err)
	}

	// enforceSafeSecretArgs rejects --value / --token / --show-error even if invoked directly.
	if err := enforceSafeSecretArgs(CommandSpec{Bin: "sbx", Args: []string{"secret", "set-custom", "--value", canary}}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected enforceSafeSecretArgs to reject --value, got %v", err)
	}
}

type customOutputRunner struct {
	*fakeSecretRunner
	lsStdout string
}

func (c *customOutputRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "secret" && spec.Args[1] == "ls" {
		return CommandResult{Stdout: []byte(c.lsStdout)}, nil
	}
	return c.fakeSecretRunner.Run(ctx, spec)
}

type missingBinSecretRunner struct{}

func (m *missingBinSecretRunner) Run(_ context.Context, _ CommandSpec) (CommandResult, error) {
	return CommandResult{ExitCode: -1}, fmt.Errorf("exec: %w", exec.ErrNotFound)
}

type compositeLocalCredBackend struct {
	*conformance.FakeBackend
	cred *Backend
}

func (c *compositeLocalCredBackend) Credentials() backend.CredentialBackend {
	return c.cred
}

func TestConformancePortableSuiteWithDockerCredential(t *testing.T) {
	const (
		ghCanary     = "kc-canary-conformance-gh-884422"
		anthCanary   = "kc-canary-conformance-anth-113355"
		legacyCanary = "kc-canary-conformance-legacy-667799"
	)

	runner := newFakeSecretRunner()
	resolver := NewMemoryResolver().
		Seed("github-token", "token", ghCanary).
		Seed("anthropic-api-key", "api-key", anthCanary).
		Seed("legacy-secret", "token", legacyCanary)

	credBackend := New(Config{
		Runner:   runner,
		Resolver: resolver,
	})

	fake := conformance.NewFakeBackend(intent.TargetLocal, conformance.WithIdleSuspendSupport(false))
	comp := &compositeLocalCredBackend{
		FakeBackend: fake,
		cred:        credBackend,
	}

	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: comp,
		Target:  intent.TargetLocal,
	})

	// Also assert ownership.Cleaner works end-to-end and leaves zero secrets in the runner or leaks.
	if len(runner.secrets) != 0 {
		t.Fatalf("expected zero leftover sandbox secrets after conformance cleanup, got %+v", runner.secrets)
	}
	assertNoCanaryLeaks(
		t,
		[]string{ghCanary, anthCanary, legacyCanary},
		runner.calls,
		nil,
		nil,
		nil,
	)

	// Explicitly exercise ownership.Labels + CanonicalPortableIntent compatibility.
	oc, norm := conformance.CanonicalPortableIntent(t, "cred-owner-check", intent.TargetLocal)
	ref := backend.WorkloadRefFromIntent(norm)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentCredentials),
	}
	st, err := credBackend.BindCredentials(context.Background(), norm, opts)
	if err != nil {
		t.Fatalf("BindCredentials(CanonicalPortableIntent) failed: %v", err)
	}
	if !st.Mediated || st.UnsafeEnvActive || st.GatewayBoundCount != 1 || st.BoundCount != 2 {
		t.Fatalf("unexpected CanonicalPortableIntent status: %+v", st)
	}
	if err := credBackend.UnbindCredentials(context.Background(), ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials(CanonicalPortableIntent) failed: %v", err)
	}
	if err := credBackend.BindCredentialsDryRunCheck(norm); err != nil {
		t.Fatalf("BindCredentialsDryRunCheck failed: %v", err)
	}
	assertNoCanaryLeaks(t, []string{ghCanary, anthCanary, legacyCanary}, runner.calls, nil, []backend.CredentialStatus{st}, nil)
}

func (b *Backend) BindCredentialsDryRunCheck(desired *intent.OpenClawIntent) error {
	st, err := b.BindCredentials(context.Background(), desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		return err
	}
	if !st.ValidatedSources || st.Ref.Key() == "" {
		return fmt.Errorf("invalid dry-run status: %+v", st)
	}
	return nil
}

// Verify v1alpha1 -> intent.Normalize -> Docker CredentialBackend end-to-end integration.
func TestNormalizeToDockerCredentialIntegration(t *testing.T) {
	ctx := context.Background()
	const canary = "kc-canary-e2e-norm-554433"
	port443 := int32(443)

	oc := &v1alpha1.OpenClaw{
		Spec: v1alpha1.OpenClawSpec{
			Runtime:   v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetLocal},
			Model:     v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet"},
			Isolation: v1alpha1.IsolationSpec{Level: v1alpha1.IsolationLevelSandboxed},
			Network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow:   []v1alpha1.NetworkAllowRule{{Host: "api.github.com", Port: &port443, Protocol: "https"}},
			},
			Credentials: map[string]v1alpha1.CredentialSpec{
				"github": {
					Source: v1alpha1.CredentialSource{
						SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "tok"},
					},
					Expose: v1alpha1.CredentialExposeMediated,
					Env:    "GITHUB_TOKEN",
					Hosts:  []string{"api.github.com"},
					Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
				},
			},
		},
	}
	oc.Name = "norm-int"
	oc.Namespace = "dev"
	oc.Generation = 2

	norm, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("intent.Normalize failed: %v", err)
	}

	runner := newFakeSecretRunner()
	resolver := NewMemoryResolver().Seed("gh", "tok", canary)
	b := New(Config{Runner: runner, Resolver: resolver})

	st, err := b.BindCredentials(ctx, norm, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BindCredentials failed: %v", err)
	}
	if !st.Mediated || st.UnsafeEnvActive || st.BoundCount != 1 || st.GatewayBoundCount != 0 {
		t.Fatalf("unexpected CredentialStatus: %+v", st)
	}
	assertNoCanaryLeaks(t, []string{canary}, runner.calls, nil, []backend.CredentialStatus{st}, nil)
}

func TestExecCommandRunnerRejectsShellAndParseFallbacks(t *testing.T) {
	ctx := context.Background()
	resolver := NewMemoryResolver().Seed("gh", "tok", "kc-canary-shell-check")
	for _, shellBin := range []string{"sh", "/bin/sh", "bash", "/usr/bin/bash", "zsh"} {
		b := New(Config{
			SBXBinary: shellBin,
			Resolver:  resolver,
		})
		desired := &intent.OpenClawIntent{
			Name:       "shell-reject",
			Namespace:  "dev",
			Generation: 1,
			Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
			},
			Credentials: []intent.CredentialIntent{
				{
					Name:       "github",
					Provider:   "default",
					SecretName: "gh",
					SecretKey:  "tok",
					Expose:     intent.CredentialExposeMediated,
					Env:        "GITHUB_TOKEN",
					Hosts:      []string{"api.github.com"},
					Inject:     &intent.CredentialInjectionIntent{Location: "header", Header: "Authorization", Prefix: "Bearer "},
				},
			},
		}
		_, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("SBXBinary=%q error = %v, want ErrPolicyViolation+ErrValidation", shellBin, err)
		}
		assertNoCanaryLeaks(t, []string{"kc-canary-shell-check"}, nil, []error{err}, nil, nil)
	}

	// Verify parseSandboxPlaceholders handles "No secrets found", wrapped JSON, NDJSON, and table output.
	if got, err := parseSandboxPlaceholders([]byte("No secrets found\n"), "kubeclaw-dev-app"); err != nil || len(got) != 0 {
		t.Fatalf("No secrets found = (%v, %v), want empty", got, err)
	}
	wrapped := `{"secrets":[{"sandbox":"kubeclaw-dev-app","placeholder":"kc-ph-111"},{"sandbox":"other","placeholder":"kc-ph-other"}]}`
	if got, err := parseSandboxPlaceholders([]byte(wrapped), "kubeclaw-dev-app"); err != nil || !slices.Equal(got, []string{"kc-ph-111"}) {
		t.Fatalf("wrapped JSON = (%v, %v), want [kc-ph-111]", got, err)
	}
	ndjson := "{\"sandbox\":\"kubeclaw-dev-app\",\"placeholder\":\"kc-ph-222\"}\n{\"sandbox\":\"kubeclaw-dev-app\",\"placeholder\":\"kc-ph-333\"}\n"
	if got, err := parseSandboxPlaceholders([]byte(ndjson), "kubeclaw-dev-app"); err != nil || !slices.Equal(got, []string{"kc-ph-222", "kc-ph-333"}) {
		t.Fatalf("NDJSON = (%v, %v), want [kc-ph-222 kc-ph-333]", got, err)
	}
	table := "SANDBOX ENV PLACEHOLDER\nkubeclaw-dev-app GITHUB_TOKEN kc-ph-444\nkubeclaw-dev-app-2 GITHUB_TOKEN kc-ph-555\nother-sbx OTHER kc-ph-999\n"
	if got, err := parseSandboxPlaceholders([]byte(table), "kubeclaw-dev-app"); err != nil || !slices.Equal(got, []string{"kc-ph-444"}) {
		t.Fatalf("table fallback = (%v, %v), want [kc-ph-444]", got, err)
	}
}

func TestSecurityReviewRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("FileResolver rejects symlinked parent secretName directory", func(t *testing.T) {
		rootDir := t.TempDir()
		outsideDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outsideDir, "api-key"), []byte("outside-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(rootDir, "parent-sym")); err != nil {
			t.Fatal(err)
		}

		res := FileResolver{Dir: rootDir}
		_, err := res.Resolve(ctx, SecretQuery{
			CredentialName: "escape",
			SecretName:     "parent-sym",
			SecretKey:      "api-key",
		})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("FileResolver symlinked parent dir error = %v, want ErrPolicyViolation", err)
		}
	})

	t.Run("BindCredentials succeeds when listSandboxPlaceholders returns ErrNotFound before sandbox creation", func(t *testing.T) {
		const canary = "kc-canary-precreate-ls-notfound"
		runner := &notFoundListRunner{fakeSecretRunner: newFakeSecretRunner()}
		resolver := NewMemoryResolver().Seed("gh", "tok", canary)
		b := New(Config{Runner: runner, Resolver: resolver})

		in := buildTestIntent("precreate-app")
		in.Credentials = in.Credentials[1:] // only mediated github
		in.Credentials[0].SecretName = "gh"
		in.Credentials[0].SecretKey = "tok"

		st, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("BindCredentials with ErrNotFound from ls failed: %v", err)
		}
		if !st.Mediated || st.BoundCount != 1 {
			t.Fatalf("unexpected status: %+v", st)
		}
		assertNoCanaryLeaks(t, []string{canary}, runner.calls, nil, []backend.CredentialStatus{st}, nil)
	})

	t.Run("KeychainResolver defaults empty OS, validates ServicePrefix, and clears buffers on error", func(t *testing.T) {
		kcRunner := &dirtyKeychainRunner{
			stdout: []byte("kc-canary-dirty-stdout"),
			stderr: []byte("kc-canary-dirty-stderr"),
			err:    errors.New("exit 44"),
		}
		// Invalid ServicePrefix fails closed on darwin.
		badPrefix := KeychainResolver{Runner: kcRunner, ServicePrefix: "../bad", OS: "darwin"}
		if _, err := badPrefix.Resolve(ctx, SecretQuery{CredentialName: "k", SecretName: "s", SecretKey: "a"}); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("invalid ServicePrefix error = %v, want intent.ErrValidation", err)
		}

		// Empty OS uses runtime.GOOS: on non-darwin fails closed without calling runner; on darwin clears buffers on error.
		kr := KeychainResolver{Runner: kcRunner}
		_, err := kr.Resolve(ctx, SecretQuery{CredentialName: "k", SecretName: "s", SecretKey: "a"})
		if !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("KeychainResolver error = %v, want ErrNotFound", err)
		}
		if runtime.GOOS != "darwin" && kcRunner.called {
			t.Fatal("KeychainResolver must not invoke security on non-darwin when OS is empty")
		}
		if runtime.GOOS == "darwin" {
			for _, b := range kcRunner.stdout {
				if b != 0 {
					t.Fatal("expected KeychainResolver to zero res.Stdout on error")
				}
			}
			for _, b := range kcRunner.stderr {
				if b != 0 {
					t.Fatal("expected KeychainResolver to zero res.Stderr on error")
				}
			}
		}
	})

	t.Run("enforceSafeSecretArgs rejects -t attached flag and setCustomSecret fails without placeholder", func(t *testing.T) {
		if err := enforceSafeSecretArgs(CommandSpec{Bin: "sbx", Args: []string{"secret", "set-custom", "-tsecret123"}}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("enforceSafeSecretArgs(-tsecret123) = %v, want ErrPolicyViolation", err)
		}

		noPHRunner := &noPlaceholderRunner{fakeSecretRunner: newFakeSecretRunner()}
		resolver := NewMemoryResolver().Seed("gh", "tok", "kc-canary-noph")
		b := New(Config{Runner: noPHRunner, Resolver: resolver})
		in := buildTestIntent("noph-app")
		in.Credentials = in.Credentials[1:]
		in.Credentials[0].SecretName = "gh"
		in.Credentials[0].SecretKey = "tok"

		_, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
		if err == nil {
			t.Fatal("expected BindCredentials to fail when set-custom emits no kc-ph-* placeholder")
		}
		assertNoCanaryLeaks(t, []string{"kc-canary-noph"}, noPHRunner.calls, []error{err}, nil, nil)
	})

	t.Run("validateWorkloadIntent rejects invalid non-empty Isolation.Level", func(t *testing.T) {
		b := New(Config{Runner: newFakeSecretRunner(), Resolver: NewMemoryResolver()})
		in := buildTestIntent("bad-iso")
		in.Isolation.Level = intent.IsolationLevel("privileged")
		if err := b.ValidateSources(ctx, in); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("invalid Isolation.Level error = %v, want intent.ErrValidation", err)
		}
	})
}

type notFoundListRunner struct {
	*fakeSecretRunner
}

func (n *notFoundListRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "secret" && spec.Args[1] == "ls" {
		return CommandResult{Stderr: []byte("sandbox not found"), ExitCode: 1}, errors.New("exit status 1")
	}
	return n.fakeSecretRunner.Run(ctx, spec)
}

type noPlaceholderRunner struct {
	*fakeSecretRunner
}

func (n *noPlaceholderRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "secret" && spec.Args[1] == "set-custom" {
		return CommandResult{Stdout: []byte("ok\n")}, nil
	}
	return n.fakeSecretRunner.Run(ctx, spec)
}

type dirtyKeychainRunner struct {
	called bool
	stdout []byte
	stderr []byte
	err    error
}

func (d *dirtyKeychainRunner) Run(_ context.Context, _ CommandSpec) (CommandResult, error) {
	d.called = true
	return CommandResult{Stdout: d.stdout, Stderr: d.stderr, ExitCode: 44}, d.err
}
