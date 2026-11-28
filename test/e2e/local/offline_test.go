package local

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeSBX answers the read-only sbx commands a dry-run Up issues, using live-captured v0.54
// output shapes. Any mutating command fails the test.
type fakeSBX struct {
	t        *testing.T
	global   []byte
	sandbox  []byte
	secrets  []byte
	mu       sync.Mutex
	mutating [][]string
}

func (f *fakeSBX) Run(_ context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	a := strings.Join(spec.Args, " ")
	switch {
	case spec.Bin == "sysctl":
		return dockerruntime.CommandResult{Stdout: []byte("1\n")}, nil
	case a == "--version":
		return dockerruntime.CommandResult{Stdout: []byte("sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09\n")}, nil
	case strings.HasPrefix(a, "diagnose"):
		return dockerruntime.CommandResult{Stdout: []byte(`{"version":"1.1","checks":[{"id":"daemon","status":"pass","message":"healthy"},{"id":"authentication","status":"pass","message":"logged in"}]}`)}, nil
	case a == "policy ls --no-input --json":
		return dockerruntime.CommandResult{Stdout: f.global}, nil
	case strings.HasPrefix(a, "policy ls --no-input --json "):
		return dockerruntime.CommandResult{Stdout: f.sandbox}, nil
	case strings.HasPrefix(a, "secret ls"):
		return dockerruntime.CommandResult{Stdout: f.secrets}, nil
	case strings.HasPrefix(a, "inspect"):
		return dockerruntime.CommandResult{ExitCode: 1, Stderr: []byte("sandbox not found")}, errors.New("exit status 1")
	}
	f.mu.Lock()
	f.mutating = append(f.mutating, append([]string{spec.Bin}, spec.Args...))
	f.mu.Unlock()
	return dockerruntime.CommandResult{ExitCode: 1}, errors.New("fake sbx: unexpected command " + spec.Bin + " " + a)
}

func newOfflineStack(t *testing.T) (*Stack, *fakeSBX) {
	f := &fakeSBX{t: t, global: readFixture(t, "policy_ls_global_v054.json"), sandbox: readFixture(t, "policy_ls_sandbox_v054.json"), secrets: readFixture(t, "secret_ls_v054.json")}
	rr := &RecordingRunner{Inner: f}
	res := dockercred.NewMemoryResolver().Seed("echo-token", "token", canarySecret).Seed("anthropic-api-key", "api-key", "sk-ant-dummy").Seed("model-gateway-key", "key", "kc-e2e-mgw-dummy")
	s := NewStack(StackConfig{BaseDir: t.TempDir(), Runner: rr, Resolver: res, ModelGatewayEndpoint: modelGatewayStandIn})
	t.Cleanup(s.Close)
	return s, f
}

// TestOfflineComposerDryRunOrder proves the composition order and that a dry-run issues only
// read-only sbx commands, against live-captured sbx v0.54 output (with the B1/B2 shim).
func TestOfflineComposerDryRunOrder(t *testing.T) {
	s, f := newOfflineStack(t)
	r, err := s.Up(context.Background(), e2eIntent(t, "dry", false), backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run Up: %v", err)
	}
	want := "runtime,storage,network,credential,tools,network,launcher"
	if got := strings.Join(r.Steps, ","); got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	if len(f.mutating) != 0 {
		t.Fatalf("dry-run issued mutating commands: %v", f.mutating)
	}
	if !r.Launched || r.Gateway.ConfigSHA256 == "" {
		t.Fatalf("launcher dry-run did not render config")
	}
}

// TestOfflineBlockersB1B2Fixed is the inverted run-1 pin: without any shim, runtime preflight
// and the network parser accept the live sbx v0.54 Locked Down listing, and the credential
// backend parses the live `custom_secrets` listing (B1, B2, B6a fixed by their owners).
func TestOfflineBlockersB1B2Fixed(t *testing.T) {
	s, _ := newOfflineStack(t)
	r, err := s.Up(context.Background(), e2eIntent(t, "dry", false), backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run Up against live sbx v0.54 fixtures without shims: %v", err)
	}
	if !r.Runtime.Ready || !r.Policy.DefaultDenyVerified {
		t.Fatalf("runtime ready=%v defaultDeny=%v", r.Runtime.Ready, r.Policy.DefaultDenyVerified)
	}
}

// TestOfflinePermissiveGlobalPolicyStillRejected keeps the negative: a live-shaped global
// listing with a network allow on ** is refused by runtime preflight without any shim.
func TestOfflinePermissiveGlobalPolicyStillRejected(t *testing.T) {
	s, f := newOfflineStack(t)
	var doc map[string][]map[string]any
	if err := json.Unmarshal(f.global, &doc); err != nil {
		t.Fatal(err)
	}
	doc["rules"] = append(doc["rules"], map[string]any{"id": "x", "name": "x", "scope": "global", "resource_type": "network", "decision": "allow", "resources": []string{"**"}, "status": "active"})
	f.global, _ = json.Marshal(doc)
	if _, err := s.Up(context.Background(), e2eIntent(t, "dry", false), backend.ApplyOptions{DryRun: true}); err == nil || !strings.Contains(err.Error(), "runtime:") {
		t.Fatalf("permissive global allow accepted: %v", err)
	}
}

// TestOfflineComposerWiring checks the ADR-015 composer contract offline: placeholder env comes
// only from credential binds (never the broker token env), the browser-sandbox policy target is
// the tools manager's browser sandbox, and that intent carries no credentials or broker rule.
func TestOfflineComposerWiring(t *testing.T) {
	s, _ := newOfflineStack(t)
	desired := e2eIntent(t, "dry", true)
	ref := backend.WorkloadRefFromIntent(desired)
	env, err := s.gatewayPlaceholderEnv(ref)
	if err != nil || len(env) != 0 {
		t.Fatalf("placeholder env before bind = %v %v", env, err)
	}
	bi, err := s.browserPolicyIntent(desired)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := s.Tools.BrowserSandboxNameForRef(ref)
	got, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(bi))
	if got != want || bi.Tools.Browser || len(bi.Credentials) != 0 || !desired.Tools.Browser {
		t.Fatalf("browser policy intent: target %q want %q browser=%v creds=%d", got, want, bi.Tools.Browser, len(bi.Credentials))
	}
	if len(bi.Network.Allow) != len(desired.Network.Allow) {
		t.Fatalf("browser sandbox must get the workload's allow rules")
	}
	// A name long enough that the browser sandbox name is truncated must fail closed.
	long := *desired
	long.Name = strings.Repeat("a", 50)
	if _, err := s.browserPolicyIntent(&long); err == nil {
		t.Fatal("mismatched browser sandbox target accepted")
	}
}

func TestOfflineBrowserIntentNeedsToolsFirst(t *testing.T) {
	s, _ := newOfflineStack(t)
	desired := e2eIntent(t, "dry", true)
	// The launcher must refuse to render without a tools-provided broker endpoint.
	if _, err := s.Launcher.RenderConfig(desired); err == nil {
		t.Fatal("launcher rendered a browser config before tools reconcile")
	}
	// The pre-tools policy pass must not need the broker endpoint.
	if withoutBrowser(desired).Tools.Browser || !desired.Tools.Browser {
		t.Fatal("withoutBrowser must copy, not mutate")
	}
}

func TestWorkloadDirsMatchStorageLayout(t *testing.T) {
	base := t.TempDir()
	desired := e2eIntent(t, "dirs", false)
	ref := backend.WorkloadRefFromIntent(desired)
	_, ws, st, err := WorkloadDirs(base, ref)
	if err != nil {
		t.Fatal(err)
	}
	lay, err := dockerstorage.New(dockerstorage.Config{BaseDir: base}).ResolveLayout(desired)
	if err != nil {
		t.Fatal(err)
	}
	if lay.Workspace.HostPath != ws || lay.OpenClawState.HostPath != st {
		t.Fatalf("storage layout %q/%q != composer dirs %q/%q", lay.Workspace.HostPath, lay.OpenClawState.HostPath, ws, st)
	}
}

// TestOfflineDoctorWiring checks the composer's doctor wiring offline: credential and identity
// probes are present, and normal output hides backend identifiers.
func TestOfflineDoctorWiring(t *testing.T) {
	s, _ := newOfflineStack(t)
	ref := backend.WorkloadRefFromIntent(e2eIntent(t, "dry", false))
	d := s.Doctor(ref, canarySecret)
	if d.Credential == nil || d.Identity == nil || d.Runtime == nil || d.Policy == nil || d.Gateway == nil || d.Tools == nil {
		t.Fatal("doctor probe missing")
	}
	rep := d.Diagnose(context.Background(), ref, doctordocker.Options{})
	var b strings.Builder
	if err := doctordocker.Render(&b, rep, canarySecret); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"kubeclaw-e2e-dry", "sbx", canarySecret} {
		if strings.Contains(b.String(), s) {
			t.Fatalf("normal doctor output contains %q:\n%s", s, b.String())
		}
	}
}

// TestOfflineOpenAIDirectRouteDryRun proves the real-model-call intent normalizes, passes
// capability negotiation and renders through a dry-run Up (no live key needed).
func TestOfflineOpenAIDirectRouteDryRun(t *testing.T) {
	f := &fakeSBX{t: t, global: readFixture(t, "policy_ls_global_v054.json"), sandbox: readFixture(t, "policy_ls_sandbox_v054.json"), secrets: readFixture(t, "secret_ls_v054.json")}
	res := dockercred.NewMemoryResolver().Seed("echo-token", "token", canarySecret).Seed("model-gateway-key", "key", "sk-e2e-dummy")
	s := NewStack(StackConfig{BaseDir: t.TempDir(), Runner: &RecordingRunner{Inner: f}, Resolver: res, ModelGatewayEndpoint: openAIDirectEndpoint})
	t.Cleanup(s.Close)
	if _, err := s.Up(context.Background(), e2eIntentOpenAI(t, "oai", false), backend.ApplyOptions{DryRun: true}); err != nil {
		t.Fatalf("dry-run Up: %v", err)
	}
}
