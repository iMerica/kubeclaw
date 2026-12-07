package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// fakeCluster records calls and holds the deployed state, so reruns are observable.
type fakeCluster struct {
	connectErr error
	planErr    error
	prep       []string
	preflight  backend.PreflightResult
	preErr     error
	applyErr   error
	ready      bool

	deployed map[string]int // name -> apply count
	calls    []string
	gotCfg   ClusterConfig
	gotNS    string
}

func newFake() *fakeCluster {
	return &fakeCluster{preflight: backend.PreflightResult{Ready: true}, ready: true, deployed: map[string]int{}}
}

func (f *fakeCluster) Plan(_ context.Context, in *intent.OpenClawIntent) (Plan, error) {
	f.calls = append(f.calls, "plan")
	f.gotNS = in.Namespace
	return Plan{Exists: f.deployed[in.Name] > 0, Prep: f.prep}, f.planErr
}
func (f *fakeCluster) Preflight(context.Context, *intent.OpenClawIntent) (backend.PreflightResult, error) {
	f.calls = append(f.calls, "preflight")
	return f.preflight, f.preErr
}
func (f *fakeCluster) Apply(_ context.Context, in *intent.OpenClawIntent) error {
	f.calls = append(f.calls, "apply")
	if f.applyErr != nil {
		return f.applyErr
	}
	if in.Runtime.Target != intent.TargetKubernetes {
		return fmt.Errorf("target %q", in.Runtime.Target)
	}
	f.deployed[in.Name]++
	return nil
}
func (f *fakeCluster) Ready(context.Context, *intent.OpenClawIntent) (bool, error) {
	f.calls = append(f.calls, "ready")
	return f.ready, nil
}
func (f *fakeCluster) Delete(_ context.Context, in *intent.OpenClawIntent) error {
	f.calls = append(f.calls, "delete")
	delete(f.deployed, in.Name)
	return nil
}
func (f *fakeCluster) Close() {}

func (f *fakeCluster) mutated() bool {
	for _, c := range f.calls {
		if c == "apply" || c == "delete" || c == "preflight" {
			return true
		}
	}
	return false
}

// localExample is the config kubeclaw dev uses (target: local). Deploy changes placement only.
const localExample = "../../../examples/kubeclaw.local.yaml"

func opts(t *testing.T, f *fakeCluster, file string) Options {
	t.Helper()
	return Options{
		File: file, Wait: true, Timeout: time.Second, Poll: time.Millisecond,
		BaseDir: t.TempDir(), Sink: &audit.Memory{},
		NewCluster: func(c ClusterConfig) (Cluster, error) {
			f.gotCfg = c
			if f.connectErr != nil {
				return nil, f.connectErr
			}
			return f, nil
		},
	}
}

func code(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	if err != nil {
		return -1
	}
	return 0
}

func run(t *testing.T, o Options) (string, string, error) {
	t.Helper()
	var out, errw bytes.Buffer
	err := Run(context.Background(), &out, &errw, o)
	return out.String(), errw.String(), err
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "openclaw.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDeploySuccessFromDevConfig(t *testing.T) {
	f := newFake()
	out, _, err := run(t, opts(t, f, localExample))
	if code(err) != ExitOK {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	want := []string{"plan", "preflight", "apply", "ready"}
	if strings.Join(f.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
	for _, s := range []string{"is ready", "deny by default", "kubeclaw status"} {
		if !strings.Contains(out, s) {
			t.Errorf("output missing %q:\n%s", s, out)
		}
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	f := newFake()
	o := opts(t, f, localExample)
	o.DryRun = true
	out, _, err := run(t, o)
	if code(err) != ExitOK {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	if f.mutated() || len(f.deployed) != 0 {
		t.Fatalf("dry run mutated: %v", f.calls)
	}
	if !strings.Contains(out, "nothing was changed") || !strings.Contains(out, "Action       create") {
		t.Fatalf("dry run output:\n%s", out)
	}
}

func TestDryRunShowsClusterPrep(t *testing.T) {
	f := newFake()
	f.prep = []string{PrepChange("NodeSysctl", "node-1", "net.ipv4.conf.all.proxy_arp", "1")}
	o := opts(t, f, localExample)
	o.DryRun = true
	out, _, err := run(t, o)
	if code(err) != ExitOK || f.mutated() {
		t.Fatalf("exit %d calls %v", code(err), f.calls)
	}
	if !strings.Contains(out, "needs preparation") || !strings.Contains(out, "node-1") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestClusterPrepNeededExits2BeforeMutation(t *testing.T) {
	f := newFake()
	f.prep = []string{PrepUnverifiable}
	_, _, err := run(t, opts(t, f, localExample))
	if code(err) != ExitCapability {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	if f.mutated() {
		t.Fatalf("mutated: %v", f.calls)
	}
}

func TestInvalidConfigExits1(t *testing.T) {
	f := newFake()
	_, _, err := run(t, opts(t, f, writeFile(t, "apiVersion: kubeclaw.ai/v1alpha1\nkind: OpenClaw\nmetadata: {name: x}\nspec: {network: {default: allow}}\n")))
	if code(err) == ExitOK || len(f.calls) != 0 {
		t.Fatalf("exit %d calls %v", code(err), f.calls)
	}
}

func TestMissingConfig(t *testing.T) {
	_, _, err := run(t, opts(t, newFake(), filepath.Join(t.TempDir(), "nope.yaml")))
	if code(err) != ExitFailure || !strings.Contains(err.Error(), "kubeclaw dev --init") {
		t.Fatalf("exit %d: %v", code(err), err)
	}
}

func TestBadTimeout(t *testing.T) {
	o := opts(t, newFake(), localExample)
	o.Timeout = 0
	if _, _, err := run(t, o); code(err) != ExitFailure {
		t.Fatalf("exit %d", code(err))
	}
}

func TestPreflightCapabilityExits2(t *testing.T) {
	f := newFake()
	f.preflight = backend.PreflightResult{Checks: []backend.PreflightCheck{
		{Name: "cni-networkpolicy-enforcement", Required: true, Message: "no enforcement"},
	}}
	_, _, err := run(t, opts(t, f, localExample))
	if code(err) != ExitCapability {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	if f.deployed["agent"] != 0 || strings.Contains(strings.Join(f.calls, ","), "apply") {
		t.Fatalf("applied after failed preflight: %v", f.calls)
	}
	if !strings.Contains(err.Error(), "NetworkPolicy") {
		t.Fatalf("not actionable: %v", err)
	}
}

func TestApplyCapabilityExits2(t *testing.T) {
	f := newFake()
	f.applyErr = backend.ErrCapabilityUnsupported
	if _, _, err := run(t, opts(t, f, localExample)); code(err) != ExitCapability {
		t.Fatalf("exit %d: %v", code(err), err)
	}
}

func TestClusterUnavailableExits3(t *testing.T) {
	f := newFake()
	f.connectErr = errors.Join(ErrUnavailable, errors.New("dial tcp: refused"))
	_, _, err := run(t, opts(t, f, localExample))
	if code(err) != ExitUnavailable || !strings.Contains(err.Error(), "--context") {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	f = newFake()
	f.planErr = errors.Join(ErrUnavailable, errors.New("timeout"))
	o := opts(t, f, localExample)
	o.DryRun = true
	if _, _, err := run(t, o); code(err) != ExitUnavailable {
		t.Fatalf("dry-run exit %d: %v", code(err), err)
	}
}

func TestRerunIdempotent(t *testing.T) {
	f := newFake()
	for i := 0; i < 2; i++ {
		if _, _, err := run(t, opts(t, f, localExample)); code(err) != ExitOK {
			t.Fatalf("run %d exit %d: %v", i, code(err), err)
		}
	}
	if len(f.deployed) != 1 {
		t.Fatalf("rerun created duplicates: %v", f.deployed)
	}
	o := opts(t, f, localExample)
	o.DryRun = true
	out, _, _ := run(t, o)
	if !strings.Contains(out, "already deployed") {
		t.Fatalf("rerun plan:\n%s", out)
	}
}

func TestNotReadyExits1(t *testing.T) {
	f := newFake()
	f.ready = false
	o := opts(t, f, localExample)
	o.Timeout = 20 * time.Millisecond
	if _, _, err := run(t, o); code(err) != ExitFailure || !strings.Contains(err.Error(), "--timeout") {
		t.Fatalf("exit %d: %v", code(err), err)
	}
}

func TestWaitFalseSkipsReadiness(t *testing.T) {
	f := newFake()
	o := opts(t, f, localExample)
	o.Wait = false
	if _, _, err := run(t, o); code(err) != ExitOK || strings.Contains(strings.Join(f.calls, ","), "ready") {
		t.Fatalf("exit %d calls %v", code(err), f.calls)
	}
}

func TestDelete(t *testing.T) {
	f := newFake()
	_, _, _ = run(t, opts(t, f, localExample))
	o := opts(t, f, localExample)
	o.Delete = true
	if _, _, err := run(t, o); code(err) != ExitOK || len(f.deployed) != 0 {
		t.Fatalf("exit %d deployed %v", code(err), f.deployed)
	}
}

func TestNamespaceAndContext(t *testing.T) {
	f := newFake()
	o := opts(t, f, localExample)
	o.Namespace, o.Context = "team-a", "kind-x"
	if _, _, err := run(t, o); err != nil {
		t.Fatal(err)
	}
	if f.gotNS != "team-a" || f.gotCfg.Namespace != "team-a" || f.gotCfg.Context != "kind-x" {
		t.Fatalf("ns %q cfg %+v", f.gotNS, f.gotCfg)
	}
}

func TestUnsafeHatchIsAudited(t *testing.T) {
	src, err := os.ReadFile(localExample)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(src), "    model: claude-sonnet\n", "    model: claude-sonnet\n    gateway:\n      unsafeAllowDirectEgress: true\n", 1)
	if body == string(src) {
		t.Fatal("example model block changed; update this test")
	}
	f := newFake()
	o := opts(t, f, writeFile(t, body))
	sink := o.Sink.(*audit.Memory)
	_, errw, err := run(t, o)
	t.Logf("exit %d: %v", code(err), err)
	if err != nil && code(err) != ExitCapability {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	if err != nil && f.mutated() {
		t.Fatalf("mutated after rejection: %v", f.calls)
	}
	if err == nil && (!strings.Contains(errw, "unsafeAllowDirectEgress") || len(sink.Events()) == 0) {
		t.Fatalf("unsafe hatch not audited: %q %v", errw, sink.Events())
	}
}

func TestDeleteDryRunRejected(t *testing.T) {
	f := newFake()
	o := opts(t, f, localExample)
	o.Delete, o.DryRun = true, true
	if _, _, err := run(t, o); code(err) != ExitFailure || len(f.calls) != 0 {
		t.Fatalf("exit %d calls %v", code(err), f.calls)
	}
}

func TestDryRunShowsSemanticDiff(t *testing.T) {
	f := newFake()
	o := opts(t, f, localExample)
	o.DryRun = true
	out, _, err := run(t, o)
	if code(err) != ExitOK {
		t.Fatalf("exit %d: %v", code(err), err)
	}
	if f.mutated() {
		t.Fatalf("dry-run mutated: %v", f.calls)
	}
	for _, want := range []string{
		"Local -> Production differences",
		"local microVM sandbox -> isolated cluster sandbox",
		"local volume (20Gi) -> cluster volume",
		"local direct route -> model gateway",
		"deny by default",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, out)
		}
	}
}
