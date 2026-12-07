package ux_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/backend"
	clideploy "github.com/iMerica/kubeclaw/internal/cli/deploy"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/promotion"
)

// backendNouns must never appear in normal user-facing output or help.
var backendNouns = regexp.MustCompile(`(?i)\b(sbx|substrate|actors?|atespaces?|egresspolic(y|ies)|helm|releases?|workerpools?|runtimeclass(es)?|gvisor|kubectl|statefulset|pods?|agentgateway|atenet|runsc)\b`)

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kubeclaw")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/kubeclaw")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build kubeclaw: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin, dir, home string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+home)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	rc := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			t.Fatalf("exec %v: %v", args, err)
		}
	}
	return out.String(), errb.String(), rc
}

func assertNoBackendNouns(t *testing.T, label, text string) {
	t.Helper()
	if m := backendNouns.FindAllString(text, -1); len(m) > 0 {
		t.Errorf("%s leaked backend nouns %v:\n%s", label, m, text)
	}
}

func TestCleanStateLocalConfigAndCLIUX(t *testing.T) {
	bin := buildCLI(t)
	dir := t.TempDir()
	home := t.TempDir()

	// 1. Version has no Helm chart line and no backend nouns.
	out, _, rc := runCLI(t, bin, dir, home, "version")
	if rc != 0 {
		t.Fatalf("version rc=%d: %s", rc, out)
	}
	if strings.Contains(strings.ToLower(out), "chart:") {
		t.Fatalf("version still prints chart line:\n%s", out)
	}
	assertNoBackendNouns(t, "version", out)

	// 2. Obsolete Helm-first commands are gone.
	for _, old := range []string{"install", "update", "destroy", "shell", "skillstack"} {
		_, _, rc := runCLI(t, bin, dir, home, old)
		if rc == 0 {
			t.Errorf("obsolete command %q unexpectedly succeeded", old)
		}
	}

	// 3. First-time init from clean state writes kubeclaw.yaml.
	out, errb, rc := runCLI(t, bin, dir, home, "dev", "--init")
	if rc != 0 {
		t.Fatalf("dev --init rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "dev --init", out+errb)
	cfgPath := filepath.Join(dir, "kubeclaw.yaml")
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("kubeclaw.yaml not created: %v", err)
	}

	legacyPath := filepath.Join(dir, "openclaw.yaml")
	if err := os.Rename(cfgPath, legacyPath); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runCLI(t, bin, dir, home, "policy", "show"); code != 0 {
		t.Fatalf("legacy fallback: %s", stderr)
	}
	if _, _, code := runCLI(t, bin, dir, home, "policy", "show", "-f", "kubeclaw.yaml"); code == 0 {
		t.Fatal("explicit missing file fell back to legacy file")
	}
	if err := os.Rename(legacyPath, cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte("invalid legacy file"), 0600); err != nil {
		t.Fatal(err)
	}

	// 4. Policy show, allow, policy check, deny, model set all work on the generated config.
	out, errb, rc = runCLI(t, bin, dir, home, "policy", "show")
	if rc != 0 {
		t.Fatalf("policy show rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "policy show", out+errb)

	out, errb, rc = runCLI(t, bin, dir, home, "allow", "api.github.com")
	if rc != 0 {
		t.Fatalf("allow rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "allow", out+errb)

	out, errb, rc = runCLI(t, bin, dir, home, "policy", "check", "api.github.com")
	if rc != 0 {
		t.Fatalf("policy check rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "policy check", out+errb)

	out, errb, rc = runCLI(t, bin, dir, home, "deny", "api.github.com")
	if rc != 0 {
		t.Fatalf("deny rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "deny", out+errb)

	out, errb, rc = runCLI(t, bin, dir, home, "model", "set", "--provider", "anthropic", "--model", "claude-sonnet")
	if rc != 0 {
		t.Fatalf("model set rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "model set", out+errb)

	// 5. Normal --help on root and every visible subcommand has zero backend nouns.
	for _, sub := range [][]string{
		{"--help"},
		{"dev", "--help"},
		{"deploy", "--help"},
		{"policy", "--help"},
		{"allow", "--help"},
		{"deny", "--help"},
		{"model", "--help"},
		{"credential", "--help"},
		{"status", "--help"},
		{"doctor", "--help"},
		{"logs", "--help"},
		{"connect", "--help"},
	} {
		out, errb, rc := runCLI(t, bin, dir, home, sub...)
		if rc != 0 {
			t.Fatalf("%v rc=%d: %s", sub, rc, errb)
		}
		assertNoBackendNouns(t, strings.Join(sub, " "), out)
	}
}

type fakeCluster struct {
	deployed bool
}

func (f *fakeCluster) Plan(_ context.Context, _ *intent.OpenClawIntent) (clideploy.Plan, error) {
	return clideploy.Plan{Exists: f.deployed}, nil
}
func (f *fakeCluster) Preflight(_ context.Context, _ *intent.OpenClawIntent) (backend.PreflightResult, error) {
	return backend.PreflightResult{Ready: true}, nil
}
func (f *fakeCluster) Apply(_ context.Context, _ *intent.OpenClawIntent) error {
	f.deployed = true
	return nil
}
func (f *fakeCluster) Ready(_ context.Context, _ *intent.OpenClawIntent) (bool, error) {
	return true, nil
}
func (f *fakeCluster) Delete(_ context.Context, _ *intent.OpenClawIntent) error {
	f.deployed = false
	return nil
}
func (f *fakeCluster) Close() {}

func TestSameConfigPromotesLocalToProductionWithoutPolicyRewrite(t *testing.T) {
	bin := buildCLI(t)
	dir := t.TempDir()
	home := t.TempDir()

	// Start from the user's fresh local config.
	if _, errb, rc := runCLI(t, bin, dir, home, "dev", "--init"); rc != 0 {
		t.Fatalf("dev --init rc=%d: %s", rc, errb)
	}
	cfgPath := filepath.Join(dir, "kubeclaw.yaml")

	// Verify the config is valid and portable via promotion.Compare.
	oc, err := configfile.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("load generated config: %v", err)
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("normalize generated config: %v", err)
	}
	rep := promotion.Compare(in, nil)
	if !rep.Portable() {
		t.Fatalf("generated local config is not portable: %+v", rep.Gaps)
	}
	assertNoBackendNouns(t, "promotion diff", promotion.Format(rep))

	// Deploy --dry-run and real deploy using the exact same file, zero rewrites.
	fc := &fakeCluster{}
	var out, errb bytes.Buffer
	opts := clideploy.Options{
		File:       cfgPath,
		Namespace:  "ux-gate",
		Context:    "test-cluster",
		DryRun:     true,
		Wait:       true,
		Timeout:    5 * time.Second,
		Poll:       10 * time.Millisecond,
		Sink:       &audit.Memory{},
		NewCluster: func(clideploy.ClusterConfig) (clideploy.Cluster, error) { return fc, nil },
	}
	if err := clideploy.Run(context.Background(), &out, &errb, opts); err != nil {
		t.Fatalf("deploy --dry-run: %v", err)
	}
	if fc.deployed {
		t.Fatal("dry-run mutated cluster")
	}
	assertNoBackendNouns(t, "deploy --dry-run", out.String())
	if !strings.Contains(out.String(), "Local -> Production differences") {
		t.Fatalf("missing promotion diff in deploy --dry-run:\n%s", out.String())
	}

	out.Reset()
	errb.Reset()
	opts.DryRun = false
	if err := clideploy.Run(context.Background(), &out, &errb, opts); err != nil {
		t.Fatalf("deploy apply: %v", err)
	}
	if !fc.deployed {
		t.Fatal("deploy did not apply workload")
	}
	assertNoBackendNouns(t, "deploy apply", out.String())
}

func TestLiveLocalUXFlow(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_SBX") != "1" {
		t.Skip("set KUBECLAW_LIVE_SBX=1 to run live local UX gate")
	}
	bin := buildCLI(t)
	dir := t.TempDir()
	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}

	if out, errb, rc := runCLI(t, bin, dir, realHome, "dev", "--init"); rc != 0 {
		t.Fatalf("dev --init rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	out, errb, rc := runCLI(t, bin, dir, realHome, "doctor")
	if rc != 0 && rc != 1 {
		t.Fatalf("doctor rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	assertNoBackendNouns(t, "live doctor", out+errb)
}

func TestLiveProductionUXFlow(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 to run live production UX gate")
	}
	ctxName := os.Getenv("KUBECLAW_KUBE_CONTEXT")
	if ctxName == "" {
		ctxName = "kind-substrate"
	}
	kc := os.Getenv("KUBECONFIG")
	if kc == "" {
		if realHome, err := os.UserHomeDir(); err == nil {
			kc = filepath.Join(realHome, ".kube", "config")
		}
	}
	bin := buildCLI(t)
	dir := t.TempDir()
	home := t.TempDir()

	if out, errb, rc := runCLI(t, bin, dir, home, "dev", "--init"); rc != 0 {
		t.Fatalf("dev --init rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	args := []string{"deploy", "--dry-run", "--context", ctxName, "-n", "ux-gate-dryrun"}
	if kc != "" {
		args = append(args, "--kubeconfig", kc)
	}
	out, errb, rc := runCLI(t, bin, dir, home, args...)
	if rc != 0 {
		t.Fatalf("deploy --dry-run rc=%d\nout: %s\nerr: %s", rc, out, errb)
	}
	// Strip the user-supplied context name before checking for backend nouns.
	sanitized := strings.ReplaceAll(out+errb, ctxName, "<context>")
	assertNoBackendNouns(t, "live deploy --dry-run", sanitized)
}
