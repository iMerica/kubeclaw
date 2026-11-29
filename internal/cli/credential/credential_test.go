package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/audit"
	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	"github.com/iMerica/kubeclaw/internal/cli/deploy"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/production"
)

const canary = "sk-CANARY-7f3a9c-do-not-print"

func fixture(t *testing.T, mutate func(string) string) string {
	t.Helper()
	b, err := os.ReadFile("../../../examples/openclaw.local.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := "# my config, keep this comment\n" + strings.Replace(string(b), "  network:\n", "  # egress notes stay\n  network:\n", 1)
	if mutate != nil {
		s = mutate(s)
	}
	p := filepath.Join(t.TempDir(), "kubeclaw.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func code(err error) int {
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		return ec.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func sink(t *testing.T) *audit.Memory {
	m := &audit.Memory{}
	old := Sink
	Sink = m
	t.Cleanup(func() { Sink = old })
	return m
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestListAndShowInstructions(t *testing.T) {
	p := fixture(t, nil)
	var out bytes.Buffer
	if err := List(&out, Options{File: p}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "github") || !strings.Contains(out.String(), "anthropic") {
		t.Fatalf("list: %s", out.String())
	}
	out.Reset()
	if err := Show(&out, "github", Options{File: p}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"KUBECLAW_SECRET_GITHUB_TOKEN_TOKEN", `Secret "github-token", key "token", namespace "kubeclaw"`, "api.github.com"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("show missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := Show(&out, "anthropic", Options{File: p}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `namespace "kubeclaw-gw"`) {
		t.Errorf("gateway credential namespace:\n%s", out.String())
	}
	if code(Show(&out, "nope", Options{File: p})) != 1 {
		t.Error("missing credential should exit 1")
	}
}

// The instructions must match what the backends actually read.
func TestInstructionsMatchBackends(t *testing.T) {
	name := LocalEnvVar("my-secret.x", "api-key")
	r := dockercred.EnvResolver{LookupEnv: func(k string) (string, bool) { return "v", k == name }}
	if _, err := r.Resolve(context.Background(), dockercred.SecretQuery{SecretName: "my-secret.x", SecretKey: "api-key"}); err != nil {
		t.Fatalf("local resolver does not read %s: %v", name, err)
	}
	if DefaultNamespace != deploy.DefaultNamespace || production.GatewayNamespace(DefaultNamespace) != DefaultNamespace+"-gw" {
		t.Fatal("namespace instructions drifted from deploy")
	}
}

func TestSetWritesPreservesCommentsAndAudits(t *testing.T) {
	m := sink(t)
	p := fixture(t, nil)
	var out bytes.Buffer
	o := SetOptions{Options: Options{File: p}, Secret: "slack-bot", Key: "token", Expose: "mediated", Hosts: []string{"x.slack.com"}, Env: "SLACK_TOKEN", Prefix: "Bearer "}
	if err := Set(&out, "slack", o); err != nil {
		t.Fatal(err)
	}
	s := read(t, p)
	for _, want := range []string{"# my config, keep this comment", "# egress notes stay", "slack-bot", "github-token"} {
		if !strings.Contains(s, want) {
			t.Errorf("file missing %q:\n%s", want, s)
		}
	}
	if !strings.Contains(out.String(), "KUBECLAW_SECRET_SLACK_BOT_TOKEN") {
		t.Errorf("set should print supply instructions:\n%s", out.String())
	}
	if ev := m.Events(); len(ev) != 1 || ev[0].Kind != audit.KindPolicyChange {
		t.Fatalf("audit: %+v", ev)
	}
	// Rerun is idempotent: no write, no event.
	out.Reset()
	if err := Set(&out, "slack", o); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != s || len(m.Events()) != 1 || !strings.Contains(out.String(), "Nothing changed") {
		t.Fatalf("rerun not idempotent: %s", out.String())
	}
	// Remove, then remove again.
	if err := Remove(&out, "slack", Options{File: p}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, p), "slack-bot") || !strings.Contains(read(t, p), "# egress notes stay") {
		t.Fatal("remove")
	}
	if err := Remove(&out, "slack", Options{File: p}); err != nil {
		t.Fatal(err)
	}
}

func TestSetExistingMatchesIsNoop(t *testing.T) {
	p := fixture(t, nil)
	before := read(t, p)
	var out bytes.Buffer
	o := SetOptions{Options: Options{File: p}, Secret: "github-token", Key: "token", Expose: "mediated", Hosts: []string{"api.github.com"}, Prefix: "Bearer ", Env: "GITHUB_TOKEN"}
	if err := Set(&out, "github", o); err != nil || read(t, p) != before {
		t.Fatalf("err=%v out=%s", err, out.String())
	}
}

func TestSetInvalid(t *testing.T) {
	p := fixture(t, nil)
	before := read(t, p)
	cases := map[string]SetOptions{
		"BadName":   {Secret: "a", Key: "b", Hosts: []string{"api.github.com"}},
		"nosecret":  {Key: "b", Hosts: []string{"api.github.com"}},
		"nohosts":   {Secret: "a", Key: "b"},
		"badexpose": {Secret: "a", Key: "b", Expose: "plain"},
		"gwhosts":   {Secret: "a", Key: "b", Expose: "gateway", Hosts: []string{"api.github.com"}},
		"notallow":  {Secret: "a", Key: "b", Env: "E", Hosts: []string{"evil.example.com"}},
		"noenv":     {Secret: "a", Key: "b", Hosts: []string{"api.github.com"}},
	}
	for name, o := range cases {
		o.File = p
		var out bytes.Buffer
		err := Set(&out, name, o)
		if code(err) != 1 {
			t.Errorf("%s: code %d err %v", name, code(err), err)
		}
		if name == "notallow" && !strings.Contains(err.Error(), "kubeclaw allow evil.example.com") {
			t.Errorf("notallow hint: %v", err)
		}
	}
	if read(t, p) != before {
		t.Fatal("invalid set wrote the file")
	}
	if code(List(&bytes.Buffer{}, Options{File: filepath.Join(t.TempDir(), "missing.yaml")})) != 1 {
		t.Error("missing file should exit 1")
	}
}

func TestSetCapabilityExit2(t *testing.T) {
	p := fixture(t, func(s string) string {
		return strings.Replace(s, "    allow:\n", "    allow:\n      - host: chat.example.com\n        port: 8443\n        protocol: tls\n", 1)
	})
	before := read(t, p)
	err := Set(&bytes.Buffer{}, "chat", SetOptions{Options: Options{File: p}, Secret: "a", Key: "b", Hosts: []string{"chat.example.com"}, Env: "CHAT"})
	if code(err) != 2 || read(t, p) != before {
		t.Fatalf("code %d err %v", code(err), err)
	}
}

func TestDryRunDoesNotWrite(t *testing.T) {
	m := sink(t)
	p := fixture(t, nil)
	before := read(t, p)
	var out bytes.Buffer
	if err := Set(&out, "x", SetOptions{Options: Options{File: p, DryRun: true}, Secret: "a", Key: "b", Hosts: []string{"api.github.com"}, Env: "X"}); err != nil {
		t.Fatal(err)
	}
	if err := Remove(&out, "github", Options{File: p, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != before || len(m.Events()) != 0 {
		t.Fatal("dry run wrote or audited")
	}
}

func TestUnsafeEnvAudited(t *testing.T) {
	m := sink(t)
	p := fixture(t, nil)
	var out bytes.Buffer
	if err := Set(&out, "legacy", SetOptions{Options: Options{File: p}, Secret: "a", Key: "b", Env: "LEGACY_TOKEN", UnsafeEnv: true}); err != nil {
		t.Fatal(err)
	}
	ev := m.Events()
	if len(ev) != 2 || ev[1].Kind != audit.KindEscapeHatch || ev[1].Reason != "unsafeAllowEnv" || !strings.Contains(out.String(), "UNSAFE") {
		t.Fatalf("events %+v out %s", ev, out.String())
	}
}

type failSink struct{}

func (failSink) Emit(audit.Event) error { return errors.New("disk full") }

func TestAuditFailureBlocksWrite(t *testing.T) {
	old := Sink
	Sink = failSink{}
	defer func() { Sink = old }()
	p := fixture(t, nil)
	before := read(t, p)
	err := Set(&bytes.Buffer{}, "x", SetOptions{Options: Options{File: p}, Secret: "a", Key: "b", Env: "X", Hosts: []string{"api.github.com"}})
	if code(err) != 1 || read(t, p) != before {
		t.Fatalf("code %d", code(err))
	}
}

// Canary: a secret value in the environment never reaches output, the file or audit.
func TestCanarySecretNeverPrinted(t *testing.T) {
	for _, k := range []string{"KUBECLAW_SECRET_GITHUB_TOKEN_TOKEN", "KUBECLAW_SECRET_ANTHROPIC_API_KEY_API_KEY", "GITHUB_TOKEN_TOKEN"} {
		t.Setenv(k, canary)
	}
	m := sink(t)
	p := fixture(t, nil)
	var out bytes.Buffer
	_ = List(&out, Options{File: p})
	_ = Show(&out, "github", Options{File: p})
	_ = Show(&out, "anthropic", Options{File: p})
	_ = Set(&out, "x", SetOptions{Options: Options{File: p}, Secret: "github-token", Key: "token", Env: "X", Hosts: []string{"api.github.com"}})
	_ = Set(&out, "y", SetOptions{Options: Options{File: p}, Secret: "a", Key: "b", Env: "Y", UnsafeEnv: true})
	_ = Remove(&out, "x", Options{File: p})
	ev, _ := json.Marshal(m.Events())
	for what, s := range map[string]string{"output": out.String(), "file": read(t, p), "audit": string(ev)} {
		if strings.Contains(s, canary) {
			t.Fatalf("secret value leaked into %s", what)
		}
	}
}
