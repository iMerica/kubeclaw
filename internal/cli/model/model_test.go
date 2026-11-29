package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/audit"
)

const canary = "sk-CANARY-model-7f3a9c"

func fixture(t *testing.T, mutate func(string) string) string {
	t.Helper()
	b, err := os.ReadFile("../../../examples/openclaw.local.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "  model:\n", "  # model notes stay\n  model:\n", 1)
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
	b, _ := os.ReadFile(p)
	return string(b)
}

func str(s string) *string { return &s }
func yes(b bool) *bool     { return &b }

func TestShow(t *testing.T) {
	var out bytes.Buffer
	if err := Show(&out, fixture(t, nil)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"anthropic", "claude-sonnet", "required", DirectOff, "credential anthropic"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
}

func TestSetModelPreservesCommentsAndIsIdempotent(t *testing.T) {
	m := sink(t)
	p := fixture(t, nil)
	o := Options{File: p, Model: str("claude-opus"), Allowed: &[]string{"claude-opus", "claude-sonnet"}}
	var out bytes.Buffer
	if err := Set(&out, o); err != nil {
		t.Fatal(err)
	}
	s := read(t, p)
	if !strings.Contains(s, "# model notes stay") || !strings.Contains(s, "model: claude-opus") {
		t.Fatalf("file:\n%s", s)
	}
	if len(m.Events()) != 1 {
		t.Fatal("want one audit event")
	}
	out.Reset()
	if err := Set(&out, o); err != nil || read(t, p) != s || len(m.Events()) != 1 || !strings.Contains(out.String(), Unchanged) {
		t.Fatalf("rerun not idempotent: %v %s", err, out.String())
	}
}

func TestSetInvalid(t *testing.T) {
	p := fixture(t, nil)
	before := read(t, p)
	for name, o := range map[string]Options{
		"nothing":  {},
		"provider": {Provider: str("acme")},
		"allowed":  {Allowed: &[]string{"other-model"}},
	} {
		o.File = p
		if c := code(Set(&bytes.Buffer{}, o)); c != 1 {
			t.Errorf("%s: code %d", name, c)
		}
	}
	if read(t, p) != before {
		t.Fatal("wrote on invalid input")
	}
	if code(Show(&bytes.Buffer{}, filepath.Join(t.TempDir(), "none.yaml"))) != 1 {
		t.Error("missing file")
	}
}

// Turning the hatch on requires the explicit flag and is audited. Turning it off
// while a direct provider rule exists fails closed.
func TestUnsafeDirectHatch(t *testing.T) {
	m := sink(t)
	p := fixture(t, func(s string) string {
		return strings.Replace(s, "    allow:\n", "    allow:\n      - host: api.anthropic.com\n        port: 443\n        protocol: https\n", 1)
	})
	before := read(t, p)
	// Without the hatch, a direct provider rule fails closed.
	if c := code(Show(&bytes.Buffer{}, p)); c == 0 {
		t.Fatal("direct provider rule without hatch should fail")
	}
	_ = before
	p2 := fixture(t, nil)
	var out bytes.Buffer
	if err := Set(&out, Options{File: p2, UnsafeDirect: yes(true)}); err != nil {
		t.Fatal(err)
	}
	ev := m.Events()
	if len(ev) != 2 || ev[1].Kind != audit.KindEscapeHatch || !strings.Contains(out.String(), UnsafeWarn) {
		t.Fatalf("events %+v out %s", ev, out.String())
	}
	if !strings.Contains(read(t, p2), "unsafeAllowDirectEgress: true") {
		t.Fatal("hatch not written")
	}
	// Other edits never set the hatch implicitly.
	p3 := fixture(t, nil)
	_ = Set(&bytes.Buffer{}, Options{File: p3, Model: str("claude-opus")})
	if strings.Contains(read(t, p3), "unsafeAllowDirectEgress") {
		t.Fatal("hatch set implicitly")
	}
	// Off again.
	if err := Set(&bytes.Buffer{}, Options{File: p2, UnsafeDirect: yes(false)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, p2), "unsafeAllowDirectEgress") {
		t.Fatal("hatch not removed")
	}
}

func TestCapabilityExit2(t *testing.T) {
	// Kubernetes target cannot enforce explicit deny rules.
	p := fixture(t, func(s string) string {
		s = strings.Replace(s, "target: local", "target: kubernetes", 1)
		return strings.Replace(s, "  credentials:\n", "    extensions:\n      deny:\n        - host: bad.example.com\n  credentials:\n", 1)
	})
	if c := code(Set(&bytes.Buffer{}, Options{File: p, Model: str("x")})); c != 2 {
		t.Fatalf("code %d", c)
	}
}

func TestDryRun(t *testing.T) {
	m := sink(t)
	p := fixture(t, nil)
	before := read(t, p)
	if err := Set(&bytes.Buffer{}, Options{File: p, DryRun: true, Model: str("claude-opus")}); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != before || len(m.Events()) != 0 {
		t.Fatal("dry run wrote")
	}
}

func TestCanary(t *testing.T) {
	t.Setenv("KUBECLAW_SECRET_ANTHROPIC_API_KEY_API_KEY", canary)
	m := sink(t)
	p := fixture(t, nil)
	var out bytes.Buffer
	_ = Show(&out, p)
	_ = Set(&out, Options{File: p, Model: str("claude-opus"), UnsafeDirect: yes(true)})
	ev, _ := json.Marshal(m.Events())
	if strings.Contains(out.String()+read(t, p)+string(ev), canary) {
		t.Fatal("secret value leaked")
	}
}
