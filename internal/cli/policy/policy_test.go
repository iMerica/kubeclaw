package policy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/audit"
)

const base = `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: personal
spec:
  runtime:
    target: %TARGET%
  model:
    provider: anthropic
    model: claude-sonnet
  credentials:
    anthropic:
      source:
        secretRef:
          name: anthropic-api-key
          key: api-key
      expose: gateway
  network:
    default: deny
    allow:
      - host: api.github.com
        port: 443
        protocol: https
%EXT%`

const denyExt = `    extensions:
      deny:
        - host: evil.example.com
`

func write(t *testing.T, target, ext string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "openclaw.yaml")
	s := strings.NewReplacer("%TARGET%", target, "%EXT%", ext).Replace(base)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func code(err error) int {
	var e *ExitError
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestAllowWritesAndAudits(t *testing.T) {
	mem := &audit.Memory{}
	Sink = mem
	f := write(t, "kubernetes", "")
	var out bytes.Buffer
	if err := Allow(&out, "Example.com", Options{File: f}); err != nil {
		t.Fatal(err, out.String())
	}
	b, _ := os.ReadFile(f)
	if !strings.Contains(string(b), "example.com") {
		t.Fatalf("rule not written:\n%s", b)
	}
	if !strings.Contains(out.String(), PortableYes) {
		t.Fatalf("missing portability: %s", out.String())
	}
	ev := mem.Events()
	if len(ev) != 1 || ev[0].Kind != audit.KindPolicyChange || ev[0].Policy.Operation != "add" || ev[0].Policy.Host != "example.com" {
		t.Fatalf("audit: %+v", ev)
	}
	out.Reset()
	if err := Allow(&out, "example.com", Options{File: f}); err != nil || !strings.Contains(out.String(), "Already allowed") {
		t.Fatalf("dup: %v %s", err, out.String())
	}
}

func TestAllowDryRunDoesNotWrite(t *testing.T) {
	f := write(t, "local", "")
	before, _ := os.ReadFile(f)
	var out bytes.Buffer
	if err := Allow(&out, "example.com", Options{File: f, DryRun: true, Port: 8443}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(f)
	if !bytes.Equal(before, after) || !strings.Contains(out.String(), "example.com:8443") || !strings.Contains(out.String(), DryRunNotice) {
		t.Fatalf("dry-run: %s", out.String())
	}
}

func TestAllowRejectsInvalid(t *testing.T) {
	f := write(t, "local", "")
	before, _ := os.ReadFile(f)
	for _, h := range []string{"*", "10.0.0.1", "https://x.com"} {
		if c := code(Allow(&bytes.Buffer{}, h, Options{File: f})); c != ExitValidation {
			t.Fatalf("%s: code %d", h, c)
		}
	}
	if c := code(Allow(&bytes.Buffer{}, "x.com", Options{File: f, Protocol: "tls"})); c != ExitValidation {
		t.Fatalf("tls no port: %d", c)
	}
	after, _ := os.ReadFile(f)
	if !bytes.Equal(before, after) {
		t.Fatal("file changed on failure")
	}
}

func TestDeny(t *testing.T) {
	mem := &audit.Memory{}
	Sink = mem
	f := write(t, "local", "")
	var out bytes.Buffer
	if err := Deny(&out, "nope.example.com", Options{File: f}); err != nil || !strings.Contains(out.String(), "already denied") {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	if err := Deny(&out, "api.github.com", Options{File: f}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f)
	if strings.Contains(string(b), "api.github.com") || strings.Contains(string(b), "extensions") {
		t.Fatalf("not removed or deny written:\n%s", b)
	}
	if ev := mem.Events(); len(ev) != 1 || ev[0].Policy.Operation != "remove" {
		t.Fatalf("audit: %+v", ev)
	}
}

func TestCheckDecides(t *testing.T) {
	f := write(t, "local", "")
	var out bytes.Buffer
	if err := Check(&out, "api.github.com", Options{File: f}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "allow api.github.com:443") || !strings.Contains(out.String(), "Matching rule: api.github.com") {
		t.Fatal(out.String())
	}
	out.Reset()
	_ = Check(&out, "api.github.com", Options{File: f, Protocol: "http"})
	if !strings.Contains(out.String(), "deny") || !strings.Contains(out.String(), "default-deny") {
		t.Fatal(out.String())
	}
}

func TestCheckExplainsUnsupportedCapability(t *testing.T) {
	f := write(t, "kubernetes", denyExt)
	var out bytes.Buffer
	err := Check(&out, "evil.example.com", Options{File: f})
	if code(err) != ExitCapability {
		t.Fatalf("want exit 2, got %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "Unsupported capability: spec.network.extensions.deny") || !strings.Contains(s, "Remediation:") || !strings.Contains(s, "kubeclaw deny") {
		t.Fatal(s)
	}
}

func TestLocalExtensionNotPortable(t *testing.T) {
	f := write(t, "local", denyExt)
	var out bytes.Buffer
	if err := Check(&out, "evil.example.com", Options{File: f}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "explicit-deny") || !strings.Contains(s, "Portable: no") || !strings.Contains(s, "Remediation:") {
		t.Fatal(s)
	}
	if c := code(Allow(&bytes.Buffer{}, "x.com", Options{File: f, DryRun: true})); c != 0 {
		t.Fatalf("local allow: %d", c)
	}
}
