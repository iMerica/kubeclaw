package openclaw

import (
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

const testBrokerSandboxEndpoint = "http://host.docker.internal:9443"

func testBrokerEndpoint(backend.WorkloadRef) (string, error) { return testBrokerSandboxEndpoint, nil }

// Revision 5 B1: the launcher renders the per-workload endpoint it is given and fails closed
// when it cannot get one; there is no static 9443 default.
func TestRev5B1BrokerEndpointFailsClosed(t *testing.T) {
	in := testLocalIntent("ep")
	in.Tools.Browser = true

	got := ""
	l := New(Config{BaseDir: t.TempDir(), BrowserBrokerEndpointFunc: func(ref backend.WorkloadRef) (string, error) {
		got = ref.Key()
		return "http://host.docker.internal:51234", nil
	}})
	rendered, err := l.RenderConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Config.Browser.BrokerEndpoint != "http://host.docker.internal:51234" || got != backend.WorkloadRefFromIntent(in).Key() {
		t.Fatalf("endpoint = %q (ref %q)", rendered.Config.Browser.BrokerEndpoint, got)
	}

	cases := map[string]func(backend.WorkloadRef) (string, error){
		"nil source":      nil,
		"source error":    func(backend.WorkloadRef) (string, error) { return "", errors.New("browser not ready") },
		"empty":           func(backend.WorkloadRef) (string, error) { return "", nil },
		"other host":      func(backend.WorkloadRef) (string, error) { return "http://evil.example:9443", nil },
		"loopback host":   func(backend.WorkloadRef) (string, error) { return "http://127.0.0.1:9443", nil },
		"raw cdp":         func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9222", nil },
		"no port":         func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal", nil },
		"port zero":       func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:0", nil },
		"userinfo":        func(backend.WorkloadRef) (string, error) { return "http://u:p@host.docker.internal:9443", nil },
		"path":            func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443/x", nil },
		"https":           func(backend.WorkloadRef) (string, error) { return "https://host.docker.internal:9443", nil },
		"leading zero":    func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:09443", nil },
		"query smuggling": func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443?x=1", nil },
	}
	for name, fn := range cases {
		l := New(Config{BaseDir: t.TempDir(), BrowserBrokerEndpointFunc: fn})
		if r, err := l.RenderConfig(in); err == nil {
			t.Fatalf("%s: rendered %q", name, r.Config.Browser.BrokerEndpoint)
		}
	}

	// Browser disabled never consults the source.
	off := testLocalIntent("off")
	off.Tools.Browser = false
	l = New(Config{BaseDir: t.TempDir()})
	if r, err := l.RenderConfig(off); err != nil || strings.Contains(string(r.JSON), "host.docker.internal") {
		t.Fatalf("browser-off render: %v", err)
	}
}
